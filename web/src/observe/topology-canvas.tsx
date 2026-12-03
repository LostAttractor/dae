import { Button } from "@cloudflare/kumo/components/button";
import { Empty } from "@cloudflare/kumo/components/empty";
import {
  ArrowCounterClockwiseIcon,
  ArrowsInSimpleIcon,
  ArrowsOutSimpleIcon,
  CornersOutIcon,
  CircleNotchIcon,
  MagnifyingGlassMinusIcon,
  MagnifyingGlassPlusIcon,
  ShareNetworkIcon,
} from "@phosphor-icons/react";
import { memo, useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent, MouseEvent as ReactMouseEvent, PointerEvent as ReactPointerEvent, ReactNode } from "react";
import { flushSync } from "react-dom";
import { floating } from "../ui.ts";
import { allocateEndpointSlots, endpointColor } from "./destination-color.ts";
import { normalizeFilter } from "./filter.ts";
import { collectCardRoutes } from "./topology-card-routes.ts";
import { HubbleServiceCard, ZoneGroupFrameSvg } from "./topology-cards.tsx";
import {
  clampTopologyTransform,
  classifyEdgeVisualStyle,
  computeEdgePillPlacements,
  computeFlowsSpotlightSubgraph,
  computeHighlightedSubgraph,
  computeSpotlightPillPlacement,
  computeTrunkPillPlacements,
  edgeToFilterPatch,
  evaluateEdgeArrowPoint,
  isNodeActiveInNormalizedFilter,
  nodeToFilterPatch,
  trunkToFilterPatches,
  type LayoutEdge,
  type LayoutGroupFrame,
  type LayoutNode,
  type LayoutTrunk,
  type Point2D,
  type TopologyColumn,
  type TopologyLayout,
  type VisibleFlowPath,
} from "./topology-layout.ts";
import {
  EXIT_DURATION_MS,
  animateTopologyReflow,
  cancelTopologyReflowAnimations,
} from "./topology-motion.ts";
import {
  EdgeTooltipContent,
  NodeTooltipContent,
  TopologyContextMenu,
  TrunkTooltipContent,
  type ContextMenuState,
} from "./topology-overlays.tsx";
import {
  computeFitTransform,
  computeSegmentsBounds,
  computeTooltipTransform,
  HOVER_LEAVE_GRACE_MS,
  markerScale,
  MAX_SCALE,
  MIN_SCALE,
  resolveCardThemeColors,
  resolvePalette,
  visualStyleColor,
  type ThemePalette,
  type Transform,
} from "./topology-palette.ts";
import {
  computeGpuGestureTransform,
  evaluateCameraFlight,
  hitTestLayoutNode,
  needsCanvasCardOverview,
  shouldSpawnExitingCards,
  type CameraFlightState,
} from "./topology-placement.ts";
import { TopologyEdgeCanvas, type CardProxyInput } from "./topology-edge-canvas.tsx";
import { TopologyPulseCanvas, type PulseRenderState } from "./topology-pulse-canvas.tsx";
import { collectDatapathPulses, collectTopologyPulses, colorTopologyPulses } from "./topology-pulses.ts";
import { bindTouchHold } from "./touch-hold.ts";
import type { FlowFilter, FlowRecord, TopologyEdge, TopologyNode, TopologyStreamStatus } from "./types.ts";
import { useObserveThemeAndMotion } from "./ui-shared.ts";

function visibleFocusCenter(center: number, extent: number, start: number, end: number) {
  const half = Math.min(extent, Math.max(0, end - start)) / 2;
  return Math.max(start + half, Math.min(center, end - half));
}

export interface TopologyCanvasProps {
  paneNavigation?: ReactNode;
  topControls?: ReactNode;
  layout: TopologyLayout;
  filter: FlowFilter;
  flowPaths: readonly VisibleFlowPath[];
  pathsByFlowId: ReadonlyMap<string, VisibleFlowPath>;
  selectedFlows?: readonly FlowRecord[];
  hoveredFlow?: FlowRecord | null;
  active?: boolean;
  paused?: boolean;
  loading?: boolean;
  topologyStreamStatus: TopologyStreamStatus;
  selectedNodeIds?: ReadonlySet<string>;
  selectedEdgeIds?: ReadonlySet<string>;
  selectedTrunkIds?: ReadonlySet<string>;
  expandedColumns: ReadonlySet<TopologyColumn>;
  hasExpandedLimits?: boolean;
  hasManualPositions?: boolean;
  layoutDiverged?: boolean;
  layoutForDrag: (positions: ReadonlyMap<string, Point2D>) => TopologyLayout;
  onPositionsChange: (positions: ReadonlyMap<string, Point2D>) => void;
  onRelayout?: () => void;
  onResetManualPositions?: () => void;
  fitTrigger?: number;
  loadedScope: string;
  sceneScope: string;
  onViewportResize?: (size: { width: number; height: number }) => void;
  onZoomScaleChange?: (scale: number, userInteracted: boolean) => void;
  onToggleExpandColumn: (column: TopologyColumn) => void;
  onToggleExpandSite?: (site: string) => void;
  onToggleExpandBridge?: (ifaceName: string) => void;
  onFilterGroup?: (group: LayoutGroupFrame) => void;
  onExpandAll: () => void;
  onCollapseAll: () => void;
  onSelectNode: (node: TopologyNode, multi?: boolean) => void;
  onDoubleClickNode?: (node: TopologyNode) => void;
  onFilterIncludeNode?: (item: LayoutNode) => void;
  onExcludeNode?: (item: LayoutNode) => void;
  onSelectEdge: (edge: TopologyEdge, multi?: boolean) => void;
  onDoubleClickEdge?: (edge: TopologyEdge) => void;
  onFilterIncludeEdge?: (edge: TopologyEdge) => void;
  onExcludeEdge?: (edge: TopologyEdge) => void;
  onSelectTrunk?: (trunk: LayoutTrunk, multi?: boolean) => void;
  onDoubleClickTrunk?: (trunk: LayoutTrunk) => void;
  onFilterIncludeTrunk?: (trunk: LayoutTrunk) => void;
  onExcludeTrunk?: (trunk: LayoutTrunk) => void;
  onClearSelection?: () => void;
  onLayoutAnchorsChange?: (ids: ReadonlySet<string>) => void;
  onHoverNodeChange?: (node: TopologyNode | null) => void;
  onPointerActiveChange?: (active: boolean) => void;
}

interface HoverTarget {
  kind: "node" | "edge" | "trunk";
  id: string;
}

interface ResolvedHover {
  kind: "node" | "edge" | "trunk";
  node?: LayoutNode;
  edge?: LayoutEdge;
  trunk?: LayoutTrunk;
}

const CARD_CULL_OVERSCAN_PX = 320;
const CARD_CULL_MIN_NODES = 60;
const EMPTY_CARD_PROXIES: readonly CardProxyInput[] = [];

interface ItemDrag {
  target: LayoutNode | LayoutGroupFrame;
  cards: readonly LayoutNode[];
  pointerId: number;
  integerOrigins: boolean;
  offset: Point2D | null;
  startX: number;
  startY: number;
  left: number;
  top: number;
  worldX: number;
  worldY: number;
}

function dragWorldOffset(origin: ItemDrag, event: { clientX: number; clientY: number }, camera: Transform): Point2D {
  return {
    x: (event.clientX - origin.left - camera.x) / camera.scale - origin.worldX,
    y: (event.clientY - origin.top - camera.y) / camera.scale - origin.worldY,
  };
}

function translatedCards(drag: ItemDrag, offset: Point2D): Map<string, Point2D> {
  const positions = new Map<string, Point2D>();
  for (const card of drag.cards) {
    positions.set(card.node.id, { x: card.x + offset.x, y: card.y + offset.y });
  }
  return positions;
}

function touchPair(points: ReadonlyMap<number, Point2D>) {
  const [a, b] = points.values();
  if (!a || !b) return null;
  return { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, distance: Math.max(1, Math.hypot(a.x - b.x, a.y - b.y)) };
}

function DirectionArrow({ reverse, palette }: { reverse: boolean; palette: ThemePalette }) {
  return (
    <path
      d="M 6 0 L -5 4.8 L -2.7 0 L -5 -4.8 Z"
      fill={reverse ? palette.download : palette.upload}
      stroke={palette.dotFill}
      strokeWidth={0.95}
      strokeLinejoin="round"
    />
  );
}

/**
 * Pure SVG coordinate-placed directional arrowheads.
 * Uses analytical curve evaluation instead of CSS `offset-path: url(#...)`,
 * eliminating detached/floating arrows under mobile scale < 1 and zoom transforms.
 */
function StaticTransfers({
  geom,
  palette,
  scale,
  hidden = false,
}: {
  geom: LayoutEdge | LayoutTrunk;
  palette: ThemePalette;
  scale: number;
  hidden?: boolean;
}) {
  const size = markerScale(scale);
  return [false, true].map(reverse => {
    if (!(reverse ? geom.hasDownload : geom.hasUpload)) return null;
    const pos =
      geom.hasUpload && geom.hasDownload
        ? evaluateEdgeArrowPoint(geom, (reverse ? -8 : 8) * size)
        : geom.midpoint;
    if (
      Math.min(Math.hypot(pos.x - geom.x1, pos.y - geom.y1), Math.hypot(pos.x - geom.x2, pos.y - geom.y2)) <
      7 * size
    ) {
      return null;
    }
    const deg = (pos.angleRad * 180) / Math.PI + (reverse ? 180 : 0);
    return (
      <g
        key={String(reverse)}
        transform={`translate(${pos.x.toFixed(1)}, ${pos.y.toFixed(1)}) rotate(${deg.toFixed(1)}) scale(${size.toFixed(3)})`}
        data-edge-arrow={reverse ? "backward" : "forward"}
        data-arrow-suppressed={hidden ? "true" : undefined}
        opacity={hidden ? 0 : undefined}
        pointerEvents="none"
      >
        <DirectionArrow reverse={reverse} palette={palette} />
      </g>
    );
  });
}

function EndpointTrace({
  item,
  endpointId,
  color,
  scale,
}: {
  item: LayoutEdge;
  endpointId: string;
  color: string;
  scale: number;
}) {
  return (
    <path
      data-spotlight-edge={item.edge.id}
      data-destination-id={endpointId === item.edge.target ? endpointId : undefined}
      data-source-id={endpointId === item.edge.source ? endpointId : undefined}
      d={item.centerPath}
      fill="none"
      stroke={color}
      strokeWidth={Math.max(1.4, 1.75 / scale)}
      strokeLinecap="round"
      strokeLinejoin="round"
      pointerEvents="none"
      aria-hidden="true"
    />
  );
}

export const TopologyCanvas = memo(function TopologyCanvas({
  paneNavigation,
  topControls,
  layout: settledLayout,
  filter,
  flowPaths,
  pathsByFlowId,
  selectedFlows,
  hoveredFlow = null,
  active = true,
  paused = false,
  loading = false,
  topologyStreamStatus,
  selectedNodeIds,
  selectedEdgeIds,
  selectedTrunkIds,
  expandedColumns,
  hasExpandedLimits = false,
  hasManualPositions = false,
  layoutDiverged = false,
  layoutForDrag,
  onPositionsChange,
  onRelayout,
  onResetManualPositions,
  fitTrigger = 0,
  loadedScope,
  sceneScope,
  onViewportResize,
  onZoomScaleChange,
  onToggleExpandColumn,
  onToggleExpandSite,
  onToggleExpandBridge,
  onFilterGroup,
  onExpandAll,
  onCollapseAll,
  onSelectNode,
  onDoubleClickNode,
  onFilterIncludeNode,
  onExcludeNode,
  onSelectEdge,
  onDoubleClickEdge,
  onFilterIncludeEdge,
  onExcludeEdge,
  onSelectTrunk,
  onDoubleClickTrunk,
  onFilterIncludeTrunk,
  onExcludeTrunk,
  onClearSelection,
  onHoverNodeChange,
  onLayoutAnchorsChange,
  onPointerActiveChange,
}: TopologyCanvasProps) {
  const [dragPositions, setDragPositions] = useState<ReadonlyMap<string, Point2D> | null>(null);
  const layout = useMemo(
    () => dragPositions ? layoutForDrag(dragPositions) : settledLayout,
    [dragPositions, layoutForDrag, settledLayout],
  );
  const containerRef = useRef<HTMLDivElement>(null);
  const footerRef = useRef<HTMLDivElement>(null);
  const topHudRef = useRef<HTMLDivElement>(null);
  const [legendOpen, setLegendOpen] = useState(false);
  const worldRef = useRef<HTMLDivElement>(null);
  const cameraAnimation = useRef<Animation | null>(null);
  const cameraFlightRef = useRef<CameraFlightState | null>(null);
  const edgeCanvasRedrawRef = useRef<((force?: boolean) => void) | null>(null);
  const tooltipRef = useRef<HTMLDivElement>(null);
  const tooltipId = useId();
  const keyboardHintId = useId();

  const { isDark, reducedMotion, tabHidden, themeVersion } = useObserveThemeAndMotion();
  const palette = useMemo(() => resolvePalette(isDark), [isDark, themeVersion]);
  const cardRoutes = useMemo(() => collectCardRoutes(layout.logicalEdges), [layout.logicalEdges]);

  const [size, setSize] = useState({ width: 0, height: 0, diagramHeight: 0, topInset: 12 });
  const [edgesUnavailable, setEdgesUnavailable] = useState(false);
  const [baseRenderState, setBaseRenderState] = useState<PulseRenderState>("pending");
  const [spotlightRenderState, setSpotlightRenderState] = useState<PulseRenderState>("pending");
  const [revealedScope, setRevealedScope] = useState<string>();
  const sceneVisible = revealedScope === sceneScope;
  const awaitingSample = topologyStreamStatus === "waiting";
  const disconnected = topologyStreamStatus === "disconnected";
  const awaitingSnapshot = !paused && topologyStreamStatus !== "live" && loading;
  const [inViewport, setInViewport] = useState(false);
  const [transform, setTransform] = useState<Transform>({ x: 0, y: 0, scale: 1 });
  const [hoverTarget, setHoverTarget] = useState<HoverTarget | null>(null);
  const [keyboardTarget, setKeyboardTarget] = useState<HoverTarget | null>(null);
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null);
  const [panning, setPanning] = useState(false);
  const [zooming, setZooming] = useState(false);
  const [dragging, setDragging] = useState<ItemDrag["target"] | null>(null);
  const draggingNodeId = dragging && "node" in dragging ? dragging.node.id : null;
  const draggingGroupId = dragging && "nodeIds" in dragging ? dragging.id : null;

  // Follow the gesture without committing the camera on every frame.
  const transformRef = useRef<Transform>(transform);
  const gestureActiveRef = useRef(false);
  const gestureRafRef = useRef<number | null>(null);
  const [gestureCardTransform, setGestureCardTransform] = useState<Transform | null>(null);
  const cardTransform = gestureCardTransform ?? transform;
  const cardTransformRef = useRef<Transform | null>(null);
  const cullCards = layout.nodes.length > CARD_CULL_MIN_NODES;
  useLayoutEffect(() => {
    if (cullCards && cardTransformRef.current === null && gestureActiveRef.current) {
      setGestureCardTransform(transformRef.current);
    }
    cardTransformRef.current = cullCards ? cardTransform : null;
  }, [cardTransform, cullCards]);
  const committedTransformRef = useRef<Transform>(transform);
  committedTransformRef.current = transform;
  if (!gestureActiveRef.current) {
    transformRef.current = transform;
  }

  const applyGpuGestureTransform = useCallback((next: Transform) => {
    transformRef.current = next;
    gestureActiveRef.current = true;
    if (gestureRafRef.current === null) {
      gestureRafRef.current = requestAnimationFrame(() => {
        gestureRafRef.current = null;
        const world = worldRef.current;
        if (!world) return;
        const base = committedTransformRef.current;
        const cur = transformRef.current;
        const mounted = cardTransformRef.current;
        if (mounted) {
          const { width, height } = sizeRef.current;
          const ratio = mounted.scale / cur.scale;
          const left = mounted.x - cur.x * ratio;
          const top = mounted.y - cur.y * ratio;
          const overrun = Math.max(-left, -top, left + width * ratio - width, top + height * ratio - height);
          // Mount before painting a jump that skips the prefetch margin.
          if (overrun >= CARD_CULL_OVERSCAN_PX) flushSync(() => setGestureCardTransform(cur));
          else if (overrun >= CARD_CULL_OVERSCAN_PX / 2) setGestureCardTransform(cur);
        }
        world.style.transform = computeGpuGestureTransform(base, cur).css;
        edgeCanvasRedrawRef.current?.();
      });
    }
  }, []);

  const commitGpuGestureTransform = useCallback(() => {
    if (gestureRafRef.current !== null) {
      cancelAnimationFrame(gestureRafRef.current);
      gestureRafRef.current = null;
    }
    if (!gestureActiveRef.current) return;
    gestureActiveRef.current = false;
    if (worldRef.current) worldRef.current.style.transform = "";
    const settled = transformRef.current;
    setGestureCardTransform(null);
    setTransform(settled);
  }, []);

  const zoomEndTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const userInteractedRef = useRef(false);
  const pointerInsideRef = useRef(false);
  const fittedScene = useRef<string>(undefined);
  const lastFitTriggerRef = useRef(fitTrigger);
  const lastLoadedScope = useRef(loadedScope);
  const lastShowPolicyRef = useRef(layout.showPolicy);
  const lastDestGroupByRef = useRef(layout.destGroupBy);
  const lastFitViewportRef = useRef(size);

  const activeRef = useRef(active);
  activeRef.current = active;
  const sizeRef = useRef(size);
  sizeRef.current = size;
  const layoutBoundsRef = useRef(layout.bounds);
  layoutBoundsRef.current = layout.bounds;
  const pointerPosRef = useRef<{ x: number; y: number }>({ x: 0, y: 0 });
  const hoverTargetRef = useRef<HoverTarget | null>(null);
  hoverTargetRef.current = hoverTarget;
  const hoverClearTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const cancelHoverClear = useCallback(() => {
    if (hoverClearTimerRef.current !== null) {
      clearTimeout(hoverClearTimerRef.current);
      hoverClearTimerRef.current = null;
    }
  }, []);

  const scheduleHoverClear = useCallback((event: ReactPointerEvent<Element>) => {
    const last = lastPointerRef.current;
    if (event.clientX === last.x && event.clientY === last.y) return;
    if (hoverClearTimerRef.current !== null) return;
    hoverClearTimerRef.current = setTimeout(() => {
      hoverClearTimerRef.current = null;
      setHoverTarget(null);
    }, HOVER_LEAVE_GRACE_MS);
  }, []);

  const clearHoverImmediately = useCallback(() => {
    cancelHoverClear();
    if (hoverTargetRef.current !== null) setHoverTarget(null);
  }, [cancelHoverClear]);

  useEffect(
    () => () => {
      cancelHoverClear();
      if (zoomEndTimerRef.current !== null) clearTimeout(zoomEndTimerRef.current);
      if (gestureRafRef.current !== null) cancelAnimationFrame(gestureRafRef.current);
      cameraAnimation.current?.cancel();
      cameraFlightRef.current = null;
    },
    [cancelHoverClear],
  );

  const lastReportedHoverNodeIdRef = useRef<string | null>(null);
  const onViewportResizeRef = useRef(onViewportResize);
  onViewportResizeRef.current = onViewportResize;
  const onZoomScaleChangeRef = useRef(onZoomScaleChange);
  onZoomScaleChangeRef.current = onZoomScaleChange;
  const onHoverNodeChangeRef = useRef(onHoverNodeChange);
  onHoverNodeChangeRef.current = onHoverNodeChange;
  const onPointerActiveChangeRef = useRef(onPointerActiveChange);
  onPointerActiveChangeRef.current = onPointerActiveChange;

  const touches = useRef(new Map<number, Point2D>());
  const panDragRef = useRef<{
    active: boolean;
    moved: boolean;
    button: number;
    pointerId: number;
    startX: number;
    startY: number;
    origX: number;
    origY: number;
  }>({ active: false, moved: false, button: 0, pointerId: -1, startX: 0, startY: 0, origX: 0, origY: 0 });

  const itemDrag = useRef<ItemDrag | null>(null);
  const dragFrame = useRef<number | null>(null);
  const beginItemDrag = useCallback((target: ItemDrag["target"], cards: LayoutNode[], event: ReactPointerEvent) => {
    setContextMenu(null);
    event.stopPropagation();
    const { left, top } = containerRef.current!.getBoundingClientRect();
    const camera = transformRef.current;
    itemDrag.current = {
      target, cards, pointerId: event.pointerId, offset: null,
      integerOrigins: cards.every(card => Number.isInteger(card.x) && Number.isInteger(card.y)),
      startX: event.clientX, startY: event.clientY, left, top,
      worldX: (event.clientX - left - camera.x) / camera.scale,
      worldY: (event.clientY - top - camera.y) / camera.scale,
    };
  }, []);

  const cancelItemDrag = useCallback(() => {
    if (dragFrame.current !== null) cancelAnimationFrame(dragFrame.current);
    dragFrame.current = null;
    itemDrag.current = null;
    setDragging(null);
    setDragPositions(null);
  }, []);
  useEffect(() => cancelItemDrag, [cancelItemDrag]);

  useLayoutEffect(() => {
    const el = containerRef.current;
    const footer = footerRef.current;
    if (!el || !footer) return;
    let containerW = el.clientWidth;
    let containerH = el.clientHeight;
    let footerH = footer.offsetHeight;
    let topHudH = topHudRef.current ? topHudRef.current.offsetHeight : 0;

    const commit = () => {
      if (!activeRef.current || containerW < 120 || containerH < 120) return;
      const nextW = Math.floor(containerW);
      const nextH = Math.floor(containerH);
      const diagramHeight = Math.max(1, Math.floor(nextH - footerH - 8) - 6);
      const topInset = topHudRef.current && topHudH > 0 ? Math.max(12, Math.ceil(topHudH + 8) + 8) : 12;
      setSize(prev => {
        if (
          Math.abs(prev.width - nextW) <= 1 &&
          Math.abs(prev.height - nextH) <= 1 &&
          Math.abs(prev.diagramHeight - diagramHeight) <= 1 &&
          Math.abs(prev.topInset - topInset) <= 1
        ) {
          return prev;
        }
        return { width: nextW, height: nextH, diagramHeight, topInset };
      });
      onViewportResizeRef.current?.({ width: nextW, height: Math.max(1, diagramHeight - (topInset - 12)) });
    };

    const entryBoxSize = (entry: ResizeObserverEntry) => {
      const bb = entry.borderBoxSize?.[0];
      if (bb && bb.inlineSize > 0 && bb.blockSize > 0) {
        return { w: bb.inlineSize, h: bb.blockSize };
      }
      return { w: entry.contentRect.width, h: entry.contentRect.height };
    };

    commit();
    if (typeof ResizeObserver === "undefined") return;

    const ro = new ResizeObserver(entries => {
      const topHud = topHudRef.current;
      for (const entry of entries) {
        const box = entryBoxSize(entry);
        if (entry.target === el) {
          containerW = box.w;
          containerH = box.h;
        } else if (entry.target === footer) {
          footerH = box.h;
        } else if (topHud && entry.target === topHud) {
          topHudH = box.h;
        }
      }
      commit();
    });
    ro.observe(el);
    ro.observe(footer);
    if (topHudRef.current) ro.observe(topHudRef.current);
    return () => ro.disconnect();
  }, [active, Boolean(topControls)]);

  useLayoutEffect(() => {
    const el = containerRef.current;
    if (!active || !el) return;
    // The observer's first notification can arrive after the cards have already painted.
    const rect = el.getBoundingClientRect();
    setInViewport(
      rect.width > 0 && rect.height > 0 && rect.bottom > 0 && rect.top < innerHeight &&
      rect.right > 0 && rect.left < innerWidth,
    );
    const observer = new IntersectionObserver(entries => setInViewport(entries[entries.length - 1]!.isIntersecting));
    observer.observe(el);
    return () => observer.disconnect();
  }, [active]);

  const hover = useMemo<ResolvedHover | null>(() => {
    const target = hoverTarget;
    if (!target) return null;
    if (target.kind === "node") {
      const live = layout.nodeById.get(target.id);
      return live ? { kind: "node", node: live } : null;
    }
    if (target.kind === "trunk") {
      const live = layout.trunkById.get(target.id);
      return live ? { kind: "trunk", trunk: live } : null;
    }
    const live = layout.edgeById.get(target.id) ?? layout.logicalEdgeById.get(target.id);
    return live ? { kind: "edge", edge: live } : null;
  }, [layout, hoverTarget]);
  const keyboardTooltip = hoverTarget === keyboardTarget ? tooltipId : undefined;
  const inspectingItem = Boolean(hover && hover.node?.node.kind !== "collapsed");

  const defaultFitTransform = useMemo(
    () => computeFitTransform(layout, size.width, size.diagramHeight, size.topInset),
    [layout, size.width, size.diagramHeight, size.topInset],
  );

  const minZoomRef = useRef(MIN_SCALE);
  minZoomRef.current = Math.min(MIN_SCALE, defaultFitTransform.scale);

  const stopCamera = useCallback(() => {
    commitGpuGestureTransform();
    const world = worldRef.current;
    const motion = cameraAnimation.current;
    const target = transformRef.current;
    if (!motion || !world) {
      cameraFlightRef.current = null;
      return target;
    }
    const analytical = evaluateCameraFlight(cameraFlightRef.current, performance.now());
    let current: Transform;
    if (analytical) {
      current = analytical;
    } else {
      const matrix = new DOMMatrix(getComputedStyle(world).transform);
      current = {
        x: target.x + matrix.e * target.scale,
        y: target.y + matrix.f * target.scale,
        scale: target.scale * matrix.a,
      };
    }
    motion.cancel();
    cameraAnimation.current = null;
    cameraFlightRef.current = null;
    transformRef.current = current;
    setTransform(current);
    return current;
  }, [commitGpuGestureTransform]);

  const moveCamera = useCallback(
    (next: Transform, animate: boolean) => {
      const world = worldRef.current;
      const from = stopCamera();
      if (
        animate &&
        world &&
        !reducedMotion &&
        (Math.hypot(from.x - next.x, from.y - next.y) > 2 || Math.abs(from.scale - next.scale) > 0.005)
      ) {
        const durationMs = 240;
        const motion = world.animate(
          [
            {
              transform: `translate3d(${(from.x - next.x) / next.scale}px, ${(from.y - next.y) / next.scale}px, 0) scale(${from.scale / next.scale})`,
            },
            { transform: "none" },
          ],
          { id: "topology-camera", duration: durationMs, easing: "cubic-bezier(.22,.68,.18,1)" },
        );
        cameraAnimation.current = motion;
        cameraFlightRef.current = { from, to: next, startMs: performance.now(), durationMs };
        motion.onfinish = () => {
          if (cameraAnimation.current === motion) {
            cameraAnimation.current = null;
            cameraFlightRef.current = null;
          }
          edgeCanvasRedrawRef.current?.();
        };
      }
      transformRef.current = next;
      setTransform(next);
      // A new pose repaints in the layout effect. Restarting a flight to the same pose skips that commit.
      if (next === committedTransformRef.current) edgeCanvasRedrawRef.current?.();
    },
    [reducedMotion, stopCamera],
  );

  useLayoutEffect(() => {
    if (!active || !layout.nodes.length || !size.width || !size.height) return;
    if (!sceneVisible && awaitingSnapshot) return;
    const initial = fittedScene.current !== sceneScope;
    const explicit =
      fitTrigger !== lastFitTriggerRef.current ||
      layout.showPolicy !== lastShowPolicyRef.current ||
      layout.destGroupBy !== lastDestGroupByRef.current;
    const pageArrived = loadedScope !== lastLoadedScope.current;
    lastLoadedScope.current = loadedScope;
    const resized = size !== lastFitViewportRef.current;
    const current = transformRef.current;
    const box = layout.occupied;
    const left = current.x + box.x * current.scale;
    const top = current.y + box.y * current.scale;
    // Calm camera: NEVER chase minor ±1-row live SSE fluctuations!
    // Only auto-reframe on initial paint, explicit Fit/mode/page actions, viewport resize,
    // or severe overflow (>120px clipped past viewport edge) while unlocked.
    const severeClipMargin = 120;
    const severelyOversized =
      left < -severeClipMargin ||
      top < -severeClipMargin ||
      left + box.width * current.scale > size.width + severeClipMargin ||
      top + box.height * current.scale > size.diagramHeight + severeClipMargin;
    const selected = selectedFlows?.length || selectedNodeIds?.size || selectedTrunkIds?.size || selectedEdgeIds?.size;
    const locked =
      hasManualPositions ||
      userInteractedRef.current ||
      inspectingItem ||
      hoveredFlow ||
      (selected && !pageArrived) ||
      panning ||
      itemDrag.current;
    if (!initial && !explicit && (locked || (!resized && !pageArrived && !severelyOversized))) return;
    lastFitTriggerRef.current = fitTrigger;
    lastShowPolicyRef.current = layout.showPolicy;
    lastDestGroupByRef.current = layout.destGroupBy;
    lastFitViewportRef.current = size;
    fittedScene.current = sceneScope;
    userInteractedRef.current = false;
    moveCamera(defaultFitTransform, !initial && sceneVisible);
  }, [
    active,
    layout,
    size,
    fitTrigger,
    loadedScope,
    sceneScope,
    sceneVisible,
    awaitingSnapshot,
    defaultFitTransform,
    moveCamera,
    hasManualPositions,
    inspectingItem,
    selectedNodeIds,
    selectedTrunkIds,
    selectedEdgeIds,
    selectedFlows,
    hoveredFlow,
    panning,
  ]);

  useEffect(() => {
    if (size.width <= 0 || size.height <= 0 || layout.bounds.width <= 0 || layout.bounds.height <= 0) return;
    setTransform(prev => {
      const clamped = clampTopologyTransform(prev, layout.bounds, size.width, size.height);
      if (Math.abs(clamped.x - prev.x) < 0.5 && Math.abs(clamped.y - prev.y) < 0.5) return prev;
      return clamped;
    });
  }, [layout.bounds, size.width, size.height]);

  useEffect(() => {
    onZoomScaleChangeRef.current?.(transform.scale, userInteractedRef.current);
  }, [transform.scale, fitTrigger]);

  useLayoutEffect(() => {
    if (!reducedMotion) return;
    cameraAnimation.current?.cancel();
    cameraAnimation.current = null;
    if (worldRef.current) cancelTopologyReflowAnimations(worldRef.current);
  }, [reducedMotion]);

  useLayoutEffect(() => {
    if (inspectingItem || hoveredFlow) stopCamera();
  }, [inspectingItem, hoveredFlow, stopCamera]);

  const renderedLayout = useRef(layout);
  const [exitingCards, setExitingCards] = useState<Array<{ key: string; item: LayoutNode; expiresAt: number }>>([]);
  useLayoutEffect(() => {
    const before = renderedLayout.current;
    renderedLayout.current = layout;
    if (
      before !== layout &&
      before.nodes.length &&
      worldRef.current &&
      active &&
      !reducedMotion &&
      !panning &&
      !zooming &&
      !hasManualPositions &&
      !itemDrag.current
    ) {
      animateTopologyReflow(worldRef.current, before, layout);
    }

    if (before !== layout) {
      const sameMode = before.destGroupBy === layout.destGroupBy && before.showPolicy === layout.showPolicy;
      const canSpawnExits = shouldSpawnExitingCards({
        documentHidden: typeof document !== "undefined" && document.hidden,
        sameMode,
        active,
        reducedMotion,
        beforeNodeCount: before.nodes.length,
        afterNodeCount: layout.nodes.length,
      });
      if (!canSpawnExits) {
        setExitingCards(prev => (prev.length > 0 ? [] : prev));
      } else {
        const departed = before.nodes.filter(
          n => n.node.kind !== "collapsed" && !layout.nodeById.has(n.node.id),
        );
        if (departed.length > 0 && departed.length <= 16) {
          const now = Date.now();
          const expiresAt = now + EXIT_DURATION_MS + 30;
          setExitingCards(prev => {
            const kept = prev.filter(e => e.expiresAt > now && !layout.nodeById.has(e.item.node.id));
            const existingIds = new Set(kept.map(e => e.item.node.id));
            const added = departed
              .filter(n => !existingIds.has(n.node.id))
              .map(item => ({ key: `${item.node.id}:${now}`, item, expiresAt }));
            return [...kept, ...added].slice(-16);
          });
        } else if (departed.length > 16) {
          setExitingCards(prev => (prev.length > 0 ? [] : prev));
        } else {
          // Prune any exiting card whose node just returned to the live graph.
          setExitingCards(prev => {
            const next = prev.filter(e => !layout.nodeById.has(e.item.node.id));
            return next.length === prev.length ? prev : next;
          });
        }
      }
    }
  }, [layout, active, reducedMotion, panning, zooming, hasManualPositions]);

  useEffect(() => {
    if (exitingCards.length === 0) return;
    const now = Date.now();
    const nearestExpiry = Math.min(...exitingCards.map(e => e.expiresAt));
    const waitMs = Math.max(40, nearestExpiry - now);
    const timer = window.setTimeout(() => {
      const cutoff = Date.now();
      setExitingCards(prev => prev.filter(e => e.expiresAt > cutoff));
    }, waitMs);
    return () => window.clearTimeout(timer);
  }, [exitingCards]);

  const suppressHoverUntilMoveRef = useRef(false);
  const lastPointerRef = useRef<{ x: number; y: number; moved: boolean; movedAt: number }>({
    x: Number.NaN,
    y: Number.NaN,
    moved: false,
    movedAt: 0,
  });

  const layoutGeometrySig = useMemo(
    () => layout.nodes.map(n => `${n.node.id}:${n.x},${n.y}`).join("|"),
    [layout.nodes],
  );
  useLayoutEffect(() => {
    lastPointerRef.current.moved = false;
  }, [layoutGeometrySig]);

  useEffect(() => {
    suppressHoverUntilMoveRef.current = true;
    lastPointerRef.current.moved = false;
    const clearStuck = () => {
      cancelItemDrag();
      commitGpuGestureTransform();
      touches.current.clear();
      panDragRef.current.active = false;
      panDragRef.current.moved = false;
      setPanning(false);
      pointerInsideRef.current = false;
      clearHoverImmediately();
      setContextMenu(null);
      onHoverNodeChangeRef.current?.(null);
      onPointerActiveChangeRef.current?.(false);
    };
    if (!active) clearStuck();
    const onVis = () => {
      setExitingCards(prev => (prev.length > 0 ? [] : prev));
      if (document.hidden) clearStuck();
    };
    window.addEventListener("blur", clearStuck);
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.removeEventListener("blur", clearStuck);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [active, clearHoverImmediately, cancelItemDrag, commitGpuGestureTransform]);

  useEffect(() => {
    const viewport = containerRef.current;
    if (!viewport) return;
    const claimGesture = (event: TouchEvent) => {
      if (event.target !== viewport && !worldRef.current?.contains(event.target as Node)) return;
      if (
        panDragRef.current.active ||
        touches.current.size >= 2 ||
        itemDrag.current?.offset
      ) {
        event.preventDefault();
      }
    };
    viewport.addEventListener("touchstart", claimGesture, { passive: false });
    viewport.addEventListener("touchmove", claimGesture, { passive: false });
    return () => {
      viewport.removeEventListener("touchstart", claimGesture);
      viewport.removeEventListener("touchmove", claimGesture);
    };
  }, []);

  useEffect(() => {
    if (!contextMenu) return;
    const onPointerDown = (ev: PointerEvent) => {
      const target = ev.target as HTMLElement | null;
      if (target?.closest("[data-topology-context-menu]")) return;
      setContextMenu(null);
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") setContextMenu(null);
    };
    window.addEventListener("pointerdown", onPointerDown, true);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("pointerdown", onPointerDown, true);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [contextMenu]);

  useEffect(() => {
    const nextNode = hover?.kind === "node" ? hover.node?.node ?? null : null;
    const nextId = nextNode?.id ?? null;
    if (nextId !== lastReportedHoverNodeIdRef.current) {
      lastReportedHoverNodeIdRef.current = nextId;
      onHoverNodeChangeRef.current?.(nextNode);
    }
  }, [hover]);

  const { highlight, spotlightArcs, spotlightPillEdge, spotlightPillLabel, trackedEndpointIds } = useMemo(() => {
    const trackedEndpointIds = new Set<string>();
    const unionNodeIds = new Set<string>();
    const unionEdgeIds = new Set<string>();
    const unionTrunkIds = new Set<string>();
    const arcs: LayoutEdge[] = [];
    const seenArcIds = new Set<string>();
    let pillEdge: LayoutEdge | null = null;
    let pillLabel: string | undefined;

    const pushArc = (le: LayoutEdge) => {
      if (seenArcIds.has(le.edge.id)) return;
      seenArcIds.add(le.edge.id);
      arcs.push(le);
    };

    let anyActive = false;

    const addNodeSpotlight = (anchorNodeId: string) => {
      const anchorNode = layout.nodeById.get(anchorNodeId);
      if (!anchorNode) return;
      trackedEndpointIds.add(anchorNodeId);
      const base = computeHighlightedSubgraph(layout, { nodeId: anchorNodeId }, flowPaths);
      if (!base.active) return;
      anyActive = true;
      const endpoint = anchorNode.node.column === "source" || anchorNode.node.column === "destination";
      for (const id of base.nodeIds) unionNodeIds.add(id);
      for (const id of base.edgeIds) {
        unionEdgeIds.add(id);
        const le = layout.logicalEdgeById.get(id);
        if (!le || layout.edgeById.has(id) || !endpoint) continue;
        pushArc(le);
        if (!pillEdge && (le.edge.source === anchorNodeId || le.edge.target === anchorNodeId)) pillEdge = le;
      }
      for (const id of base.trunkIds) unionTrunkIds.add(id);
    };

    const addFlowsSpotlight = (targetFlows: readonly FlowRecord[]) => {
      if (targetFlows.length === 0) return;
      const flowSpot = computeFlowsSpotlightSubgraph(layout, targetFlows, pathsByFlowId);
      if (!flowSpot.highlight.active) return;
      anyActive = true;
      for (const id of flowSpot.highlight.nodeIds) {
        unionNodeIds.add(id);
        trackedEndpointIds.add(id);
      }
      for (const id of flowSpot.highlight.edgeIds) unionEdgeIds.add(id);
      for (const id of flowSpot.highlight.trunkIds) unionTrunkIds.add(id);
      for (const le of flowSpot.spotlightArcs) pushArc(le);
      if (!pillEdge && flowSpot.pillEdge) {
        pillEdge = flowSpot.pillEdge;
        pillLabel = flowSpot.pillLabel;
      }
    };

    const addEdgeSpotlight = (anchorEdgeId: string) => {
      const member = layout.logicalEdgeById.get(anchorEdgeId) ?? layout.edgeById.get(anchorEdgeId);
      if (member) {
        trackedEndpointIds.add(member.edge.source);
        trackedEndpointIds.add(member.edge.target);
      }
      const base = computeHighlightedSubgraph(layout, { edgeId: anchorEdgeId }, flowPaths);
      if (!base.active) return;
      anyActive = true;
      for (const id of base.nodeIds) unionNodeIds.add(id);
      for (const id of base.edgeIds) unionEdgeIds.add(id);
      for (const id of base.trunkIds) unionTrunkIds.add(id);
    };

    const addTrunkSpotlight = (anchorTrunkId: string) => {
      const base = computeHighlightedSubgraph(layout, { trunkId: anchorTrunkId }, flowPaths);
      if (!base.active) return;
      anyActive = true;
      for (const id of base.nodeIds) unionNodeIds.add(id);
      for (const id of base.edgeIds) unionEdgeIds.add(id);
      for (const id of base.trunkIds) unionTrunkIds.add(id);
    };

    const hasExplicitSelection =
      (selectedFlows?.length ?? 0) > 0 ||
      (selectedNodeIds?.size ?? 0) > 0 ||
      (selectedEdgeIds?.size ?? 0) > 0 ||
      (selectedTrunkIds?.size ?? 0) > 0;

    if (hasExplicitSelection) {
      if (selectedFlows && selectedFlows.length > 0) addFlowsSpotlight(selectedFlows);
      if (selectedNodeIds && selectedNodeIds.size > 0) {
        for (const anchorNodeId of selectedNodeIds) addNodeSpotlight(anchorNodeId);
      }
      if (selectedEdgeIds && selectedEdgeIds.size > 0) {
        for (const anchorEdgeId of selectedEdgeIds) addEdgeSpotlight(anchorEdgeId);
      }
      if (selectedTrunkIds && selectedTrunkIds.size > 0) {
        for (const anchorTrunkId of selectedTrunkIds) addTrunkSpotlight(anchorTrunkId);
      }
    } else if (hover) {
      if (hover.kind === "node" && hover.node) addNodeSpotlight(hover.node.node.id);
      else if (hover.kind === "edge" && hover.edge) addEdgeSpotlight(hover.edge.edge.id);
      else if (hover.kind === "trunk" && hover.trunk) addTrunkSpotlight(hover.trunk.id);
    } else if (hoveredFlow) {
      addFlowsSpotlight([hoveredFlow]);
    }

    if (!anyActive) {
      return {
        highlight: { active: false, nodeIds: unionNodeIds, edgeIds: unionEdgeIds, trunkIds: unionTrunkIds },
        spotlightArcs: [] as LayoutEdge[],
        spotlightPillEdge: null as LayoutEdge | null,
        spotlightPillLabel: undefined as string | undefined,
        trackedEndpointIds,
      };
    }

    return {
      highlight: {
        active: true,
        nodeIds: unionNodeIds,
        edgeIds: unionEdgeIds,
        trunkIds: unionTrunkIds,
      },
      spotlightArcs: arcs,
      spotlightPillEdge: pillEdge,
      spotlightPillLabel: pillLabel,
      trackedEndpointIds,
    };
  }, [
    layout,
    selectedFlows,
    selectedNodeIds,
    selectedEdgeIds,
    selectedTrunkIds,
    hover,
    hoveredFlow,
    flowPaths,
    pathsByFlowId,
  ]);

  // Analytical selection framing — ZERO synchronous SVG path.getBBox() reflow!
  const framedSelection = useRef("");
  useLayoutEffect(() => {
    const parts = [selectedFlows?.map(flow => flow.id), selectedNodeIds, selectedEdgeIds, selectedTrunkIds].map(
      ids => [...(ids ?? [])].sort(),
    );
    const key = parts.some(ids => ids.length) ? JSON.stringify(parts) : "";
    if (!key) {
      framedSelection.current = "";
      return;
    }
    if (!active || !size.width || !size.height || !highlight.active || framedSelection.current === key) return;
    // When the user explicitly zoomed/panned the canvas and tapped a card directly on it (no Traffic Log flow selection),
    // do not yank the zoomed-in camera away from under their pointer/finger!
    if (!(selectedFlows?.length) && userInteractedRef.current) {
      framedSelection.current = key;
      return;
    }
    const boxes: { x: number; y: number; width: number; height: number }[] = [];
    for (const id of highlight.nodeIds) {
      const node = layout.nodeById.get(id);
      if (node) boxes.push(node);
    }
    for (const id of highlight.edgeIds) {
      const edge = layout.edgeById.get(id) ?? layout.logicalEdgeById.get(id);
      const b = edge ? computeSegmentsBounds(edge.segments) : null;
      if (b) boxes.push(b);
    }
    for (const id of highlight.trunkIds) {
      const trunk = layout.trunkById.get(id);
      const b = trunk ? computeSegmentsBounds(trunk.segments) : null;
      if (b) boxes.push(b);
    }
    if (!boxes.length) return;
    framedSelection.current = key;
    const left = Math.min(...boxes.map(box => box.x));
    const right = Math.max(...boxes.map(box => box.x + box.width));
    const top = Math.min(...boxes.map(box => box.y));
    const bottom = Math.max(...boxes.map(box => box.y + box.height));
    const current = transformRef.current;
    if (
      current.x + left * current.scale >= 0 &&
      current.x + right * current.scale <= size.width &&
      current.y + top * current.scale >= 0 &&
      current.y + bottom * current.scale <= size.diagramHeight
    ) {
      return;
    }
    const scale = Math.min(
      current.scale,
      Math.max(1, size.width - 24) / Math.max(1, right - left),
      Math.max(1, size.diagramHeight - 12) / Math.max(1, bottom - top),
    );
    const x = Math.max(12 - left * scale, Math.min(size.width - 12 - right * scale, current.x));
    const y = Math.max(12 - top * scale, Math.min(size.diagramHeight - bottom * scale, current.y));
    if (Math.abs(x - current.x) > 0.5 || Math.abs(y - current.y) > 0.5 || scale < current.scale) {
      moveCamera({ x, y, scale }, true);
    }
  }, [
    active,
    size,
    selectedFlows,
    selectedNodeIds,
    selectedEdgeIds,
    selectedTrunkIds,
    layout.nodeById,
    layout.edgeById,
    layout.logicalEdgeById,
    layout.trunkById,
    highlight,
    moveCamera,
  ]);

  const activeFilterNodeIds = useMemo(() => {
    const set = new Set<string>();
    const normalized = normalizeFilter(filter);
    for (const item of layout.nodes) {
      if (isNodeActiveInNormalizedFilter(item.node, normalized, item.collapsedIds)) set.add(item.node.id);
    }
    return set;
  }, [layout.nodes, filter]);

  const hasCollapsed = useMemo(
    () => layout.columns.some(c => c.hiddenCount > 0) || expandedColumns.size > 0 || hasExpandedLimits,
    [layout.columns, expandedColumns.size, hasExpandedLimits],
  );

  const pulseSamples = useMemo(
    () => collectTopologyPulses(layout, highlight, style => visualStyleColor(style, palette), spotlightArcs),
    [layout, highlight, palette, spotlightArcs],
  );
  const previousSlots = useRef<ReadonlyMap<string, number>>(new Map());
  const slots = useMemo(() => {
    const sampled = new Set<string>();
    for (const sample of pulseSamples) if (sample.destinationId) sampled.add(sample.destinationId);
    return allocateEndpointSlots(
      layout.nodes.map(item => item.node),
      trackedEndpointIds,
      sampled,
      previousSlots.current,
    );
  }, [layout.nodes, trackedEndpointIds, pulseSamples]);
  useEffect(() => {
    if (!highlight.active && trackedEndpointIds.size === 0) previousSlots.current = slots;
  }, [slots, highlight.active, trackedEndpointIds]);
  const previousThemeSlots = useRef<ReadonlyMap<string, number>>(new Map());
  const cardTheme = useMemo(() => {
    const epColors = new Map<string, string>();
    for (const id of slots.keys()) {
      const c = endpointColor(slots, id, isDark);
      if (c) epColors.set(id, c);
    }
    return resolveCardThemeColors(layout, isDark, previousThemeSlots.current, trackedEndpointIds, epColors);
  }, [layout, isDark, trackedEndpointIds, slots]);
  useEffect(() => {
    if (!highlight.active && trackedEndpointIds.size === 0) {
      previousThemeSlots.current = cardTheme.highWeightSlots;
    }
  }, [cardTheme.highWeightSlots, highlight.active, trackedEndpointIds]);

  const pulseDescriptors = useMemo(() => colorTopologyPulses(pulseSamples, slots, isDark), [pulseSamples, slots, isDark]);
  const datapathPulses = useMemo(
    () =>
      collectDatapathPulses(
        layout,
        highlight,
        { upload: palette.upload, download: palette.download, block: palette.block },
        spotlightArcs,
        cardTheme.cardColors,
        cardTheme.zoneColors,
      ),
    [layout, highlight, palette.upload, palette.download, palette.block, spotlightArcs, cardTheme],
  );
  const tracedEndpoint = (item: LayoutEdge) => {
    if (item.targetNode.node.column === "destination" && slots.has(item.edge.target)) return item.edge.target;
    if (item.sourceNode.node.column === "source" && trackedEndpointIds.has(item.edge.source) && slots.has(item.edge.source)) {
      return item.edge.source;
    }
  };

  const ribbonScale = Math.min(1, 1 / transform.scale);
  const shouldAnimate =
    active &&
    inViewport &&
    !paused &&
    topologyStreamStatus === "live" &&
    !reducedMotion &&
    !tabHidden &&
    size.width > 0 &&
    size.height > 0 &&
    datapathPulses.length > 0;

  const animateBase = shouldAnimate && datapathPulses.some(pulse => !pulse.spotlight);
  const animateSpotlight = shouldAnimate && datapathPulses.some(pulse => pulse.spotlight);
  const drawingUnavailable = edgesUnavailable || (animateBase && baseRenderState === "unavailable") ||
    (animateSpotlight && spotlightRenderState === "unavailable");
  const awaitingDraw = (animateBase && baseRenderState === "pending") ||
    (animateSpotlight && spotlightRenderState === "pending");
  const hasGraph = layout.nodes.length > 0;
  const preparingScene = hasGraph && !sceneVisible;
  const readyToReveal = preparingScene && active && inViewport && !tabHidden && size.width > 0 && size.height > 0 &&
    !awaitingSnapshot && !awaitingDraw;
  useLayoutEffect(() => {
    if (!hasGraph) {
      fittedScene.current = undefined;
      setRevealedScope(undefined);
      setBaseRenderState("pending");
      setSpotlightRenderState("pending");
      return;
    }
    if (!readyToReveal) return;
    // The fitted camera and retained card/edge canvas commit in layout effects before this frame.
    const frame = requestAnimationFrame(() => setRevealedScope(sceneScope));
    return () => cancelAnimationFrame(frame);
  }, [hasGraph, readyToReveal, sceneScope]);

  let motionStatus = "";
  if (paused) motionStatus = "Live traffic paused";
  else if (disconnected) motionStatus = "Live traffic disconnected";
  else if (drawingUnavailable) motionStatus = "Traffic drawing unavailable";
  else if (reducedMotion) motionStatus = "Animation off · Reduced motion";
  else if (awaitingDraw || awaitingSnapshot) motionStatus = "Loading live traffic…";
  else if (awaitingSample) motionStatus = "Waiting for live traffic…";
  else if (!datapathPulses.length) motionStatus = "No measured traffic on visible routes";

  const activePulsingConnectorIds = useMemo(() => {
    const ids = new Set<string>();
    if (!shouldAnimate) return ids;
    for (const p of datapathPulses) {
      if ((p.spotlight ? spotlightRenderState : baseRenderState) !== "ready") continue;
      for (const hop of p.hops) ids.add(hop.id);
    }
    return ids;
  }, [shouldAnimate, datapathPulses, baseRenderState, spotlightRenderState]);

  // Native non-passive wheel zoom around cursor with GPU-composited RAF batching.
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const handleNativeWheel = (event: WheelEvent) => {
      const target = event.target as Element | null;
      if (target?.closest("[data-topology-context-menu], [data-wheel-scrollable='true']")) return;
      const pinch = event.ctrlKey || event.metaKey;
      event.preventDefault();

      const scaleMult =
        event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? Math.max(240, sizeRef.current.height) : 1;
      const deltaY = event.deltaY * scaleMult;
      if (deltaY === 0) return;
      const prev = cameraAnimation.current ? stopCamera() : transformRef.current;
      const limit = pinch ? 80 : 100;
      const distance = Math.max(-limit, Math.min(limit, deltaY));
      const factor = Math.exp(-distance * (pinch ? 0.0045 : Math.log(1.12) / 100));
      const nextScale = Math.max(minZoomRef.current, Math.min(MAX_SCALE, prev.scale * factor));
      if (nextScale === prev.scale) return;

      if (zoomEndTimerRef.current === null) {
        setContextMenu(null);
        setZooming(true);
      } else {
        clearTimeout(zoomEndTimerRef.current);
      }
      userInteractedRef.current = true;
      zoomEndTimerRef.current = setTimeout(() => {
        zoomEndTimerRef.current = null;
        setZooming(false);
        commitGpuGestureTransform();
      }, 130);

      const rect = el.getBoundingClientRect();
      const sx = event.clientX - rect.left;
      const sy = event.clientY - rect.top;
      const worldX = (sx - prev.x) / prev.scale;
      const worldY = (sy - prev.y) / prev.scale;
      const next = clampTopologyTransform(
        {
          scale: nextScale,
          x: sx - worldX * nextScale,
          y: sy - worldY * nextScale,
        },
        layoutBoundsRef.current,
        sizeRef.current.width,
        sizeRef.current.height,
      );
      const pan = panDragRef.current;
      if (pan.active) {
        pan.origX += next.x - prev.x;
        pan.origY += next.y - prev.y;
      }
      applyGpuGestureTransform(next);
    };

    el.addEventListener("wheel", handleNativeWheel, { passive: false });
    return () => el.removeEventListener("wheel", handleNativeWheel);
  }, [applyGpuGestureTransform, commitGpuGestureTransform, stopCamera]);

  const beginViewportPan = useCallback(
    (event: ReactPointerEvent<HTMLDivElement>) => {
      setContextMenu(null);
      clearHoverImmediately();
      event.currentTarget.setPointerCapture(event.pointerId);
      panDragRef.current = {
        active: true,
        moved: false,
        button: event.button,
        pointerId: event.pointerId,
        startX: event.clientX,
        startY: event.clientY,
        origX: transformRef.current.x,
        origY: transformRef.current.y,
      };
      setPanning(true);
    },
    [clearHoverImmediately],
  );

  const hitTestNodesRef = useRef<readonly LayoutNode[]>([]);
  const hasProxyCardsRef = useRef(false);

  const hitTestProxyCardAtClientPoint = useCallback((clientX: number, clientY: number): LayoutNode | null => {
    if (!hasProxyCardsRef.current) return null;
    const container = containerRef.current;
    if (!container) return null;
    const tr = evaluateCameraFlight(cameraFlightRef.current, performance.now()) ?? transformRef.current;
    if (tr.scale <= 0) return null;
    const rect = container.getBoundingClientRect();
    const worldX = (clientX - rect.left - tr.x) / tr.scale;
    const worldY = (clientY - rect.top - tr.y) / tr.scale;
    return hitTestLayoutNode(hitTestNodesRef.current, worldX, worldY);
  }, []);

  const handleCardPointerDown = useCallback((item: LayoutNode, event: ReactPointerEvent<Element>) => {
    if (event.button !== 0) return;
    const target = event.target as HTMLElement | null;
    if (target?.closest("[data-card-action]")) return;
    beginItemDrag(item, [item], event);
  }, [beginItemDrag]);

  const handleViewportPointerDownCapture = useCallback(
    (event: ReactPointerEvent<HTMLDivElement>) => {
      const target = event.target as HTMLElement | null;
      if (target?.closest("[data-topology-context-menu]")) return;
      if (event.button !== 1 && target?.closest(".topology-footer")) return;
      const pan = panDragRef.current;
      const owner = itemDrag.current?.pointerId ?? (pan.active ? pan.pointerId : touches.current.keys().next().value);
      if (owner !== undefined && owner !== event.pointerId && !(event.pointerType === "touch" && touches.current.has(owner))) {
        event.preventDefault();
        event.stopPropagation();
        return;
      }
      stopCamera();
      if (event.pointerType === "touch") {
        if (target?.closest("button, [role='group']") && !worldRef.current?.contains(target)) return;
        touches.current.set(event.pointerId, { x: event.clientX, y: event.clientY });
        if (touches.current.size >= 2) {
          event.preventDefault();
          event.stopPropagation();
          for (const id of touches.current.keys()) event.currentTarget.setPointerCapture(id);
          cancelItemDrag();
          clearHoverImmediately();
          setContextMenu(null);
          panDragRef.current.active = false;
          userInteractedRef.current = true;
          setPanning(true);
          return;
        }
      }
      if (event.button === 0 && hasProxyCardsRef.current && !target?.closest("[data-node-id], .topology-top-hud, button")) {
        const card = hitTestProxyCardAtClientPoint(event.clientX, event.clientY);
        if (card) {
          // Native touchstart resolves the long-press target immediately after pointerdown.
          if (event.pointerType === "touch") flushSync(() => setHoverTarget({ kind: "node", id: card.node.id }));
          return handleCardPointerDown(card, event);
        }
      }
      if (event.button !== 1) return;
      event.preventDefault();
      event.stopPropagation();
      beginViewportPan(event);
    },
    [beginViewportPan, stopCamera, cancelItemDrag, clearHoverImmediately, hitTestProxyCardAtClientPoint, handleCardPointerDown],
  );

  const handleViewportPointerDown = useCallback(
    (event: ReactPointerEvent<HTMLDivElement>) => {
      if (event.button !== 0) return;
      const target = event.target as HTMLElement | null;
      if (
        target?.closest(
          "[data-node-id], [data-card-action], [data-zone-drag-handle], [data-edge-hit], [data-trunk-hit], [data-topology-context-menu], .topology-top-hud, button, [role='group']",
        )
      ) {
        return;
      }
      beginViewportPan(event);
    },
    [beginViewportPan],
  );

  const updatePan = useCallback((event: ReactPointerEvent<HTMLDivElement>) => {
    const pan = panDragRef.current;
    if (pan.pointerId !== event.pointerId) return;
    const dx = event.clientX - pan.startX;
    const dy = event.clientY - pan.startY;
    if (!pan.moved) {
      if (Math.hypot(dx, dy) <= (pan.button === 1 ? 2 : 4)) return;
      pan.moved = true;
      userInteractedRef.current = true;
    }
    const current = transformRef.current;
    const next = clampTopologyTransform(
      { scale: current.scale, x: pan.origX + dx, y: pan.origY + dy },
      layoutBoundsRef.current, sizeRef.current.width, sizeRef.current.height,
    );
    if (next.x !== current.x || next.y !== current.y) applyGpuGestureTransform(next);
  }, [applyGpuGestureTransform]);

  const handleViewportPointerMove = useCallback(
    (event: ReactPointerEvent<HTMLDivElement>) => {
      if (panDragRef.current.active) return updatePan(event);

      if (event.pointerType === "touch") return;
      const rect = event.currentTarget.getBoundingClientRect();
      const sx = event.clientX - rect.left;
      const sy = event.clientY - rect.top;
      pointerPosRef.current = { x: sx, y: sy };
      if (tooltipRef.current && sizeRef.current.width > 0) {
        tooltipRef.current.style.transform = computeTooltipTransform(sx, sy, sizeRef.current.width, sizeRef.current.height);
      }
      const last = lastPointerRef.current;
      const movedDist = Number.isFinite(last.x)
        ? Math.hypot(event.clientX - last.x, event.clientY - last.y)
        : Number.POSITIVE_INFINITY;
      if (movedDist < 2) return;
      lastPointerRef.current = {
        x: event.clientX,
        y: event.clientY,
        moved: true,
        movedAt: performance.now(),
      };
      if (active) suppressHoverUntilMoveRef.current = false;

      if (!active || itemDrag.current?.offset || contextMenu) return;
      const target = event.target as HTMLElement | null;
      const nodeEl = target?.closest<HTMLElement>("[data-node-id]");
      if (nodeEl?.dataset.nodeId) {
        const id = nodeEl.dataset.nodeId;
        cancelHoverClear();
        setHoverTarget(prev => (prev?.kind === "node" && prev.id === id ? prev : { kind: "node", id }));
        return;
      }
      if (hasProxyCardsRef.current && !target?.closest("[data-topology-context-menu], .topology-top-hud, .topology-footer")) {
        const tr = evaluateCameraFlight(cameraFlightRef.current, performance.now()) ?? transformRef.current;
        if (tr.scale > 0) {
          const worldX = (sx - tr.x) / tr.scale;
          const worldY = (sy - tr.y) / tr.scale;
          const hit = hitTestLayoutNode(hitTestNodesRef.current, worldX, worldY);
          if (hit) {
            cancelHoverClear();
            setHoverTarget(prev => (prev?.kind === "node" && prev.id === hit.node.id ? prev : { kind: "node", id: hit.node.id }));
            return;
          }
        }
      }
      const edgeEl = target?.closest<HTMLElement>("[data-edge-hit]");
      if (edgeEl?.dataset.edgeHit) {
        const id = edgeEl.dataset.edgeHit;
        cancelHoverClear();
        setHoverTarget(prev => (prev?.kind === "edge" && prev.id === id ? prev : { kind: "edge", id }));
        return;
      }
      const trunkEl = target?.closest<HTMLElement>("[data-trunk-hit]");
      if (trunkEl?.dataset.trunkHit) {
        const id = trunkEl.dataset.trunkHit;
        cancelHoverClear();
        setHoverTarget(prev => (prev?.kind === "trunk" && prev.id === id ? prev : { kind: "trunk", id }));
        return;
      }
      if (!target?.closest("[data-topology-context-menu]")) {
        clearHoverImmediately();
      }
    },
    [active, updatePan, cancelHoverClear, clearHoverImmediately, contextMenu],
  );

  const handleViewportPointerUp = useCallback(
    (event: ReactPointerEvent<HTMLDivElement>) => {
      if (!panDragRef.current.active) return;
      if (panDragRef.current.pointerId !== event.pointerId) return;
      if (event.type !== "pointercancel") updatePan(event);
      const wasMoved = panDragRef.current.moved;
      const wasMiddle = panDragRef.current.button === 1;
      panDragRef.current.active = false;
      panDragRef.current.moved = false;
      panDragRef.current.pointerId = -1;
      setPanning(false);
      commitGpuGestureTransform();
      if (event.currentTarget.hasPointerCapture(event.pointerId)) {
        event.currentTarget.releasePointerCapture(event.pointerId);
      }
      if (!wasMoved && !wasMiddle && event.type !== "pointercancel") {
        clearHoverImmediately();
        setContextMenu(null);
        onClearSelection?.();
      }
    },
    [clearHoverImmediately, commitGpuGestureTransform, onClearSelection, updatePan],
  );

  const handleGroupPointerDown = useCallback(
    (group: LayoutGroupFrame, event: ReactPointerEvent<SVGElement>) => {
      if (event.button !== 0 || !group.nodeIds.length) return;
      const cards = group.nodeIds.map(id => layout.nodeById.get(id)).filter(card => card !== undefined);
      if (!cards.length) return;
      event.preventDefault();
      containerRef.current?.setPointerCapture(event.pointerId);
      beginItemDrag(group, cards, event);
    },
    [beginItemDrag, layout.nodeById],
  );

  function moveItem(drag: ItemDrag, event: ReactPointerEvent<HTMLDivElement>) {
    if (drag.pointerId !== event.pointerId) return;
    if (!drag.offset) {
      const card = "node" in drag.target;
      if (Math.hypot(event.clientX - drag.startX, event.clientY - drag.startY) <= (card ? 5 : 4)) return;
      if (card) event.currentTarget.setPointerCapture(event.pointerId);
      setDragging(drag.target);
      clearHoverImmediately();
    }
    const offset = dragWorldOffset(drag, event, transformRef.current);
    // With integer origins the layout rounds every translated card by the same amount.
    if (drag.integerOrigins) {
      offset.x = Math.round(offset.x);
      offset.y = Math.round(offset.y);
    }
    if (offset.x === drag.offset?.x && offset.y === drag.offset.y) return;
    drag.offset = offset;
    if (dragFrame.current === null) {
      dragFrame.current = requestAnimationFrame(() => {
        dragFrame.current = null;
        if (itemDrag.current?.offset) setDragPositions(translatedCards(itemDrag.current, itemDrag.current.offset));
      });
    }
  }

  function endItem(drag: ItemDrag, event: ReactPointerEvent<HTMLDivElement>) {
    if (drag.pointerId !== event.pointerId) return;
    cancelItemDrag();
    if (event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId);
    if (event.type === "pointercancel") return;
    if (drag.offset) {
      onPositionsChange(translatedCards(drag, dragWorldOffset(drag, event, transformRef.current)));
    } else if ("node" in drag.target) {
      const { node } = drag.target;
      if (node.kind === "collapsed") {
        // Expanding can put a different card under the stationary pointer.
        lastPointerRef.current = { x: event.clientX, y: event.clientY, moved: false, movedAt: 0 };
        onToggleExpandColumn(node.column as TopologyColumn);
      } else if (event.altKey && onExcludeNode) {
        onExcludeNode(drag.target);
      } else {
        onSelectNode(node, event.ctrlKey || event.metaKey);
      }
    } else {
      clearHoverImmediately();
      setContextMenu(null);
      onClearSelection?.();
    }
  }

  function movePointer(event: ReactPointerEvent<HTMLDivElement>) {
    const points = touches.current;
    if (points.has(event.pointerId)) {
      const before = touchPair(points);
      points.set(event.pointerId, { x: event.clientX, y: event.clientY });
      if (before) {
        const after = touchPair(points)!;
        const rect = event.currentTarget.getBoundingClientRect();
        const current = transformRef.current;
        const scale = Math.max(
          minZoomRef.current,
          Math.min(MAX_SCALE, (current.scale * after.distance) / before.distance),
        );
        const next = clampTopologyTransform(
          {
            scale,
            x: after.x - rect.left - ((before.x - rect.left - current.x) * scale) / current.scale,
            y: after.y - rect.top - ((before.y - rect.top - current.y) * scale) / current.scale,
          },
          layoutBoundsRef.current,
          sizeRef.current.width,
          sizeRef.current.height,
        );
        applyGpuGestureTransform(next);
        return;
      }
    }
    if (event.pointerType === "mouse" && event.buttons === 0) {
      if (itemDrag.current?.pointerId === event.pointerId) cancelItemDrag();
      if (panDragRef.current.active && panDragRef.current.pointerId === event.pointerId) {
        panDragRef.current.active = false;
        panDragRef.current.moved = false;
        setPanning(false);
        commitGpuGestureTransform();
      }
    }
    if (itemDrag.current) moveItem(itemDrag.current, event);
    else handleViewportPointerMove(event);
  }

  function endPointer(event: ReactPointerEvent<HTMLDivElement>) {
    const points = touches.current;
    if (points.delete(event.pointerId) && points.size > 0) {
      if (points.size === 1) {
        const [pointerId, remaining] = points.entries().next().value!;
        panDragRef.current = {
          active: true,
          moved: true,
          button: 0,
          pointerId,
          startX: remaining.x,
          startY: remaining.y,
          origX: transformRef.current.x,
          origY: transformRef.current.y,
        };
      }
      return;
    }
    if (itemDrag.current) endItem(itemDrag.current, event);
    else handleViewportPointerUp(event);
  }

  const positionContextMenu = useCallback(
    (clientX: number, clientY: number, target: ContextMenuState["target"], returnFocus?: HTMLElement | SVGElement) => {
      clearHoverImmediately();
      const rect = containerRef.current?.getBoundingClientRect();
      if (!rect) return;
      setContextMenu({ x: clientX - rect.left, y: clientY - rect.top, target, returnFocus });
    },
    [clearHoverImmediately],
  );
  const openContextMenuAt = useCallback(
    (event: ReactMouseEvent, target: ContextMenuState["target"]) => {
      event.preventDefault();
      event.stopPropagation();
      positionContextMenu(event.clientX, event.clientY, target);
    },
    [positionContextMenu],
  );

  useEffect(() => {
    const viewport = containerRef.current;
    if (!viewport || !active) return;
    return bindTouchHold(
      viewport,
      "[data-node-id]:not([data-node-kind='collapsed']), [data-edge-hit], [data-trunk-hit], [data-card-action]",
      (element, x, y) => {
        if (itemDrag.current?.offset || touches.current.size !== 1) return false;
        const { nodeId, edgeHit, trunkHit } = (element as HTMLElement | SVGElement).dataset;
        const current = renderedLayout.current;
        const node = nodeId && current.nodeById.get(nodeId);
        const edge = edgeHit && current.edgeById.get(edgeHit);
        const trunk = trunkHit && current.trunkById.get(trunkHit);
        if (node) {
          cancelItemDrag();
          positionContextMenu(x, y, { kind: "node", item: node });
        } else if (edge) positionContextMenu(x, y, { kind: "edge", item: edge });
        else if (trunk) positionContextMenu(x, y, { kind: "trunk", item: trunk });
        else return false;
        return true;
      },
    );
  }, [active, cancelItemDrag, positionContextMenu]);

  const itemKeyHandlersRef = useRef({
    onToggleExpandColumn,
    positionContextMenu,
    onDoubleClickNode,
    onSelectNode,
    onDoubleClickEdge,
    onSelectEdge,
    onDoubleClickTrunk,
    onSelectTrunk,
  });
  itemKeyHandlersRef.current = {
    onToggleExpandColumn,
    positionContextMenu,
    onDoubleClickNode,
    onSelectNode,
    onDoubleClickEdge,
    onSelectEdge,
    onDoubleClickTrunk,
    onSelectTrunk,
  };

  const handleItemKey = useCallback((event: ReactKeyboardEvent, target: ContextMenuState["target"]) => {
    const context = event.key === "ContextMenu" || (event.shiftKey && event.key === "F10");
    if (!context && event.key !== "Enter" && event.key !== " ") return;
    event.preventDefault();
    event.stopPropagation();
    const handlers = itemKeyHandlersRef.current;
    const multi = event.ctrlKey || event.metaKey;
    if (target.kind === "node" && target.item.node.kind === "collapsed") {
      if (!context) handlers.onToggleExpandColumn(target.item.node.column as TopologyColumn);
    } else if (context) {
      const rect = event.currentTarget.getBoundingClientRect();
      handlers.positionContextMenu(
        rect.left + rect.width / 2,
        rect.top + rect.height / 2,
        target,
        event.currentTarget as HTMLElement | SVGElement,
      );
      requestAnimationFrame(() => {
        containerRef.current?.querySelector<HTMLElement>("[data-topology-context-menu] button")?.focus();
      });
    } else if (target.kind === "node") {
      if (event.key === "Enter") handlers.onDoubleClickNode?.(target.item.node);
      else handlers.onSelectNode(target.item.node, multi);
    } else if (target.kind === "edge") {
      if (event.key === "Enter") handlers.onDoubleClickEdge?.(target.item.edge);
      else handlers.onSelectEdge(target.item.edge, multi);
    } else if (event.key === "Enter") {
      handlers.onDoubleClickTrunk?.(target.item);
    } else {
      handlers.onSelectTrunk?.(target.item, multi);
    }
  }, []);

  const handleCardActivate = useCallback((node: TopologyNode) => {
    const handlers = itemKeyHandlersRef.current;
    if (node.kind === "collapsed") handlers.onToggleExpandColumn(node.column as TopologyColumn);
    else handlers.onDoubleClickNode?.(node);
  }, []);

  function closeContextMenu(focus = contextMenu?.returnFocus) {
    setContextMenu(null);
    if (contextMenu?.returnFocus) focus?.focus({ preventScroll: true });
  }

  const menuTarget = contextMenu?.target;
  // Keep the menu trigger mounted while focus is inside the menu.
  const retainedId = keyboardTarget?.id ?? (menuTarget?.kind === "node" ? menuTarget.item.node.id
    : menuTarget?.kind === "edge" ? menuTarget.item.edge.id : menuTarget?.item.id);
  const menuPaths =
    menuTarget?.kind === "node"
      ? Number(Boolean(nodeToFilterPatch(menuTarget.item.node, menuTarget.item.collapsedIds)))
      : menuTarget?.kind === "edge"
        ? Number(Boolean(edgeToFilterPatch(menuTarget.item.edge, layout.nodeById)))
        : menuTarget
          ? trunkToFilterPatches(menuTarget.item, layout).length
          : 0;

  const handleCardContextMenu = useCallback(
    (item: LayoutNode, event: ReactMouseEvent<HTMLDivElement>) => {
      if (item.node.kind === "collapsed") return;
      openContextMenuAt(event, { kind: "node", item });
    },
    [openContextMenuAt],
  );

  const handleCardDoubleClick = useCallback(
    (item: LayoutNode, event: ReactMouseEvent<HTMLDivElement>) => {
      if (item.node.kind === "collapsed") return;
      event.stopPropagation();
      setContextMenu(null);
      clearHoverImmediately();
      onDoubleClickNode?.(item.node);
    },
    [clearHoverImmediately, onDoubleClickNode],
  );

  const handleViewportDoubleClick = useCallback(
    (event: ReactMouseEvent<HTMLDivElement>) => {
      if (!hasProxyCardsRef.current) return;
      const target = event.target as HTMLElement | null;
      if (
        target?.closest(
          "[data-node-id], [data-edge-hit], [data-trunk-hit], [data-topology-context-menu], .topology-top-hud, .topology-footer, button",
        )
      ) {
        return;
      }
      const hit = hitTestProxyCardAtClientPoint(event.clientX, event.clientY);
      if (hit) handleCardDoubleClick(hit, event);
    },
    [handleCardDoubleClick, hitTestProxyCardAtClientPoint],
  );

  const handleViewportContextMenu = useCallback(
    (event: ReactMouseEvent<HTMLDivElement>) => {
      if (!hasProxyCardsRef.current) return;
      const target = event.target as HTMLElement | null;
      if (
        target?.closest(
          "[data-node-id], [data-edge-hit], [data-trunk-hit], [data-topology-context-menu], .topology-top-hud, .topology-footer, button",
        )
      ) {
        return;
      }
      const hit = hitTestProxyCardAtClientPoint(event.clientX, event.clientY);
      if (hit) handleCardContextMenu(hit, event);
    },
    [handleCardContextMenu, hitTestProxyCardAtClientPoint],
  );

  const isGenuinePointerMoveEnter = useCallback((clientX: number, clientY: number): boolean => {
    const last = lastPointerRef.current;
    if (!Number.isFinite(last.x)) return false;
    const dist = Math.hypot(clientX - last.x, clientY - last.y);
    if (suppressHoverUntilMoveRef.current) {
      if (dist >= 2) {
        suppressHoverUntilMoveRef.current = false;
        lastPointerRef.current = { x: clientX, y: clientY, moved: true, movedAt: performance.now() };
        return true;
      }
      return false;
    }
    if (dist >= 2) {
      lastPointerRef.current = { x: clientX, y: clientY, moved: true, movedAt: performance.now() };
      return true;
    }
    return last.moved && performance.now() - last.movedAt <= 120;
  }, []);

  const handleHoverNodeEnter = useCallback(
    (nodeId: string, event: ReactPointerEvent<HTMLDivElement>) => {
      if (!active || itemDrag.current?.offset || panDragRef.current.moved || contextMenu) return;
      if (event.pointerType === "touch" || !isGenuinePointerMoveEnter(event.clientX, event.clientY)) return;
      cancelHoverClear();
      setHoverTarget(prev => (prev?.kind === "node" && prev.id === nodeId ? prev : { kind: "node", id: nodeId }));
    },
    [active, cancelHoverClear, contextMenu, isGenuinePointerMoveEnter],
  );

  const handleHoverEdgeEnter = useCallback(
    (edgeId: string, event: ReactPointerEvent<SVGPathElement>) => {
      if (!active || itemDrag.current?.offset || panDragRef.current.moved || contextMenu) return;
      if (event.pointerType === "touch" || !isGenuinePointerMoveEnter(event.clientX, event.clientY)) return;
      cancelHoverClear();
      setHoverTarget(prev => (prev?.kind === "edge" && prev.id === edgeId ? prev : { kind: "edge", id: edgeId }));
    },
    [active, cancelHoverClear, contextMenu, isGenuinePointerMoveEnter],
  );

  const handleHoverTrunkEnter = useCallback(
    (trunkId: string, event: ReactPointerEvent<SVGPathElement>) => {
      if (!active || itemDrag.current?.offset || panDragRef.current.moved || contextMenu) return;
      if (event.pointerType === "touch" || !isGenuinePointerMoveEnter(event.clientX, event.clientY)) return;
      cancelHoverClear();
      setHoverTarget(prev => (prev?.kind === "trunk" && prev.id === trunkId ? prev : { kind: "trunk", id: trunkId }));
    },
    [active, cancelHoverClear, contextMenu, isGenuinePointerMoveEnter],
  );

  const zoomBy = useCallback(
    (factor: number) => {
      stopCamera();
      userInteractedRef.current = true;
      setZooming(true);
      if (zoomEndTimerRef.current !== null) clearTimeout(zoomEndTimerRef.current);
      zoomEndTimerRef.current = setTimeout(() => {
        zoomEndTimerRef.current = null;
        setZooming(false);
      }, 160);
      setTransform(prev => {
        const nextScale = Math.max(minZoomRef.current, Math.min(MAX_SCALE, prev.scale * factor));
        const cx = size.width / 2;
        const cy = size.height / 2;
        const wx = (cx - prev.x) / prev.scale;
        const wy = (cy - prev.y) / prev.scale;
        return clampTopologyTransform(
          { scale: nextScale, x: cx - wx * nextScale, y: cy - wy * nextScale },
          layout.bounds,
          size.width,
          size.height,
        );
      });
    },
    [size.width, size.height, layout.bounds, stopCamera],
  );

  const isViewNonDefault = useMemo(() => {
    if (size.width <= 0 || size.height <= 0 || layout.nodes.length === 0) return false;
    return (
      Math.hypot(transform.x - defaultFitTransform.x, transform.y - defaultFitTransform.y) > 4 ||
      Math.abs(transform.scale - defaultFitTransform.scale) > 0.02
    );
  }, [transform, defaultFitTransform, size.width, size.height, layout.nodes.length]);

  const fitView = useCallback(() => {
    userInteractedRef.current = false;
    lastFitViewportRef.current = size;
    moveCamera(defaultFitTransform, true);
    onZoomScaleChangeRef.current?.(defaultFitTransform.scale, false);
  }, [moveCamera, defaultFitTransform, size]);

  const resetZoom = useCallback(() => {
    stopCamera();
    userInteractedRef.current = true;
    const x = Math.round((size.width - layout.bounds.width) / 2);
    const y = Math.round((size.height - layout.bounds.height) / 2);
    setTransform(
      clampTopologyTransform(
        { x: Math.max(14, x), y: Math.max(14, y), scale: 1 },
        layout.bounds,
        size.width,
        size.height,
      ),
    );
  }, [size.width, size.height, layout.bounds, stopCamera]);

  const handleRelayout = useCallback(() => {
    userInteractedRef.current = false;
    if (onRelayout) onRelayout();
    else onResetManualPositions?.();
  }, [onRelayout, onResetManualPositions]);

  const primarySelectedNodeId = useMemo(
    () => (selectedNodeIds && selectedNodeIds.size > 0 ? selectedNodeIds.values().next().value ?? null : null),
    [selectedNodeIds],
  );
  const primarySelectedEdgeId = useMemo(
    () => (selectedEdgeIds && selectedEdgeIds.size > 0 ? selectedEdgeIds.values().next().value ?? null : null),
    [selectedEdgeIds],
  );
  const primarySelectedTrunkId = useMemo(
    () => (selectedTrunkIds && selectedTrunkIds.size > 0 ? selectedTrunkIds.values().next().value ?? null : null),
    [selectedTrunkIds],
  );

  const orderedEdges = useMemo(() => {
    if (!highlight.active || keyboardTarget) return layout.edges;
    const ambient: LayoutEdge[] = [];
    const elevated: LayoutEdge[] = [];
    for (const edge of layout.edges) {
      const isFocused =
        (hover?.kind === "edge" && hover.edge?.edge.id === edge.edge.id) ||
        Boolean(selectedEdgeIds?.has(edge.edge.id));
      if (isFocused || highlight.edgeIds.has(edge.edge.id)) elevated.push(edge);
      else ambient.push(edge);
    }
    return [...ambient, ...elevated];
  }, [layout.edges, highlight, hover, keyboardTarget, selectedEdgeIds]);

  const orderedTrunks = useMemo(() => {
    if (!highlight.active || keyboardTarget) return layout.trunks;
    const ambient: LayoutTrunk[] = [];
    const elevated: LayoutTrunk[] = [];
    for (const trunk of layout.trunks) {
      const isFocused =
        (hover?.kind === "trunk" && hover.trunk?.id === trunk.id) ||
        Boolean(selectedTrunkIds?.has(trunk.id));
      if (isFocused || highlight.trunkIds.has(trunk.id)) elevated.push(trunk);
      else ambient.push(trunk);
    }
    return [...ambient, ...elevated];
  }, [layout.trunks, highlight, hover, keyboardTarget, selectedTrunkIds]);

  const spotlightPill = useMemo(() => {
    if (!spotlightPillEdge) return null;
    return computeSpotlightPillPlacement(layout, spotlightPillEdge, spotlightPillLabel);
  }, [layout, spotlightPillEdge, spotlightPillLabel]);

  const trunkPills = useMemo(() => {
    if (!highlight.active) return [];
    const activeTrunks = spotlightArcs.length > 0
      ? new Set(
          [...highlight.trunkIds].filter(tid => {
            const trunk = layout.trunkById.get(tid);
            if (!trunk) return false;
            return !spotlightArcs.some(a => trunk.memberEdgeIds.includes(a.edge.id));
          }),
        )
      : highlight.trunkIds;
    if (activeTrunks.size === 0) return [];
    const placements = computeTrunkPillPlacements(layout, { activeTrunkIds: activeTrunks, dimmed: true });
    if (!spotlightPill) return placements;
    const pad = 6;
    return placements.filter(
      p =>
        !(
          p.x + p.width / 2 + pad > spotlightPill.x - spotlightPill.width / 2 &&
          p.x - p.width / 2 - pad < spotlightPill.x + spotlightPill.width / 2 &&
          p.y + p.height / 2 + pad > spotlightPill.y - spotlightPill.height / 2 &&
          p.y - p.height / 2 - pad < spotlightPill.y + spotlightPill.height / 2
        ),
    );
  }, [layout, highlight, spotlightArcs, spotlightPill]);

  const edgePills = useMemo(() => {
    if (!highlight.active) return [];
    const occupied = spotlightPill ? [...trunkPills, spotlightPill] : trunkPills;
    const placements = computeEdgePillPlacements(layout, {
      hoveredEdgeId: hover?.kind === "edge" ? hover.edge?.edge.id : null,
      selectedEdgeId: primarySelectedEdgeId,
      highlightedEdgeIds: highlight.edgeIds,
      occupiedBoxes: occupied,
    });
    if (!spotlightPillEdge) return placements;
    return placements.filter(p => p.edge.edge.id !== spotlightPillEdge.edge.id);
  }, [layout, hover, primarySelectedEdgeId, highlight, trunkPills, spotlightPill, spotlightPillEdge]);

  const disableHighlightMotion = panning || zooming || Boolean(dragging) || reducedMotion;
  const dragGroup = draggingGroupId ? layout.groups.find(group => group.id === draggingGroupId) : undefined;
  useLayoutEffect(() => {
    const anchors = new Set<string>();
    if (active) {
      if (draggingNodeId) anchors.add(draggingNodeId);
      for (const id of dragGroup?.nodeIds ?? []) anchors.add(id);
      for (const id of selectedNodeIds ?? []) anchors.add(id);
      if (
        hover?.node?.node.kind !== "collapsed" ||
        selectedFlows?.length ||
        selectedNodeIds?.size ||
        selectedEdgeIds?.size ||
        selectedTrunkIds?.size
      ) {
        for (const id of trackedEndpointIds) anchors.add(id);
        for (const id of highlight.nodeIds) anchors.add(id);
      }
    }
    onLayoutAnchorsChange?.(anchors);
  }, [
    active,
    dragGroup,
    draggingNodeId,
    selectedNodeIds,
    selectedEdgeIds,
    selectedTrunkIds,
    selectedFlows,
    hover,
    trackedEndpointIds,
    highlight,
    onLayoutAnchorsChange,
  ]);

  const tooltipStyle = useMemo(() => {
    if (!hover || size.width <= 0) return undefined;
    return {
      transform: computeTooltipTransform(pointerPosRef.current.x, pointerPosRef.current.y, size.width, size.height),
    };
  }, [hover, size.width, size.height]);

  const allExpanded =
    (expandedColumns.size >= layout.activeColumns.length || hasExpandedLimits) &&
    !layout.columns.some(c => c.hiddenCount > 0);

  useLayoutEffect(() => {
    edgeCanvasRedrawRef.current?.(true);
  }, [transform]);

  const { visibleLayoutNodes, strictlyOnScreenCount } = useMemo(() => {
    const all = layout.nodes;
    const { x, y, scale } = cardTransform;
    if (!cullCards || size.width <= 0 || size.height <= 0 || scale <= 0) {
      return {
        visibleLayoutNodes: all,
        strictlyOnScreenCount: all.length,
      };
    }
    const overscanWorld = CARD_CULL_OVERSCAN_PX / scale;
    const viewMinX = -x / scale;
    const viewMinY = -y / scale;
    const viewMaxX = (size.width - x) / scale;
    const viewMaxY = (size.height - y) / scale;
    const visMinX = viewMinX - overscanWorld;
    const visMinY = viewMinY - overscanWorld;
    const visMaxX = viewMaxX + overscanWorld;
    const visMaxY = viewMaxY + overscanWorld;
    const strictOverscanWorld = 80 / Math.max(scale, 0.25);
    const strictMinX = viewMinX - strictOverscanWorld;
    const strictMinY = viewMinY - strictOverscanWorld;
    const strictMaxX = viewMaxX + strictOverscanWorld;
    const strictMaxY = viewMaxY + strictOverscanWorld;
    const hoveredNodeId = hover?.kind === "node" ? hover.node?.node.id : null;

    const filtered: LayoutNode[] = [];
    let strictCount = 0;
    for (let i = 0; i < all.length; i++) {
      const item = all[i]!;
      const id = item.node.id;
      const inStrictView =
        item.x + item.width >= strictMinX &&
        item.x <= strictMaxX &&
        item.y + item.height >= strictMinY &&
        item.y <= strictMaxY;
      if (inStrictView) strictCount++;
      const inView =
        inStrictView ||
        (item.x + item.width >= visMinX &&
          item.x <= visMaxX &&
          item.y + item.height >= visMinY &&
          item.y <= visMaxY);
      if (
        inView ||
        id === draggingNodeId ||
        id === hoveredNodeId ||
        id === retainedId ||
        selectedNodeIds?.has(id) ||
        activeFilterNodeIds.has(id) ||
        (highlight.active && highlight.nodeIds.has(id))
      ) {
        filtered.push(item);
      }
    }
    return {
      visibleLayoutNodes: filtered,
      strictlyOnScreenCount: strictCount,
    };
  }, [
    layout.nodes,
    layout.bounds.width,
    layout.bounds.height,
    size.width,
    size.height,
    cardTransform,
    cullCards,
    hover,
    retainedId,
    draggingNodeId,
    selectedNodeIds,
    activeFilterNodeIds,
    highlight,
  ]);
  const isCanvasOverview = !edgesUnavailable && needsCanvasCardOverview(strictlyOnScreenCount, cardTransform.scale);
  const denseLod = isCanvasOverview || cardTransform.scale < 0.52;

  const { domLayoutNodes, cardProxies, hitTestNodes } = useMemo(() => {
    if (!isCanvasOverview) {
      return { domLayoutNodes: visibleLayoutNodes, cardProxies: EMPTY_CARD_PROXIES, hitTestNodes: visibleLayoutNodes };
    }
    const hoveredNodeId = hover?.kind === "node" ? hover.node?.node.id : null;
    const mountHighlightSubgraph = highlight.active && highlight.nodeIds.size <= 32;
    const resting: LayoutNode[] = [], mounted: LayoutNode[] = [], elevated: LayoutNode[] = [];
    const dragging: LayoutNode[] = [], controls: LayoutNode[] = [];
    for (const item of visibleLayoutNodes) {
      const id = item.node.id;
      if (item.node.kind === "collapsed") controls.push(item);
      else if (id === draggingNodeId) dragging.push(item);
      else if (id === hoveredNodeId || selectedNodeIds?.has(id) || activeFilterNodeIds.has(id)) elevated.push(item);
      else if (id === retainedId || (mountHighlightSubgraph && highlight.nodeIds.has(id))) mounted.push(item);
      else resting.push(item);
    }
    // Paint, hit-test and stack the interaction targets in the same order when cards overlap.
    const domNodes = [...mounted, ...elevated, ...dragging, ...controls];
    const ordered = [...resting, ...domNodes];
    const proxies: CardProxyInput[] = [];
    for (const item of ordered) {
      if (item.node.kind === "collapsed") continue;
      const id = item.node.id;
      const isHighlighted = !highlight.active || highlight.nodeIds.has(id);
      const up = item.node.upload_bytes || item.node.upload_rate_bps || 0;
      const down = item.node.download_bytes || item.node.download_rate_bps || 0;
      const total = up + down;
      const isCooling = Boolean(item.cooling);
      const accentColor = isCooling
        ? isDark
          ? "#475569"
          : "#64748b"
        : cardTheme.cardColors.get(id) ??
          endpointColor(slots, id, isDark) ??
          (item.node.kind === "block"
            ? palette.block
            : item.node.kind === "direct"
              ? palette.direct
              : item.node.kind === "mitm"
                ? palette.mitm
                : palette.proxy);
      proxies.push({
        x: item.x,
        y: item.y,
        width: item.width,
        height: item.height,
        title: item.displayLabel,
        summary: item.displaySublabel || (isCooling ? "idle" : item.node.active_flows
          ? `${item.node.active_flows} live` : `${item.node.total_flows} total`),
        accentColor,
        opacity: isHighlighted ? (isCooling ? 0.52 : 1) : isCooling ? 0.14 : 0.24,
        uploadRatio: isCooling ? -1 : total > 0 ? Math.max(0.06, Math.min(0.94, up / total)) : -1,
        isLive: !isCooling && (item.node.active_flows || 0) > 0,
        isHighWeight: !isCooling && cardTheme.highWeightIds.has(id),
      });
    }
    return { domLayoutNodes: domNodes, cardProxies: proxies, hitTestNodes: ordered };
  }, [
    isCanvasOverview,
    visibleLayoutNodes,
    hover,
    retainedId,
    draggingNodeId,
    selectedNodeIds,
    activeFilterNodeIds,
    highlight,
    cardTheme,
    slots,
    isDark,
    palette,
  ]);
  hitTestNodesRef.current = hitTestNodes;
  hasProxyCardsRef.current = sceneVisible && cardProxies.length > 0;

  // Paint the dense overview at its displayed size. Rich cards retain their full-size layout when fitted.
  const shrinkCards = transform.scale < 1 && !isCanvasOverview;
  const paintZoom = shrinkCards ? 1 : transform.scale;

  const showLoading = preparingScene || (loading && !paused);

  return (
    <div
      ref={containerRef}
      data-columns={layout.activeColumns.length}
      data-grid-cols={layout.gridCols}
      data-dest-group-by={layout.destGroupBy}
      data-card-lod={isCanvasOverview ? "canvas" : "dom"}
      data-scale={transform.scale.toFixed(3)}
      data-overview={transform.scale < 0.8 || undefined}
      data-distant={transform.scale < 0.42 || undefined}
      data-dragging={draggingNodeId ?? draggingGroupId ?? undefined}
      data-manual-positions={hasManualPositions ? "true" : "false"}
      data-hover-node={hover?.kind === "node" ? hover.node?.node.id : undefined}
      data-hover-edge={hover?.kind === "edge" ? hover.edge?.edge.id : undefined}
      data-hover-trunk={hover?.kind === "trunk" ? hover.trunk?.id : undefined}
      data-selected-node={primarySelectedNodeId ?? undefined}
      data-selected-nodes-count={selectedNodeIds?.size ?? 0}
      data-selected-edge={primarySelectedEdgeId ?? undefined}
      data-selected-trunk={primarySelectedTrunkId ?? undefined}
      data-spotlight-active={highlight.active ? "true" : "false"}
      data-transfer-motion={shouldAnimate || undefined}
      tabIndex={0}
      aria-label="Live traffic topology service map across sources, outbounds, and destinations"
      aria-describedby={cullCards ? keyboardHintId : undefined}
      onFocus={event => {
        const el = event.target;
        if (!el.matches(":focus-visible") || !worldRef.current?.contains(el)) return;
        const nodeId = el.closest<HTMLElement>("[data-node-id]")?.dataset.nodeId;
        const target: HoverTarget | null =
          nodeId
            ? { kind: "node", id: nodeId }
            : el.dataset.trunkHit
              ? { kind: "trunk", id: el.dataset.trunkHit }
              : el.dataset.edgeHit
                ? { kind: "edge", id: el.dataset.edgeHit }
                : null;
        const box = el.getBoundingClientRect();
        const view = event.currentTarget.getBoundingClientRect();
        const current = evaluateCameraFlight(cameraFlightRef.current, performance.now()) ?? transformRef.current;
        const midpoint = target?.kind === "trunk" ? layout.trunkById.get(target.id)?.midpoint
          : target?.kind === "edge" ? layout.edgeById.get(target.id)?.midpoint : undefined;
        const x = midpoint ? current.x + midpoint.x * current.scale : box.left - view.left + box.width / 2;
        const y = midpoint ? current.y + midpoint.y * current.scale : box.top - view.top + box.height / 2;
        const visibleX = visibleFocusCenter(x, midpoint ? 0 : box.width, 6, view.width - 6);
        const visibleY = visibleFocusCenter(y, midpoint ? 0 : box.height, size.topInset, size.diagramHeight);
        // The viewport clips without scrolling. Reveal keyboard focus with the same camera as pointer input.
        if (Math.abs(visibleX - x) > 0.5 || Math.abs(visibleY - y) > 0.5) {
          moveCamera({ x: current.x + visibleX - x, y: current.y + visibleY - y, scale: current.scale }, false);
        }
        if (!target) return;
        cancelHoverClear();
        setHoverTarget(target);
        pointerPosRef.current = { x: visibleX, y: visibleY };
        setKeyboardTarget(target);
      }}
      onBlur={event => {
        if (event.target.closest("[data-node-id]")?.contains(event.relatedTarget)) return;
        setHoverTarget(prev => prev === keyboardTarget ? null : prev);
        setKeyboardTarget(null);
      }}
      onPointerEnter={() => {
        pointerInsideRef.current = true;
        onPointerActiveChangeRef.current?.(true);
      }}
      onPointerLeave={event => {
        const drag = itemDrag.current;
        if (drag?.pointerId === event.pointerId && !drag.offset && !event.currentTarget.hasPointerCapture(event.pointerId)) {
          cancelItemDrag();
        }
        pointerInsideRef.current = false;
        cancelHoverClear();
        setHoverTarget(null);
        onPointerActiveChangeRef.current?.(false);
      }}
      onPointerDownCapture={handleViewportPointerDownCapture}
      onPointerDown={handleViewportPointerDown}
      onPointerMove={movePointer}
      onPointerUp={endPointer}
      onPointerCancel={endPointer}
      onDoubleClick={handleViewportDoubleClick}
      onContextMenu={handleViewportContextMenu}
      onMouseDown={e => {
        if (e.button === 1) e.preventDefault();
      }}
      onAuxClick={e => {
        if (e.button === 1) {
          e.preventDefault();
          e.stopPropagation();
        }
      }}
      onKeyDown={e => {
        if (sceneVisible && cullCards && (e.key === "ArrowDown" || e.key === "ArrowUp") && !(e.altKey || e.ctrlKey || e.metaKey || e.shiftKey)) {
          const card = e.target instanceof Element ? e.target.closest<HTMLElement>("[data-node-id]") : null;
          if (!card && e.target !== e.currentTarget) return;
          e.preventDefault();
          const step = e.key === "ArrowDown" ? 1 : -1;
          const index = card ? layout.nodes.findIndex(item => item.node.id === card.dataset.nodeId)
            : step > 0 ? -1 : layout.nodes.length;
          const next = layout.nodes[index + step];
          if (!next) return;
          flushSync(() => setKeyboardTarget({ kind: "node", id: next.node.id }));
          const el = worldRef.current?.querySelector<HTMLElement>(`[data-node-id="${CSS.escape(next.node.id)}"]`);
          (el?.querySelector<HTMLButtonElement>("button[aria-pressed]") ?? el)?.focus({ preventScroll: true });
        } else if (e.key === "+" || e.key === "=") zoomBy(1.18);
        else if (e.key === "-") zoomBy(1 / 1.18);
        else if (e.key === "0") fitView();
        else if (e.key === "Escape") {
          clearHoverImmediately();
          setContextMenu(null);
          onClearSelection?.();
        }
      }}
      className={`topology-canvas-wrap group/map hubble-canvas-grid relative h-full min-h-[260px] w-full touch-none overflow-clip overscroll-contain rounded-lg bg-kumo-base ring ring-kumo-line outline-none select-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-kumo-brand ${
        panning ? "cursor-grabbing [&_*]:cursor-grabbing" : "cursor-grab"
      }`}
    >
      {paneNavigation}
      <div
        ref={topHudRef}
        className="topology-top-hud pointer-events-none absolute inset-x-2.5 top-2 z-30 flex flex-wrap items-start justify-end gap-2"
      >
        {cullCards && (
          <span id={keyboardHintId} className="sr-only rounded-md bg-kumo-control px-2 py-1 text-xs text-kumo-subtle group-focus-visible/map:not-sr-only">
            Use the up and down arrows to browse nodes. Press Enter to inspect.
          </span>
        )}
        <div role="status" className="mr-auto empty:hidden">
          {!preparingScene && motionStatus && (layout.nodes.length > 0 || paused || disconnected) && (
            <span className="inline-flex items-center gap-1.5 rounded-md bg-kumo-control px-2 py-1 text-xs text-kumo-subtle ring ring-kumo-hairline">
              {motionStatus === "Loading live traffic…" &&
                <CircleNotchIcon size={13} className="motion-safe:animate-spin" aria-hidden />}
              {motionStatus}
            </span>
          )}
        </div>
        {topControls && (
          <div className="pointer-events-auto flex max-w-full flex-wrap items-center gap-1.5 rounded-lg bg-kumo-control px-1.5 py-1 shadow-sm ring ring-kumo-line">
            {topControls}
          </div>
        )}
      </div>
      {(!hasGraph || preparingScene) && (
        <div role="status" className="pointer-events-none absolute inset-0 grid place-content-center p-4">
          <Empty
            size="sm"
            icon={showLoading
              ? <CircleNotchIcon size={32} className="motion-safe:animate-spin" aria-hidden />
              : <ShareNetworkIcon size={32} className="text-kumo-subtle" aria-hidden />}
            title={showLoading ? "Loading live topology…" : "No topology traffic yet"}
            description={showLoading ? undefined : "Active and recent flows appear here."}
          />
        </div>
      )}
      {hasGraph && (
        <div className={`pointer-events-none absolute inset-0 ${preparingScene ? "invisible" : ""}`} inert={preparingScene}>
          <div
            ref={worldRef}
            className="hubble-world pointer-events-none absolute z-[2]"
            style={{
              width: layout.bounds.width,
              height: layout.bounds.height,
              left: transform.x / paintZoom,
              top: transform.y / paintZoom,
              zoom: paintZoom,
              scale: shrinkCards ? transform.scale : undefined,
              willChange: transform.scale < 1 ? "transform" : undefined,
              transformOrigin: "0 0",
            }}
          >
            {/* Retained Path2D Canvas 2D Edge Layer (replaces 484-745 painted SVG path/circle DOM nodes) */}
            <TopologyEdgeCanvas
              onUnavailableChange={setEdgesUnavailable}
              width={size.width}
              height={size.height}
              layout={layout}
              orderedTrunks={orderedTrunks}
              orderedEdges={orderedEdges}
              highlight={highlight}
              spotlightArcs={spotlightArcs}
              palette={palette}
              hoveredEdgeId={hover?.kind === "edge" ? hover.edge?.edge.id ?? null : null}
              hoveredTrunkId={hover?.kind === "trunk" ? hover.trunk?.id ?? null : null}
              selectedEdgeIds={selectedEdgeIds}
              selectedTrunkIds={selectedTrunkIds}
              liveTransformRef={transformRef}
              cameraFlightRef={cameraFlightRef}
              cardProxies={cardProxies}
              dragging={Boolean(dragging)}
              redrawRef={edgeCanvasRedrawRef}
            />
            {/* Layer 1: Crisp Vector SVG (Zone & Cluster Frames, Bold Hubble Trunks & Direct Connectors, Pills) */}
            <svg
              width={layout.bounds.width}
              height={layout.bounds.height}
              viewBox={`0 0 ${layout.bounds.width} ${layout.bounds.height}`}
              className="pointer-events-none absolute top-0 left-0 overflow-visible"
            >
              <g className="hubble-zone-frames">
                {layout.groups.map(group => {
                  const frameDimmed =
                    highlight.active &&
                    !group.nodeIds.some(id => highlight.nodeIds.has(id)) &&
                    !(group.hubId && highlight.nodeIds.has(group.hubId));
                  return (
                    <ZoneGroupFrameSvg
                      key={group.id}
                      group={group}
                      scale={transform.scale}
                      layout={layout}
                      palette={palette}
                      dimmed={frameDimmed}
                      isDragging={draggingGroupId === group.id}
                      disableMotion={disableHighlightMotion}
                      onPointerDown={handleGroupPointerDown}
                      onToggleExpandSite={onToggleExpandSite}
                      onToggleExpandBridge={onToggleExpandBridge}
                      onFilterGroup={onFilterGroup}
                    />
                  );
                })}
              </g>

              {/* Resting stems, trunks, halos, edges, and port dots are painted by the retained Path2D
                  TopologyEdgeCanvas layer (z-[1]). Layer 1 SVG retains ONLY transparent pointer/keyboard
                  hit-targets, static transfer chevron hooks, and active endpoint trace overlays. */}
              <g className="hubble-trunks">
                {orderedTrunks.map(trunk => {
                  const isFocused =
                    (hover?.kind === "trunk" && hover.trunk?.id === trunk.id) ||
                    Boolean(selectedTrunkIds?.has(trunk.id));
                  const isInSubgraph = highlight.active && highlight.trunkIds.has(trunk.id);
                  const dimmedBySpotlight =
                    highlight.active &&
                    spotlightArcs.length > 0 &&
                    !isFocused &&
                    spotlightArcs.some(a => trunk.memberEdgeIds.includes(a.edge.id));
                  const isElevated = isFocused || retainedId === trunk.id || (isInSubgraph && !dimmedBySpotlight);
                  if (isCanvasOverview && !isElevated) return null;
                  const thicknessNorm = Math.max(0, Math.min(1, (trunk.thickness - 1.5) / 8.5));
                  const restingOpacity = 0.42 + thicknessNorm * 0.14;
                  const baseOpacity = isFocused
                    ? 1
                    : dimmedBySpotlight
                      ? 0.16
                      : isInSubgraph
                        ? 0.96
                        : highlight.active
                          ? 0.12
                          : restingOpacity;

                  return (
                    <g key={trunk.id} opacity={baseOpacity}>
                      <path
                        d={trunk.centerPath}
                        fill="none"
                        stroke="transparent"
                        strokeWidth={14}
                        data-trunk-hit={trunk.id}
                        data-trunk-mid-x={trunk.midpoint.x.toFixed(1)}
                        data-trunk-mid-y={trunk.midpoint.y.toFixed(1)}
                        className="pointer-events-auto cursor-pointer focus-visible:stroke-kumo-brand"
                        role="button"
                        tabIndex={0}
                        aria-label={`${trunk.sourceLabel} to ${trunk.targetLabel}`}
                        aria-describedby={keyboardTarget?.id === trunk.id ? keyboardTooltip : undefined}
                        aria-pressed={Boolean(selectedTrunkIds?.has(trunk.id))}
                        onKeyDown={e => handleItemKey(e, { kind: "trunk", item: trunk })}
                        onPointerEnter={e => handleHoverTrunkEnter(trunk.id, e)}
                        onPointerLeave={scheduleHoverClear}
                        onClick={e => {
                          e.stopPropagation();
                          setContextMenu(null);
                          onSelectTrunk?.(trunk, e.ctrlKey || e.metaKey);
                        }}
                        onDoubleClick={e => {
                          e.stopPropagation();
                          setContextMenu(null);
                          clearHoverImmediately();
                          onDoubleClickTrunk?.(trunk);
                        }}
                        onContextMenu={e => openContextMenuAt(e, { kind: "trunk", item: trunk })}
                      />
                      {trunk.visualStyle !== "block" && (!highlight.active || isElevated) && (!denseLod || isElevated) && (
                        <StaticTransfers
                          geom={trunk}
                          palette={palette}
                          scale={transform.scale}
                          hidden={activePulsingConnectorIds.has(trunk.id)}
                        />
                      )}
                    </g>
                  );
                })}
              </g>

              <g className="hubble-edges">
                {orderedEdges.map((item, edgeIndex) => {
                  const isInSubgraph = highlight.active && highlight.edgeIds.has(item.edge.id);
                  const isFocused =
                    (hover?.kind === "edge" && hover.edge?.edge.id === item.edge.id) ||
                    Boolean(selectedEdgeIds?.has(item.edge.id));
                  const isElevated = isFocused || retainedId === item.edge.id || isInSubgraph;
                  if (isCanvasOverview && !isElevated) {
                    return null;
                  }
                  if (denseLod && orderedEdges.length > 80 && !isElevated && edgeIndex < orderedEdges.length - 60) {
                    return null;
                  }
                  const style = classifyEdgeVisualStyle(item.edge);
                  const summaryBranch = item.targetNode.sharedSourceCount && !isElevated;
                  const endpointId =
                    isElevated && highlight.nodeIds.has(item.edge.target) && style !== "block"
                      ? tracedEndpoint(item)
                      : undefined;
                  const traceColor = endpointId && endpointColor(slots, endpointId, isDark);
                  const thicknessNorm = Math.max(0, Math.min(1, (item.thickness - 1.5) / 8.0));
                  const restingOpacity = summaryBranch ? 0.46 : 0.42 + thicknessNorm * 0.14;
                  const baseOpacity = isFocused
                    ? 1
                    : isInSubgraph
                      ? 0.96
                      : highlight.active
                        ? 0.12
                        : restingOpacity;

                  return (
                    <g key={item.edge.id} opacity={baseOpacity}>
                      <path
                        d={item.centerPath}
                        fill="none"
                        stroke="transparent"
                        strokeWidth={10}
                        data-edge-hit={item.edge.id}
                        data-edge-mid-x={item.midpoint.x.toFixed(1)}
                        data-edge-mid-y={item.midpoint.y.toFixed(1)}
                        className="pointer-events-auto cursor-pointer focus-visible:stroke-kumo-brand"
                        role="button"
                        tabIndex={0}
                        aria-label={`${item.sourceNode.displayLabel} to ${item.targetNode.displayLabel}`}
                        aria-describedby={keyboardTarget?.id === item.edge.id ? keyboardTooltip : undefined}
                        aria-pressed={Boolean(selectedEdgeIds?.has(item.edge.id))}
                        onKeyDown={e => handleItemKey(e, { kind: "edge", item })}
                        onPointerEnter={e => handleHoverEdgeEnter(item.edge.id, e)}
                        onPointerLeave={scheduleHoverClear}
                        onClick={e => {
                          e.stopPropagation();
                          setContextMenu(null);
                          onSelectEdge(item.edge, e.ctrlKey || e.metaKey);
                        }}
                        onDoubleClick={e => {
                          e.stopPropagation();
                          setContextMenu(null);
                          clearHoverImmediately();
                          onDoubleClickEdge?.(item.edge);
                        }}
                        onContextMenu={e => openContextMenuAt(e, { kind: "edge", item })}
                      />
                      {endpointId && traceColor && (
                        <>
                          <path
                            d={item.centerPath}
                            fill="none"
                            stroke={visualStyleColor(style, palette)}
                            strokeWidth={Math.max(
                              3.75 / transform.scale,
                              (item.thickness + (isFocused ? 1.15 : 0.6)) * ribbonScale,
                            )}
                            strokeLinecap="round"
                            strokeLinejoin="round"
                          />
                          <EndpointTrace item={item} endpointId={endpointId} color={traceColor} scale={transform.scale} />
                        </>
                      )}
                      {style !== "block" && !summaryBranch && (!highlight.active || isElevated) && (!denseLod || isElevated) && (
                        <StaticTransfers
                          geom={item}
                          palette={palette}
                          scale={transform.scale}
                          hidden={activePulsingConnectorIds.has(item.edge.id)}
                        />
                      )}
                    </g>
                  );
                })}
              </g>

              {trunkPills.length > 0 && (
                <g className="hubble-trunk-pills pointer-events-none">
                  {trunkPills.map(({ trunk, label, x, y, width, height }) => {
                    const isFocused =
                      (hover?.kind === "trunk" && hover.trunk?.id === trunk.id) ||
                      Boolean(selectedTrunkIds?.has(trunk.id));
                    const accent = visualStyleColor(trunk.visualStyle, palette);
                    return (
                      <g
                        key={trunk.id}
                        data-trunk-pill={trunk.id}
                        transform={`translate(${(x - width / 2).toFixed(1)}, ${(y - height / 2).toFixed(1)})`}
                      >
                        <rect
                          width={width}
                          height={height}
                          rx={9.5}
                          fill={palette.pillBg}
                          fillOpacity={0.96}
                          stroke={isFocused ? accent : palette.pillBorder}
                          strokeWidth={isFocused ? 1.45 : 1.05}
                        />
                        <text
                          x={width / 2}
                          y={height / 2 + 0.5}
                          textAnchor="middle"
                          dominantBaseline="central"
                          fill={palette.pillText}
                          fontSize="9.8"
                          fontWeight="600"
                          fontFamily="ui-monospace, SFMono-Regular, monospace"
                        >
                          {label}
                        </text>
                      </g>
                    );
                  })}
                </g>
              )}

              {edgePills.length > 0 && (
                <g className="hubble-edge-pills pointer-events-none">
                  {edgePills.map(({ edge, label, x, y, width, height }) => {
                    const isFocused =
                      (hover?.kind === "edge" && hover.edge?.edge.id === edge.edge.id) ||
                      Boolean(selectedEdgeIds?.has(edge.edge.id));
                    const style = classifyEdgeVisualStyle(edge.edge);
                    const accent = visualStyleColor(style, palette);
                    return (
                      <g
                        key={edge.edge.id}
                        data-edge-pill={edge.edge.id}
                        transform={`translate(${(x - width / 2).toFixed(1)}, ${(y - height / 2).toFixed(1)})`}
                      >
                        <rect
                          width={width}
                          height={height}
                          rx={8.5}
                          fill={palette.pillBg}
                          fillOpacity={0.94}
                          stroke={isFocused ? accent : palette.pillBorder}
                          strokeWidth={isFocused ? 1.3 : 1}
                        />
                        <text
                          x={width / 2}
                          y={height / 2 + 0.5}
                          textAnchor="middle"
                          dominantBaseline="central"
                          fill={palette.pillText}
                          fontSize="9.5"
                          fontWeight="600"
                          fontFamily="ui-monospace, SFMono-Regular, monospace"
                        >
                          {label}
                        </text>
                      </g>
                    );
                  })}
                </g>
              )}
            </svg>

            {/* Layer 2: Compact Native HTML Service Cards (CSS-contained + viewport-culled; Canvas LOD proxies >100) */}
            <div className="hubble-cards-layer pointer-events-none absolute inset-0" style={{ contain: "layout style" }}>
              {!denseLod &&
                exitingCards.map(({ key, item }) => (
                  <div
                    key={key}
                    data-exiting-card="true"
                    data-exiting-node-id={item.node.id}
                    aria-hidden="true"
                    ref={el => {
                      if (!el || typeof el.animate !== "function" || el.dataset.exitAnimStarted === "true") return;
                      el.dataset.exitAnimStarted = "true";
                      el.animate(
                        [
                          {
                            opacity: isDark ? 0.58 : 0.62,
                            transform: `translate3d(${item.x}px, ${item.y}px, 0) scale(1)`,
                          },
                          {
                            opacity: 0,
                            transform: `translate3d(${item.x}px, ${item.y}px, 0) scale(0.93)`,
                          },
                        ],
                        {
                          duration: EXIT_DURATION_MS,
                          easing: "cubic-bezier(0.4, 0, 1, 1)",
                          fill: "forwards",
                        },
                      );
                    }}
                    style={{
                      left: 0,
                      top: 0,
                      width: item.width,
                      height: item.height,
                      transform: `translate3d(${item.x}px, ${item.y}px, 0)`,
                      backgroundColor: isDark ? "#0d1016" : "#f1f5f9",
                      borderColor: isDark ? "rgba(148, 163, 184, 0.20)" : "rgba(100, 116, 139, 0.28)",
                      contain: "layout style paint",
                    }}
                    className="pointer-events-none absolute z-[5] box-border flex flex-col justify-between overflow-hidden rounded-lg border px-2.5 py-1.5 text-kumo-subtle"
                  >
                    <div className="flex h-5 min-w-0 items-center justify-between gap-1.5">
                      <span className="min-w-0 flex-1 truncate text-[13px] font-semibold leading-snug opacity-75">
                        {item.displayLabel}
                      </span>
                      <span className="inline-flex shrink-0 items-center gap-1 rounded-full bg-slate-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none text-slate-400">
                        <span className="inline-block size-1.5 rounded-full bg-slate-500/75" />
                        idle
                      </span>
                    </div>
                    <div className="h-[3px] w-full shrink-0 overflow-hidden rounded-full bg-slate-500/20" />
                  </div>
                ))}
              {domLayoutNodes.map(item => {
                const isHighlighted = !highlight.active || highlight.nodeIds.has(item.node.id);
                const isHovered = hover?.kind === "node" && hover.node?.node.id === item.node.id;
                const isSelected = Boolean(selectedNodeIds?.has(item.node.id)) || activeFilterNodeIds.has(item.node.id);
                const isDragging = draggingNodeId === item.node.id;

                return (
                  <HubbleServiceCard
                    key={item.node.id}
                    item={item}
                    routes={cardRoutes.get(item.node.id)}
                    identityColor={endpointColor(slots, item.node.id, isDark)}
                    themeColor={cardTheme.cardColors.get(item.node.id)}
                    isHighWeight={cardTheme.highWeightIds.has(item.node.id)}
                    palette={palette}
                    isHighlighted={isHighlighted}
                    isHovered={isHovered}
                    tooltipId={keyboardTarget?.id === item.node.id ? keyboardTooltip : undefined}
                    isSelected={isSelected}
                    isDragging={isDragging}
                    disableMotion={disableHighlightMotion}
                    canvasFace={isCanvasOverview}
                    onPointerDown={handleCardPointerDown}
                    onDoubleClick={handleCardDoubleClick}
                    onPointerEnter={handleHoverNodeEnter}
                    onPointerLeave={scheduleHoverClear}
                    onContextMenu={handleCardContextMenu}
                    onKeyDown={handleItemKey}
                    onActivate={handleCardActivate}
                    onExclude={nodeToFilterPatch(item.node, item.collapsedIds) ? onExcludeNode : undefined}
                    onToggleExpandSite={onToggleExpandSite}
                  />
                );
              })}
            </div>

            {/* Layer 3: Live Glowing Spotlight Arcs & Zero-Overlap Rule Pill */}
            {(spotlightArcs.length > 0 || Boolean(spotlightPill)) && (
              <svg
                width={layout.bounds.width}
                height={layout.bounds.height}
                viewBox={`0 0 ${layout.bounds.width} ${layout.bounds.height}`}
                data-spotlight-count={spotlightArcs.length}
                className="hubble-spotlight-overlay pointer-events-none absolute top-0 left-0 z-[25] overflow-visible"
                aria-hidden="true"
              >
                {spotlightArcs.map(item => {
                  const style = classifyEdgeVisualStyle(item.edge);
                  const semanticColor = visualStyleColor(style, palette);
                  const endpointId = style !== "block" ? tracedEndpoint(item) : undefined;
                  const traceColor = endpointId && endpointColor(slots, endpointId, isDark);
                  return (
                    <g key={item.edge.id} data-spotlight-arc={item.edge.id}>
                      <path
                        d={item.centerPath}
                        fill="none"
                        stroke={semanticColor}
                        strokeWidth={Math.max(7.5, item.thickness + 3.5) * ribbonScale}
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        opacity={palette.isDark ? 0.24 : 0.16}
                      />
                      <path
                        d={item.centerPath}
                        fill="none"
                        stroke={semanticColor}
                        strokeWidth={Math.max(
                          traceColor ? 3.75 / transform.scale : 2.8 * ribbonScale,
                          item.thickness * ribbonScale,
                        )}
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        strokeDasharray={style === "block" ? "5 4" : undefined}
                      />
                      {endpointId && traceColor && (
                        <EndpointTrace item={item} endpointId={endpointId} color={traceColor} scale={transform.scale} />
                      )}
                      {style !== "block" && <StaticTransfers geom={item} palette={palette} scale={transform.scale} />}
                      <circle cx={item.x1} cy={item.y1} r={2.5} fill={palette.dotFill} stroke={semanticColor} strokeWidth={1.25} />
                      <circle
                        cx={item.x2}
                        cy={item.y2}
                        r={2.5}
                        fill={palette.dotFill}
                        stroke={traceColor ?? semanticColor}
                        strokeWidth={1.25}
                      />
                    </g>
                  );
                })}

                {spotlightPill && spotlightPillEdge && (() => {
                  const { label, x, y, width: w, height: h } = spotlightPill;
                  const style = classifyEdgeVisualStyle(spotlightPillEdge.edge);
                  const accent = visualStyleColor(style, palette);
                  const px = x - w / 2;
                  const py = y - h / 2;
                  return (
                    <g data-spotlight-pill={spotlightPillEdge.edge.id} transform={`translate(${px.toFixed(1)}, ${py.toFixed(1)})`}>
                      <rect
                        width={w}
                        height={h}
                        rx={10}
                        fill={palette.pillBg}
                        fillOpacity={0.98}
                        stroke={accent}
                        strokeWidth={1.4}
                      />
                      <text
                        x={w / 2}
                        y={h / 2 + 0.5}
                        textAnchor="middle"
                        dominantBaseline="central"
                        fill={palette.pillText}
                        fontSize="10"
                        fontWeight="600"
                        fontFamily="ui-monospace, SFMono-Regular, monospace"
                      >
                        {label}
                      </text>
                    </g>
                  );
                })()}
              </svg>
            )}
          </div>
          <TopologyPulseCanvas
            width={size.width}
            height={size.height}
            shouldAnimate={animateBase}
            pulses={datapathPulses}
            nodeById={layout.nodeById}
            palette={palette}
            liveTransformRef={transformRef}
            cameraFlightRef={cameraFlightRef}
            onRenderStateChange={setBaseRenderState}
            spotlightLayer={false}
            highlightActive={highlight.active}
            className="z-[5]"
          />
          {spotlightArcs.length > 0 && (
            <TopologyPulseCanvas
              width={size.width}
              height={size.height}
              shouldAnimate={animateSpotlight}
              pulses={datapathPulses}
              nodeById={layout.nodeById}
              palette={palette}
              liveTransformRef={transformRef}
              cameraFlightRef={cameraFlightRef}
              onRenderStateChange={setSpotlightRenderState}
              spotlightLayer
              highlightActive={highlight.active}
              className="z-[26]"
            />
          )}
        </div>
      )}

      <div ref={footerRef} className="topology-footer pointer-events-none absolute inset-x-3 bottom-2.5 z-30 flex min-w-0 items-end gap-2">
        <div
          role="group"
          aria-label="Topology view controls"
          className="topology-view-controls pointer-events-auto mx-auto flex max-w-full shrink-0 flex-wrap items-center gap-1 rounded-lg bg-kumo-control p-1 shadow-sm ring ring-kumo-line sm:mr-0 sm:ml-auto"
        >
          {(layoutDiverged || hasManualPositions) && (onRelayout || onResetManualPositions) && (
            <Button
              id="topology-auto-layout"
              data-topology-relayout="true"
              aria-label="Re-layout"
              type="button"
              size="sm"
              variant="primary"
              title="Re-layout topology for current viewport, zoom level, and reset dragged cards"
              onClick={handleRelayout}
            >
              <ArrowCounterClockwiseIcon size={13} aria-hidden />
              <span className="topology-action-label">Re-layout</span>
            </Button>
          )}

          {isViewNonDefault && (
            <Button
              id="topology-reset-view"
              aria-label="Reset view"
              type="button"
              size="sm"
              variant="secondary"
              title="Reset pan and zoom to centered fit-to-viewport (0)"
              onClick={fitView}
            >
              <CornersOutIcon size={13} aria-hidden />
              <span className="topology-action-label">Reset view</span>
            </Button>
          )}

          <Button
            type="button"
            size="sm"
            variant="ghost"
            shape="square"
            aria-label="Zoom in"
            title="Zoom in (+)"
            onClick={() => zoomBy(1.22)}
          >
            <MagnifyingGlassPlusIcon size={14} aria-hidden />
          </Button>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            shape="square"
            aria-label="Zoom out"
            title="Zoom out (-)"
            onClick={() => zoomBy(1 / 1.22)}
          >
            <MagnifyingGlassMinusIcon size={14} aria-hidden />
          </Button>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            shape="square"
            aria-label="Fit graph to view"
            id="topology-fit-view"
            title="Fit to view (0)"
            onClick={fitView}
          >
            <CornersOutIcon size={14} aria-hidden />
          </Button>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            title="Reset 100% zoom"
            aria-label="Reset zoom to 100%"
            onClick={resetZoom}
            className="px-1.5 text-xs tabular-nums"
          >
            {Math.round(transform.scale * 100)}%
          </Button>
          {hasCollapsed && (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              title={allExpanded ? "Collapse long tiers" : "Expand all hidden nodes"}
              aria-label={allExpanded ? "Collapse long tiers" : "Expand all hidden nodes"}
              onClick={allExpanded ? onCollapseAll : onExpandAll}
            >
              {allExpanded ? <ArrowsInSimpleIcon size={13} aria-hidden /> : <ArrowsOutSimpleIcon size={13} aria-hidden />}
              <span className="topology-action-label">{allExpanded ? "Collapse" : "Expand"}</span>
            </Button>
          )}
          <Button
            type="button"
            size="sm"
            variant="ghost"
            className="topology-legend-toggle"
            aria-expanded={legendOpen}
            aria-controls="live-topology-legend"
            onClick={() => setLegendOpen(open => !open)}
          >
            Legend
          </Button>
        </div>

        <div
          id="live-topology-legend"
          data-open={legendOpen || undefined}
          className="topology-legend pointer-events-auto order-first flex min-w-0 max-w-full flex-wrap items-center gap-x-2 gap-y-0.5 overflow-hidden rounded-md bg-kumo-control px-2 py-1 text-[10.5px] text-kumo-subtle ring ring-kumo-hairline"
        >
          <span className="inline-flex items-center gap-1">
            <span className="inline-block w-2.5 border-t-2 border-(--chart-download)" aria-hidden /> Proxy
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="inline-block w-2.5 border-t-2 border-kumo-success" aria-hidden /> Kernel Direct
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="inline-block w-2.5 border-t-2" style={{ borderColor: palette.userspaceDirect }} aria-hidden /> Userspace Direct
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="inline-block w-2.5 border-t-2 border-(--chart-upload)" aria-hidden /> MITM
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="inline-block w-2.5 border-t-2 border-dashed border-kumo-danger" aria-hidden /> Blocked
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="inline-block w-2.5 border-t-2" style={{ borderColor: palette.mixed }} aria-hidden /> Mixed
          </span>
          <span className="inline-flex items-center gap-1 border-l border-kumo-hairline pl-1.5">
            <span className="inline-block size-2 rounded-full bg-(--chart-upload)" aria-hidden />
            <svg aria-hidden width="11" height="10" viewBox="-6 -5 12 10">
              <DirectionArrow reverse={false} palette={palette} />
            </svg>
            ↑ Upload
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="inline-block size-2 rounded-full bg-(--chart-download)" aria-hidden />
            <svg aria-hidden width="11" height="10" viewBox="-6 -5 12 10">
              <g transform="rotate(180)">
                <DirectionArrow reverse={true} palette={palette} />
              </g>
            </svg>
            ↓ Download
          </span>
        </div>
      </div>

      {hover && tooltipStyle && !dragging && !contextMenu && (
        <div
          ref={tooltipRef}
          id={tooltipId}
          role="tooltip"
          style={tooltipStyle}
          className={`pointer-events-none absolute top-0 left-0 z-[60] box-border w-[min(21rem,calc(100%-24px))] max-w-[min(21rem,calc(100%-24px))] overflow-hidden px-2.5 py-2 text-xs text-kumo-default ${floating}`}
        >
          {hover.kind === "node" && hover.node && (
            <NodeTooltipContent
              item={hover.node}
              routes={cardRoutes.get(hover.node.node.id)}
              identityColor={endpointColor(slots, hover.node.node.id, isDark)}
            />
          )}
          {hover.kind === "edge" && hover.edge && <EdgeTooltipContent item={hover.edge} />}
          {hover.kind === "trunk" && hover.trunk && (
            <TrunkTooltipContent
              palette={palette}
              item={hover.trunk}
              samples={pulseDescriptors.filter(p => p.geom === hover.trunk && p.destinationId)}
              layout={layout}
            />
          )}
        </div>
      )}

      {contextMenu && (
        <TopologyContextMenu
          menu={contextMenu}
          viewport={size}
          onClose={() => closeContextMenu()}
          onInspect={() => {
            const { target } = contextMenu;
            closeContextMenu();
            if (target.kind === "node") onDoubleClickNode?.(target.item.node);
            else if (target.kind === "edge") onDoubleClickEdge?.(target.item.edge);
            else onDoubleClickTrunk?.(target.item);
          }}
          onInclude={
            menuPaths === 1
              ? () => {
                  const { target } = contextMenu;
                  closeContextMenu(containerRef.current ?? undefined);
                  if (target.kind === "node") onFilterIncludeNode?.(target.item);
                  else if (target.kind === "edge") onFilterIncludeEdge?.(target.item.edge);
                  else onFilterIncludeTrunk?.(target.item);
                }
              : undefined
          }
          onExclude={
            menuPaths > 0
              ? () => {
                  const { target } = contextMenu;
                  closeContextMenu(containerRef.current ?? undefined);
                  if (target.kind === "node") onExcludeNode?.(target.item);
                  else if (target.kind === "edge") onExcludeEdge?.(target.item.edge);
                  else onExcludeTrunk?.(target.item);
                }
              : undefined
          }
          onCopy={() => {
            const { target } = contextMenu;
            closeContextMenu();
            const text =
              target.kind === "node"
                ? target.item.fullLabel
                : target.kind === "edge"
                  ? target.item.rules?.[0] || `${target.item.sourceNode.displayLabel} -> ${target.item.targetNode.displayLabel}`
                  : target.item.rules?.[0] || `${target.item.sourceLabel} -> ${target.item.targetLabel}`;
            if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
              void navigator.clipboard.writeText(text).catch(() => {});
            }
          }}
        />
      )}
    </div>
  );
});
