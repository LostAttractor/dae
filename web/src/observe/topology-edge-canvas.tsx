import { memo, useCallback, useLayoutEffect, useRef, type MutableRefObject, type RefObject } from "react";
import {
  classifyEdgeVisualStyle,
  type HighlightedSubgraph,
  type LayoutEdge,
  type LayoutSharedStem,
  type LayoutTrunk,
  type TopologyLayout,
} from "./topology-layout.ts";
import { visualStyleColor, type ThemePalette, type Transform } from "./topology-palette.ts";
import type { CameraFlightState } from "./topology-placement.ts";

interface CachedConnectorPaths {
  center: Path2D;
  branch?: Path2D;
  minX: number;
  minY: number;
  maxX: number;
  maxY: number;
}

const connectorPathCache = new WeakMap<LayoutEdge | LayoutTrunk, CachedConnectorPaths>();
const MAX_PATH2D_CACHE = 1024;
const path2dStringCache = new Map<string, Path2D>();

function getCachedPath2D(d: string): Path2D {
  const existing = path2dStringCache.get(d);
  if (existing) return existing;
  if (path2dStringCache.size >= MAX_PATH2D_CACHE) {
    const oldest = path2dStringCache.keys().next().value;
    if (oldest !== undefined) path2dStringCache.delete(oldest);
  }
  const built = new Path2D(d);
  path2dStringCache.set(d, built);
  return built;
}

function getConnectorPaths(geom: LayoutEdge | LayoutTrunk): CachedConnectorPaths {
  let cached = connectorPathCache.get(geom);
  if (!cached) {
    let minX = Math.min(geom.x1, geom.x2);
    let minY = Math.min(geom.y1, geom.y2);
    let maxX = Math.max(geom.x1, geom.x2);
    let maxY = Math.max(geom.y1, geom.y2);
    for (const seg of geom.segments) {
      if (seg.x1 < minX) minX = seg.x1;
      if (seg.cx1 < minX) minX = seg.cx1;
      if (seg.cx2 < minX) minX = seg.cx2;
      if (seg.x2 < minX) minX = seg.x2;
      if (seg.y1 < minY) minY = seg.y1;
      if (seg.cy1 < minY) minY = seg.cy1;
      if (seg.cy2 < minY) minY = seg.cy2;
      if (seg.y2 < minY) minY = seg.y2;
      if (seg.x1 > maxX) maxX = seg.x1;
      if (seg.cx1 > maxX) maxX = seg.cx1;
      if (seg.cx2 > maxX) maxX = seg.cx2;
      if (seg.x2 > maxX) maxX = seg.x2;
      if (seg.y1 > maxY) maxY = seg.y1;
      if (seg.cy1 > maxY) maxY = seg.cy1;
      if (seg.cy2 > maxY) maxY = seg.cy2;
      if (seg.y2 > maxY) maxY = seg.y2;
    }
    cached = {
      center: getCachedPath2D(geom.centerPath),
      branch: geom.branchPath ? getCachedPath2D(geom.branchPath) : undefined,
      minX,
      minY,
      maxX,
      maxY,
    };
    connectorPathCache.set(geom, cached);
  }
  return cached;
}

const DASH_TRUNK_BLOCK = [6, 4];
const DASH_EDGE_BLOCK = [5, 4];
const DASH_SOLID: number[] = [];

export interface CardProxyInput {
  x: number;
  y: number;
  width: number;
  height: number;
  accentColor: string;
  opacity: number;
  uploadRatio: number;
  isLive: boolean;
  isHighWeight: boolean;
}

interface RasterWindow {
  left: number; top: number; right: number; bottom: number;
  scale: number; dpr: number; flight: CameraFlightState | null;
}

export interface TopologyEdgeCanvasProps {
  onUnavailableChange: (unavailable: boolean) => void;
  width: number;
  height: number;
  layout: TopologyLayout;
  orderedTrunks: readonly LayoutTrunk[];
  orderedEdges: readonly LayoutEdge[];
  highlight: HighlightedSubgraph;
  spotlightArcs: readonly LayoutEdge[];
  palette: ThemePalette;
  hoveredEdgeId: string | null;
  hoveredTrunkId: string | null;
  selectedEdgeIds?: ReadonlySet<string>;
  selectedTrunkIds?: ReadonlySet<string>;
  liveTransformRef: RefObject<Transform>;
  cameraFlightRef?: RefObject<CameraFlightState | null>;
  cardProxies?: readonly CardProxyInput[];
  /** Populated with an imperative redraw hook for 120–240Hz zero-React-render pan/zoom gestures. */
  redrawRef?: MutableRefObject<((force?: boolean) => void) | null>;
}

export const TopologyEdgeCanvas = memo(function TopologyEdgeCanvas({
  onUnavailableChange,
  width,
  height,
  layout,
  orderedTrunks,
  orderedEdges,
  highlight,
  spotlightArcs,
  palette,
  hoveredEdgeId,
  hoveredTrunkId,
  selectedEdgeIds,
  selectedTrunkIds,
  liveTransformRef,
  cameraFlightRef,
  cardProxies,
  redrawRef,
}: TopologyEdgeCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const contextRef = useRef<CanvasRenderingContext2D | null>(null);
  const raster = useRef<RasterWindow | null>(null);
  const draw = useCallback((force = false) => {
    const canvas = canvasRef.current;
    const ctx = contextRef.current;
    if (!canvas || !ctx || ctx.isContextLost?.()) return;
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    if (width <= 0 || height <= 0) {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      return;
    }

    const flight = cameraFlightRef?.current ?? null;
    const pose = flight?.to ?? liveTransformRef.current;
    const start = flight?.from ?? pose;
    const scale = pose.scale;
    // A camera flight interpolates x, y and scale together, so its two endpoint views bound the whole trip.
    const left = Math.min(-start.x / start.scale, -pose.x / scale);
    const top = Math.min(-start.y / start.scale, -pose.y / scale);
    const right = Math.max((width - start.x) / start.scale, (width - pose.x) / scale);
    const bottom = Math.max((height - start.y) / start.scale, (height - pose.y) / scale);
    const old = raster.current;
    if (!force && old && old.flight === flight && dpr === old.dpr &&
      scale >= old.scale * 0.8 && scale <= old.scale * 1.25 &&
      left >= old.left && right <= old.right && top >= old.top && bottom <= old.bottom) return;

    const overscan = 128;
    const margin = overscan / scale;
    const x = left - margin, y = top - margin;
    const worldW = right - left + 2 * margin, worldH = bottom - top + 2 * margin;
    // Keep a viewport-sized backing store even on a long camera flight or a high-density display.
    const pxW = Math.max(1, Math.min(4096, Math.round((width + 2 * overscan) * dpr)));
    const pxH = Math.max(1, Math.min(4096, Math.round((height + 2 * overscan) * dpr)));
    if (canvas.width !== pxW || canvas.height !== pxH) {
      canvas.width = pxW;
      canvas.height = pxH;
    }
    canvas.style.left = x + "px";
    canvas.style.top = y + "px";
    canvas.style.width = worldW + "px";
    canvas.style.height = worldH + "px";
    raster.current = { left: x, top: y, right: x + worldW, bottom: y + worldH, scale, dpr, flight };
    const dx = pxW / worldW, dy = pxH / worldH;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, pxW, pxH);
    ctx.setTransform(dx, 0, 0, dy, -x * dx, -y * dy);

    const padWorld = 64 / Math.max(0.25, scale);
    const visMinX = x - padWorld, visMinY = y - padWorld;
    const visMaxX = x + worldW + padWorld, visMaxY = y + worldH + padWorld;
    const ribbonScale = Math.min(1, 1 / scale);
    const pal = palette;
    const hl = highlight;
    ctx.lineJoin = "round";

    if (layout.sharedStems.length > 0) {
      ctx.lineCap = "butt";
      ctx.setLineDash(DASH_SOLID);
      for (let i = 0; i < layout.sharedStems.length; i++) {
        const stem: LayoutSharedStem = layout.sharedStems[i]!;
        if (
          Math.max(stem.x1, stem.x2) < visMinX ||
          Math.min(stem.x1, stem.x2) > visMaxX ||
          Math.max(stem.y1, stem.y2) < visMinY ||
          Math.min(stem.y1, stem.y2) > visMaxY
        ) {
          continue;
        }
        const isStemHighlighted =
          hl.active &&
          (stem.memberEdgeIds.some(id => hl.edgeIds.has(id)) ||
            stem.memberTrunkIds.some(id => hl.trunkIds.has(id)));
        const stemNorm = Math.max(0, Math.min(1, (stem.thickness - 2.5) / 8.5));
        const restingStemOpacity = 0.44 + stemNorm * 0.16;
        const summaryStem =
          stem.kind === "fan_in" &&
          !stem.memberTrunkIds.length &&
          layout.edgeById.get(stem.memberEdgeIds[0]!)?.targetNode.sharedSourceCount;
        ctx.globalAlpha = hl.active ? (isStemHighlighted ? 0.14 : 0.08) : restingStemOpacity;
        ctx.strokeStyle = visualStyleColor(stem.visualStyle, pal);
        ctx.lineWidth = (summaryStem ? 2.5 : stem.thickness) * ribbonScale;
        ctx.beginPath();
        ctx.moveTo(stem.x1, stem.y1);
        ctx.lineTo(stem.x2, stem.y2);
        ctx.stroke();
      }
    }

    const spotlightArcIds = spotlightArcs.length > 0 ? new Set(spotlightArcs.map(a => a.edge.id)) : null;

    for (let i = 0; i < orderedTrunks.length; i++) {
      const trunk = orderedTrunks[i]!;
      const cached = getConnectorPaths(trunk);
      if (cached.maxX < visMinX || cached.minX > visMaxX || cached.maxY < visMinY || cached.minY > visMaxY) continue;
      const isFocused = hoveredTrunkId === trunk.id || Boolean(selectedTrunkIds?.has(trunk.id));
      const isInSubgraph = hl.active && hl.trunkIds.has(trunk.id);
      const dimmedBySpotlight =
        hl.active && spotlightArcIds !== null && !isFocused && trunk.memberEdgeIds.some(id => spotlightArcIds.has(id));
      const isElevated = isFocused || (isInSubgraph && !dimmedBySpotlight);
      const semanticColor = visualStyleColor(trunk.visualStyle, pal);
      const isTransferring = trunk.totalRateBps > 0 && trunk.visualStyle !== "block";
      const thicknessNorm = Math.max(0, Math.min(1, (trunk.thickness - 1.5) / 8.5));
      const restingOpacity = 0.44 + thicknessNorm * 0.15;
      const baseOpacity = isFocused
        ? 1
        : dimmedBySpotlight
          ? 0.16
          : isInSubgraph
            ? 0.96
            : hl.active
              ? 0.12
              : restingOpacity;
      const widthBoost = isFocused ? 1.2 : isElevated ? 0.6 : 0;
      const useBranch = !isElevated && Boolean(cached.branch);
      const drawPath = useBranch ? cached.branch! : cached.center;

      ctx.strokeStyle = semanticColor;
      ctx.lineCap = useBranch ? "butt" : "round";
      if (isTransferring) {
        ctx.setLineDash(DASH_SOLID);
        ctx.globalAlpha = baseOpacity * (pal.isDark ? 0.15 : 0.11);
        ctx.lineWidth = (trunk.thickness + widthBoost + 4) * ribbonScale;
        ctx.stroke(drawPath);
      }
      ctx.setLineDash(trunk.visualStyle === "block" ? DASH_TRUNK_BLOCK : DASH_SOLID);
      ctx.globalAlpha = baseOpacity;
      ctx.lineWidth = (trunk.thickness + widthBoost) * ribbonScale;
      ctx.stroke(drawPath);

      const portR = isElevated ? 3 : 2.1;
      ctx.setLineDash(DASH_SOLID);
      ctx.fillStyle = pal.dotFill;
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.arc(trunk.x1, trunk.y1, portR, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(trunk.x2, trunk.y2, portR, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
    }

    for (let i = 0; i < orderedEdges.length; i++) {
      const item = orderedEdges[i]!;
      const cached = getConnectorPaths(item);
      if (cached.maxX < visMinX || cached.minX > visMaxX || cached.maxY < visMinY || cached.minY > visMaxY) continue;
      const isInSubgraph = hl.active && hl.edgeIds.has(item.edge.id);
      const isFocused = hoveredEdgeId === item.edge.id || Boolean(selectedEdgeIds?.has(item.edge.id));
      const isElevated = isFocused || isInSubgraph;
      const style = classifyEdgeVisualStyle(item.edge);
      const summaryBranch = Boolean(item.targetNode.sharedSourceCount) && !isElevated;
      const semanticColor = visualStyleColor(style, pal);
      const thicknessNorm = Math.max(0, Math.min(1, (item.thickness - 1.5) / 8.0));
      const restingOpacity = summaryBranch ? 0.46 : 0.44 + thicknessNorm * 0.15;
      const baseOpacity = isFocused ? 1 : isInSubgraph ? 0.96 : hl.active ? 0.12 : restingOpacity;
      const widthBoost = isFocused ? 1.15 : isInSubgraph ? 0.6 : 0;
      const useBranch = !isElevated && Boolean(cached.branch);
      const drawPath = useBranch ? cached.branch! : cached.center;

      ctx.strokeStyle = semanticColor;
      ctx.lineCap = useBranch ? "butt" : "round";
      ctx.setLineDash(style === "block" ? DASH_EDGE_BLOCK : DASH_SOLID);
      ctx.globalAlpha = baseOpacity;
      ctx.lineWidth = (summaryBranch ? 2.5 : item.thickness + widthBoost) * ribbonScale;
      ctx.stroke(drawPath);

      const portR = isElevated ? 2.5 : 1.9;
      ctx.setLineDash(DASH_SOLID);
      ctx.fillStyle = pal.dotFill;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.arc(item.x1, item.y1, portR, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(item.x2, item.y2, portR, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
    }

    if (cardProxies?.length) {
      const bg = pal.isDark ? "#131926" : "#ffffff";
      const border = pal.isDark ? "#334155" : "#cbd5e1";
      const liveDot = pal.isDark ? "#34d399" : "#059669";
      ctx.setLineDash(DASH_SOLID);
      ctx.lineWidth = Math.max(1, 1 / Math.max(0.2, scale));
      for (let i = 0; i < cardProxies.length; i++) {
        const p = cardProxies[i]!;
        if (p.x + p.width < visMinX || p.x > visMaxX || p.y + p.height < visMinY || p.y > visMaxY) continue;
        ctx.globalAlpha = p.opacity * 0.96;
        ctx.fillStyle = bg;
        ctx.strokeStyle = p.isHighWeight ? p.accentColor : border;
        ctx.beginPath();
        ctx.roundRect(p.x, p.y, p.width, p.height, 7);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = p.accentColor;
        ctx.fillRect(p.x + 1, p.y + 3, 3.5, Math.max(2, p.height - 6));
        if (p.uploadRatio >= 0) {
          const x = p.x + 7, y = p.y + p.height - 3, barWidth = p.width - 14;
          const uploadWidth = barWidth * p.uploadRatio;
          ctx.fillRect(x, y, uploadWidth, 2);
          ctx.fillStyle = liveDot;
          ctx.fillRect(x + uploadWidth, y, barWidth - uploadWidth, 2);
        }
        if (p.isLive) {
          ctx.fillStyle = liveDot;
          ctx.beginPath();
          ctx.arc(p.x + p.width - 10, p.y + 11, 3, 0, Math.PI * 2);
          ctx.fill();
        }
      }
    }

    ctx.globalAlpha = 1;
    ctx.setLineDash(DASH_SOLID);
  }, [width, height, layout, orderedTrunks, orderedEdges, highlight, spotlightArcs, palette, hoveredEdgeId,
    hoveredTrunkId, selectedEdgeIds, selectedTrunkIds, cardProxies, liveTransformRef, cameraFlightRef]);

  useLayoutEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    // Software rasterization avoids GPU read/write stalls when panning dense static paths.
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    contextRef.current = ctx;
    const lost = () => onUnavailableChange(true);
    const restored = () => { draw(true); onUnavailableChange(false); };
    onUnavailableChange(!ctx || Boolean(ctx.isContextLost?.()));
    canvas.addEventListener("contextlost", lost);
    canvas.addEventListener("contextrestored", restored);
    if (redrawRef) redrawRef.current = draw;
    draw(true);
    return () => {
      if (redrawRef) redrawRef.current = null;
      canvas.removeEventListener("contextlost", lost);
      canvas.removeEventListener("contextrestored", restored);
    };
  }, [draw, onUnavailableChange, redrawRef]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      data-edge-canvas="retained"
      className="pointer-events-none absolute"
    />
  );
});
