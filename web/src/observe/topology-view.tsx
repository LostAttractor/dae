import { InboundProbes } from "./inbound-probes.tsx";
import { isActiveFlow } from "./types.ts";
import type { OpenExplain } from "../types.ts";
import { Button } from "@cloudflare/kumo/components/button";
import { Select } from "@cloudflare/kumo/components/select";
import {
  ArrowDownLeftIcon,
  ArrowLeftIcon,
  ArrowsClockwiseIcon,
  ColumnsIcon,
  FunnelSimpleIcon,
  RowsIcon,
  SidebarSimpleIcon,
  ShareNetworkIcon,
} from "@phosphor-icons/react";
import { lazy, startTransition, Suspense, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type {
  KeyboardEvent as ReactKeyboardEvent,
  PointerEvent as ReactPointerEvent,
  TransitionEvent as ReactTransitionEvent,
} from "react";
import { StatusBanner } from "../notice.tsx";
import { request } from "../api.ts";
import { useKnownDevices } from "../known-devices.ts";
import { SegmentedControl } from "../primitives.tsx";
import { ALL_TIME_WINDOWS, TimeWindowPicker } from "../time-window.tsx";
import { foldQuietLanSources, selectedDeviceKeysFromFilter, type FoldedLanDevice } from "./device-helpers.ts";
import { FilterBar } from "./filter-bar.tsx";
import { createDeviceAddressMatcher, deviceIdentityKey, filterKey, mergeFilterPatch } from "./filter.ts";
import { FlowsView, type TrafficLogMode, type TrafficLogSelectionScope } from "./flows-view.tsx";
import { matchesL7Exchange } from "./inspect-helpers.ts";
import { useObserveSelector } from "./store.ts";
import { forkTopologyPlacement, type TopologyPlacementCache } from "./topology-placement.ts";
import { hasActiveBlockedFlows } from "./topology-pulses.ts";
import { TopologyCanvas } from "./topology-canvas.tsx";
import {
  MAX_TOPOLOGY_COLUMN_NODES,
  TOPOLOGY_COLUMNS,
  TOPOLOGY_GRACE_TTL_MS,
  classifyEdgeVisualStyle,
  collectDnatBadgesFromFlows,
  prepareTopologyLayout,
  computeViewportItemBudget,
  createTopologyGraceCache,
  deriveTopologyFromFlows,
  edgeToFilterPatch,
  flowPathMatches,
  groupToFilterPatch,
  indexVisibleFlowPaths,
  mergeTopologyWithGraceCache,
  nodeToFilterPatch,
  projectFlowPaths,
  toggleExcludeFilterPatch,
  toggleExcludedPaths,
  toggleFilterPatch,
  trunkToFilterPatches,
  type FlowProjectionCache,
  type LayoutGroupFrame,
  type LayoutNode,
  type LayoutTrunk,
  type Point2D,
  type TopologyColumn,
  type TopologyDestGroupBy,
  type TopologyGeometryCache,
  type TopologyLayout,
  type VisibleFlowPath,
} from "./topology-layout.ts";
import type {
  FlowFilter,
  FlowRecord,
  FlowSortMode,
  L7Exchange,
  ObserveStore,
  TopologyEdge,
  TopologyNode,
  TopologyResponse,
} from "./types.ts";
import type { ObserveLiveSettings } from "../url-state.ts";
import type { InspectorTab } from "./unified-inspector.tsx";

const UnifiedInspectorDrawer = lazy(() =>
  import("./unified-inspector.tsx").then(m => ({ default: m.UnifiedInspectorDrawer })),
);
const UnifiedInspectorContent = lazy(() =>
  import("./unified-inspector.tsx").then(m => ({ default: m.UnifiedInspectorContent })),
);

export type LiveWorkspacePreset = "topology" | "flows" | "inspect";
type SplitMode = "side" | "stack";

const MIN_LOG_WIDTH_PX = 320;
const DEFAULT_MIN_LOG_WIDTH_PX = 480;
const DEFAULT_MAX_LOG_WIDTH_PX = 600;
const trimWindows = ALL_TIME_WINDOWS.map(value => ({ value, label: value === "all" ? "All" : value }));
const NO_SELECTED_FLOWS: FlowRecord[] = [];
const EMPTY_PATHS_BY_FLOW_ID: ReadonlyMap<string, VisibleFlowPath> = new Map();

function FoldedLanDevices({ devices, hiddenTraffic }: { devices: readonly FoldedLanDevice[]; hiddenTraffic: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <details data-folded-lan-devices="" onToggle={event => setOpen(event.currentTarget.open)}
      className="relative shrink-0 rounded-md bg-kumo-control text-xs text-kumo-subtle">
      <summary className="w-fit cursor-pointer rounded px-2.5 py-1.5 focus-visible:ring-2 focus-visible:ring-kumo-brand">
        {hiddenTraffic ? "Other LAN devices" : "Idle LAN devices"} ({devices.length})
      </summary>
      {open && <div
        className="absolute bottom-full left-0 z-40 max-h-48 w-max max-w-full overflow-y-auto rounded-md bg-kumo-control p-2 shadow-md ring ring-kumo-line">
        {hiddenTraffic && <p className="mb-1 max-w-64 px-1">Some sources are grouped. Their individual activity is unknown.</p>}
        <ul>{devices.map(device => <li key={device.address} data-device-address={device.address}
          className="flex flex-wrap items-baseline gap-x-2 px-1 py-1">
          <span className="font-medium text-kumo-default">{device.name ?? device.address}</span>
          {device.name && <span className="font-mono">{device.address}</span>}
          {device.ip && <span className="font-mono">{device.ip}</span>}
        </li>)}</ul>
      </div>}
    </details>
  );
}

function hasTopologyPulseTraffic(topology: TopologyResponse | null, hideInbound: boolean): boolean {
  const canPulse = (edge: TopologyEdge) =>
    (!hideInbound || edge.direction !== "inbound") &&
    (edge.upload_rate_bps > 0 || edge.download_rate_bps > 0 ||
      (hasActiveBlockedFlows(edge.active_flows, edge.blocked_flows) && classifyEdgeVisualStyle(edge) === "block"));
  return Boolean(topology?.edges.some(canPulse) || topology?.contracted_edges?.some(canPulse));
}

function liveViewport() {
  if (typeof window === "undefined") return "desktop";
  if (window.innerWidth < 640) return "phone";
  return window.innerWidth < 1024 ? "tablet" : "desktop";
}

export interface LiveWorkspaceProps {
  store: ObserveStore;
  active?: boolean;
  preset?: LiveWorkspacePreset;
  liveSettings?: ObserveLiveSettings;
  onLiveSettingsChange?: (patch: Partial<ObserveLiveSettings>) => void;
  captureControls?: ReactNode;
  onOpenExplain: OpenExplain;
}

export default function TopologyView({
  store,
  active = true,
  preset = "topology",
  liveSettings,
  onLiveSettingsChange,
  captureControls,
  onOpenExplain,
}: LiveWorkspaceProps) {
  const state = useObserveSelector(store, s => ({
    filter: s.filter,
    pinnedFilter: s.pinnedFilter,
    liveWindow: s.liveWindow,
    l7Filter: s.l7Filter,
    dnsFilter: s.dnsFilter,
    streamStatus: s.streamStatus,
    paused: s.paused,
    generation: s.generation,
    flows: s.flows,
    l7Exchanges: s.l7Exchanges,
    selectedFlowIds: s.selectedFlowIds,
    topology: s.topology,
    topologyStreamStatus: s.topologyStreamStatus,
  }));

  // Hubble Compound Cluster Service Map (`+ Rules` breaks out independent Rule cards anytime).
  const [uncontrolledShowPolicy, setUncontrolledShowPolicy] = useState(false);
  const [uncontrolledDestGroupBy, setUncontrolledDestGroupBy] = useState<TopologyDestGroupBy>("outbound");
  const [manualPositions, setManualPositions] = useState<Map<string, Point2D>>(() => new Map());
  const [uncontrolledSplitMode, setUncontrolledSplitMode] = useState<SplitMode>("side");
  const [splitWidth, setSplitWidth] = useState(0);
  const [userLogWidthPx, setUserLogWidthPx] = useState<number | null>(null);
  const [inspectLogRatio, setInspectLogRatio] = useState(0.56);
  const [resizingSplit, setResizingSplit] = useState(false);
  const [stackRatio, setStackRatio] = useState(0.62);
  const [topologyCollapsed, setTopologyCollapsed] = useState(preset === "flows");
  const [uncontrolledLogCollapsed, setUncontrolledLogCollapsed] = useState(false);
  const [uncontrolledLogMode, setUncontrolledLogMode] = useState<TrafficLogMode>(
    preset === "inspect" ? "l7" : "all",
  );
  const [uncontrolledSortMode, setUncontrolledSortMode] = useState<FlowSortMode>("timeline");

  const showPolicy = liveSettings ? liveSettings.showPolicy : uncontrolledShowPolicy;
  const destGroupBy: TopologyDestGroupBy = liveSettings ? liveSettings.destGroupBy : uncontrolledDestGroupBy;
  const splitMode = liveSettings ? liveSettings.splitMode : uncontrolledSplitMode;
  const logCollapsed = liveSettings ? liveSettings.logCollapsed : uncontrolledLogCollapsed;
  const logMode = liveSettings ? liveSettings.logMode : uncontrolledLogMode;
  const sortMode = liveSettings ? liveSettings.sortMode : uncontrolledSortMode;

  const setShowPolicy = useCallback(
    (next: boolean | ((prev: boolean) => boolean)) => {
      const value = typeof next === "function" ? next(showPolicy) : next;
      setUncontrolledShowPolicy(value);
      onLiveSettingsChange?.({ showPolicy: value });
    },
    [showPolicy, onLiveSettingsChange],
  );
  const setDestGroupBy = useCallback(
    (next: TopologyDestGroupBy) => {
      setUncontrolledDestGroupBy(next);
      onLiveSettingsChange?.({ destGroupBy: next });
    },
    [onLiveSettingsChange],
  );
  const setSplitMode = useCallback(
    (next: SplitMode) => {
      setUncontrolledSplitMode(next);
      onLiveSettingsChange?.({ splitMode: next });
    },
    [onLiveSettingsChange],
  );
  const setLogCollapsed = useCallback(
    (next: boolean) => {
      setUncontrolledLogCollapsed(next);
      onLiveSettingsChange?.({ logCollapsed: next });
    },
    [onLiveSettingsChange],
  );
  const setLogMode = useCallback(
    (next: TrafficLogMode) => {
      setUncontrolledLogMode(next);
      onLiveSettingsChange?.({ logMode: next });
    },
    [onLiveSettingsChange],
  );
  const setSortMode = useCallback(
    (next: FlowSortMode) => {
      setUncontrolledSortMode(next);
      onLiveSettingsChange?.({ sortMode: next });
    },
    [onLiveSettingsChange],
  );
  const [canvasViewport, setCanvasViewport] = useState({ width: 920, height: 660 });
  const canvasViewportRef = useRef(canvasViewport);
  const [layoutBaseline, setLayoutBaseline] = useState({ width: 920, height: 660, zoomScale: 1 });
  const [liveZoomScale, setLiveZoomScale] = useState(1);
  const zoomedByUserRef = useRef(false);
  const [zoomAnchorScale, setZoomAnchorScale] = useState<number | null>(null);
  const baselineInitializedRef = useRef(false);
  const syncBaselineUntilRef = useRef(0);
  const [fitTrigger, setFitTrigger] = useState(0);
  const [viewport, setViewport] = useState(liveViewport);
  const [coarsePointer] = useState(() => matchMedia("(any-pointer: coarse)"));
  const [touchTargets, setTouchTargets] = useState(coarsePointer.matches);
  useEffect(() => {
    const update = () => setTouchTargets(coarsePointer.matches);
    coarsePointer.addEventListener("change", update);
    return () => coarsePointer.removeEventListener("change", update);
  }, [coarsePointer]);
  const isDesktop = viewport === "desktop";
  const isPhone = viewport === "phone";

  // Unified multi-selection (merged with Spotlight) + sticky stable slot order & positions across SSE ticks!
  const [selectedNodeIds, setSelectedNodeIds] = useState<Set<string>>(() => new Set());
  const [selectedEdgeIds, setSelectedEdgeIds] = useState<Set<string>>(() => new Set());
  const [selectedTrunkIds, setSelectedTrunkIds] = useState<Set<string>>(() => new Set());
  const [hoveredNode, setHoveredNode] = useState<TopologyNode | null>(null);
  const [hoveredFlowId, setHoveredFlowId] = useState<string | null>(null);
  const [preview, setPreview] = useState<{ id: string; selection: ReadonlySet<string> } | null>(null);
  const previewFlowId = preview?.selection === state.selectedFlowIds ? preview.id : null;
  const [expandedColumns, setExpandedColumns] = useState<Set<TopologyColumn>>(() => new Set());
  const [expandedSites, setExpandedSites] = useState<Set<string>>(() => new Set());
  const [expandedBridges, setExpandedBridges] = useState<Set<string>>(() => new Set());
  const [hideInbound, setHideInbound] = useState(false);
  const [columnLimits, setColumnLimits] = useState<Partial<Record<TopologyColumn, number>>>({});
  const [fetchError, setFetchError] = useState<string | null>(null);
  const [snapshotLoad, setSnapshotLoad] = useState<"stream" | "rest" | null>(null);
  const loading = snapshotLoad !== null;
  const [loadedScope, setLoadedScope] = useState("");
  const [topologyRefresh, setTopologyRefresh] = useState(0);
  const [graceTick, setGraceTick] = useState(0);
  const stickyColumnOrderRef = useRef<Partial<Record<TopologyColumn, string[]>>>({});
  const graceCacheRef = useRef(createTopologyGraceCache());
  const placementCacheRef = useRef<TopologyPlacementCache>({});
  const layoutAnchorsRef = useRef<ReadonlySet<string>>(new Set());
  const reportLayoutAnchors = useCallback((ids: ReadonlySet<string>) => { layoutAnchorsRef.current = ids; }, []);
  const geometryCacheRef = useRef<TopologyGeometryCache>({});

  // The desktop detail pane and narrow-screen drawer share the inspected record.
  const [inspectorOpen, setInspectorOpen] = useState(preset === "inspect");
  const [inspectorMounted, setInspectorMounted] = useState(preset === "inspect");
  const [inspectedFlowId, setInspectedFlowId] = useState<string | null>(null);
  const [inspectedExchangeId, setInspectedExchangeId] = useState<string | null>(null);
  const [inspectorInitialTab, setInspectorInitialTab] = useState<InspectorTab | undefined>(undefined);
  const inspectorUnmountTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const { liveWindow, l7Filter, dnsFilter, streamStatus, paused } = state;
  const canRefreshLog = streamStatus === "live" || streamStatus === "error";
  const l7QueryKey = `${liveWindow}/${JSON.stringify(l7Filter)}`;
  const dnsQueryKey = `${liveWindow}/${JSON.stringify(dnsFilter)}`;
  const lastL7Query = useRef("");
  const lastDNSQuery = useRef("");

  const splitContainerRef = useRef<HTMLDivElement>(null);
  const topologyFocusRef = useRef<HTMLElement | null>(null);
  const previousDesktopInspectorRef = useRef(false);

  // Measure split container width via ResizeObserver (zero synchronous getBoundingClientRect reflow on mount!).
  useEffect(() => {
    const el = splitContainerRef.current;
    if (!el) return;
    const commitWidth = (rawW: number) => {
      const w = Math.floor(rawW);
      if (w > 0) setSplitWidth(prev => (Math.abs(prev - w) <= 1 ? prev : w));
    };
    if (typeof ResizeObserver === "undefined") {
      commitWidth(el.getBoundingClientRect().width);
      return;
    }
    const ro = new ResizeObserver(entries => {
      const rect = entries[entries.length - 1]?.contentRect;
      if (rect && rect.width > 0) commitWidth(rect.width);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    const update = () => setViewport(liveViewport());
    update();
    window.addEventListener("resize", update);
    return () => window.removeEventListener("resize", update);
  }, []);

  // Keep Inspector content cleanly mounted through the entire 280ms GPU exit slide (never snaps blank mid-transition!).
  useEffect(() => {
    if (inspectorUnmountTimerRef.current !== null) {
      clearTimeout(inspectorUnmountTimerRef.current);
      inspectorUnmountTimerRef.current = null;
    }
    if (inspectorOpen) {
      setInspectorMounted(true);
      return;
    }
    if (!inspectorMounted) return;
    inspectorUnmountTimerRef.current = setTimeout(() => {
      inspectorUnmountTimerRef.current = null;
      setInspectorMounted(false);
    }, 320);
    return () => {
      if (inspectorUnmountTimerRef.current !== null) {
        clearTimeout(inspectorUnmountTimerRef.current);
        inspectorUnmountTimerRef.current = null;
      }
    };
  }, [inspectorOpen, inspectorMounted]);

  // Clear stuck hover state whenever Inspector slides open/closed or tab becomes inactive!
  useEffect(() => {
    setHoveredNode(null);
    setHoveredFlowId(null);
  }, [inspectorOpen, active]);

  const requestBaselineSync = useCallback(() => {
    syncBaselineUntilRef.current = performance.now() + 450;
  }, []);

  const handleViewportResize = useCallback((next: { width: number; height: number }) => {
    canvasViewportRef.current = next;
    setCanvasViewport(prev => prev.width === next.width && prev.height === next.height ? prev : next);
    if (!baselineInitializedRef.current && next.width >= 200 && next.height >= 120) {
      baselineInitializedRef.current = true;
      setLayoutBaseline(prev => ({ ...prev, ...next }));
    }
  }, []);

  const handleZoomScaleChange = useCallback((nextScale: number, userInteracted: boolean) => {
    zoomedByUserRef.current = userInteracted;
    setLiveZoomScale(prev => (Math.abs(prev - nextScale) < 0.005 ? prev : nextScale));
    if (!userInteracted) {
      setZoomAnchorScale(prev => (prev !== null && Math.abs(prev - nextScale) < 0.005 ? prev : nextScale));
    }
  }, []);

  // Apply hash alias presets (#observe/topology, #observe/flows, #observe/inspect).
  const prevPresetRef = useRef<LiveWorkspacePreset>(preset);
  useEffect(() => {
    if (preset === prevPresetRef.current) return;
    prevPresetRef.current = preset;
    if (preset === "flows") {
      setTopologyCollapsed(true);
      if (!liveSettings) {
        setUncontrolledLogCollapsed(false);
        setUncontrolledLogMode("all");
      }
      setInspectorOpen(false);
    } else if (preset === "inspect") {
      setTopologyCollapsed(false);
      if (!liveSettings) {
        setUncontrolledLogCollapsed(false);
        setUncontrolledLogMode("l7");
      }
      setInspectedFlowId(null);
      setInspectedExchangeId(null);
      setInspectorOpen(true);
      setInspectorInitialTab("request");
    } else {
      setTopologyCollapsed(false);
      if (!liveSettings) {
        setUncontrolledLogCollapsed(false);
      }
      setInspectorOpen(false);
      setFitTrigger(v => v + 1);
    }
  }, [preset, store, liveSettings]);

  // Query the current window again after reconnect because SSE does not replay DNS or L7.
  useEffect(() => {
    if (active && (canRefreshLog || (paused && lastL7Query.current !== l7QueryKey))) {
      lastL7Query.current = l7QueryKey;
      void store.queryL7({ filter: l7Filter, automatic: true }).catch(() => {});
    }
  }, [active, l7QueryKey, l7Filter, canRefreshLog, paused, store]);

  useEffect(() => {
    if (active && logMode === "dns" && (canRefreshLog || (paused && lastDNSQuery.current !== dnsQueryKey))) {
      lastDNSQuery.current = dnsQueryKey;
      void store.queryDNS({ filter: dnsFilter, automatic: true }).catch(() => {});
    }
  }, [active, logMode, dnsQueryKey, dnsFilter, canRefreshLog, paused, store]);


  const l7DeviceMatcher = useMemo(() => createDeviceAddressMatcher(state.filter), [state.filter]);
  // Honor the same device scope as the log when opening the L7 preset.
  useEffect(() => {
    if (!inspectorOpen || preset !== "inspect" || logMode !== "l7" ||
        inspectedFlowId || inspectedExchangeId || inspectorInitialTab === "overview") return;
    const nowMs = store.now();
    const first = state.l7Exchanges.find(ex =>
      matchesL7Exchange(ex, l7Filter, true, nowMs) && l7DeviceMatcher(ex.client?.mac, ex.client?.source_ip),
    );
    if (!first) return;
    setInspectedExchangeId(first.id);
    store.selectL7(first.id);
  }, [
    inspectorOpen, preset, logMode, inspectedFlowId, inspectedExchangeId, inspectorInitialTab,
    state.l7Exchanges, l7Filter, l7DeviceMatcher, store,
  ]);

  // Escape glides Inspector cleanly back to Topology (or clears selection), and Live shortcuts switch modes/capture/inspector.
  useEffect(() => {
    if (!active) return;
    const modeByDigit: Record<string, TrafficLogMode> = {
      "1": "all",
      "2": "l7",
      "3": "dns",
      "4": "mitm",
      "5": "block",
      "6": "kernel",
      "7": "userspace",
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (inspectorOpen) {
          setInspectorOpen(false);
          setHoveredNode(null);
        } else if (
          selectedNodeIds.size > 0 ||
          selectedEdgeIds.size > 0 ||
          selectedTrunkIds.size > 0 ||
          previewFlowId !== null ||
          store.getState().selectedFlowIds.size > 0
        ) {
          setSelectedNodeIds(new Set());
          setSelectedEdgeIds(new Set());
          setSelectedTrunkIds(new Set());
          setPreview(null);
          store.clearSelectedFlows();
        }
        return;
      }
      if (e.defaultPrevented || e.isComposing || e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target;
      if (
        !(target instanceof Element) ||
        target.closest("input, textarea, select, [contenteditable]:not([contenteditable=false]), [role=textbox], [role=combobox], #popup-layer, [role=dialog], [role=menu], [role=listbox]") ||
        document.querySelector('dialog[open], [aria-modal="true"]:not([hidden])')
      ) {
        return;
      }
      if (e.key in modeByDigit) {
        e.preventDefault();
        setLogMode(modeByDigit[e.key]!);
        return;
      }
      if (e.key === "c") {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("dae-toggle-capture"));
        return;
      }
      if (e.key === "i") {
        e.preventDefault();
        if (inspectorOpen) {
          setInspectorOpen(false);
          setHoveredNode(null);
        } else {
          const st = store.getState();
          const targetId = previewFlowId ?? st.selectedFlowId ?? st.flows[0]?.id ?? null;
          if (targetId) {
            setInspectedFlowId(targetId);
            setInspectedExchangeId(null);
            setInspectorInitialTab("overview");
            setInspectorOpen(true);
          }
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [active, inspectorOpen, previewFlowId, selectedNodeIds, selectedEdgeIds, selectedTrunkIds, setLogMode, store]);

  const currentFilterKey = useMemo(() => filterKey(state.filter), [state.filter]);
  const selectedDeviceKeys = useMemo(() => selectedDeviceKeysFromFilter(state.filter), [state.filter]);
  const deviceKeySignature = useMemo(() => [...selectedDeviceKeys].sort().join(","), [selectedDeviceKeys]);

  // Explicit filter or window changes re-fit smoothly once.
  const prevFilterOrWinRef = useRef(`${currentFilterKey}|${state.liveWindow}`);
  useEffect(() => {
    const sig = `${currentFilterKey}|${state.liveWindow}`;
    if (sig !== prevFilterOrWinRef.current) {
      prevFilterOrWinRef.current = sig;
      setPreview(null);
      setFitTrigger(v => v + 1);
    }
  }, [currentFilterKey, state.liveWindow]);

  const prevDeviceSigRef = useRef(deviceKeySignature);
  useEffect(() => {
    if (deviceKeySignature !== prevDeviceSigRef.current) {
      prevDeviceSigRef.current = deviceKeySignature;
      setFitTrigger(v => v + 1);
    }
  }, [deviceKeySignature]);

  // Backfill retained flows alongside events already received by the browser.
  useEffect(() => {
    if (!active) return;
    void store.queryFlows({ automatic: true }).catch(() => {});
  }, [active, store, currentFilterKey, state.liveWindow]);

  // Use one column budget for both the SSE subscription and the local graph.
  const effectiveColumnLimits = useMemo<Record<TopologyColumn, number>>(() => {
    const budget = computeViewportItemBudget(
      layoutBaseline.width,
      layoutBaseline.height,
      layoutBaseline.zoomScale,
    );
    return {
      source: Math.min(MAX_TOPOLOGY_COLUMN_NODES, Math.max(budget.source, columnLimits.source ?? budget.source)),
      policy: Math.min(MAX_TOPOLOGY_COLUMN_NODES, Math.max(budget.policy, columnLimits.policy ?? budget.policy)),
      mitm: Math.min(MAX_TOPOLOGY_COLUMN_NODES, Math.max(budget.mitm, columnLimits.mitm ?? budget.mitm)),
      outbound: Math.min(MAX_TOPOLOGY_COLUMN_NODES, Math.max(budget.outbound, columnLimits.outbound ?? budget.outbound)),
      destination: Math.min(MAX_TOPOLOGY_COLUMN_NODES, Math.max(budget.destination, columnLimits.destination ?? budget.destination)),
    };
  }, [layoutBaseline.width, layoutBaseline.height, layoutBaseline.zoomScale, columnLimits]);

  // Detect when live zoom, viewport capacity, or manual card dragging diverges from laid-out baseline.
  const layoutDiverged = useMemo(() => {
    if (manualPositions.size > 0) return true;
    const anchor = zoomAnchorScale ?? layoutBaseline.zoomScale;
    if (Math.abs(liveZoomScale - anchor) > 0.16) return true;
    if (
      baselineInitializedRef.current &&
      (Math.abs(canvasViewport.width - layoutBaseline.width) > 96 ||
        Math.abs(canvasViewport.height - layoutBaseline.height) > 96)
    ) {
      return true;
    }
    return false;
  }, [
    manualPositions.size,
    liveZoomScale,
    zoomAnchorScale,
    layoutBaseline.zoomScale,
    layoutBaseline.width,
    layoutBaseline.height,
    canvasViewport.width,
    canvasViewport.height,
  ]);

  // Reserve inbound candidates for the destination bands and grow the pool on each source expansion.
  const backendColumnLimits = useMemo(() => ({
    ...effectiveColumnLimits,
    inbound: Math.min(MAX_TOPOLOGY_COLUMN_NODES, Math.max(24, effectiveColumnLimits.destination) + effectiveColumnLimits.source),
  }), [effectiveColumnLimits]);

  const limitsSignature = useMemo(
    () => JSON.stringify(backendColumnLimits),
    [backendColumnLimits],
  );

  const filteredFlows = state.flows;
  const isDesktopInspector = isDesktop && inspectorOpen;
  const mountTopology = logCollapsed || (!isPhone && !topologyCollapsed);
  const showTopology = !isDesktopInspector && mountTopology;
  const canvasActive = active && showTopology;
  const showDirectory = canvasActive && currentFilterKey === "{}";
  const directory = useKnownDevices(showDirectory, request);
  const refreshDirectory = directory.refresh;
  const refreshTopology = useCallback(() => {
    setTopologyRefresh(n => n + 1);
    void refreshDirectory();
  }, [refreshDirectory]);
  useEffect(() => {
    if (!showDirectory || directory.loading || state.paused) return;
    const timer = setInterval(() => {
      if (!document.hidden) void refreshDirectory();
    }, 60_000);
    return () => clearInterval(timer);
  }, [showDirectory, directory.loading, state.paused, refreshDirectory]);
  const measuredTopology = canvasActive && baselineInitializedRef.current;
  // The Live device picker also consumes topology nodes when the graph is folded away.
  const liveStreamReady = !showTopology || measuredTopology;

  useEffect(() => {
    if (measuredTopology) store.setTopologyLimits(backendColumnLimits);
  }, [measuredTopology, store, backendColumnLimits]);

  useEffect(() => {
    // Layout effects may already have measured the graph and queued its full subscription.
    if (!active || (!liveStreamReady && baselineInitializedRef.current)) return;
    store.startStream(liveStreamReady ? ["flows", "topology", "l7", "dns"] : ["flows", "l7", "dns"]);
    return () => store.stopStream();
  }, [active, store, liveStreamReady]);

  const pendingExplicitFetchRef = useRef(true);
  const snapshotScope = `${currentFilterKey}|${state.liveWindow}|${limitsSignature}`;
  const lastSnapshotRequest = useRef({ scope: "", refresh: topologyRefresh });
  const awaitingTopology = !state.paused && state.topologyStreamStatus !== "live";
  useEffect(() => {
    if (!measuredTopology) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const ready = () => {
      if (cancelled) return;
      setFetchError(null);
      setSnapshotLoad(null);
      setLoadedScope(snapshotScope);
    };
    const fetchSnapshot = () => {
      setSnapshotLoad("rest");
      void store.fetchTopology().then(ready, (err: unknown) => {
        if (cancelled) return;
        setSnapshotLoad(null);
        setFetchError(err instanceof Error ? err.message : "Failed to load topology snapshot.");
      });
    };
    const current = store.getState();
    const previous = lastSnapshotRequest.current;
    lastSnapshotRequest.current = { scope: snapshotScope, refresh: topologyRefresh };
    pendingExplicitFetchRef.current = true;
    setFetchError(null);
    if (previous.refresh !== topologyRefresh || (current.paused && previous.scope !== snapshotScope)) {
      fetchSnapshot();
    } else if (current.paused) {
      setSnapshotLoad(null);
    } else if (current.topologyStreamStatus === "live" && current.topology) {
      ready();
    } else {
      // A stalled subscription gets one REST snapshot until it delivers a fresh frame.
      setSnapshotLoad("stream");
      timer = setTimeout(() => {
        if (store.getState().topologyStreamStatus === "live") ready();
        else fetchSnapshot();
      }, 1500);
    }
    return () => { cancelled = true; clearTimeout(timer); };
  }, [measuredTopology, store, snapshotScope, topologyRefresh, state.paused, awaitingTopology]);

  // Build a graph from flow history only when a fresh stream snapshot is unavailable.
  const waitingForFirstSnapshot = state.topologyStreamStatus === "waiting" && !state.paused && snapshotLoad !== "rest" && !fetchError;
  const rawTopology = useMemo(() => {
    if (!canvasActive) return null;
    if (state.topology) return state.topology;
    return !waitingForFirstSnapshot && filteredFlows.length
      ? deriveTopologyFromFlows(filteredFlows, state.liveWindow, state.generation)
      : null;
  }, [canvasActive, state.topology, waitingForFirstSnapshot, filteredFlows, state.liveWindow, state.generation]);

  // Clear hysteresis grace cache immediately on filter/window/mode/clear transitions so stale nodes never leak across views.
  // Also never seed the grace cache with transient client-synthesized fallback graphs or stale pre-fetch snapshots.
  const graceResetKey = `${currentFilterKey}|${state.liveWindow}`;
  const prevGraceResetKeyRef = useRef(graceResetKey);
  const staleTopologyAtResetRef = useRef<typeof state.topology>(null);
  const graceReset = prevGraceResetKeyRef.current !== graceResetKey;
  const staleTopology = graceReset ? state.topology : staleTopologyAtResetRef.current;
  const canUseGraceCache = canvasActive && state.topology !== null && state.topology !== staleTopology;
  useLayoutEffect(() => {
    prevGraceResetKeyRef.current = graceResetKey;
    staleTopologyAtResetRef.current = state.topology === staleTopology ? staleTopology : null;
  }, [graceResetKey, state.topology, staleTopology]);

  const TOPOLOGY_STREAM_COALESCE_MS = (state.topology?.nodes.length ?? 0) > 150 ? 1800 : 950;
  // Coalesce ONLY steady-state server `topology_update` ticks (~1Hz via startTransition) so
  // interactive transitions (first server snapshot, filter/window resets, inspector close, hover/selection)
  // render synchronously with 0-frame lag and never seed the grace cache with fallback derived graphs.
  const [coalescedServerTopology, setCoalescedServerTopology] = useState<TopologyResponse | null>(
    () => (canUseGraceCache ? state.topology : null),
  );
  const lastTopoCommitAtRef = useRef(0);
  const lastTopoResetKeyRef = useRef(graceResetKey);
  const lastTopoStatusRef = useRef(state.topologyStreamStatus);
  const pendingTopoTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const pulseStarted = useMemo(
    () => coalescedServerTopology !== state.topology &&
      !hasTopologyPulseTraffic(coalescedServerTopology, hideInbound) &&
      hasTopologyPulseTraffic(state.topology, hideInbound),
    [coalescedServerTopology, state.topology, hideInbound],
  );
  const isSteadyServerStream =
    canUseGraceCache &&
    lastTopoStatusRef.current === state.topologyStreamStatus &&
    !loading &&
    !pendingExplicitFetchRef.current &&
    !pulseStarted &&
    Boolean(state.topology?.nodes.length) &&
    lastTopoResetKeyRef.current === graceResetKey &&
    coalescedServerTopology !== null &&
    coalescedServerTopology.nodes.length > 0 &&
    selectedNodeIds.size === 0 &&
    selectedEdgeIds.size === 0 &&
    selectedTrunkIds.size === 0 &&
    state.selectedFlowIds.size === 0 &&
    previewFlowId === null &&
    hoveredFlowId === null &&
    hoveredNode === null;

  const committedRawTopology = isSteadyServerStream ? coalescedServerTopology : rawTopology;

  useEffect(() => {
    lastTopoStatusRef.current = state.topologyStreamStatus;
    if (pendingTopoTimerRef.current !== null) {
      clearTimeout(pendingTopoTimerRef.current);
      pendingTopoTimerRef.current = null;
    }
    if (!canUseGraceCache || !state.topology) {
      lastTopoResetKeyRef.current = graceResetKey;
      setCoalescedServerTopology(null);
      return;
    }
    if (!isSteadyServerStream) {
      if (!loading) pendingExplicitFetchRef.current = false;
      lastTopoResetKeyRef.current = graceResetKey;
      lastTopoCommitAtRef.current = performance.now();
      setCoalescedServerTopology(state.topology);
      return;
    }
    if (state.topology === coalescedServerTopology) return;

    const elapsed = performance.now() - lastTopoCommitAtRef.current;
    const commitCoalesced = () => {
      pendingTopoTimerRef.current = null;
      lastTopoResetKeyRef.current = graceResetKey;
      lastTopoCommitAtRef.current = performance.now();
      startTransition(() => {
        setCoalescedServerTopology(state.topology);
      });
    };
    if (elapsed >= TOPOLOGY_STREAM_COALESCE_MS) {
      commitCoalesced();
    } else {
      pendingTopoTimerRef.current = setTimeout(commitCoalesced, TOPOLOGY_STREAM_COALESCE_MS - elapsed);
    }
    return () => {
      if (pendingTopoTimerRef.current !== null) {
        clearTimeout(pendingTopoTimerRef.current);
        pendingTopoTimerRef.current = null;
      }
    };
  }, [state.topology, state.topologyStreamStatus, coalescedServerTopology, loading, canUseGraceCache, graceResetKey,
    isSteadyServerStream, TOPOLOGY_STREAM_COALESCE_MS]);

  const graceMerged = useMemo(() => {
    const previous = graceCacheRef.current;
    const cache = prevGraceResetKeyRef.current !== graceResetKey || (canvasActive && !committedRawTopology)
      ? createTopologyGraceCache()
      : canUseGraceCache ? {
        nodes: new Map(previous.nodes), edges: new Map(previous.edges), contractedEdges: new Map(previous.contractedEdges),
      } : previous;
    if (!canUseGraceCache) {
      return { cache, topology: committedRawTopology, nextExpiryMs: null, coolingNodeIds: new Set<string>() };
    }
    return { cache, ...mergeTopologyWithGraceCache(cache, committedRawTopology, Date.now(), TOPOLOGY_GRACE_TTL_MS) };
  }, [canUseGraceCache, committedRawTopology, graceResetKey, graceTick, canvasActive]);
  useLayoutEffect(() => { graceCacheRef.current = graceMerged.cache; }, [graceMerged]);
  const coolingNodeIds = graceMerged.coolingNodeIds;
  const { topology: effectiveTopology, foldedDevices, hiddenTraffic } = useMemo(() =>
    foldQuietLanSources(graceMerged.topology, canUseGraceCache && showDirectory ? directory.devices : undefined, coolingNodeIds),
  [graceMerged, canUseGraceCache, showDirectory, directory.devices, coolingNodeIds]);

  // Schedule a single expiry prune timer when grace-retained nodes are active so they fade out cleanly after ~18s.
  useEffect(() => {
    if (!graceMerged.nextExpiryMs || state.paused) return;
    const timer = setTimeout(() => setGraceTick(v => v + 1), graceMerged.nextExpiryMs);
    return () => clearTimeout(timer);
  }, [graceMerged.nextExpiryMs, state.paused]);

  // Pin the selected device at either end of the topology.
  const devicePinnedNodeIds = useMemo(() => {
    const ids = new Set<string>();
    if (!selectedDeviceKeys.size || !effectiveTopology?.nodes?.length) return ids;
    const selectedMacs = new Set(
      [...selectedDeviceKeys].filter(k => k.startsWith("mac:")).map(k => k.slice(4).toLowerCase()),
    );
    const selectedIPs = new Set(
      [...selectedDeviceKeys].filter(k => k.startsWith("ip:")).map(k => k.slice(3)),
    );
    for (const node of effectiveTopology.nodes) {
      if (node.id.startsWith("dst:lan:")) {
        if (selectedDeviceKeys.has(deviceIdentityKey(node.id.slice("dst:lan:".length)))) ids.add(node.id);
      } else if (node.column !== "source") {
        continue;
      } else if (node.id.startsWith("src:dev:")) {
        const mac = node.id.slice("src:dev:".length).toLowerCase();
        if (selectedMacs.has(mac)) ids.add(node.id);
      } else if (node.id.startsWith("src:ip:")) {
        const ip = node.id.slice("src:ip:".length);
        if (selectedIPs.has(ip)) ids.add(node.id);
      }
      if (node.sublabel && selectedIPs.has(node.sublabel)) ids.add(node.id);
      if (node.sublabel && selectedMacs.has(node.sublabel.toLowerCase())) ids.add(node.id);
    }
    return ids;
  }, [selectedDeviceKeys, effectiveTopology]);

  const selectedFlows = useMemo<FlowRecord[]>(() => {
    if (previewFlowId) {
      const row = state.flows.find(flow => flow.id === previewFlowId);
      if (row) return [row];
    }
    if (!state.selectedFlowIds.size) return NO_SELECTED_FLOWS;
    const matched: FlowRecord[] = [];
    for (const flow of state.flows) {
      if (state.selectedFlowIds.has(flow.id)) matched.push(flow);
    }
    return matched;
  }, [state.flows, state.selectedFlowIds, previewFlowId]);

  const hoveredFlow = useMemo<FlowRecord | null>(() => {
    if (!hoveredFlowId) return null;
    return state.flows.find(f => f.id === hoveredFlowId) ?? null;
  }, [hoveredFlowId, state.flows]);

  const projectionCache = useRef<FlowProjectionCache>({});
  const projected = useMemo(() => {
    const canPreviewHover = !selectedNodeIds.size && !selectedEdgeIds.size && !selectedTrunkIds.size;
    const targets = selectedFlows.length ? selectedFlows : canPreviewHover && hoveredFlow ? [hoveredFlow] : NO_SELECTED_FLOWS;
    const cache = { ...projectionCache.current };
    const projection = projectFlowPaths(effectiveTopology ?? null, canvasActive ? targets : NO_SELECTED_FLOWS, state.liveWindow, !selectedFlows.length, cache);
    return { cache, projection };
  }, [effectiveTopology, canvasActive, selectedFlows, selectedNodeIds, selectedEdgeIds, selectedTrunkIds, hoveredFlow, state.liveWindow]);
  useLayoutEffect(() => { projectionCache.current = projected.cache; }, [projected]);
  const { projection } = projected;
  const pinnedNodeIds = useMemo(() =>
    new Set([...projection.pinned, ...selectedNodeIds, ...devicePinnedNodeIds]),
    [devicePinnedNodeIds, selectedNodeIds, projection.pinned],
  );

  const committedDnatBadges = useRef<ReadonlyMap<string, string>>(new Map());
  const dnatBadgesByNodeId = useMemo(() => {
    const next = collectDnatBadgesFromFlows(filteredFlows);
    const previous = committedDnatBadges.current;
    if (next.size !== previous.size) return next;
    for (const [id, badge] of next) {
      if (previous.get(id) !== badge) return next;
    }
    return previous;
  }, [filteredFlows]);
  useLayoutEffect(() => {
    committedDnatBadges.current = dnatBadgesByNodeId;
  }, [dnatBadgesByNodeId]);
  const hasInboundTraffic = useMemo(
    () =>
      Boolean(
        effectiveTopology?.nodes?.some(
          n =>
            n.direction === "inbound" ||
            n.kind === "inbound" ||
            n.origin === "wan" ||
            n.id.startsWith("in:wan:") ||
            n.id.startsWith("src:wan:"),
        ) ||
          effectiveTopology?.interfaces?.some(iface => (iface.inbound_flows ?? 0) > 0) ||
          state.filter.directions?.includes("inbound"),
      ),
    [effectiveTopology, state.filter.directions],
  );

  // Sticky append-only slot order across routine SSE updates: existing cards keep exact relative order
  // and newly arriving nodes always append at the end! Reset ONLY on filter/window/mode change, Clear, or Re-layout.
  const orderResetKey = useMemo(
    () => `${showPolicy}|${destGroupBy}|${hideInbound}|${currentFilterKey}|${state.liveWindow}|${layoutBaseline.width}x${layoutBaseline.height}@${layoutBaseline.zoomScale}|${limitsSignature}|${[...expandedColumns].join(",")}`,
    [showPolicy, destGroupBy, hideInbound, currentFilterKey, state.liveWindow, layoutBaseline, limitsSignature, expandedColumns],
  );
  const prevOrderResetKeyRef = useRef(orderResetKey);
  const temporaryLayout = useRef<{
    resetKey: string; order: Partial<Record<TopologyColumn, string[]>>; placement: TopologyPlacementCache;
  } | null>(null);
  const lastLayout = useRef<TopologyLayout | null>(null);
  const planned = useMemo(() => {
    // The log resolves selected nodes, edges and trunks against the last visible layout.
    if (!canvasActive && lastLayout.current) {
      const layout = lastLayout.current;
      return { layout, layoutForDrag: () => layout, caches: null };
    }
    // Inspecting retained traffic may introduce an entire missing branch.
    // Its temporary positions and ordering belong to this preview alone.
    const reset = prevOrderResetKeyRef.current !== orderResetKey;
    const preview = projection.pinned.size > 0;
    const previousPreview = preview && temporaryLayout.current?.resetKey === orderResetKey ? temporaryLayout.current : null;
    const order = previousPreview?.order ?? (reset ? {} : stickyColumnOrderRef.current);
    const placement = forkTopologyPlacement(previousPreview?.placement ?? (reset ? {} : placementCacheRef.current));
    const geometry = reset ? {} : { ...geometryCacheRef.current };
    const place = prepareTopologyLayout(projection.topology, {
      showPolicy,
      destGroupBy,
      availableWidth: layoutBaseline.width,
      availableHeight: layoutBaseline.height,
      zoomScale: layoutBaseline.zoomScale,
      maxPerTier: effectiveColumnLimits,
      expandedColumns,
      foldSubdomains: true,
      expandedSites,
      expandedBridges,
      dnatBadgesByNodeId,
      hideInbound,
      pinnedNodeIds,
      coolingNodeIds,
      frozenColumnOrder: order,
      placementCache: placement,
      anchorNodeIds: layoutAnchorsRef.current,
      geometryCache: geometry,
    });
    const computed = place(manualPositions);
    const nextOrder: Partial<Record<TopologyColumn, string[]>> = {};
    if (computed.nodes.length > 0) {
      for (const col of computed.activeColumns) {
        const visibleIds = computed.nodes
          .filter(item => item.node.column === col && item.node.kind !== "collapsed")
          .sort((a, b) => a.rowIndex - b.rowIndex)
          .map(item => item.node.id);
        const visibleSet = new Set(visibleIds);
        const prevIds = (order[col] ?? []).filter(id => visibleSet.has(id));
        const prevSet = new Set(prevIds);
        const appended = visibleIds.filter(id => !prevSet.has(id));
        const merged = [...prevIds, ...appended];
        if (merged.length > 0) nextOrder[col] = merged;
      }
    }
    return {
      caches: { reset, preview, order: nextOrder, placement, geometry },
      layout: computed,
      layoutForDrag: (positions: ReadonlyMap<string, Point2D>) =>
        place(manualPositions.size ? new Map([...manualPositions, ...positions]) : positions, layoutAnchorsRef.current),
    };
  }, [
    canvasActive,
    projection,
    orderResetKey,
    showPolicy,
    destGroupBy,
    layoutBaseline.width,
    layoutBaseline.height,
    layoutBaseline.zoomScale,
    effectiveColumnLimits,
    expandedColumns,
    expandedSites,
    expandedBridges,
    dnatBadgesByNodeId,
    hideInbound,
    pinnedNodeIds,
    coolingNodeIds,
    manualPositions,
  ]);

  const { layout, layoutForDrag } = planned;
  useLayoutEffect(() => {
    const caches = planned.caches;
    if (!caches) {
      geometryCacheRef.current = {};
      return;
    }
    prevOrderResetKeyRef.current = orderResetKey;
    lastLayout.current = planned.layout;
    geometryCacheRef.current = caches.geometry;
    if (caches.preview) {
      temporaryLayout.current = { resetKey: orderResetKey, order: caches.order, placement: caches.placement };
      if (caches.reset) {
        stickyColumnOrderRef.current = {};
        placementCacheRef.current = {};
      }
    } else {
      temporaryLayout.current = null;
      stickyColumnOrderRef.current = caches.order;
      placementCacheRef.current = caches.placement;
    }
  }, [planned, orderResetKey]);

  // Wait for a panel transition, window resize or wheel gesture to settle.
  // Repack on zoom-out only if the graph has a hidden tail and would occupy
  // less than three quarters of the canvas in both dimensions.
  useEffect(() => {
    if (!canvasActive || canvasViewport.width < 200 || canvasViewport.height < 120) return;
    const explicitResize = performance.now() <= syncBaselineUntilRef.current;
    const commitBaseline = () => {
      const { width, height } = canvasViewport;
      const resized = width !== layoutBaseline.width || height !== layoutBaseline.height;
      const substantialResize = Math.abs(width - layoutBaseline.width) > Math.max(100, width * 0.12)
        || Math.abs(height - layoutBaseline.height) > Math.max(80, height * 0.12);
      const locked = manualPositions.size > 0 || layoutAnchorsRef.current.size > 0;
      const graph = lastLayout.current;
      let scale = layoutBaseline.zoomScale;
      if (!locked && zoomedByUserRef.current && graph && liveZoomScale < (zoomAnchorScale ?? scale) * 0.75 &&
          graph.bounds.width * liveZoomScale < width * 0.75 && graph.bounds.height * liveZoomScale < height * 0.75) {
        const budget = computeViewportItemBudget(width, height, liveZoomScale);
        if (graph.columns.some(c => c.hiddenCount && budget[c.column] >= effectiveColumnLimits[c.column] + 12)) {
          scale = liveZoomScale;
        }
      }
      if (scale !== layoutBaseline.zoomScale || (resized && (explicitResize || (!locked && substantialResize)))) {
        setLayoutBaseline({ width, height, zoomScale: scale });
        if (resized && (explicitResize || !locked)) {
          setFitTrigger(v => v + 1);
        }
      }
    };
    if (explicitResize && (canvasViewport.width !== layoutBaseline.width || canvasViewport.height !== layoutBaseline.height)) {
      commitBaseline();
      return;
    }
    const timer = window.setTimeout(commitBaseline, 220);
    return () => window.clearTimeout(timer);
  }, [canvasActive, canvasViewport, layoutBaseline, liveZoomScale, zoomAnchorScale, manualPositions, effectiveColumnLimits]);

  const hasActiveCorrelation =
    selectedNodeIds.size > 0 ||
    selectedEdgeIds.size > 0 ||
    selectedTrunkIds.size > 0 ||
    selectedFlows.length > 0 ||
    hoveredFlowId !== null ||
    hoveredNode !== null;
  const needsPaths = canvasActive || (active && hasActiveCorrelation);
  const lastPathIndex = useRef<ReturnType<typeof indexVisibleFlowPaths> | undefined>(undefined);
  // While idle (no active selection/hover), only refresh pathIndex when `layout` updates (1Hz coalesced)
  // instead of scanning 2,000 flows on every 250ms flow_batch tick; recompute immediately on interaction.
  const pathFlowDep = hasActiveCorrelation ? filteredFlows : committedRawTopology;
  const pathIndex = useMemo(() => {
    return indexVisibleFlowPaths(layout, needsPaths ? filteredFlows : NO_SELECTED_FLOWS, lastPathIndex.current);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [layout, needsPaths, pathFlowDep]);

  useLayoutEffect(() => { lastPathIndex.current = pathIndex; }, [pathIndex]);

  // The log and Inspector use the actual route of each record. A field filter
  // such as dest_ip could also match flows represented by distinct domain cards.
  const selectionScope = useMemo<TrafficLogSelectionScope | null>(() => {
    const labels: string[] = [];
    const edges = new Set(selectedEdgeIds);
    for (const id of selectedNodeIds) {
      const item = layout.nodeById.get(id);
      if (item) labels.push(item.displayLabel);
    }
    for (const id of selectedEdgeIds) {
      const edge = layout.logicalEdgeById.get(id);
      if (edge) labels.push(`${edge.sourceNode.displayLabel} → ${edge.targetNode.displayLabel}`);
    }
    for (const id of selectedTrunkIds) {
      const trunk = layout.trunkById.get(id);
      if (!trunk) continue;
      labels.push(`${trunk.sourceLabel} → ${trunk.targetLabel}`);
      for (const member of trunk.memberEdgeIds) edges.add(member);
    }
    if (!labels.length) return null;
    const label = labels.length === 1 ? labels[0]! : `${labels[0]!} +${labels.length - 1}`;
    return { label, title: labels.join(", "),
      matches: flow => flowPathMatches(pathIndex.byFlowId.get(flow.id), selectedNodeIds, edges) };
  }, [selectedNodeIds, selectedEdgeIds, selectedTrunkIds, layout, pathIndex]);

  // Live inspected flow & exchange resolution.
  const inspectedFlow = useMemo<FlowRecord | null>(() => {
    if (inspectedFlowId) {
      return state.flows.find(f => f.id === inspectedFlowId) ?? null;
    }
    if (inspectedExchangeId) {
      const ex = state.l7Exchanges.find(e => e.id === inspectedExchangeId);
      if (ex?.flow_id) return state.flows.find(f => f.flow_id === ex.flow_id) ?? null;
    }
    return null;
  }, [inspectedFlowId, inspectedExchangeId, state.flows, state.l7Exchanges]);

  const inspectedExchange = useMemo<L7Exchange | null>(() => {
    if (inspectedExchangeId) {
      return state.l7Exchanges.find(e => e.id === inspectedExchangeId) ?? null;
    }
    return null;
  }, [inspectedExchangeId, state.l7Exchanges]);

  const relatedExchanges = useMemo<L7Exchange[]>(() => {
    const fid = inspectedFlow?.flow_id ?? inspectedExchange?.flow_id;
    if (!fid || fid === "0") return inspectedExchange ? [inspectedExchange] : [];
    return state.l7Exchanges.filter(e => e.flow_id === fid);
  }, [inspectedFlow?.flow_id, inspectedExchange, state.l7Exchanges]);

  const clearGraphAnchors = useCallback(() => {
    setSelectedNodeIds(prev => (prev.size === 0 ? prev : new Set()));
    setSelectedEdgeIds(prev => (prev.size === 0 ? prev : new Set()));
    setSelectedTrunkIds(prev => (prev.size === 0 ? prev : new Set()));
  }, []);

  const focusLogFlow = useCallback((id: string) => {
    clearGraphAnchors();
    // A new checkbox or range gesture hands the spotlight back to the batch.
    setPreview({ id, selection: store.getState().selectedFlowIds });
  }, [clearGraphAnchors, store]);

  const handleSelectFlow = useCallback(
    (flow: FlowRecord) => {
      focusLogFlow(flow.id);
      setInspectedFlowId(flow.id);
      setInspectedExchangeId(null);
      setInspectorInitialTab("overview");
      setInspectorOpen(true);
    },
    [focusLogFlow],
  );

  const handlePreviewFlow = useCallback((flow: FlowRecord, source: "pointer" | "keyboard") => {
    if (inspectorOpen || (isPhone && source === "pointer")) handleSelectFlow(flow);
    else focusLogFlow(flow.id);
  }, [inspectorOpen, isPhone, handleSelectFlow, focusLogFlow]);

  const openInspectorForPath = useCallback(
    (nodeIds: string[], edgeIds: string[]) => {
      const nodes = new Set(nodeIds), edges = new Set(edgeIds);
      const flows = store.getState().flows;
      const { byFlowId } = indexVisibleFlowPaths(layout, flows, pathIndex);
      const candidates = flows.filter(flow => flowPathMatches(byFlowId.get(flow.id), nodes, edges));
      const targetFlow = candidates.find(isActiveFlow) ?? candidates[0];
      setInspectedFlowId(targetFlow?.id ?? null);
      setInspectedExchangeId(null);
      setInspectorInitialTab("overview");
      setInspectorOpen(true);
    },
    [layout, pathIndex, store],
  );

  const handleFilterFlowsByDNS = useCallback(
    (patch: Partial<FlowFilter>) => {
      store.setFilter(mergeFilterPatch(store.getState().pinnedFilter, patch));
      setLogMode("all");
    },
    [store],
  );

  const handleSelectExchange = useCallback(
    (exchange: L7Exchange, flow?: FlowRecord) => {
      store.selectL7(exchange.id);
      setInspectedExchangeId(exchange.id);
      setInspectedFlowId(flow?.id ?? null);
      setInspectorInitialTab("request");
      setInspectorOpen(true);
    },
    [store],
  );

  const handleBackToTopology = useCallback(() => {
    setInspectorOpen(false);
    setTopologyCollapsed(false);
    setHoveredNode(null);
    setHoveredFlowId(null);
  }, []);

  const handleCloseInspector = useCallback(() => {
    setInspectorOpen(false);
    setHoveredNode(null);
    setHoveredFlowId(null);
  }, []);

  // 1. Unified Click = Select & Spotlight (Ctrl/Cmd+Click multi-selects across Topology & Traffic Log; blank click clears all!)
  const handleSelectNode = useCallback(
    (node: TopologyNode, multi = false) => {
      setPreview(null);
      if (multi) {
        setSelectedNodeIds(prev => {
          const next = new Set(prev);
          if (next.has(node.id)) next.delete(node.id);
          else next.add(node.id);
          return next;
        });
        return;
      }
      const isSoleSelected =
        selectedNodeIds.size === 1 &&
        selectedNodeIds.has(node.id) &&
        selectedEdgeIds.size === 0 &&
        selectedTrunkIds.size === 0 &&
        store.getState().selectedFlowIds.size === 0;
      store.clearSelectedFlows();
      setSelectedEdgeIds(new Set());
      setSelectedTrunkIds(new Set());
      setSelectedNodeIds(isSoleSelected ? new Set() : new Set([node.id]));
    },
    [selectedNodeIds, selectedEdgeIds.size, selectedTrunkIds.size, store],
  );

  const handleSelectEdge = useCallback(
    (edge: TopologyEdge, multi = false) => {
      setPreview(null);
      if (multi) {
        setSelectedEdgeIds(prev => {
          const next = new Set(prev);
          if (next.has(edge.id)) next.delete(edge.id);
          else next.add(edge.id);
          return next;
        });
        return;
      }
      const isSoleSelected =
        selectedEdgeIds.size === 1 &&
        selectedEdgeIds.has(edge.id) &&
        selectedNodeIds.size === 0 &&
        selectedTrunkIds.size === 0 &&
        store.getState().selectedFlowIds.size === 0;
      store.clearSelectedFlows();
      setSelectedNodeIds(new Set());
      setSelectedTrunkIds(new Set());
      setSelectedEdgeIds(isSoleSelected ? new Set() : new Set([edge.id]));
    },
    [selectedEdgeIds, selectedNodeIds.size, selectedTrunkIds.size, store],
  );

  const handleSelectTrunk = useCallback(
    (trunk: LayoutTrunk, multi = false) => {
      setPreview(null);
      if (multi) {
        setSelectedTrunkIds(prev => {
          const next = new Set(prev);
          if (next.has(trunk.id)) next.delete(trunk.id);
          else next.add(trunk.id);
          return next;
        });
        return;
      }
      const isSoleSelected =
        selectedTrunkIds.size === 1 &&
        selectedTrunkIds.has(trunk.id) &&
        selectedNodeIds.size === 0 &&
        selectedEdgeIds.size === 0 &&
        store.getState().selectedFlowIds.size === 0;
      store.clearSelectedFlows();
      setSelectedNodeIds(new Set());
      setSelectedEdgeIds(new Set());
      setSelectedTrunkIds(isSoleSelected ? new Set() : new Set([trunk.id]));
    },
    [selectedTrunkIds, selectedNodeIds.size, selectedEdgeIds.size, store],
  );

  const handleClearTopologySelection = useCallback(() => {
    setPreview(null);
    clearGraphAnchors();
  }, [clearGraphAnchors]);

  const handleClearSelection = useCallback(() => {
    handleClearTopologySelection();
    store.clearSelectedFlows();
  }, [handleClearTopologySelection, store]);

  // 2. Double Click = Open Detail / Unified Inspector scoped to that card/edge/trunk!
  const handleDoubleClickNode = useCallback(
    (node: TopologyNode) => {
      setSelectedEdgeIds(new Set());
      setSelectedTrunkIds(new Set());
      setSelectedNodeIds(new Set([node.id]));
      openInspectorForPath([node.id], []);
    },
    [openInspectorForPath],
  );

  const handleDoubleClickEdge = useCallback(
    (edge: TopologyEdge) => {
      setSelectedNodeIds(new Set());
      setSelectedTrunkIds(new Set());
      setSelectedEdgeIds(new Set([edge.id]));
      openInspectorForPath([], [edge.id]);
    },
    [openInspectorForPath],
  );

  const handleDoubleClickTrunk = useCallback(
    (trunk: LayoutTrunk) => {
      setSelectedNodeIds(new Set());
      setSelectedEdgeIds(new Set());
      setSelectedTrunkIds(new Set([trunk.id]));
      openInspectorForPath([], trunk.memberEdgeIds);
    },
    [openInspectorForPath],
  );

  // 3. Context Menu Global Filter (Include) & Exclude (NOT) actions
  const handleFilterIncludeNode = useCallback(
    ({ node, collapsedIds }: LayoutNode) => {
      const patch = nodeToFilterPatch(node, collapsedIds);
      if (!patch) return;
      store.setFilter(toggleFilterPatch(store.getState().pinnedFilter, patch));
    },
    [store],
  );

  const handleExcludeNode = useCallback(
    ({ node, collapsedIds }: LayoutNode) => {
      const patch = nodeToFilterPatch(node, collapsedIds);
      if (!patch) return;
      setSelectedNodeIds(prev => {
        if (!prev.has(node.id)) return prev;
        const next = new Set(prev);
        next.delete(node.id);
        return next;
      });
      store.setFilter(toggleExcludeFilterPatch(store.getState().pinnedFilter, patch));
    },
    [store],
  );

  const handleFilterIncludeEdge = useCallback(
    (edge: TopologyEdge) => {
      const patch = edgeToFilterPatch(edge, layout.nodeById);
      if (!patch) return;
      store.setFilter(toggleFilterPatch(state.pinnedFilter, patch));
    },
    [layout.nodeById, state.pinnedFilter, store],
  );

  const handleExcludeEdge = useCallback(
    (edge: TopologyEdge) => {
      const patch = edgeToFilterPatch(edge, layout.nodeById);
      if (!patch) return;
      setSelectedEdgeIds(prev => {
        if (!prev.has(edge.id)) return prev;
        const next = new Set(prev);
        next.delete(edge.id);
        return next;
      });
      store.setFilter(toggleExcludeFilterPatch(state.pinnedFilter, patch));
    },
    [layout.nodeById, state.pinnedFilter, store],
  );

  const handleFilterIncludeTrunk = useCallback(
    (trunk: LayoutTrunk) => {
      const [patch, ...rest] = trunkToFilterPatches(trunk, layout);
      if (!patch || rest.length) return;
      store.setFilter(toggleFilterPatch(state.pinnedFilter, patch));
    },
    [layout, state.pinnedFilter, store],
  );

  const handleExcludeTrunk = useCallback(
    (trunk: LayoutTrunk) => {
      const patches = trunkToFilterPatches(trunk, layout);
      if (!patches.length) return;
      setSelectedTrunkIds(prev => {
        if (!prev.has(trunk.id)) return prev;
        const next = new Set(prev);
        next.delete(trunk.id);
        return next;
      });
      store.setFilter(toggleExcludedPaths(state.pinnedFilter, patches));
    },
    [layout, state.pinnedFilter, store],
  );

  const toggleExpandColumn = useCallback(
    (column: TopologyColumn) => {
      const vp = canvasViewportRef.current;
      if (vp.width >= 200 && vp.height >= 120) {
        baselineInitializedRef.current = true;
        setLayoutBaseline(prev =>
          prev.width === vp.width && prev.height === vp.height
            ? prev
            : { ...prev, width: vp.width, height: vp.height },
        );
      }
      setColumnLimits(prev => {
        const cur = prev[column] ?? effectiveColumnLimits[column] ?? 16;
        const nextVal = Math.min(MAX_TOPOLOGY_COLUMN_NODES, Math.max(cur, effectiveColumnLimits[column]) + 12);
        return { ...prev, [column]: nextVal };
      });
      setExpandedColumns(prev => {
        const next = new Set(prev);
        next.add(column);
        return next;
      });
      setFitTrigger(v => v + 1);
    },
    [effectiveColumnLimits],
  );

  const handlePositionsChange = useCallback((updates: ReadonlyMap<string, Point2D>) => {
    setManualPositions(prev => {
      const next = new Map(prev);
      for (const [id, pos] of updates) {
        next.set(id, pos);
      }
      return next;
    });
  }, []);

  const handleToggleExpandSite = useCallback((site: string) => {
    setExpandedSites(prev => {
      const next = new Set(prev);
      if (next.has(site)) next.delete(site);
      else next.add(site);
      return next;
    });
  }, []);

  const handleToggleExpandBridge = useCallback((ifaceName: string) => {
    setExpandedBridges(prev => {
      const next = new Set(prev);
      if (next.has(ifaceName)) next.delete(ifaceName);
      else next.add(ifaceName);
      return next;
    });
  }, []);

  const handleFilterGroup = useCallback(
    (group: LayoutGroupFrame) => {
      const patch = groupToFilterPatch(group);
      if (!patch) return;
      store.setFilter(toggleFilterPatch(store.getState().pinnedFilter, patch));
    },
    [store],
  );

  const handleRelayout = useCallback(() => {
    setManualPositions(new Map());
    setExpandedSites(new Set());
    setExpandedBridges(new Set());
    stickyColumnOrderRef.current = {};
    placementCacheRef.current = {};
    setLayoutBaseline({
      width: canvasViewport.width,
      height: canvasViewport.height,
      zoomScale: liveZoomScale,
    });
    setZoomAnchorScale(liveZoomScale);
    setFitTrigger(v => v + 1);
  }, [canvasViewport.width, canvasViewport.height, liveZoomScale]);

  const expandAllColumns = useCallback(() => {
    const vp = canvasViewportRef.current;
    if (vp.width >= 200 && vp.height >= 120) {
      baselineInitializedRef.current = true;
      setLayoutBaseline(prev =>
        prev.width === vp.width && prev.height === vp.height
          ? prev
          : { ...prev, width: vp.width, height: vp.height },
      );
    }
    setColumnLimits(Object.fromEntries(TOPOLOGY_COLUMNS.map(col => [col, MAX_TOPOLOGY_COLUMN_NODES])));
    setExpandedColumns(new Set(TOPOLOGY_COLUMNS));
    setFitTrigger(v => v + 1);
  }, []);

  const collapseAllColumns = useCallback(() => {
    setColumnLimits({});
    setExpandedColumns(new Set());
    setExpandedSites(new Set());
    setLayoutBaseline(prev => ({ ...prev, zoomScale: 1 }));
    setFitTrigger(v => v + 1);
  }, []);

  const effectiveSideBySide = isDesktop && splitMode === "side";

  const maxLogWidthPx = splitWidth > 0 ? Math.max(MIN_LOG_WIDTH_PX, Math.round(splitWidth * 0.65)) : 820;
  const defaultLogWidthPx =
    splitWidth > 0
      ? Math.min(
          DEFAULT_MAX_LOG_WIDTH_PX,
          Math.max(touchTargets ? MIN_LOG_WIDTH_PX : DEFAULT_MIN_LOG_WIDTH_PX, Math.round(splitWidth * 0.34)),
        )
      : 520;
  const effectiveLogWidthPx =
    userLogWidthPx !== null
      ? Math.max(MIN_LOG_WIDTH_PX, Math.min(maxLogWidthPx, userLogWidthPx))
      : Math.max(MIN_LOG_WIDTH_PX, Math.min(maxLogWidthPx, defaultLogWidthPx));

  const dividerGap = 12;
  const paneRoom = Math.max(1, splitWidth - dividerGap);
  const minInspectLog = Math.min(MIN_LOG_WIDTH_PX, Math.floor(paneRoom / 2));
  const maxInspectLog = Math.max(minInspectLog, paneRoom - 384);
  const inspectLogPx = Math.max(minInspectLog, Math.min(maxInspectLog, Math.round(paneRoom * inspectLogRatio)));
  const setInspectWidth = (width: number) =>
    setInspectLogRatio(Math.max(minInspectLog, Math.min(maxInspectLog, width)) / paneRoom);

  const splitDrag = useRef<AbortController | null>(null);
  useEffect(() => () => splitDrag.current?.abort(), [isDesktopInspector, effectiveSideBySide]);
  const bindSplitDivider = useCallback((divider: HTMLDivElement | null) => {
    if (!divider) return;
    // Native fling recognition on a dragged separator can swallow the next tap in either pane.
    const takeTouch = (event: TouchEvent) => event.preventDefault();
    divider.addEventListener("touchstart", takeTouch, { passive: false });
    return () => divider.removeEventListener("touchstart", takeTouch);
  }, []);
  const onDividerPointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (event.button !== 0 || !event.isPrimary || !splitContainerRef.current) return;
    event.preventDefault();
    event.currentTarget.focus({ preventScroll: true });
    const rect = splitContainerRef.current.getBoundingClientRect();
    const pointer = event.pointerId;
    splitDrag.current?.abort();
    const drag = new AbortController();
    splitDrag.current = drag;
    setResizingSplit(true);
    drag.signal.addEventListener("abort", () => { splitDrag.current = null; setResizingSplit(false); });
    window.addEventListener("pointermove", move => {
      if (move.pointerId !== pointer) return;
      if (isDesktopInspector) setInspectWidth(move.clientX - rect.left - dividerGap / 2);
      else if (effectiveSideBySide) {
        setUserLogWidthPx(Math.max(MIN_LOG_WIDTH_PX, Math.min(maxLogWidthPx, Math.round(rect.right - move.clientX - 8))));
      } else if (rect.height > 0) {
        setStackRatio(Math.max(0.28, Math.min(0.78, (move.clientY - rect.top) / rect.height)));
      }
    }, { signal: drag.signal });
    const stop = (end: PointerEvent) => { if (end.pointerId === pointer) drag.abort(); };
    window.addEventListener("pointerup", stop, { signal: drag.signal });
    window.addEventListener("pointercancel", stop, { signal: drag.signal });
    window.addEventListener("blur", () => drag.abort(), { signal: drag.signal });
    event.currentTarget.setPointerCapture(pointer);
  };

  const onDividerKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    const vertical = isDesktopInspector || effectiveSideBySide;
    const direction = event.key === (vertical ? "ArrowLeft" : "ArrowUp") ? -1
      : event.key === (vertical ? "ArrowRight" : "ArrowDown") ? 1 : 0;
    if (!direction) return;
    event.preventDefault();
    if (isDesktopInspector) setInspectWidth(inspectLogPx + direction * 36);
    else if (effectiveSideBySide) setUserLogWidthPx(Math.max(MIN_LOG_WIDTH_PX, Math.min(maxLogWidthPx, effectiveLogWidthPx - direction * 36)));
    else setStackRatio(prev => Math.max(0.28, Math.min(0.78, prev + direction * 0.04)));
  };

  const hasAnySelection =
    selectedNodeIds.size > 0 ||
    selectedEdgeIds.size > 0 ||
    selectedTrunkIds.size > 0 ||
    selectedFlows.length > 0;
  const hoverMatcher = useMemo(() =>
    !hasAnySelection && hoveredNode
      ? (flow: FlowRecord) => pathIndex.byFlowId.get(flow.id)?.includes(hoveredNode.id) ?? false
      : null, [hasAnySelection, hoveredNode, pathIndex]);
  const isMobileDrawer = !isDesktop && inspectorOpen;
  const noMatchingFlow = inspectorInitialTab === "overview" && !inspectedFlowId && !inspectedExchangeId;
  const showLog = !logCollapsed || ((inspectorOpen || inspectorMounted) && !isPhone);
  const stackedPanes = showTopology && showLog && !effectiveSideBySide;
  const stackPctStr = `${Math.round(stackRatio * 1000) / 10}%`;
  const useHorizontalTrack = isDesktop && (effectiveSideBySide || topologyCollapsed);
  const inspectLogWidth = splitWidth ? `${inspectLogPx}px` : "56%";
  const detailWidth = `calc(100% - ${inspectLogWidth} - ${dividerGap}px)`;
  const defaultRestingLogCss = `clamp(${touchTargets ? MIN_LOG_WIDTH_PX : DEFAULT_MIN_LOG_WIDTH_PX}px, 34%, ${DEFAULT_MAX_LOG_WIDTH_PX}px)`;
  const restingLogWidth = logCollapsed
    ? "0px"
    : topologyCollapsed
      ? "100%"
      : userLogWidthPx !== null
        ? `${effectiveLogWidthPx}px`
        : defaultRestingLogCss;
  useEffect(() => {
    if (!active || previousDesktopInspectorRef.current === isDesktopInspector) return;
    previousDesktopInspectorRef.current = isDesktopInspector;
    if (isDesktopInspector) {
      splitContainerRef.current?.querySelector<HTMLElement>("#observe-inspector-pane")?.focus({ preventScroll: true });
    } else {
      const restore = topologyFocusRef.current;
      if (restore?.isConnected) restore.focus({ preventScroll: true });
      else splitContainerRef.current?.querySelector<HTMLElement>(".topology-canvas-wrap, [role=region][tabindex]")
        ?.focus({ preventScroll: true });
    }
  }, [active, isDesktopInspector]);
  const SLIDE_EASE = resizingSplit ? "duration-0" : "duration-[280ms] ease-[cubic-bezier(0.22,1,0.36,1)] motion-reduce:transition-none";
  const handleSlideTransitionEnd = useCallback(
    (e: ReactTransitionEvent<HTMLElement>) => {
      if (e.target !== e.currentTarget || e.propertyName !== "transform") return;
      if (!inspectorOpen) setInspectorMounted(false);
    },
    [inspectorOpen],
  );

  const verticalDivider = isDesktopInspector || effectiveSideBySide;
  const splitDivider = (
    <div
      ref={bindSplitDivider}
      role="separator"
      aria-orientation={verticalDivider ? "vertical" : "horizontal"}
      aria-label={isDesktopInspector ? "Resize traffic log and inspector" : "Resize topology graph and live traffic log"}
      aria-valuemin={isDesktopInspector ? minInspectLog : effectiveSideBySide ? MIN_LOG_WIDTH_PX : 28}
      aria-valuemax={isDesktopInspector ? maxInspectLog : effectiveSideBySide ? maxLogWidthPx : 78}
      aria-valuenow={isDesktopInspector ? inspectLogPx : effectiveSideBySide ? effectiveLogWidthPx : Math.round(stackRatio * 100)}
      tabIndex={0}
      onPointerDown={onDividerPointerDown}
      onKeyDown={onDividerKeyDown}
      onDoubleClick={() => {
        if (isDesktopInspector) setInspectLogRatio(0.56);
        else if (effectiveSideBySide) setUserLogWidthPx(null);
        else setStackRatio(0.62);
      }}
      style={isDesktopInspector ? { left: inspectLogWidth, width: dividerGap }
        : useHorizontalTrack ? { left: `calc(100% - ${restingLogWidth} - 16px)`, width: 16 } : undefined}
      className={`group z-10 flex shrink-0 touch-none select-none items-center justify-center rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
        isDesktopInspector || useHorizontalTrack ? "absolute inset-y-0 cursor-col-resize"
          : effectiveSideBySide ? "mx-1 w-2 cursor-col-resize" : "my-1 h-2 cursor-row-resize"
      }`}
    >
      <span aria-hidden className={`flow-divider-grip rounded-full bg-kumo-line group-hover:bg-kumo-brand group-focus-visible:bg-kumo-brand ${verticalDivider ? "h-14 w-1" : "h-1 w-14"}`} />
    </div>
  );

  const collapsedLogCount = logCollapsed ? filteredFlows.length : 0;
  // Compact right-hand Topology controls mounted inline on Row 2 (Context Bar) alongside Devices.
  // Memoized so routine 150ms flow_batch ticks do not defeat React.memo(TopologyCanvas).
  const contextControls = useMemo(
    () => (
    <>
      {!showTopology && !isDesktopInspector && !isPhone && (
        <Button
          id="topology-collapse-toggle"
          type="button"
          size="sm"
          variant="secondary"
          className="h-7 rounded-md px-2 text-xs"
          onClick={handleBackToTopology}
          title="Show topology canvas"
        >
          <ShareNetworkIcon size={13} aria-hidden />
          <span>Topology</span>
        </Button>
      )}

      {showTopology && (
        <SegmentedControl
          value={destGroupBy}
          ariaLabel="Group destinations by"
          buttonClassName="text-[11px]"
          onChange={next => {
            requestBaselineSync();
            setDestGroupBy(next);
            setManualPositions(new Map());
            setFitTrigger(v => v + 1);
          }}
          options={[
            {
              value: "outbound",
              id: "topology-group-outbound",
              label: "By Outbound",
              title: "Cluster destinations by owning Outbound hub",
            },
            {
              value: "geo",
              id: "topology-group-geo",
              label: "By Geo",
              title: "Cluster destinations by GeoIP country and Private / LAN",
            },
          ]}
        />
      )}

      {showTopology && (
        <Button
          id="topology-policy-toggle"
          type="button"
          size="sm"
          variant={showPolicy ? "primary" : "secondary"}
          className="h-7 rounded-md px-2 text-xs"
          aria-pressed={showPolicy}
          onClick={() => {
            requestBaselineSync();
            setShowPolicy(v => !v);
            setManualPositions(new Map());
            setFitTrigger(v => v + 1);
          }}
          title={
            showPolicy
              ? "Hide standalone Rule cards (show rules on edges & cards)"
              : "Break out standalone Rule cards into a dedicated cluster"
          }
        >
          <FunnelSimpleIcon size={13} aria-hidden />
          <span>{showPolicy ? "Rules" : "+ Rules"}</span>
        </Button>
      )}

      {showTopology && (hasInboundTraffic || hideInbound) && (
        <Button
          id="topology-inbound-toggle"
          type="button"
          size="sm"
          variant={hideInbound ? "secondary" : "primary"}
          className="h-7 rounded-md px-2 text-xs"
          aria-pressed={!hideInbound}
          onClick={() => {
            requestBaselineSync();
            setHideInbound(v => !v);
            setManualPositions(new Map());
            setFitTrigger(v => v + 1);
          }}
          title={hideInbound ? "Show inbound WAN paths in topology" : "Hide inbound WAN paths in topology"}
        >
          <ArrowDownLeftIcon size={13} aria-hidden />
          <span>Inbound</span>
        </Button>
      )}

      {showTopology && <InboundProbes probes={state.topology?.inbound_probes} />}

      {!isDesktopInspector && (
        <span className="mx-0.5 hidden h-4 w-px shrink-0 bg-kumo-hairline sm:inline-block" aria-hidden />
      )}

      {/* Compact Desktop Split Direction Toggle (Side default | optional Stack) */}
      {showTopology && showLog && isDesktop && (
        <SegmentedControl
          value={splitMode}
          ariaLabel="Split pane layout"
          className="hidden lg:inline-flex"
          buttonClassName="px-1.5"
          onChange={next => {
            requestBaselineSync();
            setSplitMode(next);
            setFitTrigger(v => v + 1);
          }}
          options={[
            {
              value: "side",
              id: "topology-split-side",
              ariaLabel: "Side-by-side split",
              title: "Left/Right split (Topology left, Traffic Log right)",
              label: <ColumnsIcon size={13} aria-hidden />,
            },
            {
              value: "stack",
              id: "topology-split-stack",
              ariaLabel: "Stacked split",
              title: "Top/Bottom stacked split",
              label: <RowsIcon size={13} aria-hidden />,
            },
          ]}
        />
      )}

      {!isDesktopInspector && !isPhone && (
        <Button
          id="topology-log-toggle"
          type="button"
          size="sm"
          variant="secondary"
          aria-pressed={logCollapsed}
          className="h-7 rounded-md px-2 text-xs"
          onClick={() => {
            requestBaselineSync();
            const next = !logCollapsed;
            setLogCollapsed(next);
            if (next && topologyCollapsed) setTopologyCollapsed(false);
            setFitTrigger(v => v + 1);
          }}
          title={logCollapsed ? "Show Traffic Log pane" : "Hide Traffic Log (expand Topology to 100%)"}
        >
          <SidebarSimpleIcon size={13} aria-hidden />
          <span>{logCollapsed ? `Show Log (${collapsedLogCount})` : "Hide Log"}</span>
        </Button>
      )}

      <span className="mx-0.5 hidden h-4 w-px shrink-0 bg-kumo-hairline sm:inline-block" aria-hidden />

      <span
        className="inline-flex max-w-full flex-wrap items-center gap-1.5"
        title="Choosing a shorter window trims older closed flows and events from this browser."
      >
        <span className="text-xs text-kumo-subtle">Trim history</span>
        <Select
          size="sm" className="live-trim-picker" aria-label="Trim local traffic history"
          items={trimWindows} value={state.liveWindow} onValueChange={value => { if (value) store.applyTimeWindowTrim(value); }}
          render={<button type="button" id="observe-trim-picker" />}
        />
        <TimeWindowPicker
          className="live-trim-segments"
          value={state.liveWindow}
          onChange={w => store.applyTimeWindowTrim(w)}
          includeAll
          ariaLabel="Trim local traffic history"
          idPrefix="observe-window"
          size="sm"
        />
      </span>

      {showTopology && <Button
        type="button"
        size="sm"
        variant="ghost"
        shape="square"
        className="size-7 rounded-md"
        aria-label="Refresh topology"
        disabled={loading}
        onClick={refreshTopology}
      >
        <ArrowsClockwiseIcon size={13} className={loading ? "animate-spin" : ""} aria-hidden />
      </Button>}
    </>
    ),
    [
      showTopology,
      isDesktopInspector,
      isPhone,
      handleBackToTopology,
      destGroupBy,
      requestBaselineSync,
      setDestGroupBy,
      showPolicy,
      setShowPolicy,
      hasInboundTraffic,
      hideInbound,
      state.topology?.inbound_probes,
      showLog,
      isDesktop,
      splitMode,
      setSplitMode,
      logCollapsed,
      setLogCollapsed,
      topologyCollapsed,
      setTopologyCollapsed,
      collapsedLogCount,
      state.liveWindow,
      store,
      loading,
      refreshTopology,
    ],
  );

  function jumpToPane(label: string, selector: string) {
    if (!showTopology || !showLog) return null;
    return (
      <Button type="button" size="sm" className="absolute top-2 left-2 z-50 sr-only focus-visible:not-sr-only focus-visible:absolute"
        onClick={() => splitContainerRef.current?.querySelector<HTMLElement>(selector)?.focus()}>
        {label}
      </Button>
    );
  }

  const topologyJumpNav = useMemo(
    () =>
      !showTopology || !showLog ? null : (
        <Button
          type="button"
          size="sm"
          className="absolute top-2 left-2 z-50 sr-only focus-visible:not-sr-only focus-visible:absolute"
          onClick={() => splitContainerRef.current?.querySelector<HTMLElement>(".observe-flows-panel")?.focus()}
        >
          Jump to traffic log
        </Button>
      ),
    [showTopology, showLog],
  );

  const dockControlsInCanvas = isDesktop && !touchTargets && showTopology && !isDesktopInspector;

  return (
    <div id="observe-live-workspace" className="topology-view flex min-h-0 min-w-0 flex-1 flex-col gap-1.5">
      <FilterBar liveShortcuts={active} store={store} captureControls={captureControls} contextControls={dockControlsInCanvas ? undefined : contextControls} onClearHistory={store.clear}
        phonePanes={isPhone && (
          <div className="inline-flex items-center gap-1" role="group" aria-label="Live view">
            <Button type="button" size="sm" className="min-h-9" aria-pressed={showLog} variant={showLog ? "primary" : "secondary"}
              onClick={() => setLogCollapsed(false)}>Traffic log</Button>
            <Button type="button" size="sm" className="min-h-9" aria-pressed={showTopology} variant={showTopology ? "primary" : "secondary"}
              onClick={() => { setTopologyCollapsed(false); setLogCollapsed(true); }}>Topology</Button>
          </div>
        )} />

      {showTopology && fetchError && (
        <StatusBanner
          tone="warning"
          title="Topology snapshot refresh failed"
          description={fetchError}
          action={
            <Button
              type="button"
              size="sm"
              onClick={refreshTopology}
            >
              Retry
            </Button>
          }
        />
      )}

      <div
        id={isDesktopInspector ? "observe-inspect-view" : undefined}
        ref={splitContainerRef}
        onFocusCapture={event => {
          if (!isDesktopInspector) topologyFocusRef.current = event.target;
        }}
        data-split-mode={effectiveSideBySide ? "side" : "stack"}
        data-workspace-stage={isDesktopInspector ? "inspector" : "topology"}
        className={`topology-split relative flex min-w-0 flex-1 overflow-hidden ${stackedPanes ? "min-h-min" : touchTargets && useHorizontalTrack ? "min-h-[260px]" : "min-h-[460px]"} ${useHorizontalTrack ? "" : "flex-col"}`}
      >
        <div
          style={useHorizontalTrack ? {
            transform: isDesktopInspector
              ? `translate3d(calc(-100% + ${restingLogWidth}), 0, 0)`
              : "none",
          } : isDesktop ? { width: isDesktopInspector ? inspectLogWidth : "100%" } : undefined}
          className={useHorizontalTrack
            ? `absolute inset-0 overflow-visible transition-transform ${SLIDE_EASE}`
            : `relative flex min-h-0 min-w-0 flex-1 flex-col transition-[width] ${SLIDE_EASE}`}
        >
          {mountTopology && <div
            inert={isDesktopInspector}
            style={{
              contain: "layout paint",
              // Keep packet animation behind the divider and above the adjacent log's sticky header.
              zIndex: effectiveSideBySide && !isDesktopInspector ? 1 : undefined,
              ...(useHorizontalTrack
                ? { left: 0, width: logCollapsed ? "100%" : `calc(100% - ${restingLogWidth} - 16px)` }
                : isDesktopInspector ? { height: 0 } : stackedPanes ? { height: stackPctStr } : undefined),
            }}
            className={`flex min-w-0 flex-col overflow-hidden transition-[height,opacity] ${SLIDE_EASE} ${
              useHorizontalTrack ? "absolute top-0 bottom-0"
                : isDesktopInspector ? "min-h-0 shrink-0" : stackedPanes ? "min-h-min" : "flex-1"
            } ${isDesktopInspector ? "pointer-events-none opacity-0" : "opacity-100"}`}
          >
            <div className="min-h-0 flex-1">
              <TopologyCanvas
                paneNavigation={topologyJumpNav}
                topControls={dockControlsInCanvas ? contextControls : undefined}
                layout={layout}
                filter={state.filter}
                flowPaths={pathIndex.paths}
                pathsByFlowId={selectedFlows.length > 0 || hoveredFlow !== null ? pathIndex.byFlowId : EMPTY_PATHS_BY_FLOW_ID}
                selectedFlows={selectedFlows}
                hoveredFlow={hoveredFlow}
                active={canvasActive}
                paused={state.paused}
                loading={loading || (awaitingTopology && loadedScope !== snapshotScope && !fetchError)}
                topologyStreamStatus={state.topologyStreamStatus}
                selectedNodeIds={selectedNodeIds}
                selectedEdgeIds={selectedEdgeIds}
                selectedTrunkIds={selectedTrunkIds}
                expandedColumns={expandedColumns}
                hasExpandedLimits={Object.keys(columnLimits).length > 0 || layoutBaseline.zoomScale < 0.85}
                hasManualPositions={manualPositions.size > 0}
                layoutDiverged={layoutDiverged}
                layoutForDrag={layoutForDrag}
                onPositionsChange={handlePositionsChange}
                onRelayout={handleRelayout}
                onResetManualPositions={handleRelayout}
                fitTrigger={fitTrigger}
                loadedScope={loadedScope}
                sceneScope={graceResetKey}
                onViewportResize={handleViewportResize}
                onZoomScaleChange={handleZoomScaleChange}
                onToggleExpandColumn={toggleExpandColumn}
                onToggleExpandSite={handleToggleExpandSite}
                onToggleExpandBridge={handleToggleExpandBridge}
                onFilterGroup={handleFilterGroup}
                onExpandAll={expandAllColumns}
                onCollapseAll={collapseAllColumns}
                onSelectNode={handleSelectNode}
                onDoubleClickNode={handleDoubleClickNode}
                onFilterIncludeNode={handleFilterIncludeNode}
                onExcludeNode={handleExcludeNode}
                onSelectEdge={handleSelectEdge}
                onDoubleClickEdge={handleDoubleClickEdge}
                onFilterIncludeEdge={handleFilterIncludeEdge}
                onExcludeEdge={handleExcludeEdge}
                onSelectTrunk={handleSelectTrunk}
                onDoubleClickTrunk={handleDoubleClickTrunk}
                onFilterIncludeTrunk={handleFilterIncludeTrunk}
                onExcludeTrunk={handleExcludeTrunk}
                onClearSelection={handleClearSelection}
                onHoverNodeChange={setHoveredNode}
                onLayoutAnchorsChange={reportLayoutAnchors}
              />
            </div>
            {foldedDevices.length > 0 && <FoldedLanDevices devices={foldedDevices} hiddenTraffic={hiddenTraffic} />}
          </div>}

          {mountTopology && showLog && !isDesktopInspector && splitDivider}

          {(isPhone || showLog) && (
            <FlowsView
              hidden={!showLog}
              paneNavigation={jumpToPane("Return to topology", ".topology-canvas-wrap")}
              store={store}
              touchTargets={touchTargets}
              currentFlowId={inspectorOpen ? inspectedFlow?.id ?? null : previewFlowId}
              onPreviewFlow={handlePreviewFlow}
              onSelectFlow={handleSelectFlow}
              onSelectExchange={handleSelectExchange}
              onFilterFlowsByDNS={handleFilterFlowsByDNS}
              compact={isDesktop && (!topologyCollapsed || isDesktopInspector)}
              title="Traffic Log"
              logMode={logMode}
              onLogModeChange={setLogMode}
              sortMode={sortMode}
              onSortModeChange={setSortMode}
              hoverMatcher={hoverMatcher}
              selectionScope={selectionScope}
              onClearSelectionScope={handleClearSelection}
              onHoverFlowChange={setHoveredFlowId}
              leftHeaderAction={
                isDesktopInspector ? (
                  <Button
                    id="inspector-back-topology"
                    type="button"
                    size="sm"
                    variant="primary"
                    onClick={handleBackToTopology}
                    title="Slide back to Topology (Esc)"
                    className="h-7 px-2.5"
                  >
                    <ArrowLeftIcon size={13} aria-hidden />
                    <span>Topology</span>
                    <kbd className="ml-0.5 hidden rounded bg-white/20 px-1 py-0 font-mono text-[10px] font-normal sm:inline">
                      Esc
                    </kbd>
                  </Button>
                ) : undefined
              }
              style={{
                contain: "layout paint",
                ...(useHorizontalTrack ? {
                  left: `calc(100% - ${restingLogWidth})`,
                  width: isDesktopInspector ? inspectLogWidth : restingLogWidth,
                } : undefined),
              }}
              className={useHorizontalTrack ? `absolute top-0 bottom-0 ${inspectorOpen || inspectorMounted ? `transition-[width] ${SLIDE_EASE}` : ""}`
                : stackedPanes ? "min-h-min flex-1" : "flex-1"}
            />
          )}
        </div>

        {isDesktopInspector && splitDivider}
        {isDesktop && (
          <section
            id="observe-inspector-pane"
            aria-label={inspectedExchange ? "L7 exchange inspector" : "Flow inspector"}
            tabIndex={-1}
            inert={!isDesktopInspector}
            onTransitionEnd={handleSlideTransitionEnd}
            style={{
              contain: "layout paint",
              width: detailWidth,
              transform: isDesktopInspector ? "none" : "translateX(calc(100% + 8px))",
            }}
            className={`observe-l7-detail-panel absolute inset-y-0 right-0 flex min-w-0 flex-col overflow-hidden rounded-lg bg-kumo-base ring ring-kumo-line outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand transition-[transform,opacity] ${SLIDE_EASE} ${isDesktopInspector ? "opacity-100" : "pointer-events-none opacity-0"}`}
          >
            {(isDesktopInspector || inspectorMounted) && (
              <Suspense
                fallback={
                  <div className="grid flex-1 place-items-center p-6 text-xs text-kumo-subtle">
                    Loading inspector…
                  </div>
                }
              >
                <UnifiedInspectorContent
                  flow={inspectedFlow}
                  exchange={inspectedExchange}
                  relatedExchanges={relatedExchanges}
                  mode="split"
                  initialTab={inspectorInitialTab}
                  noMatchingFlow={noMatchingFlow}
                  onSelectFlow={handleSelectFlow}
                  onSelectExchange={ex => {
                    store.selectL7(ex.id);
                    setInspectedExchangeId(ex.id);
                  }}
                  onFilterPatch={patch => store.setFilter(mergeFilterPatch(store.getState().pinnedFilter, patch))}
                  onOpenExplain={onOpenExplain}
                  onClose={handleCloseInspector}
                />
              </Suspense>
            )}
          </section>
        )}
      </div>

      {isMobileDrawer && (
        <Suspense fallback={null}>
          <UnifiedInspectorDrawer
            open
            flow={inspectedFlow}
            exchange={inspectedExchange}
            relatedExchanges={relatedExchanges}
            initialTab={inspectorInitialTab}
            noMatchingFlow={noMatchingFlow}
            onSelectFlow={handleSelectFlow}
            onSelectExchange={ex => {
              store.selectL7(ex.id);
              setInspectedExchangeId(ex.id);
            }}
            onFilterPatch={patch => store.setFilter(mergeFilterPatch(store.getState().pinnedFilter, patch))}
            onOpenExplain={onOpenExplain}
            onClose={handleCloseInspector}
          />
        </Suspense>
      )}
    </div>
  );
}
