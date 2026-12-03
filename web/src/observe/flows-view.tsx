import { flowDomainLabel } from "./topology-flow-identity.ts";
import { bindTouchHold } from "./touch-hold.ts";
import { flowEgressInterface, flowIngressInterface, isActiveFlow, isInboundFlow } from "./types.ts";
import {
  memo,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type FormEvent,
  type KeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { DropdownMenu } from "@cloudflare/kumo/components/dropdown";
import { Empty } from "@cloudflare/kumo/components/empty";
import { InputGroup } from "@cloudflare/kumo/components/input-group";
import { Select } from "@cloudflare/kumo/components/select";
import { Table } from "@cloudflare/kumo/components/table";
import { Tooltip, TooltipProvider } from "@cloudflare/kumo/components/tooltip";
import {
  ArrowUpIcon,
  ArrowsClockwiseIcon,
  CopyIcon,
  DownloadSimpleIcon,
  EyeIcon,
  FunnelIcon,
  KeyIcon,
  MagnifyingGlassIcon,
  ProhibitIcon,
  WarningCircleIcon,
  XIcon,
} from "@phosphor-icons/react";
import {
  downloadClientFlowsExport,
  downloadServerL7Export,
} from "./export-helpers.ts";
import { SegmentedControl } from "../primitives.tsx";
import { bytes, rate } from "../traffic-data.ts";
import { formatCountryBadge } from "../ui.ts";
import { toggleExcludeFilterPatch, toggleFilterPatch } from "./topology-layout.ts";
import {
  createDeviceAddressMatcher,
  exactDomainFilter,
  filterKey,
  formatDnatTranslation,
  formatDuration,
  formatEndpoint,
  formatRuleReadable,
  matchesDNSQuery,
} from "./filter.ts";
import {
  classifyStatus,
  formatMs,
  formatProtocolLabel,
  matchesL7Exchange,
  METHOD_ITEMS,
  PROTOCOL_ITEMS,
  STATUS_CLASS_ITEMS,
  statusClassFromFilter,
  statusRangeForClass,
  type L7ProtocolChoice,
  type L7StatusClass,
} from "./inspect-helpers.ts";
import { MAX_FLOWS, useObserveSelector } from "./store.ts";
import { sortFlows } from "./store-core.ts";
import type {
  DNSFilter,
  DNSQueryRecord,
  FlowFilter,
  FlowRecord,
  FlowSortMode,
  L7Exchange,
  L7Filter,
  ObserveStore,
} from "./types.ts";
import { dnsRcodeBadgeMeta, formatClock, formatTimeMs, VERDICT_BADGE_META } from "./ui-shared.ts";

export type TrafficLogMode = "all" | "l7" | "dns" | "mitm" | "block" | "kernel" | "userspace";

const LOG_MODES: readonly { id: TrafficLogMode; label: string }[] = [
  { id: "all", label: "All" },
  { id: "l7", label: "L7" },
  { id: "dns", label: "DNS" },
  { id: "mitm", label: "MITM" },
  { id: "block", label: "Blocked" },
  { id: "kernel", label: "Kernel" },
  { id: "userspace", label: "Userspace" },
];

const DNS_QTYPE_ITEMS: Record<string, string> = {
  all: "All types",
  A: "A",
  AAAA: "AAAA",
  HTTPS: "HTTPS",
  CNAME: "CNAME",
  TXT: "TXT",
  SRV: "SRV",
  PTR: "PTR",
};

const DNS_RCODE_ITEMS: Record<string, string> = {
  all: "All RCODEs",
  NOERROR: "NOERROR",
  NXDOMAIN: "NXDOMAIN",
  SERVFAIL: "SERVFAIL",
  REFUSED: "REFUSED",
};

const SORT_MODES: readonly { id: FlowSortMode; label: string; title: string }[] = [
  { id: "timeline", label: "Timeline", title: "Creation order (started_at desc, in-place updates)" },
  { id: "rate", label: "Top Rate", title: "Highest live bandwidth first (active flows on top)" },
  { id: "bytes", label: "Top Bytes", title: "Heaviest total transfer volume first" },
];
const SORT_ITEMS = SORT_MODES.map(({ id, label }) => ({ value: id, label }));

const ROW_HEIGHT = 42;
const NARROW_FLOW_WIDTH = 460;
const NARROW_FLOW_ROW_HEIGHT = 68;
const COMPACT_WIDTH_THRESHOLD = 672;
const OVERSCAN = 10;
const EMPTY_FLOW_BY_ID = new Map<string, FlowRecord>();
const EMPTY_EXCHANGES: L7Exchange[] = [];
const EMPTY_DNS: DNSQueryRecord[] = [];

const FLOW_COLS_STORAGE_KEY = "dae.observe.flowColWidths.v1";
const COMPACT_TIME_DEFAULT_PX = 72;
const COMPACT_TRAFFIC_DEFAULT_PX = 88;
const COMPACT_MIN_SRC_DST_PX = 88;
const COMPACT_ROUTE_MIN_PX = 120;
const COMPACT_ROUTE_MAX_PX = 380;

const WIDE_TIME_DEFAULT_PX = 74;
const WIDE_SOURCE_DEFAULT_PX = 136;
const WIDE_RULE_DEFAULT_PX = 188;
const WIDE_ROUTE_DEFAULT_PX = 180;
const WIDE_TRAFFIC_DEFAULT_PX = 100;
const WIDE_MIN_DEST_PX = 140;

interface FlowColumnWidths {
  compactTime?: number;
  compactRoute?: number;
  compactTraffic?: number;
  wideTime?: number;
  wideSource?: number;
  wideRule?: number;
  wideRoute?: number;
  wideTraffic?: number;
}

type FlowColResizeHandleId =
  | "compact-time"
  | "compact-src-dst"
  | "compact-route"
  | "wide-time"
  | "wide-source"
  | "wide-dest"
  | "wide-rule"
  | "wide-route";

function clampInt(val: number, min: number, max: number): number {
  return Math.round(Math.max(min, Math.min(max, val)));
}

function loadStoredFlowColWidths(): FlowColumnWidths {
  if (typeof window === "undefined") return {};
  try {
    const raw = window.localStorage.getItem(FLOW_COLS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object") return {};
    const out: FlowColumnWidths = {};
    const readNum = (k: keyof FlowColumnWidths, min: number, max: number) => {
      const v = parsed[k];
      if (typeof v === "number" && Number.isFinite(v)) {
        out[k] = clampInt(v, min, max);
      }
    };
    readNum("compactTime", 56, 120);
    readNum("compactRoute", COMPACT_ROUTE_MIN_PX, COMPACT_ROUTE_MAX_PX);
    readNum("compactTraffic", 68, 160);
    readNum("wideTime", 60, 128);
    readNum("wideSource", 96, 320);
    readNum("wideRule", 110, 380);
    readNum("wideRoute", 110, 380);
    readNum("wideTraffic", 76, 170);
    return out;
  } catch {
    return {};
  }
}

function saveStoredFlowColWidths(widths: FlowColumnWidths): void {
  if (typeof window === "undefined") return;
  try {
    if (Object.keys(widths).length === 0) {
      window.localStorage.removeItem(FLOW_COLS_STORAGE_KEY);
    } else {
      window.localStorage.setItem(FLOW_COLS_STORAGE_KEY, JSON.stringify(widths));
    }
  } catch {
    // Ignore storage quota or private-mode restrictions.
  }
}

const stateDot = {
  active: "bg-kumo-success",
  closed: "bg-kumo-badge-neutral",
  blocked: "bg-kumo-danger",
} as const;

export interface TrafficLogSelectionScope {
  label: string;
  title?: string;
  matches: (flow: FlowRecord) => boolean;
}

export interface FlowsViewProps {
  store: ObserveStore;
  touchTargets: boolean;
  hidden?: boolean;
  currentFlowId: string | null;
  onPreviewFlow: (flow: FlowRecord, source: "pointer" | "keyboard") => void;
  onSelectFlow: (flow: FlowRecord) => void;
  onSelectExchange?: (exchange: L7Exchange, flow?: FlowRecord) => void;
  onFilterFlowsByDNS?: (patch: Partial<FlowFilter>) => void;
  compact?: boolean;
  className?: string;
  style?: CSSProperties;
  title?: string;
  logMode?: TrafficLogMode;
  onLogModeChange?: (mode: TrafficLogMode) => void;
  sortMode?: FlowSortMode;
  onSortModeChange?: (mode: FlowSortMode) => void;
  hoverMatcher?: ((flow: FlowRecord) => boolean) | null;
  selectionScope?: TrafficLogSelectionScope | null;
  onClearSelectionScope?: () => void;
  onHoverFlowChange?: (id: string | null) => void;
  leftHeaderAction?: ReactNode;
  paneNavigation?: ReactNode;
  headerAction?: ReactNode;
}

export function FlowsView({
  store,
  touchTargets,
  hidden,
  currentFlowId,
  onPreviewFlow,
  onSelectFlow,
  onSelectExchange,
  onFilterFlowsByDNS,
  compact = false,
  className = "",
  style,
  title = "Traffic Log",
  logMode = "all",
  onLogModeChange,
  sortMode: controlledSortMode,
  onSortModeChange,
  hoverMatcher = null,
  selectionScope = null,
  onClearSelectionScope,
  onHoverFlowChange,
  leftHeaderAction,
  paneNavigation,
  headerAction,
}: FlowsViewProps) {
  const state = useObserveSelector(store, s => ({
    flows: s.flows,
    l7Exchanges: s.l7Exchanges,
    dnsQueries: s.dnsQueries,
    filter: s.filter,
    l7Filter: s.l7Filter,
    dnsFilter: s.dnsFilter,
    selectedFlowId: s.selectedFlowId,
    selectedFlowIds: s.selectedFlowIds,
    selectedL7Id: s.selectedL7Id,
    selectedDNSId: s.selectedDNSId,
    serverFlowTotal: s.serverFlowTotal,
    serverFlowActive: s.serverFlowActive,
    nextFlowCursor: s.nextFlowCursor,
    streamStatus: s.streamStatus,
    paused: s.paused,
  }));
  const panelRef = useRef<HTMLElement>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const [panelWidth, setPanelWidth] = useState(0);
  const [scrollWindow, setScrollWindow] = useState<{ startRow: number; scrolledDown: boolean }>({
    startRow: 0,
    scrolledDown: false,
  });
  const scrollRafRef = useRef<number | null>(null);
  const [viewportHeight, setViewportHeight] = useState(420);
  const [loading, setLoading] = useState<"snapshot" | "history" | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [includeExportBodies, setIncludeExportBodies] = useState(false);
  const [snapshotError, setSnapshotError] = useState<{ message: string; cursor?: string } | null>(null);
  const [uncontrolledSortMode, setUncontrolledSortMode] = useState<FlowSortMode>("timeline");
  const sortMode = controlledSortMode ?? uncontrolledSortMode;
  const setSortMode = useCallback(
    (next: FlowSortMode) => {
      setUncontrolledSortMode(next);
      onSortModeChange?.(next);
    },
    [onSortModeChange],
  );
  const [pinnedTimelineIds, setPinnedTimelineIds] = useState<string[] | null>(null);
  const [throttledSortedIds, setThrottledSortedIds] = useState<string[] | null>(null);
  const [pinSelectedFirst, setPinSelectedFirst] = useState(false);
  const prevSelectionScopeKeyRef = useRef<string | null>(null);
  const selectionScopeKey = selectionScope ? (selectionScope.title ?? selectionScope.label) : null;
  useEffect(() => {
    if (selectionScopeKey === prevSelectionScopeKeyRef.current) return;
    prevSelectionScopeKeyRef.current = selectionScopeKey;
    if (selectionScopeKey) {
      setPinSelectedFirst(true);
      setScrollWindow(prev => (prev.startRow === 0 && !prev.scrolledDown ? prev : { startRow: 0, scrolledDown: false }));
      if (scrollRef.current) scrollRef.current.scrollTop = 0;
    } else if (state.selectedFlowIds.size === 0) {
      setPinSelectedFirst(false);
    }
  }, [selectionScopeKey, state.selectedFlowIds.size]);
  const [flowContextMenu, setFlowContextMenu] = useState<FlowMenuTarget | null>(null);
  const [tableHovered, setTableHovered] = useState(false);
  const lastRankedView = useRef<{ mode: string; sort: string; filter: string; rows: FlowRecord[] } | null>(null);
  const lastAnchorFlowIdRef = useRef<string | null>(null);
  const touchedRowField = useRef<Element | null>(null);
  const checkboxWidth = touchTargets ? 44 : 32;

  const hoverPoint = useRef<{ x: number; y: number } | null>(null);

  function previewRow(event: ReactPointerEvent<HTMLDivElement>) {
    if (event.pointerType === "touch" || event.buttons) return;
    const { clientX: x, clientY: y } = event;
    // Browsers can retarget hover after scrolling or inserting rows under a stationary pointer.
    if (hoverPoint.current?.x === x && hoverPoint.current.y === y) return;
    hoverPoint.current = { x, y };
    const row = (event.target as Element).closest<HTMLTableRowElement>("tr");
    onHoverFlowChange?.(row?.dataset.flowId ?? row?.dataset.linkedFlowId ?? null);
  }

  useEffect(() => () => onHoverFlowChange?.(null), [onHoverFlowChange]);

  // A desktop split pane can be as narrow as the phone layout.
  useEffect(() => {
    const el = panelRef.current;
    if (!el) return;
    const update = () => {
      const w = Math.floor(el.getBoundingClientRect().width);
      if (w > 0) setPanelWidth(prev => (Math.abs(prev - w) <= 1 ? prev : w));
    };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const useCompactColumns = panelWidth > 0 ? panelWidth < COMPACT_WIDTH_THRESHOLD : compact;

  const narrowFlows = panelWidth > 0 && panelWidth < NARROW_FLOW_WIDTH;
  const touchSidebar = touchTargets && compact && narrowFlows;
  const tabletToolbar = touchTargets && (compact || panelWidth >= 640) && panelWidth < 900;

  // Resizable Traffic Log column widths (persisted safely in localStorage; double-click divider to reset).
  const [colWidths, setColWidths] = useState<FlowColumnWidths>(() => loadStoredFlowColWidths());
  const colResizeDragRef = useRef<{
    handle: FlowColResizeHandleId;
    startX: number;
    pointerId: number;
    origCompact: { time: number; route: number; traffic: number };
    origWide: { time: number; source: number; rule: number; route: number; traffic: number };
  } | null>(null);

  const effectiveTableWidth = panelWidth > 0 ? panelWidth : useCompactColumns ? 580 : 960;

  const resolvedCompactCols = useMemo(() => {
    const time = clampInt(colWidths.compactTime ?? COMPACT_TIME_DEFAULT_PX, 56, 120);
    const traffic = clampInt(colWidths.compactTraffic ?? COMPACT_TRAFFIC_DEFAULT_PX, 68, 160);
    const maxRouteBudget = Math.max(
      COMPACT_ROUTE_MIN_PX,
      Math.min(
        COMPACT_ROUTE_MAX_PX,
        effectiveTableWidth - checkboxWidth - time - traffic - COMPACT_MIN_SRC_DST_PX,
      ),
    );
    const remaining = Math.max(240, effectiveTableWidth - checkboxWidth - time - traffic);
    const defaultRoute =
      remaining >= 400
        ? clampInt(Math.round(remaining * 0.48), 216, Math.min(240, maxRouteBudget))
        : clampInt(Math.round(remaining * 0.54), 140, Math.min(220, maxRouteBudget));
    const route = clampInt(colWidths.compactRoute ?? defaultRoute, COMPACT_ROUTE_MIN_PX, maxRouteBudget);
    return { time, route, traffic };
  }, [checkboxWidth, colWidths.compactTime, colWidths.compactRoute, colWidths.compactTraffic, effectiveTableWidth]);

  const resolvedWideCols = useMemo(() => {
    const time = clampInt(colWidths.wideTime ?? WIDE_TIME_DEFAULT_PX, 60, 128);
    const traffic = clampInt(colWidths.wideTraffic ?? WIDE_TRAFFIC_DEFAULT_PX, 76, 170);
    const defaultSource = clampInt(Math.round(effectiveTableWidth * 0.18), 110, 320);
    const defaultRule = clampInt(Math.round(effectiveTableWidth * 0.19), 140, 380);
    const defaultRoute = clampInt(Math.round(effectiveTableWidth * 0.21), 150, 380);
    let source = clampInt(colWidths.wideSource ?? defaultSource, 96, 320);
    let rule = clampInt(colWidths.wideRule ?? defaultRule, 110, 380);
    let route = clampInt(colWidths.wideRoute ?? defaultRoute, 110, 380);
    const avail = Math.max(
      360,
      effectiveTableWidth - checkboxWidth - time - traffic - WIDE_MIN_DEST_PX,
    );
    const sum = source + rule + route;
    if (sum > avail) {
      const ratio = avail / sum;
      source = Math.max(96, Math.floor(source * ratio));
      rule = Math.max(110, Math.floor(rule * ratio));
      route = Math.max(110, Math.floor(route * ratio));
    }
    return { time, source, rule, route, traffic };
  }, [
    checkboxWidth,
    colWidths.wideTime,
    colWidths.wideSource,
    colWidths.wideRule,
    colWidths.wideRoute,
    colWidths.wideTraffic,
    effectiveTableWidth,
  ]);

  const updateFlowColWidths = useCallback((updater: (prev: FlowColumnWidths) => FlowColumnWidths) => {
    setColWidths(prev => {
      const next = updater(prev);
      saveStoredFlowColWidths(next);
      return next;
    });
  }, []);

  const resetColWidthsForMode = useCallback(
    (mode: "compact" | "wide") => {
      updateFlowColWidths(prev => {
        const next: FlowColumnWidths = { ...prev };
        if (mode === "compact") {
          delete next.compactTime;
          delete next.compactRoute;
          delete next.compactTraffic;
        } else {
          delete next.wideTime;
          delete next.wideSource;
          delete next.wideRule;
          delete next.wideRoute;
          delete next.wideTraffic;
        }
        return next;
      });
    },
    [updateFlowColWidths],
  );

  const onColResizePointerDown = useCallback(
    (handle: FlowColResizeHandleId, event: ReactPointerEvent<HTMLSpanElement>) => {
      if (event.button !== 0) return;
      event.preventDefault();
      event.stopPropagation();
      try {
        event.currentTarget.setPointerCapture(event.pointerId);
      } catch {
        // Synthetic or detached pointer events may not support capture; window listeners handle drag.
      }
      colResizeDragRef.current = {
        handle,
        startX: event.clientX,
        pointerId: event.pointerId,
        origCompact: { ...resolvedCompactCols },
        origWide: { ...resolvedWideCols },
      };
    },
    [resolvedCompactCols, resolvedWideCols],
  );

  const applyColResizeMove = useCallback(
    (clientX: number) => {
      const drag = colResizeDragRef.current;
      if (!drag) return;
      const dx = clientX - drag.startX;
      const tableW = Math.max(360, effectiveTableWidth);

      switch (drag.handle) {
        case "compact-time": {
          const maxTime = Math.min(
            120,
            Math.max(
              56,
              tableW - checkboxWidth - drag.origCompact.route - drag.origCompact.traffic - COMPACT_MIN_SRC_DST_PX,
            ),
          );
          const nextTime = clampInt(drag.origCompact.time + dx, 56, maxTime);
          updateFlowColWidths(prev => (prev.compactTime === nextTime ? prev : { ...prev, compactTime: nextTime }));
          break;
        }
        case "compact-src-dst": {
          const maxRoute = Math.min(
            COMPACT_ROUTE_MAX_PX,
            Math.max(
              COMPACT_ROUTE_MIN_PX,
              tableW - checkboxWidth - drag.origCompact.time - drag.origCompact.traffic - COMPACT_MIN_SRC_DST_PX,
            ),
          );
          const nextRoute = clampInt(drag.origCompact.route - dx, COMPACT_ROUTE_MIN_PX, maxRoute);
          updateFlowColWidths(prev => (prev.compactRoute === nextRoute ? prev : { ...prev, compactRoute: nextRoute }));
          break;
        }
        case "compact-route": {
          const clampedTraffic = clampInt(drag.origCompact.traffic - dx, 68, 160);
          const appliedDelta = drag.origCompact.traffic - clampedTraffic;
          const maxRoute = Math.min(
            COMPACT_ROUTE_MAX_PX,
            Math.max(
              COMPACT_ROUTE_MIN_PX,
              tableW - checkboxWidth - drag.origCompact.time - clampedTraffic - COMPACT_MIN_SRC_DST_PX,
            ),
          );
          const nextRoute = clampInt(drag.origCompact.route + appliedDelta, COMPACT_ROUTE_MIN_PX, maxRoute);
          const nextTraffic = clampInt(
            drag.origCompact.traffic - (nextRoute - drag.origCompact.route),
            68,
            160,
          );
          updateFlowColWidths(prev =>
            prev.compactRoute === nextRoute && prev.compactTraffic === nextTraffic
              ? prev
              : { ...prev, compactRoute: nextRoute, compactTraffic: nextTraffic },
          );
          break;
        }
        case "wide-time": {
          const nextTime = clampInt(drag.origWide.time + dx, 60, 128);
          updateFlowColWidths(prev => (prev.wideTime === nextTime ? prev : { ...prev, wideTime: nextTime }));
          break;
        }
        case "wide-source": {
          const maxSrc = Math.min(
            320,
            Math.max(
              96,
              tableW -
                checkboxWidth -
                drag.origWide.time -
                drag.origWide.rule -
                drag.origWide.route -
                drag.origWide.traffic -
                WIDE_MIN_DEST_PX,
            ),
          );
          const nextSource = clampInt(drag.origWide.source + dx, 96, maxSrc);
          updateFlowColWidths(prev => (prev.wideSource === nextSource ? prev : { ...prev, wideSource: nextSource }));
          break;
        }
        case "wide-dest": {
          const maxRule = Math.min(
            380,
            Math.max(
              110,
              tableW -
                checkboxWidth -
                drag.origWide.time -
                drag.origWide.source -
                drag.origWide.route -
                drag.origWide.traffic -
                WIDE_MIN_DEST_PX,
            ),
          );
          const nextRule = clampInt(drag.origWide.rule - dx, 110, maxRule);
          updateFlowColWidths(prev => (prev.wideRule === nextRule ? prev : { ...prev, wideRule: nextRule }));
          break;
        }
        case "wide-rule": {
          const clampedRoute = clampInt(drag.origWide.route - dx, 110, 380);
          const appliedDelta = drag.origWide.route - clampedRoute;
          const nextRule = clampInt(drag.origWide.rule + appliedDelta, 110, 380);
          const nextRoute = clampInt(drag.origWide.route - (nextRule - drag.origWide.rule), 110, 380);
          updateFlowColWidths(prev =>
            prev.wideRule === nextRule && prev.wideRoute === nextRoute
              ? prev
              : { ...prev, wideRule: nextRule, wideRoute: nextRoute },
          );
          break;
        }
        case "wide-route": {
          const clampedTraffic = clampInt(drag.origWide.traffic - dx, 76, 170);
          const appliedDelta = drag.origWide.traffic - clampedTraffic;
          const nextRoute = clampInt(drag.origWide.route + appliedDelta, 110, 380);
          const nextTraffic = clampInt(drag.origWide.traffic - (nextRoute - drag.origWide.route), 76, 170);
          updateFlowColWidths(prev =>
            prev.wideRoute === nextRoute && prev.wideTraffic === nextTraffic
              ? prev
              : { ...prev, wideRoute: nextRoute, wideTraffic: nextTraffic },
          );
          break;
        }
      }
    },
    [checkboxWidth, effectiveTableWidth, updateFlowColWidths],
  );

  const onColResizePointerMove = useCallback(
    (event: ReactPointerEvent<HTMLSpanElement>) => {
      applyColResizeMove(event.clientX);
    },
    [applyColResizeMove],
  );

  const onColResizePointerUp = useCallback((event: ReactPointerEvent<HTMLSpanElement>) => {
    if (!colResizeDragRef.current) return;
    colResizeDragRef.current = null;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
  }, []);

  useEffect(() => {
    const onWinMove = (event: PointerEvent) => {
      if (!colResizeDragRef.current) return;
      applyColResizeMove(event.clientX);
    };
    const onWinUp = () => {
      colResizeDragRef.current = null;
    };
    window.addEventListener("pointermove", onWinMove);
    window.addEventListener("pointerup", onWinUp);
    window.addEventListener("pointercancel", onWinUp);
    return () => {
      window.removeEventListener("pointermove", onWinMove);
      window.removeEventListener("pointerup", onWinUp);
      window.removeEventListener("pointercancel", onWinUp);
    };
  }, [applyColResizeMove]);

  const renderColResizeHandle = (
    handle: FlowColResizeHandleId,
    label: string,
    mode: "compact" | "wide",
  ) => (
    <span
      role="separator"
      aria-orientation="vertical"
      aria-label={`Resize ${label} column`}
      data-col-resize={handle}
      title="Drag to resize column (double-click to reset)"
      onPointerDown={e => onColResizePointerDown(handle, e)}
      onPointerMove={onColResizePointerMove}
      onPointerUp={onColResizePointerUp}
      onPointerCancel={onColResizePointerUp}
      onDoubleClick={e => {
        e.preventDefault();
        e.stopPropagation();
        resetColWidthsForMode(mode);
      }}
      className="group/col-resize absolute top-0 right-0 z-20 flex h-full w-2.5 cursor-col-resize touch-none select-none items-center justify-end pr-0.5"
    >
      <span
        aria-hidden
        className="h-3.5 w-px rounded-full bg-kumo-hairline transition-colors group-hover/col-resize:h-4.5 group-hover/col-resize:w-0.5 group-hover/col-resize:bg-kumo-brand"
      />
    </span>
  );

  // L7 and DNS sub-filter search drafts (debounced to server, instant client filter).
  const [l7SearchDraft, setL7SearchDraft] = useState(state.l7Filter.search ?? "");
  const [dnsSearchDraft, setDnsSearchDraft] = useState(state.dnsFilter.search ?? "");
  const searchDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const dnsSearchDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    setL7SearchDraft(state.l7Filter.search ?? "");
  }, [state.l7Filter.search]);

  useEffect(() => {
    setDnsSearchDraft(state.dnsFilter.search ?? "");
  }, [state.dnsFilter.search]);

  useEffect(() => {
    return () => {
      if (searchDebounceRef.current !== null) clearTimeout(searchDebounceRef.current);
      if (dnsSearchDebounceRef.current !== null) clearTimeout(dnsSearchDebounceRef.current);
    };
  }, []);

  const currentFilterKey = useMemo(() => filterKey(state.filter), [state.filter]);
  const isL7Mode = logMode === "l7";
  const isDNSMode = logMode === "dns";

  // Reset scroll position, scroll-anchor freeze, and hover freeze when switching modes, sort order, or filter.
  useEffect(() => {
    setScrollWindow(prev => (prev.startRow === 0 && !prev.scrolledDown ? prev : { startRow: 0, scrolledDown: false }));
    setPinnedTimelineIds(null);
    onHoverFlowChange?.(null);
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  }, [logMode, sortMode, currentFilterKey, onHoverFlowChange]);

  // Index L7 exchanges by flow_id so All/MITM rows can display crisp inline L7 summary badges.
  const l7ByFlowId = useMemo(() => {
    if (isL7Mode || isDNSMode || state.l7Exchanges.length === 0) return new Map<string, L7Exchange[]>();
    const map = new Map<string, L7Exchange[]>();
    for (const ex of state.l7Exchanges) {
      if (ex.flow_id === "0") continue;
      let list = map.get(ex.flow_id);
      if (!list) {
        list = [];
        map.set(ex.flow_id, list);
      }
      list.push(ex);
    }
    return map;
  }, [state.l7Exchanges, isL7Mode, isDNSMode]);

  // Only index flow_id -> FlowRecord when viewing L7 mode (avoids rebuilding a 2,000-entry Map 4x/sec in L4/DNS views).
  const flowByFlowId = useMemo(() => {
    if (!isL7Mode) return EMPTY_FLOW_BY_ID;
    const map = new Map<string, FlowRecord>();
    for (const f of state.flows) map.set(f.flow_id, f);
    return map;
  }, [state.flows, isL7Mode]);

  const selectionMatcher = selectionScope?.matches ?? null;

  // Append-only browser debug buffer: NEVER silently hide closed flows as wall-clock time advances,
  // and decouple selectionMatcher so node hover/selection never rebuilds filteredById!
  const { filteredFlows, filteredById, activeCount } = useMemo(() => {
    const filtered: FlowRecord[] = [];
    const byId = new Map<string, FlowRecord>();
    let active = 0;
    for (const flow of state.flows) {
      if (logMode === "mitm" && !flow.mitm && flow.verdict !== "mitm" && flow.datapath !== "mitm") continue;
      if (logMode === "block" && flow.verdict !== "block") continue;
      if (logMode === "kernel" && flow.datapath !== "kernel") continue;
      if (logMode === "userspace" && flow.datapath !== "userspace") continue;
      filtered.push(flow);
      byId.set(flow.id, flow);
      if (isActiveFlow(flow)) active++;
    }
    return { filteredFlows: filtered, filteredById: byId, activeCount: active };
  }, [state.flows, logMode]);

  const selectionMatchCount = useMemo(() => {
    if (!selectionMatcher || isL7Mode || isDNSMode) return 0;
    let count = 0;
    for (const flow of filteredFlows) {
      if (selectionMatcher(flow)) count++;
    }
    return count;
  }, [filteredFlows, selectionMatcher, isL7Mode, isDNSMode]);

  // Gently throttle row re-ranking (~1s) in BOTH "Top Rate" and "Top Bytes" modes, and freeze row order
  // while hovered or while any row is selected (metrics still update in place!).
  const latestFilteredRef = useRef(filteredFlows);
  const hasSelectedFlows = state.selectedFlowIds.size > 0;
  const orderFrozen = tableHovered || hasSelectedFlows || (currentFlowId !== null && filteredById.has(currentFlowId));
  const orderFrozenRef = useRef(orderFrozen);
  useLayoutEffect(() => {
    latestFilteredRef.current = filteredFlows;
    orderFrozenRef.current = orderFrozen;
  }, [filteredFlows, orderFrozen]);

  useEffect(() => {
    if ((sortMode !== "rate" && sortMode !== "bytes") || isL7Mode || isDNSMode) {
      setThrottledSortedIds(null);
      return;
    }
    let lastRanked: FlowRecord[] | undefined;
    const updateOrder = () => {
      const rows = latestFilteredRef.current;
      if (orderFrozenRef.current || document.hidden || rows === lastRanked) return;
      lastRanked = rows;
      const ids = sortFlows(rows, sortMode).map(flow => flow.id);
      setThrottledSortedIds(previous =>
        previous?.length === ids.length && ids.every((id, i) => previous[i] === id) ? previous : ids);
    };
    updateOrder();
    if (state.paused) return;
    const timer = setInterval(updateOrder, 1000);
    return () => clearInterval(timer);
  }, [sortMode, isL7Mode, isDNSMode, currentFilterKey, state.paused]);

  const sortedFlows = useMemo(() => {
    if (sortMode === "timeline") {
      // Store already maintains stable Timeline ordering (started_at desc, flow_id desc).
      return filteredFlows;
    }
    const applyOrder = (records: readonly (string | FlowRecord)[], mode: "rate" | "bytes"): FlowRecord[] => {
      const ordered: FlowRecord[] = [];
      const seen = new Set<string>();
      for (const item of records) {
        const id = typeof item === "string" ? item : item.id;
        const live = filteredById.get(id);
        if (live) {
          ordered.push(live);
          seen.add(id);
        }
      }
      if (ordered.length < filteredFlows.length) {
        const extras = filteredFlows.filter(f => !seen.has(f.id));
        ordered.push(...sortFlows(extras, mode));
      }
      return ordered;
    };

    const prior = lastRankedView.current;
    if (orderFrozen && prior?.mode === logMode && prior.sort === sortMode && prior.filter === currentFilterKey) {
      return applyOrder(prior.rows, sortMode);
    }
    return throttledSortedIds?.length ? applyOrder(throttledSortedIds, sortMode) : sortFlows(filteredFlows, sortMode);
  }, [sortMode, logMode, currentFilterKey, filteredFlows, filteredById, throttledSortedIds, orderFrozen]);

  useLayoutEffect(() => {
    const prior = lastRankedView.current;
    if (!orderFrozen || prior?.mode !== logMode || prior.sort !== sortMode || prior.filter !== currentFilterKey) {
      lastRankedView.current = { mode: logMode, sort: sortMode, filter: currentFilterKey, rows: sortedFlows };
    }
  }, [orderFrozen, logMode, sortMode, currentFilterKey, sortedFlows]);

  // Strict Row Stability: whenever user is scrolled down, hovering the list, OR has any row selected,
  // Keep new arrivals behind the toolbar action until the reader returns to the head of the list.
  const shouldAnchor = !isL7Mode && !isDNSMode && (scrollWindow.scrolledDown || orderFrozen);
  useEffect(() => {
    if (!shouldAnchor) {
      if (pinnedTimelineIds !== null) setPinnedTimelineIds(null);
      return;
    }
    if (pinnedTimelineIds === null && sortedFlows.length > 0) {
      setPinnedTimelineIds(sortedFlows.map(f => f.id));
    }
  }, [shouldAnchor, pinnedTimelineIds, sortedFlows]);

  const { visibleFlows, pendingNewCount } = useMemo(() => {
    let base: FlowRecord[];
    let pending = 0;
    if (!pinnedTimelineIds || isL7Mode || isDNSMode) {
      base = sortedFlows;
    } else {
      const pinnedSet = new Set(pinnedTimelineIds);
      const anchored: FlowRecord[] = [];
      for (const id of pinnedTimelineIds) {
        const live = filteredById.get(id);
        if (live) anchored.push(live);
      }
      for (const flow of sortedFlows) {
        if (!pinnedSet.has(flow.id)) pending++;
      }
      base = anchored;
    }

    if (
      pinSelectedFirst &&
      !isL7Mode &&
      !isDNSMode &&
      (state.selectedFlowIds.size > 0 || selectionMatcher !== null)
    ) {
      const hoisted: FlowRecord[] = [];
      const rest: FlowRecord[] = [];
      for (const flow of base) {
        if (state.selectedFlowIds.has(flow.id) || selectionMatcher?.(flow)) {
          hoisted.push(flow);
        } else {
          rest.push(flow);
        }
      }
      if (hoisted.length > 0 && rest.length > 0) {
        return { visibleFlows: [...hoisted, ...rest], pendingNewCount: pending };
      }
    }
    return { visibleFlows: base, pendingNewCount: pending };
  }, [
    pinnedTimelineIds,
    isL7Mode,
    isDNSMode,
    sortedFlows,
    filteredById,
    pinSelectedFirst,
    state.selectedFlowIds,
    selectionMatcher,
  ]);

  const sortedFlowsRef = useRef(sortedFlows);
  const visibleFlowsRef = useRef(visibleFlows);
  useLayoutEffect(() => {
    sortedFlowsRef.current = sortedFlows;
    visibleFlowsRef.current = visibleFlows;
  }, [sortedFlows, visibleFlows]);

  const showPendingNewFlows = useCallback(() => {
    scrollRef.current?.focus({ preventScroll: true });
    setScrollWindow(prev => (prev.startRow === 0 && !prev.scrolledDown ? prev : { startRow: 0, scrolledDown: false }));
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
    if (orderFrozen) {
      setPinnedTimelineIds(sortedFlowsRef.current.map(f => f.id));
    } else {
      setPinnedTimelineIds(null);
    }
  }, [orderFrozen]);

  const handleFlowRowClick = useCallback(
    (flow: FlowRecord, event: ReactMouseEvent<HTMLTableRowElement>) => {
      if (event.detail > 1) return;
      if (event.shiftKey && lastAnchorFlowIdRef.current) {
        const list = visibleFlowsRef.current;
        const a = list.findIndex(f => f.id === lastAnchorFlowIdRef.current);
        const b = list.findIndex(f => f.id === flow.id);
        if (a >= 0 && b >= 0) {
          const lo = Math.min(a, b);
          const hi = Math.max(a, b);
          const rangeIds = list.slice(lo, hi + 1).map(f => f.id);
          store.toggleSelectFlow(flow.id, { rangeIds });
          return;
        }
      }
      lastAnchorFlowIdRef.current = flow.id;
      if (event.ctrlKey || event.metaKey || event.shiftKey) {
        store.toggleSelectFlow(flow.id, { multi: true });
        return;
      }
      scrollRef.current?.focus({ preventScroll: true });
      if (event.detail > 0 && touchedRowField.current) onSelectFlow(flow);
      else onPreviewFlow(flow, "pointer");
    },
    [store, onPreviewFlow, onSelectFlow],
  );

  const handleFlowCheckboxToggle = useCallback(
    (flow: FlowRecord) => {
      lastAnchorFlowIdRef.current = flow.id;
      store.toggleSelectFlow(flow.id, { multi: true });
    },
    [store],
  );

  const handleInspectFlow = useCallback(
    (flow: FlowRecord) => {
      lastAnchorFlowIdRef.current = flow.id;
      onSelectFlow(flow);
    },
    [onSelectFlow],
  );

  function routeFlowTap(event: ReactMouseEvent<HTMLDivElement>) {
    const hit = touchedRowField.current;
    if (event.detail === 0 || !hit?.isConnected || !(event.target instanceof Element)) return;
    const row = hit.closest<HTMLTableRowElement>("tr[data-flow-id]");
    const browserRow = event.target.closest("tr[data-flow-id]");
    if (!row || !browserRow) return;
    const action = hit.closest<HTMLElement>("button, label");
    if (row === browserRow && action === event.target.closest("button, label")) return;
    // Touch target adjustment can send a hostname tap to a nearby L7 badge.
    touchedRowField.current = null;
    event.preventDefault();
    event.stopPropagation();
    if (action) action.click();
    else {
      const flow = visibleFlowsRef.current.find(entry => entry.id === row.dataset.flowId);
      if (flow) handleInspectFlow(flow);
    }
  }

  const handleSelectRowL7 = useCallback(
    (exchange: L7Exchange, flow: FlowRecord) => {
      store.selectL7(exchange.id);
      onSelectExchange?.(exchange, flow);
    },
    [store, onSelectExchange],
  );

  const openFlowMenu = useCallback(
    (flow: FlowRecord, field: HTMLElement | null, clientX: number, clientY: number) => {
      const menuW = 248;
      const menuH = 344;
      const viewW = typeof window !== "undefined" ? window.innerWidth : 1280;
      const viewH = typeof window !== "undefined" ? window.innerHeight : 800;
      const x = Math.max(8, Math.min(Math.max(8, viewW - menuW - 8), clientX));
      const y = Math.max(8, Math.min(Math.max(8, viewH - menuH - 8), clientY));
      setFlowContextMenu({ x, y, flow, label: field?.dataset.copyField, value: field?.dataset.copyValue ?? field?.textContent?.trim() });
    },
    [],
  );

  const handleFlowRowContextMenu = useCallback((flow: FlowRecord, event: ReactMouseEvent<HTMLTableRowElement>) => {
    event.preventDefault();
    event.stopPropagation();
    openFlowMenu(flow, event.target instanceof Element ? event.target.closest("[data-copy-field]") : null, event.clientX, event.clientY);
  }, [openFlowMenu]);

  const bindFlowList = useCallback((list: HTMLDivElement | null) => {
    scrollRef.current = list;
    if (!list) return;
    const unbind = bindTouchHold(list, "tr[data-flow-id] [data-copy-field]", (field, x, y) => {
      const id = field.closest<HTMLTableRowElement>("tr")?.dataset.flowId;
      const flow = visibleFlowsRef.current.find(row => row.id === id);
      if (!flow || !(field instanceof HTMLElement)) return false;
      openFlowMenu(flow, field, x, y);
      return true;
    });
    return () => { scrollRef.current = null; unbind(); };
  }, [openFlowMenu]);

  const applyFlowContextFilter = useCallback(
    (patch: Partial<FlowFilter>, exclude: boolean) => {
      const current = store.getState().pinnedFilter;
      store.setFilter(exclude ? toggleExcludeFilterPatch(current, patch) : toggleFilterPatch(current, patch));
      setFlowContextMenu(null);
    },
    [store],
  );

  const exportFlows = useMemo(() => hasSelectedFlows
    ? visibleFlows.filter(flow => state.selectedFlowIds.has(flow.id))
    : visibleFlows, [hasSelectedFlows, visibleFlows, state.selectedFlowIds]);
  const allVisibleSelected = hasSelectedFlows && visibleFlows.length > 0 && exportFlows.length === visibleFlows.length;

  const toggleSelectAllVisible = useCallback(() => {
    if (allVisibleSelected) {
      store.clearSelectedFlows();
    } else {
      store.setSelectedFlowIds(visibleFlows.map(f => f.id));
    }
  }, [allVisibleSelected, visibleFlows, store]);

  const selectionHeader = (
    <Table.Head className="relative text-center any-pointer-coarse:h-11" style={{ width: checkboxWidth }}>
      <label className="absolute inset-0 grid cursor-pointer place-items-center">
        <input type="checkbox" aria-label="Select all visible flows" checked={allVisibleSelected}
          onChange={toggleSelectAllVisible} className="size-3.5 cursor-pointer accent-kumo-brand" />
      </label>
    </Table.Head>
  );

  const inspectPrimarySelected = useCallback(() => {
    const primaryId = state.selectedFlowId ?? [...state.selectedFlowIds][0];
    if (!primaryId) return;
    const flow = filteredById.get(primaryId) ?? state.flows.find(f => f.id === primaryId);
    if (flow) onSelectFlow(flow);
  }, [state.selectedFlowId, state.selectedFlowIds, filteredById, state.flows, onSelectFlow]);

  // Filter L7 exchanges (also respecting active device/MAC filter when set!).
  const effectiveL7Filter = useMemo<L7Filter>(
    () => ({
      ...state.l7Filter,
      search: l7SearchDraft.trim() || undefined,
    }),
    [state.l7Filter, l7SearchDraft],
  );

  const deviceAddressMatches = useMemo(() => createDeviceAddressMatcher(state.filter), [state.filter]);
  const visibleExchanges = useMemo(() => {
    const nowMs = store.now();
    return isL7Mode
      ? state.l7Exchanges.filter(ex =>
        matchesL7Exchange(ex, effectiveL7Filter, true, nowMs) && deviceAddressMatches(ex.client?.mac, ex.client?.source_ip),
      )
      : EMPTY_EXCHANGES;
  }, [isL7Mode, state.l7Exchanges, effectiveL7Filter, deviceAddressMatches, store]);

  // Filter DNS queries (also respecting active device MAC/IP include & exclude filters!).
  const effectiveDNSFilter = useMemo<DNSFilter>(
    () => ({
      ...state.dnsFilter,
      search: dnsSearchDraft.trim() || undefined,
    }),
    [state.dnsFilter, dnsSearchDraft],
  );

  const visibleDNS = useMemo(() => {
    const nowMs = store.now();
    return isDNSMode
      ? state.dnsQueries.filter(q =>
        matchesDNSQuery(q, effectiveDNSFilter, true, nowMs) && deviceAddressMatches(q.client_mac, q.client_ip),
      )
      : EMPTY_DNS;
  }, [isDNSMode, state.dnsQueries, effectiveDNSFilter, deviceAddressMatches, store]);

  const selectedDNS: DNSQueryRecord | null = useMemo(
    () => (isDNSMode && state.selectedDNSId ? visibleDNS.find(q => q.id === state.selectedDNSId) ?? null : null),
    [isDNSMode, state.selectedDNSId, visibleDNS],
  );

  const rowCount = isL7Mode ? visibleExchanges.length : isDNSMode ? visibleDNS.length : visibleFlows.length;
  const hasRows = rowCount > 0;
  const olderCursor = isL7Mode || isDNSMode ? null : state.nextFlowCursor;
  const historyLimitReached = Boolean(olderCursor) && state.flows.length >= MAX_FLOWS;
  const flowTable = !isL7Mode && !isDNSMode;
  const rowHeight = flowTable && touchSidebar ? 54
    : flowTable && narrowFlows ? NARROW_FLOW_ROW_HEIGHT
    : flowTable && useCompactColumns ? 50
    : touchTargets ? 44 : ROW_HEIGHT;

  useEffect(() => () => {
    if (scrollRafRef.current !== null && typeof cancelAnimationFrame === "function") {
      cancelAnimationFrame(scrollRafRef.current);
      scrollRafRef.current = null;
    }
  }, []);

  const handleScroll = useCallback(() => {
    if (scrollRafRef.current !== null) return;
    const flush = () => {
      scrollRafRef.current = null;
      const top = scrollRef.current?.scrollTop ?? 0;
      const startRow = Math.floor(top / rowHeight);
      const scrolledDown = top > 24;
      setScrollWindow(prev =>
        prev.startRow === startRow && prev.scrolledDown === scrolledDown
          ? prev
          : { startRow, scrolledDown },
      );
    };
    if (typeof requestAnimationFrame === "function") {
      scrollRafRef.current = requestAnimationFrame(flush);
    } else {
      flush();
    }
  }, [rowHeight]);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const update = () => {
      if (el.clientHeight > 0) setViewportHeight(Math.max(160, el.clientHeight));
    };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const totalHeight = rowCount * rowHeight;
  const visibleRowSpan = Math.ceil(viewportHeight / rowHeight);
  const startIndex = Math.max(0, scrollWindow.startRow - OVERSCAN);
  const endIndex = Math.min(rowCount, scrollWindow.startRow + visibleRowSpan + OVERSCAN);
  const topSpacer = startIndex * rowHeight;
  const bottomSpacer = Math.max(0, totalHeight - endIndex * rowHeight);
  const windowFlows = isL7Mode || isDNSMode ? [] : visibleFlows.slice(startIndex, endIndex);
  const windowExchanges = isL7Mode ? visibleExchanges.slice(startIndex, endIndex) : [];
  const windowDNS = isDNSMode ? visibleDNS.slice(startIndex, endIndex) : [];

  const handleKeyDown = useCallback(
    (event: KeyboardEvent<HTMLDivElement>) => {
      if (!rowCount || event.target !== event.currentTarget) return;
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      const key = event.key;
      if (key === "f" && pendingNewCount > 0) {
        event.preventDefault();
        showPendingNewFlows();
        return;
      }
      if (
        key !== "ArrowDown" &&
        key !== "ArrowUp" &&
        key !== "j" &&
        key !== "k" &&
        key !== "Enter" &&
        key !== "i" &&
        key !== "x"
      ) {
        return;
      }

      const rows = isDNSMode ? visibleDNS : isL7Mode ? visibleExchanges : visibleFlows;
      const selectedId = isDNSMode ? state.selectedDNSId : isL7Mode ? state.selectedL7Id : currentFlowId ?? state.selectedFlowId;
      const currentIdx = rows.findIndex(row => row.id === selectedId);
      if (key === "x") {
        if (currentIdx < 0 || isDNSMode || isL7Mode) return;
        event.preventDefault();
        handleFlowCheckboxToggle(visibleFlows[currentIdx]!);
        return;
      }
      if (key === "Enter" || key === "i") {
        if (currentIdx < 0 || isDNSMode) return;
        event.preventDefault();
        if (isL7Mode) {
          const exchange = visibleExchanges[currentIdx]!;
          onSelectExchange?.(exchange, flowByFlowId.get(exchange.flow_id));
        } else {
          onSelectFlow(visibleFlows[currentIdx]!);
        }
        return;
      }
      event.preventDefault();
      const nextIdx =
        key === "ArrowDown" || key === "j"
          ? Math.min(rows.length - 1, currentIdx + 1)
          : Math.max(0, currentIdx - 1);
      if (isDNSMode) {
        store.selectDNS(visibleDNS[nextIdx]!.id);
      } else if (isL7Mode) {
        store.selectL7(visibleExchanges[nextIdx]!.id);
      } else {
        lastAnchorFlowIdRef.current = visibleFlows[nextIdx]!.id;
        onPreviewFlow(visibleFlows[nextIdx]!, "keyboard");
      }
      const container = scrollRef.current;
      if (container) {
        const rowTop = nextIdx * rowHeight;
        const rowBottom = rowTop + rowHeight;
        if (rowTop < container.scrollTop) container.scrollTop = rowTop;
        else if (rowBottom > container.scrollTop + container.clientHeight - rowHeight) {
          container.scrollTop = Math.max(0, rowBottom - container.clientHeight + rowHeight);
        }
      }
    },
    [
      rowCount,
      pendingNewCount,
      showPendingNewFlows,
      handleFlowCheckboxToggle,
      isDNSMode,
      isL7Mode,
      visibleDNS,
      visibleExchanges,
      visibleFlows,
      state.selectedDNSId,
      state.selectedL7Id,
      state.selectedFlowId,
      currentFlowId,
      onPreviewFlow,
      rowHeight,
      onSelectFlow,
      onSelectExchange,
      flowByFlowId,
      store,
    ],
  );

  async function reloadSnapshot(cursor?: string, pageButton?: HTMLButtonElement) {
    if (loading || (cursor && historyLimitReached)) return;
    if (pageButton) scrollRef.current?.focus({ preventScroll: true });
    setLoading(cursor ? "history" : "snapshot");
    setSnapshotError(null);
    try {
      if (isL7Mode) await store.queryL7();
      else if (isDNSMode) await store.queryDNS();
      else {
        const { appendedIds } = await store.queryFlows({ cursor });
        if (appendedIds.length) {
          setPinnedTimelineIds(pinned => pinned && [...new Set([...pinned, ...appendedIds])]);
        }
      }
    } catch (err) {
      if (document.activeElement === scrollRef.current) pageButton?.focus({ preventScroll: true });
      setSnapshotError({ cursor, message: err instanceof Error ? err.message : "Unable to load traffic history." });
    } finally {
      setLoading(null);
    }
  }

  function handleL7SearchChange(val: string) {
    setL7SearchDraft(val);
    if (searchDebounceRef.current !== null) clearTimeout(searchDebounceRef.current);
    searchDebounceRef.current = setTimeout(() => {
      searchDebounceRef.current = null;
      store.patchL7Filter({ search: val.trim() || undefined });
    }, 250);
  }

  function applyL7SearchSubmit(event: FormEvent) {
    event.preventDefault();
    if (searchDebounceRef.current !== null) {
      clearTimeout(searchDebounceRef.current);
      searchDebounceRef.current = null;
    }
    store.patchL7Filter({ search: l7SearchDraft.trim() || undefined });
  }

  function handleDNSSearchChange(val: string) {
    setDnsSearchDraft(val);
    if (dnsSearchDebounceRef.current !== null) clearTimeout(dnsSearchDebounceRef.current);
    dnsSearchDebounceRef.current = setTimeout(() => {
      dnsSearchDebounceRef.current = null;
      store.patchDNSFilter({ search: val.trim() || undefined });
    }, 250);
  }

  function applyDNSSearchSubmit(event: FormEvent) {
    event.preventDefault();
    if (dnsSearchDebounceRef.current !== null) {
      clearTimeout(dnsSearchDebounceRef.current);
      dnsSearchDebounceRef.current = null;
    }
    store.patchDNSFilter({ search: dnsSearchDraft.trim() || undefined });
  }

  const activeMethod = state.l7Filter.methods?.[0] ?? "all";
  const activeStatusClass = statusClassFromFilter(state.l7Filter);
  const activeProtocol: L7ProtocolChoice =
    (state.l7Filter.protocols?.[0] as L7ProtocolChoice | undefined) ?? "all";
  const activeDNSQType = state.dnsFilter.qtype ?? "all";
  const activeDNSRCode = state.dnsFilter.rcode ?? "all";
  const serverTotalFlows =
    logMode === "all" && state.serverFlowTotal !== null
      ? Math.max(filteredFlows.length, state.serverFlowTotal)
      : filteredFlows.length;
  const displayActiveCount =
    logMode === "all" &&
    state.serverFlowActive !== null &&
    state.serverFlowTotal !== null &&
    state.serverFlowTotal > filteredFlows.length
      ? state.serverFlowActive
      : activeCount;

  const isHeaderTight = useCompactColumns || tabletToolbar;
  const showTitleText = !compact && !leftHeaderAction && !isHeaderTight;
  const wrapCounts = isHeaderTight && (!narrowFlows || tabletToolbar) && !leftHeaderAction && !selectionScope && !hasSelectedFlows;
  const partialHistory = serverTotalFlows > filteredFlows.length;
  const modes = useMemo(() => LOG_MODES.map(({ id, label: shortLabel }) => {
    const count = id === "l7" ? state.l7Exchanges.length : id === "dns" ? state.dnsQueries.length : 0;
    const label = id === "all" ? "All flows" : shortLabel;
    return { value: id, shortLabel, count, label: count ? `${label} (${count.toLocaleString()})` : label };
  }), [state.l7Exchanges.length, state.dnsQueries.length]);
  async function handleExport(kind: "flows-jsonl" | "flows-csv" | "l7-har" | "l7-jsonl") {
    if (exporting) return;
    setExportOpen(false);
    setExporting(true);
    setSnapshotError(null);
    try {
      if (kind === "l7-har" || kind === "l7-jsonl") {
        const exchangeIds = visibleExchanges.map(ex => ex.id);
        await downloadServerL7Export(exchangeIds, kind === "l7-har" ? "har" : "jsonl", includeExportBodies);
      } else {
        const format = kind === "flows-csv" ? "csv" : "jsonl";
        if (exportFlows.length) downloadClientFlowsExport(exportFlows, format);
      }
    } catch (err) {
      setSnapshotError({ message: err instanceof Error ? err.message : "Export failed." });
    } finally {
      setExporting(false);
    }
  }

  const popupLayer = typeof document !== "undefined" ? document.getElementById("popup-layer") ?? undefined : undefined;

  const exportButton = !isDNSMode && (
    <DropdownMenu open={exportOpen} onOpenChange={open => {
      if (open) setIncludeExportBodies(false);
      setExportOpen(open);
    }}>
      <DropdownMenu.Trigger
        render={
          <Button
            id="flows-export-trigger"
            type="button"
            size="sm"
            variant="ghost"
            className="h-7 rounded-md px-2 text-xs max-sm:min-h-9"
            disabled={exporting || (isL7Mode ? !visibleExchanges.length : !exportFlows.length)}
            title={isL7Mode ? "Export captured L7 exchanges" : "Export flows"}
            aria-label={isL7Mode ? "Export L7 exchanges" : "Export flows"}
          />
        }
      >
        <DownloadSimpleIcon size={13} aria-hidden />
        {!isHeaderTight && <span>{exporting ? "Exporting…" : "Export"}</span>}
      </DropdownMenu.Trigger>
      <DropdownMenu.Content
        container={popupLayer}
        align="end"
        sideOffset={6}
        className="w-48 p-1 text-xs"
      >
        {isL7Mode ? (
          <>
            <DropdownMenu.CheckboxItem checked={includeExportBodies} onCheckedChange={setIncludeExportBodies} closeOnClick={false} className="text-xs">
              Include captured bodies
            </DropdownMenu.CheckboxItem>
            <DropdownMenu.Separator />
            <DropdownMenu.Item onClick={() => void handleExport("l7-har")} className="justify-between text-xs">
              <span>Export HAR 1.2</span>
              <span className="font-mono text-[10px] text-kumo-subtle">.har</span>
            </DropdownMenu.Item>
            <DropdownMenu.Item onClick={() => void handleExport("l7-jsonl")} className="justify-between text-xs">
              <span>Export JSONL</span>
              <span className="font-mono text-[10px] text-kumo-subtle">.jsonl</span>
            </DropdownMenu.Item>
          </>
        ) : (
          <>
            <DropdownMenu.Item onClick={() => void handleExport("flows-jsonl")} className="justify-between text-xs">
              <span>{hasSelectedFlows ? `Selected (${exportFlows.length}) JSONL` : "Export JSONL"}</span>
              <span className="font-mono text-[10px] text-kumo-subtle">.jsonl</span>
            </DropdownMenu.Item>
            <DropdownMenu.Item onClick={() => void handleExport("flows-csv")} className="justify-between text-xs">
              <span>{hasSelectedFlows ? `Selected (${exportFlows.length}) CSV` : "Export CSV"}</span>
              <span className="font-mono text-[10px] text-kumo-subtle">.csv</span>
            </DropdownMenu.Item>
          </>
        )}
      </DropdownMenu.Content>
    </DropdownMenu>
  );

  const refreshButton = (
    <Tooltip
      content="Refresh snapshot"
      side="bottom"
      container={popupLayer}
      render={
        <Button
          type="button"
          size="sm"
          variant="ghost"
          className="h-7 cursor-pointer rounded-md px-2 text-xs max-sm:min-h-9"
          disabled={loading !== null}
          onClick={() => void reloadSnapshot()}
          aria-label="Refresh traffic log snapshot"
        />
      }
    >
      <ArrowsClockwiseIcon size={13} className={loading === "snapshot" ? "animate-spin" : ""} aria-hidden />
      {!isHeaderTight && <span>{loading === "snapshot" ? "Loading…" : "Snapshot"}</span>}
    </Tooltip>
  );

  return (
    <section
      ref={panelRef}
      hidden={hidden}
      tabIndex={-1}
      style={style}
      data-log-layout={useCompactColumns ? "compact" : "wide"}
      className={`observe-flows-panel flex min-w-0 flex-col overflow-hidden rounded-lg bg-kumo-base ring ring-kumo-line ${className}`}
      aria-label={isL7Mode ? "L7 exchanges list" : isDNSMode ? "Live DNS queries table" : "Live flows table"}
    >
      {paneNavigation}
      {/* Unified Traffic & L7 & DNS Log Header (consistent h-7 controls, clean divider, removable selection scope) */}
      <div className="flow-list-toolbar flex flex-wrap items-center justify-between gap-2 border-b border-kumo-hairline px-2.5 py-1.5 text-xs">
        <div className={`flex items-center gap-2 ${wrapCounts ? "min-w-min flex-1" : "min-w-0 flex-wrap"}`}>
          {leftHeaderAction && (
            <>
              {leftHeaderAction}
              <span className="h-4 w-px shrink-0 bg-kumo-hairline" aria-hidden />
            </>
          )}
          {showTitleText && (
            <strong className="font-semibold text-kumo-default">{title}</strong>
          )}

          {onLogModeChange && (isHeaderTight ? (
            <Select
              size="sm" aria-label="Traffic log mode" className={narrowFlows ? "min-h-9" : "h-7"}
              items={modes} value={logMode} onValueChange={next => { if (next) onLogModeChange(next); }}
              render={<button type="button" id="flows-mode-picker" />}
            />
          ) : (
            <SegmentedControl
              value={logMode}
              ariaLabel="Traffic log mode"
              onChange={onLogModeChange}
              buttonClassName="gap-0.5 text-[11px]"
              options={(leftHeaderAction
                ? modes.filter(m => m.value === "all" || m.value === "l7" || m.value === "dns" || m.value === logMode)
                : modes
              ).map(m => ({
                value: m.value,
                id: `flows-mode-${m.value}`,
                label: (
                  <>
                    <span>{m.shortLabel}</span>
                    {m.count > 0 && (
                      <span className="font-mono text-[9.5px] opacity-75 tabular-nums">{m.count}</span>
                    )}
                  </>
                ),
              }))}
            />
          ))}

          {!isL7Mode && !isDNSMode && state.selectedFlowIds.size > 0 && (
            <span
              data-flow-selection-bar="true"
              className="inline-flex h-6 items-center gap-1 rounded-md bg-kumo-info-tint px-1.5 text-[11px] font-medium text-kumo-info ring-1 ring-inset ring-kumo-brand/35"
            >
              <span className="tabular-nums">{state.selectedFlowIds.size} selected</span>
              <span className="h-3 w-px bg-kumo-brand/30" aria-hidden />
              <button
                id="flows-inspect-selected"
                type="button"
                onClick={inspectPrimarySelected}
                className="inline-flex cursor-pointer items-center gap-0.5 rounded px-1 py-0.5 font-semibold hover:bg-kumo-brand/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
                title="Open Unified Inspector for selected flow"
              >
                <EyeIcon size={11} aria-hidden />
                <span>Inspect</span>
              </button>
              <button
                id="flows-clear-selected"
                type="button"
                onClick={() => (onClearSelectionScope ? onClearSelectionScope() : store.clearSelectedFlows())}
                className="inline-flex cursor-pointer items-center gap-0.5 rounded px-1 py-0.5 hover:bg-kumo-brand/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
                title="Clear selection"
              >
                <span>Clear</span>
              </button>
            </span>
          )}

          {selectionScope && (
            <span
              data-selection-scope-chip
              className="inline-flex h-6 max-w-48 items-center gap-1 rounded-md bg-kumo-info-tint px-2 font-mono text-[11px] font-medium text-kumo-info ring-1 ring-inset ring-kumo-brand/35"
              title={`Selected: ${selectionScope.title ?? selectionScope.label}`}
            >
              <span className="truncate">
                Selected: {selectionScope.label}
                {!isL7Mode && !isDNSMode ? ` (${selectionMatchCount})` : ""}
              </span>
              {onClearSelectionScope && (
                <button
                  type="button"
                  data-clear-selection-scope
                  aria-label={`Clear selection scope ${selectionScope.label}`}
                  onClick={onClearSelectionScope}
                  className="inline-flex size-4 shrink-0 cursor-pointer items-center justify-center rounded hover:bg-kumo-brand/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
                >
                  <XIcon size={10} weight="bold" aria-hidden />
                </button>
              )}
            </span>
          )}

          <span
            className="observe-flows-counts inline-grid items-center text-[11px] text-kumo-subtle tabular-nums"
            data-flow-shown={isL7Mode ? visibleExchanges.length : isDNSMode ? visibleDNS.length : filteredFlows.length}
            data-flow-total={isL7Mode ? visibleExchanges.length : isDNSMode ? visibleDNS.length : serverTotalFlows}
            data-flow-active={isL7Mode || isDNSMode ? undefined : displayActiveCount}
          >
            <span className={`[grid-area:1/1] ${wrapCounts ? "flex flex-wrap gap-x-1.5 leading-[13px] *:whitespace-nowrap" : ""} ${pendingNewCount ? "invisible" : ""}`}>
              {isL7Mode ? (
                <>{visibleExchanges.length.toLocaleString()} shown</>
              ) : isDNSMode ? (
                <>{visibleDNS.length.toLocaleString()} queries</>
              ) : (
                <>
                  <span>{filteredFlows.length.toLocaleString()}{partialHistory && `/${serverTotalFlows.toLocaleString()}`}</span>
                  {wrapCounts ? " " : " · "}
                  <span>{displayActiveCount.toLocaleString()} {partialHistory ? "live" : "active"}</span>
                </>
              )}
            </span>
            {pendingNewCount > 0 && (
              <button
                id="flows-jump-latest"
                type="button"
                onClick={showPendingNewFlows}
                aria-label={`Show ${pendingNewCount.toLocaleString()} new ${pendingNewCount === 1 ? "flow" : "flows"}`}
                className="inline-flex h-7 cursor-pointer items-center gap-1 justify-self-start rounded font-semibold text-kumo-link [grid-area:1/1] hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
              >
                <ArrowUpIcon size={12} weight="bold" aria-hidden />
                Show {pendingNewCount.toLocaleString()} new
              </button>
            )}
          </span>
          {narrowFlows && !tabletToolbar && refreshButton}
        </div>

        <TooltipProvider>
          <div className="flex flex-wrap items-center gap-1.5">
            {!isL7Mode && !isDNSMode && (!touchSidebar || hasSelectedFlows || selectionScope || pinSelectedFirst) && (
              <Tooltip
                content="Show selected / highlighted flows at top"
                side="bottom"
                container={popupLayer}
                render={
                  <button
                    id="flows-pin-selected"
                    type="button"
                    aria-pressed={pinSelectedFirst}
                    onClick={() => setPinSelectedFirst(v => !v)}
                    className={`inline-flex h-7 cursor-pointer items-center gap-1 rounded-md font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                      isHeaderTight ? "px-1.5 text-[10.5px]" : "px-2 text-[11px]"
                    } ${
                      pinSelectedFirst
                        ? "bg-kumo-brand text-white shadow-xs"
                        : "bg-kumo-recessed text-kumo-badge-neutral-subtle ring-1 ring-inset ring-kumo-hairline hover:text-kumo-default"
                    }`}
                  />
                }
              >
                <ArrowUpIcon size={11} weight="bold" aria-hidden />
                <span className={touchSidebar ? "sr-only" : undefined}>Selected</span>
              </Tooltip>
            )}
            {!isL7Mode && !isDNSMode && (tabletToolbar ? (
              <Select
                size="sm" aria-label="Sort flows" items={SORT_ITEMS} value={sortMode}
                onValueChange={next => { if (next) setSortMode(next); }}
                render={<button type="button" id="flows-sort-picker" />}
              />
            ) : (
              <SegmentedControl
                value={sortMode}
                ariaLabel="Sort flows"
                onChange={setSortMode}
                buttonClassName={isHeaderTight ? "px-1.5 text-[10.5px]" : "px-2 text-[11px]"}
                options={SORT_MODES.map(sm => ({
                  value: sm.id,
                  id: `flows-sort-${sm.id}`,
                  label: sm.label,
                  title: sm.title,
                }))}
              />
            ))}
            {(!isHeaderTight || isL7Mode) && (!narrowFlows || tabletToolbar) && exportButton}
            {(!narrowFlows || tabletToolbar) && refreshButton}
            {headerAction}
          </div>
        </TooltipProvider>
      </div>

      {snapshotError && !snapshotError.cursor && <p className="px-2.5 py-1 text-xs text-kumo-danger" role="alert">{snapshotError.message}</p>}

      {/* Inline L7 Sub-Filter Strip when in L7 Mode */}
      {isL7Mode && (
        <div className="observe-l7-subfilters flex flex-wrap items-center gap-1.5 border-b border-kumo-hairline bg-kumo-recessed/35 px-2.5 py-2">
          <form className="min-w-0 flex-[1_1_10rem]" onSubmit={applyL7SearchSubmit}>
            <InputGroup size="sm" className="h-7 w-full overflow-hidden rounded-md">
              <InputGroup.Addon>
                <MagnifyingGlassIcon size={13} className="text-kumo-subtle" aria-hidden />
              </InputGroup.Addon>
              <InputGroup.Input
                id="observe-l7-search"
                aria-label="Search L7 host, path, or URL"
                placeholder="Host, path, content-type…"
                value={l7SearchDraft}
                onChange={e => handleL7SearchChange(e.target.value)}
                spellCheck={false}
                autoCapitalize="none"
                className="h-full text-xs"
              />
              {l7SearchDraft && (
                <InputGroup.Addon align="end" className="h-full pr-0.5">
                  <InputGroup.Button
                    type="button"
                    variant="ghost"
                    aria-label="Clear L7 search"
                    className="h-6 rounded-sm px-1 text-kumo-subtle hover:text-kumo-default"
                    onClick={() => {
                      if (searchDebounceRef.current !== null) {
                        clearTimeout(searchDebounceRef.current);
                        searchDebounceRef.current = null;
                      }
                      setL7SearchDraft("");
                      store.patchL7Filter({ search: undefined });
                    }}
                  >
                    <XIcon size={11} aria-hidden />
                  </InputGroup.Button>
                </InputGroup.Addon>
              )}
            </InputGroup>
          </form>

          <div className="w-28">
            <Select
              size="sm"
              aria-label="Filter by HTTP method"
              className="w-full"
              value={activeMethod}
              items={METHOD_ITEMS}
              onValueChange={val => {
                if (typeof val !== "string") return;
                store.patchL7Filter({ methods: val === "all" ? undefined : [val] });
              }}
              render={<button type="button" id="observe-l7-method" />}
            />
          </div>

          <div className="w-32">
            <Select
              size="sm"
              aria-label="Filter by status class"
              className="w-full"
              value={activeStatusClass}
              items={STATUS_CLASS_ITEMS}
              onValueChange={val => {
                if (typeof val !== "string") return;
                const range = statusRangeForClass(val as L7StatusClass);
                store.patchL7Filter({ status_min: range.status_min, status_max: range.status_max });
              }}
              render={<button type="button" id="observe-l7-status" />}
            />
          </div>

          <div className="w-28">
            <Select
              size="sm"
              aria-label="Filter by L7 protocol"
              className="w-full"
              value={activeProtocol}
              items={PROTOCOL_ITEMS}
              onValueChange={val => {
                if (typeof val !== "string") return;
                store.patchL7Filter({
                  protocols: val === "all" ? undefined : [val as NonNullable<L7Filter["protocols"]>[number]],
                });
              }}
              render={<button type="button" id="observe-l7-protocol" />}
            />
          </div>

          <Button
            id="observe-l7-mutated-only"
            type="button"
            size="sm"
            variant={state.l7Filter.mutated_only ? "primary" : "secondary"}
            className="h-7 rounded-md px-2 text-xs"
            onClick={() => store.patchL7Filter({ mutated_only: !state.l7Filter.mutated_only || undefined })}
          >
            Mutated
          </Button>

          {state.l7Filter.flow_id ? (
            <span className="inline-flex items-center gap-1 rounded-md bg-kumo-control px-2 py-0.5 font-mono text-xs text-kumo-default ring-1 ring-inset ring-kumo-line">
              <span>flow:#{state.l7Filter.flow_id}</span>
              <button
                type="button"
                aria-label="Clear flow filter"
                className="inline-flex size-4 cursor-pointer items-center justify-center rounded text-kumo-subtle hover:text-kumo-default"
                onClick={() => store.patchL7Filter({ flow_id: undefined })}
              >
                <XIcon size={10} weight="bold" aria-hidden />
              </button>
            </span>
          ) : null}
        </div>
      )}

      {/* Inline DNS Sub-Filter Strip when in DNS Mode */}
      {isDNSMode && (
        <div className="observe-dns-subfilters flex flex-wrap items-center gap-1.5 border-b border-kumo-hairline bg-kumo-recessed/35 px-2.5 py-2">
          <form className="min-w-0 flex-[1_1_10rem]" onSubmit={applyDNSSearchSubmit}>
            <InputGroup size="sm" className="h-7 w-full overflow-hidden rounded-md">
              <InputGroup.Addon>
                <MagnifyingGlassIcon size={13} className="text-kumo-subtle" aria-hidden />
              </InputGroup.Addon>
              <InputGroup.Input
                id="observe-dns-search"
                aria-label="Search DNS domain, answer IP, CNAME, or upstream"
                placeholder="Domain, IP, CNAME, upstream…"
                value={dnsSearchDraft}
                onChange={e => handleDNSSearchChange(e.target.value)}
                spellCheck={false}
                autoCapitalize="none"
                className="h-full text-xs"
              />
              {dnsSearchDraft && (
                <InputGroup.Addon align="end" className="h-full pr-0.5">
                  <InputGroup.Button
                    type="button"
                    variant="ghost"
                    aria-label="Clear DNS search"
                    className="h-6 rounded-sm px-1 text-kumo-subtle hover:text-kumo-default"
                    onClick={() => {
                      if (dnsSearchDebounceRef.current !== null) {
                        clearTimeout(dnsSearchDebounceRef.current);
                        dnsSearchDebounceRef.current = null;
                      }
                      setDnsSearchDraft("");
                      store.patchDNSFilter({ search: undefined });
                    }}
                  >
                    <XIcon size={11} aria-hidden />
                  </InputGroup.Button>
                </InputGroup.Addon>
              )}
            </InputGroup>
          </form>

          <div className="w-28">
            <Select
              size="sm"
              aria-label="Filter by DNS record type"
              className="w-full"
              value={activeDNSQType}
              items={DNS_QTYPE_ITEMS}
              onValueChange={val => {
                if (typeof val !== "string") return;
                store.patchDNSFilter({ qtype: val === "all" ? undefined : val });
              }}
              render={<button type="button" id="observe-dns-qtype" />}
            />
          </div>

          <div className="w-32">
            <Select
              size="sm"
              aria-label="Filter by DNS RCODE"
              className="w-full"
              value={activeDNSRCode}
              items={DNS_RCODE_ITEMS}
              onValueChange={val => {
                if (typeof val !== "string") return;
                store.patchDNSFilter({ rcode: val === "all" ? undefined : val });
              }}
              render={<button type="button" id="observe-dns-rcode" />}
            />
          </div>
        </div>
      )}

      {/* Size containment keeps virtualized rows out of the stacked pane's minimum height. */}
        <div
          className="relative flex min-h-48 flex-1 flex-col overflow-hidden"
          onPointerMove={previewRow}
          onPointerEnter={event => { if (event.pointerType !== "touch") setTableHovered(true); }}
          onPointerLeave={() => {
            setTableHovered(false);
            hoverPoint.current = null;
            onHoverFlowChange?.(null);
          }}
        >
          <div
            ref={bindFlowList}
            onPointerDownCapture={event => {
              touchedRowField.current = event.pointerType === "touch" ? document.elementFromPoint(event.clientX, event.clientY) : null;
            }}
            onClickCapture={routeFlowTap}
            tabIndex={0}
            role="region"
            aria-label={isL7Mode ? "Scrollable L7 exchanges table" : isDNSMode ? "Scrollable DNS queries table" : "Scrollable flows list"}
            onScroll={handleScroll}
            onKeyDown={handleKeyDown}
            onClick={event => {
              const target = event.target as HTMLElement | null;
              if (target?.closest("tr, button, input, a, [data-flows-context-menu]")) return;
              if (onClearSelectionScope) onClearSelectionScope();
              else store.clearSelectedFlows();
            }}
            className={`observe-flows-scroll relative min-h-48 flex-1 [contain:strict] [overflow-anchor:none] overflow-auto overscroll-contain focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-kumo-brand ${hasRows ? "" : "flex flex-col"}`}
          >
          {!hasRows ? (
            <div className="grid flex-1 place-items-center p-6">
              <Empty
                size="sm"
                title={
                  isL7Mode
                    ? "No L7 exchanges captured"
                    : isDNSMode
                      ? "No DNS queries observed"
                      : "No matching flows"
                }
                description={
                  isL7Mode
                    ? "Check L7 Inspect in Capture settings or adjust filters. WebSocket and streaming gRPC exchanges appear after they finish."
                    : isDNSMode
                      ? "Waiting for DNS queries from clients or adjust the QType / RCODE / search filters above."
                      : historyLimitReached
                        ? "Narrow the filters to browse older matching flows."
                        : olderCursor
                        ? "No matches on the loaded pages. Load older flows to keep searching."
                        : state.streamStatus === "live"
                          ? "Waiting for matching network traffic. Adjust filters or toggle Kernel flows above."
                          : "Start or resume the live stream, or load a flow snapshot."
                }
              />
              {isL7Mode && onLogModeChange && (
                <Button type="button" size="sm" variant="secondary" className="mx-auto mt-2" onClick={() => onLogModeChange("all")}>
                  Show L4 flows
                </Button>
              )}
            </div>
          ) : (
          <div key={logMode} className="ui-panel-enter min-w-0">
          {isDNSMode ? (
            <Table
              layout="fixed"
              className={`${useCompactColumns ? "min-w-0 [&_td]:px-1.5 [&_td]:py-1 [&_th]:px-1.5 [&_th]:py-1.5" : "min-w-0 [&_td]:px-2 [&_td]:py-1.5 [&_th]:px-2 [&_th]:py-2"} w-full text-xs [&_th]:whitespace-nowrap`}
            >
              {useCompactColumns ? (
                <colgroup>
                  <col className="w-[4rem]" />
                  <col />
                  <col className="w-[4.75rem]" />
                  <col className="w-[3.75rem]" />
                </colgroup>
              ) : (
                <colgroup>
                  <col className="w-[5.25rem]" />
                  <col className="w-[4.25rem]" />
                  <col />
                  <col className="w-[6rem]" />
                  <col className="w-[22%]" />
                  <col className="w-[15%]" />
                  <col className="w-[4.75rem]" />
                </colgroup>
              )}
              <Table.Header variant="compact" sticky>
                <Table.Row>
                  <Table.Head className="whitespace-nowrap">Time</Table.Head>
                  {!useCompactColumns && <Table.Head className="whitespace-nowrap">QType</Table.Head>}
                  <Table.Head className="whitespace-nowrap">
                    {useCompactColumns ? "QName · Client / CNAME" : "QName + CNAME / Client"}
                  </Table.Head>
                  <Table.Head className="whitespace-nowrap">RCODE</Table.Head>
                  {!useCompactColumns && <Table.Head className="whitespace-nowrap">Answers / IPs</Table.Head>}
                  {!useCompactColumns && <Table.Head className="whitespace-nowrap">Upstream</Table.Head>}
                  <Table.Head className="whitespace-nowrap text-right">Latency</Table.Head>
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {topSpacer > 0 && (
                  <tr aria-hidden="true">
                    <td colSpan={useCompactColumns ? 4 : 7} className="p-0" style={{ height: topSpacer }} />
                  </tr>
                )}
                {windowDNS.map((q, idx) => {
                  const selected = q.id === state.selectedDNSId;
                  const rcodeMeta = dnsRcodeBadgeMeta(q.rcode);
                  const answersSummary =
                    q.answer_ips?.length
                      ? q.answer_ips.join(", ")
                      : q.answers?.length
                        ? q.answers.map(a => a.value).join(", ")
                        : q.error || "—";
                  const clientLabel = q.hostname || q.client_ip || q.client_mac || "";
                  return (
                    <Table.Row
                      key={idx}
                      variant={selected ? "selected" : "default"}
                      data-dns-id={q.id}
                      className="cursor-pointer hover:bg-kumo-tint"
                      style={{ height: rowHeight }}
                      onMouseDown={e => {
                        if (e.detail >= 2 || e.shiftKey) e.preventDefault();
                      }}
                      onClick={() => store.selectDNS(selected ? null : q.id)}
                    >
                      <Table.Cell className="whitespace-nowrap font-mono text-[11px] tabular-nums text-kumo-subtle">
                        <div className="leading-tight">
                          <div>{formatClock(q.timestamp)}</div>
                          {useCompactColumns && (
                            <div className="text-[10px] uppercase text-kumo-subtle">{q.qtype}</div>
                          )}
                        </div>
                      </Table.Cell>
                      {!useCompactColumns && (
                        <Table.Cell className="whitespace-nowrap">
                          <Badge variant="outline" className="font-mono">
                            {q.qtype}
                          </Badge>
                        </Table.Cell>
                      )}
                      <Table.Cell className="truncate" title={q.qname}>
                        <div className="min-w-0 leading-tight">
                          <div className="flex items-center gap-1 truncate">
                            <span className="truncate font-mono font-medium text-kumo-default">{q.qname}</span>
                            {q.cache_hit && (
                              <span className="shrink-0 rounded bg-kumo-info-tint px-1 py-0 font-mono text-[9.5px] font-semibold text-kumo-info">
                                cache
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 truncate font-mono text-[10.5px] text-kumo-subtle">
                            {q.cnames?.length ? `→ ${q.cnames[q.cnames.length - 1]}` : ""}
                            {q.cnames?.length && (clientLabel || answersSummary !== "—") ? " · " : ""}
                            {useCompactColumns ? answersSummary : clientLabel || q.protocol.toUpperCase()}
                          </div>
                        </div>
                      </Table.Cell>
                      <Table.Cell className="whitespace-nowrap">
                        <Badge
                          variant={rcodeMeta.variant}
                          className={`font-mono ${rcodeMeta.warningText ? "text-kumo-default" : ""}`}
                        >
                          {q.rcode}
                        </Badge>
                      </Table.Cell>
                      {!useCompactColumns && (
                        <Table.Cell className="truncate font-mono text-kumo-subtle" title={answersSummary}>
                          {answersSummary}
                        </Table.Cell>
                      )}
                      {!useCompactColumns && (
                        <Table.Cell
                          className="truncate font-mono text-kumo-subtle"
                          title={q.upstream || q.outbound || q.protocol}
                        >
                          {q.upstream || q.outbound || q.protocol}
                        </Table.Cell>
                      )}
                      <Table.Cell className="whitespace-nowrap text-right font-mono tabular-nums text-kumo-subtle">
                        {formatMs(q.duration_ms)}
                      </Table.Cell>
                    </Table.Row>
                  );
                })}
                {bottomSpacer > 0 && (
                  <tr aria-hidden="true">
                    <td colSpan={useCompactColumns ? 4 : 7} className="p-0" style={{ height: bottomSpacer }} />
                  </tr>
                )}
              </Table.Body>
            </Table>
          ) : isL7Mode ? (
            <Table
              layout="fixed"
              className={`${useCompactColumns ? "min-w-0 [&_td]:px-1.5 [&_td]:py-1 [&_th]:px-1.5 [&_th]:py-1.5" : "min-w-0 [&_td]:px-2 [&_td]:py-1.5 [&_th]:px-2 [&_th]:py-2"} w-full text-xs [&_th]:whitespace-nowrap`}
            >
              {useCompactColumns ? (
                <colgroup>
                  <col className="w-[4rem]" />
                  <col className="w-[3.25rem]" />
                  <col />
                  <col className="w-[3.5rem]" />
                  <col className="w-[3.75rem]" />
                </colgroup>
              ) : (
                <colgroup>
                  <col className="w-[5.75rem]" />
                  <col className="w-[4.5rem]" />
                  <col className="w-[4.25rem]" />
                  <col />
                  <col className="w-[4.5rem]" />
                  <col className="w-[5rem]" />
                  <col className="w-[8rem]" />
                  <col className="w-[5rem]" />
                </colgroup>
              )}
              <Table.Header variant="compact" sticky>
                <Table.Row>
                  <Table.Head className="whitespace-nowrap">Time</Table.Head>
                  {!useCompactColumns && <Table.Head className="whitespace-nowrap">Method</Table.Head>}
                  <Table.Head className="whitespace-nowrap">Status</Table.Head>
                  <Table.Head className="whitespace-nowrap">Host + Path</Table.Head>
                  <Table.Head className="whitespace-nowrap">Proto</Table.Head>
                  {!useCompactColumns && <Table.Head className="whitespace-nowrap">Plugin</Table.Head>}
                  {!useCompactColumns && <Table.Head className="whitespace-nowrap text-right">Size ↑/↓</Table.Head>}
                  <Table.Head className="whitespace-nowrap text-right">Latency</Table.Head>
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {topSpacer > 0 && (
                  <tr aria-hidden="true">
                    <td colSpan={useCompactColumns ? 5 : 8} className="p-0" style={{ height: topSpacer }} />
                  </tr>
                )}
                {windowExchanges.map((ex, idx) => {
                  const selected = ex.id === state.selectedL7Id;
                  const statusInfo = classifyStatus(ex.status, ex.outcome);
                  const protoLabel = formatProtocolLabel(ex);
                  return (
                    <Table.Row
                      key={idx}
                      variant={selected ? "selected" : "default"}
                      data-l7-id={ex.id}
                      className="cursor-pointer hover:bg-kumo-tint"
                      style={{ height: rowHeight }}
                      data-linked-flow-id={flowByFlowId.get(ex.flow_id)?.id}
                      onMouseDown={e => {
                        if (e.detail >= 2 || e.shiftKey) e.preventDefault();
                      }}
                      onClick={() => {
                        store.selectL7(ex.id);
                        onSelectExchange?.(ex, flowByFlowId.get(ex.flow_id));
                      }}
                    >
                      <Table.Cell className="whitespace-nowrap font-mono text-[11px] tabular-nums text-kumo-subtle">
                        {useCompactColumns ? formatClock(ex.started_at) : formatTimeMs(ex.started_at)}
                      </Table.Cell>
                      {!useCompactColumns && (
                        <Table.Cell className="truncate font-mono font-semibold text-kumo-default">
                          {ex.method}
                        </Table.Cell>
                      )}
                      <Table.Cell className="whitespace-nowrap">
                        <Badge
                          variant={statusInfo.variant}
                          className={`max-w-full px-1.5 text-center font-mono text-xs/3 whitespace-normal tabular-nums ${statusInfo.warningText ? "text-kumo-default" : ""}`}
                        >
                          {statusInfo.label}
                        </Badge>
                      </Table.Cell>
                      <Table.Cell className="truncate" title={ex.url || `${ex.host}${ex.path}`}>
                        {useCompactColumns ? (
                          <div className="min-w-0 leading-tight">
                            <div className="flex items-center gap-1 truncate">
                              <span className="font-mono font-semibold text-kumo-default">{ex.method}</span>
                              <span className="truncate font-medium text-kumo-default">{ex.host}</span>
                            </div>
                            <div className="truncate font-mono text-[10.5px] text-kumo-subtle">{ex.path}</div>
                          </div>
                        ) : (
                          <>
                            <span className="font-medium text-kumo-default">{ex.host}</span>
                            <span className="font-mono text-kumo-subtle">{ex.path}</span>
                          </>
                        )}
                      </Table.Cell>
                      <Table.Cell className="whitespace-nowrap">
                        <Badge variant="outline" className="font-mono">
                          {protoLabel}
                        </Badge>
                      </Table.Cell>
                      {!useCompactColumns && (
                        <Table.Cell className="whitespace-nowrap">
                          {ex.local_response ? (
                            <Badge variant="warning" className="text-kumo-default">Local</Badge>
                          ) : ex.plugin_mutated ? (
                            <Badge variant="info">Mutated</Badge>
                          ) : (
                            <span className="text-kumo-subtle">—</span>
                          )}
                        </Table.Cell>
                      )}
                      {!useCompactColumns && (
                        <Table.Cell className="whitespace-nowrap text-right font-mono tabular-nums text-kumo-subtle">
                          ↑{bytes(ex.request_bytes)} ↓{bytes(ex.response_bytes)}
                        </Table.Cell>
                      )}
                      <Table.Cell className="whitespace-nowrap text-right font-mono tabular-nums text-kumo-subtle">
                        {formatMs(ex.duration_ms)}
                      </Table.Cell>
                    </Table.Row>
                  );
                })}
                {bottomSpacer > 0 && (
                  <tr aria-hidden="true">
                    <td colSpan={useCompactColumns ? 5 : 8} className="p-0" style={{ height: bottomSpacer }} />
                  </tr>
                )}
              </Table.Body>
            </Table>
          ) : useCompactColumns ? (
            <Table
              layout="fixed"
              className={`w-full min-w-0 text-xs [&_td]:px-1.5 [&_th]:whitespace-nowrap [&_th]:px-1.5 [&_th]:py-1.5 ${narrowFlows && !touchSidebar ? "[&_td]:py-1" : "[&_td]:py-0.5"}`}
            >
              <colgroup>
                <col style={{ width: `${checkboxWidth}px` }} />
                {!narrowFlows && <col style={{ width: `${resolvedCompactCols.time}px` }} />}
                <col />
                {!narrowFlows && <col style={{ width: `${resolvedCompactCols.route}px` }} />}
                <col style={{ width: touchSidebar ? 78 : narrowFlows ? 56 : resolvedCompactCols.traffic }} />
              </colgroup>
              <Table.Header variant="compact" sticky>
                <Table.Row>
                  {selectionHeader}
                  {narrowFlows ? (
                    <>
                      <Table.Head>Connection</Table.Head>
                      <Table.Head className="text-right">{touchSidebar ? "Traffic" : "Details"}</Table.Head>
                    </>
                  ) : (
                    <>
                      <Table.Head className="relative whitespace-nowrap" style={{ width: `${resolvedCompactCols.time}px` }}>
                        Time
                        {renderColResizeHandle("compact-time", "Time", "compact")}
                      </Table.Head>
                      <Table.Head className="relative whitespace-nowrap">
                        Source → Dest
                        {renderColResizeHandle("compact-src-dst", "Source and Route", "compact")}
                      </Table.Head>
                      <Table.Head className="relative whitespace-nowrap" style={{ width: `${resolvedCompactCols.route}px` }}>
                        Route
                        {renderColResizeHandle("compact-route", "Route and Traffic", "compact")}
                      </Table.Head>
                      <Table.Head className="whitespace-nowrap pr-3.5 text-right" style={{ width: `${resolvedCompactCols.traffic}px` }}>
                        Traffic
                      </Table.Head>
                    </>
                  )}
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {topSpacer > 0 && (
                  <tr aria-hidden="true">
                    <td colSpan={narrowFlows ? 3 : 5} className="p-0" style={{ height: topSpacer }} />
                  </tr>
                )}
                {windowFlows.map((flow, idx) => {
                  const selected = state.selectedFlowIds.has(flow.id);
                  const selectionMatched = Boolean(selectionMatcher?.(flow));
                  const nextFlow = visibleFlows[startIndex + idx + 1];
                  const selectionGroupEnd = selectionMatched && Boolean(nextFlow) && !selectionMatcher?.(nextFlow!);
                  const hoverMatched = !selected && !selectionMatched && hoverMatcher ? hoverMatcher(flow) : false;
                  const flowL7s = l7ByFlowId.get(flow.flow_id);
                  return (
                    <FlowRow
                      key={idx}
                      flow={flow}
                      compact
                      narrow={narrowFlows}
                      touchSidebar={touchSidebar}
                      rowHeight={rowHeight}
                      selected={selected}
                      current={flow.id === currentFlowId}
                      selectionMatched={selectionMatched}
                      selectionGroupEnd={selectionGroupEnd}
                      hoverMatched={hoverMatched}
                      firstL7={flowL7s?.[0]}
                      l7Count={flowL7s?.length ?? 0}
                      onRowClick={handleFlowRowClick}
                      onRowContextMenu={handleFlowRowContextMenu}
                      onCheckboxToggle={handleFlowCheckboxToggle}
                      onInspectFlow={handleInspectFlow}
                      onSelectL7={handleSelectRowL7}
                    />
                  );
                })}
                {bottomSpacer > 0 && (
                  <tr aria-hidden="true">
                    <td colSpan={narrowFlows ? 3 : 5} className="p-0" style={{ height: bottomSpacer }} />
                  </tr>
                )}
              </Table.Body>
            </Table>
          ) : (
            /* Rich width-adaptive Traffic Log (>= 680px) with multi-select checkbox, readable Rule, Route & draggable column resizers */
            <Table
              layout="fixed"
              className="w-full min-w-0 text-xs [&_td]:px-2 [&_td]:py-1 [&_th]:whitespace-nowrap [&_th]:px-2 [&_th]:py-1.5"
            >
              <colgroup>
                <col style={{ width: `${checkboxWidth}px` }} />
                <col style={{ width: `${resolvedWideCols.time}px` }} />
                <col style={{ width: `${resolvedWideCols.source}px` }} />
                <col />
                <col style={{ width: `${resolvedWideCols.rule}px` }} />
                <col style={{ width: `${resolvedWideCols.route}px` }} />
                <col style={{ width: `${resolvedWideCols.traffic}px` }} />
              </colgroup>
              <Table.Header variant="compact" sticky>
                <Table.Row>
                  {selectionHeader}
                  <Table.Head className="relative whitespace-nowrap" style={{ width: `${resolvedWideCols.time}px` }}>
                    Time
                    {renderColResizeHandle("wide-time", "Time", "wide")}
                  </Table.Head>
                  <Table.Head className="relative whitespace-nowrap" style={{ width: `${resolvedWideCols.source}px` }}>
                    Source
                    {renderColResizeHandle("wide-source", "Source", "wide")}
                  </Table.Head>
                  <Table.Head className="relative whitespace-nowrap">
                    Destination
                    {renderColResizeHandle("wide-dest", "Destination and Rule", "wide")}
                  </Table.Head>
                  <Table.Head className="relative whitespace-nowrap" style={{ width: `${resolvedWideCols.rule}px` }}>
                    Rule
                    {renderColResizeHandle("wide-rule", "Rule and Route", "wide")}
                  </Table.Head>
                  <Table.Head className="relative whitespace-nowrap" style={{ width: `${resolvedWideCols.route}px` }}>
                    Route
                    {renderColResizeHandle("wide-route", "Route and Traffic", "wide")}
                  </Table.Head>
                  <Table.Head className="whitespace-nowrap pr-3.5 text-right" style={{ width: `${resolvedWideCols.traffic}px` }}>
                    Traffic
                  </Table.Head>
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {topSpacer > 0 && (
                  <tr aria-hidden="true">
                    <td colSpan={7} className="p-0" style={{ height: topSpacer }} />
                  </tr>
                )}
                {windowFlows.map((flow, idx) => {
                  const selected = state.selectedFlowIds.has(flow.id);
                  const selectionMatched = Boolean(selectionMatcher?.(flow));
                  const nextFlow = visibleFlows[startIndex + idx + 1];
                  const selectionGroupEnd = selectionMatched && Boolean(nextFlow) && !selectionMatcher?.(nextFlow!);
                  const hoverMatched = !selected && !selectionMatched && hoverMatcher ? hoverMatcher(flow) : false;
                  const flowL7s = l7ByFlowId.get(flow.flow_id);
                  return (
                    <FlowRow
                      key={idx}
                      flow={flow}
                      compact={false}
                      rowHeight={rowHeight}
                      selected={selected}
                      current={flow.id === currentFlowId}
                      selectionMatched={selectionMatched}
                      selectionGroupEnd={selectionGroupEnd}
                      hoverMatched={hoverMatched}
                      firstL7={flowL7s?.[0]}
                      l7Count={flowL7s?.length ?? 0}
                      onRowClick={handleFlowRowClick}
                      onRowContextMenu={handleFlowRowContextMenu}
                      onCheckboxToggle={handleFlowCheckboxToggle}
                      onInspectFlow={handleInspectFlow}
                      onSelectL7={handleSelectRowL7}
                    />
                  );
                })}
                {bottomSpacer > 0 && (
                  <tr aria-hidden="true">
                    <td colSpan={7} className="p-0" style={{ height: bottomSpacer }} />
                  </tr>
                )}
              </Table.Body>
            </Table>
          )}
          </div>
          )}
          {historyLimitReached ? (
            <div className="grid shrink-0 justify-items-center border-t border-kumo-hairline px-2 py-1 [overflow-anchor:none]">
              <span className="inline-flex min-h-11 items-center text-xs text-kumo-subtle sm:min-h-8" role="status">
                Browser limit reached ({MAX_FLOWS.toLocaleString()} flows). Narrow the filters to browse older flows.
              </span>
            </div>
          ) : olderCursor ? (
            <div className="grid shrink-0 justify-items-center gap-1 border-t border-kumo-hairline px-2 py-1 [overflow-anchor:none]">
              {snapshotError?.cursor === olderCursor && (
                <p role="alert" className="text-xs text-kumo-danger">{snapshotError.message}</p>
              )}
              <Button
                id="flows-load-older"
                type="button"
                size="sm"
                variant="ghost"
                className="min-h-11 rounded-md px-4 text-xs sm:min-h-8"
                aria-disabled={loading !== null}
                onClick={event => void reloadSnapshot(olderCursor, event.currentTarget)}
              >
                {loading === "history" ? "Loading older flows…" : "Load older flows"}
              </Button>
            </div>
          ) : !isL7Mode && !isDNSMode && totalHeight > viewportHeight && (
            <div className="grid justify-items-center border-t border-kumo-hairline px-2 py-1 [overflow-anchor:none]">
              <span className="inline-flex min-h-11 items-center text-xs text-kumo-subtle sm:min-h-8">End of history</span>
            </div>
          )}
          </div>

          {/* Inline DNS detail & 1-click flow correlation actions when a DNS row is selected */}
          {isDNSMode && selectedDNS && (
            <div
              id="observe-dns-detail-strip"
              className="grid gap-2 border-t border-kumo-line bg-kumo-recessed/55 px-3 py-2.5 text-xs"
              aria-label="Selected DNS query details"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                  <Badge variant="outline" className="font-mono">{selectedDNS.qtype}</Badge>
                  <span className="truncate font-mono font-semibold text-kumo-default">{selectedDNS.qname}</span>
                  <Badge
                    variant={dnsRcodeBadgeMeta(selectedDNS.rcode).variant}
                    className={`font-mono ${dnsRcodeBadgeMeta(selectedDNS.rcode).warningText ? "text-kumo-default" : ""}`}
                  >
                    {selectedDNS.rcode}
                  </Badge>
                  {selectedDNS.cache_hit && <Badge variant="info">Cache hit</Badge>}
                </div>
                <button
                  type="button"
                  aria-label="Close DNS details"
                  onClick={() => store.selectDNS(null)}
                  className="inline-flex size-5 cursor-pointer items-center justify-center rounded text-kumo-subtle hover:text-kumo-default"
                >
                  <XIcon size={12} aria-hidden />
                </button>
              </div>

              {selectedDNS.cnames && selectedDNS.cnames.length > 0 && (
                <p className="truncate font-mono text-[11px] text-kumo-subtle">
                  CNAME: {selectedDNS.qname} → {selectedDNS.cnames.join(" → ")}
                </p>
              )}

              {selectedDNS.answers && selectedDNS.answers.length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {selectedDNS.answers.map((ans, idx) => (
                    <span
                      key={`${ans.type}:${ans.value}:${idx}`}
                      className="inline-flex items-center gap-1 rounded bg-kumo-base px-1.5 py-0.5 font-mono text-[10.5px] ring ring-kumo-hairline"
                    >
                      <span className="text-kumo-subtle">{ans.type}</span>
                      <span className="text-kumo-default">{ans.value}</span>
                      <span className="text-[10px] text-kumo-subtle tabular-nums">TTL {ans.ttl}s</span>
                    </span>
                  ))}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-kumo-subtle">
                <span className="truncate font-mono">
                  {[
                    selectedDNS.hostname || selectedDNS.client_ip,
                    selectedDNS.upstream ? `${selectedDNS.protocol.toUpperCase()} ${selectedDNS.upstream}` : selectedDNS.protocol.toUpperCase(),
                    selectedDNS.outbound ? `via ${selectedDNS.outbound}` : "",
                    formatMs(selectedDNS.duration_ms),
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </span>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    id="dns-filter-flows-domain"
                    type="button"
                    size="sm"
                    variant="secondary"
                    onClick={() => onFilterFlowsByDNS?.({ domains: [exactDomainFilter(selectedDNS.qname)] })}
                  >
                    <FunnelIcon size={11} aria-hidden />
                    Filter flows by Domain
                  </Button>
                  {selectedDNS.answer_ips && selectedDNS.answer_ips.length > 0 && (
                    <Button
                      id="dns-filter-flows-ip"
                      type="button"
                      size="sm"
                      variant="secondary"
                      onClick={() => onFilterFlowsByDNS?.({ dest_ips: [selectedDNS.answer_ips![0]!] })}
                    >
                      <FunnelIcon size={11} aria-hidden />
                      Filter flows by IP
                    </Button>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>

      {/* Unified Right-Click Filter / Exclude / Action Context Menu for Traffic Log rows (Kumo DropdownMenu) */}
      {flowContextMenu && (
        <FlowRowContextMenu
          menu={flowContextMenu}
          onClose={() => setFlowContextMenu(null)}
          onInspect={() => {
            const target = flowContextMenu.flow;
            setFlowContextMenu(null);
            onSelectFlow(target);
          }}
          onFilter={applyFlowContextFilter}
        />
      )}
    </section>
  );
}

function buildFlowSourceFilterPatch(flow: FlowRecord): { label: string; patch: Partial<FlowFilter> } | null {
  if (isInboundFlow(flow)) {
    return flow.source_ip ? { label: flow.source_ip, patch: { source_ips: [flow.source_ip] } } : null;
  }
  if (flow.mac) {
    return { label: flow.hostname || flow.mac, patch: { device_ids: [flow.mac.toLowerCase()] } };
  }
  if (flow.process_name) {
    return { label: flow.process_name, patch: { processes: [flow.process_name] } };
  }
  if (flow.source_ip) {
    return { label: flow.source_ip, patch: { source_ips: [flow.source_ip] } };
  }
  return null;
}

function buildFlowDestFilterPatch(flow: FlowRecord): { label: string; patch: Partial<FlowFilter> } | null {
  const dom = flowDomainLabel(flow);
  if (dom) {
    return { label: dom, patch: { domains: [exactDomainFilter(dom)] } };
  }
  if (flow.dest_ip) {
    const label = isInboundFlow(flow) ? flow.hostname || flow.process_name || flow.dest_ip : flow.dest_ip;
    return { label, patch: { dest_ips: [flow.dest_ip] } };
  }
  return null;
}

function buildFlowOutboundFilterPatch(flow: FlowRecord): { label: string; patch: Partial<FlowFilter> } | null {
  if (flow.verdict === "block") {
    return { label: "block", patch: { verdicts: ["block"] } };
  }
  if (flow.verdict === "direct") {
    return {
      label: flow.datapath === "userspace" ? "direct (userspace)" : "direct (kernel)",
      patch: { verdicts: ["direct"], datapaths: [flow.datapath === "userspace" ? "userspace" : "kernel"] },
    };
  }
  if (flow.node_id) {
    return { label: flow.node_name || flow.node_id, patch: { nodes: [flow.node_id] } };
  }
  if (flow.outbound) {
    return { label: flow.outbound, patch: { outbounds: [flow.outbound] } };
  }
  return null;
}

interface FlowMenuTarget {
  x: number;
  y: number;
  flow: FlowRecord;
  label?: string;
  value?: string;
}

function FlowRowContextMenu({
  menu,
  onClose,
  onInspect,
  onFilter,
}: {
  menu: FlowMenuTarget;
  onClose: () => void;
  onInspect: () => void;
  onFilter: (patch: Partial<FlowFilter>, exclude: boolean) => void;
}) {
  const { flow } = menu;
  const srcInfo = buildFlowSourceFilterPatch(flow);
  const dstInfo = buildFlowDestFilterPatch(flow);
  const outInfo = buildFlowOutboundFilterPatch(flow);
  const ruleExpr = (flow.rule?.expression || flow.rule?.policy || "").trim();
  const readableRule = ruleExpr ? formatRuleReadable(ruleExpr) : "";
  const ruleFilterPatch: Partial<FlowFilter> | null = flow.rule && ruleExpr
    ? {
        rule: {
          generation: flow.rule.generation,
          policy: flow.rule.policy ?? "",
          ...(flow.rule.rule_id ? { id: flow.rule.rule_id } : {}),
          ...(flow.rule.expression ? { expression: flow.rule.expression } : {}),
        },
      }
    : ruleExpr
      ? { search: ruleExpr }
      : null;
  const dstCopy = flow.domain || flow.sni || flow.dest_ip;
  const address = menu.label?.startsWith("source") ? flow.source_ip
    : menu.label === "destination endpoint" ? flow.dest_ip : undefined;
  const [manualCopy, setManualCopy] = useState<{ value: string } | null>(null);
  const manualCopyInput = useRef<HTMLInputElement>(null);
  useEffect(() => setManualCopy(null), [menu]);
  useEffect(() => {
    if (!manualCopy) return;
    // The menu finishes focusing the activated item before the next paint.
    const frame = requestAnimationFrame(() => manualCopyInput.current?.select());
    return () => cancelAnimationFrame(frame);
  }, [manualCopy]);
  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      onClose();
    } catch {
      setManualCopy({ value });
    }
  }

  const virtualAnchor = useMemo(
    () => ({
      getBoundingClientRect: () => DOMRect.fromRect({ x: menu.x, y: menu.y, width: 1, height: 1 }),
    }),
    [menu.x, menu.y],
  );
  const portalContainer = typeof document !== "undefined" ? document.getElementById("popup-layer") ?? document.body : undefined;

  return (
    <DropdownMenu
      open
      modal={false}
      onOpenChange={next => {
        if (!next) onClose();
      }}
    >
      <DropdownMenu.Portal container={portalContainer}>
        <DropdownMenu.Positioner
          anchor={virtualAnchor}
          side="bottom"
          align="start"
          sideOffset={2}
          positionMethod="fixed"
          className="z-50"
        >
          <DropdownMenu.Popup
            data-flows-context-menu="true"
            aria-label={`Actions for flow ${dstCopy}`}
            onContextMenu={e => {
              e.preventDefault();
              onClose();
            }}
            className="w-62 max-w-[calc(100vw-16px)] p-1 text-xs"
          >
            <div className="truncate border-b border-kumo-hairline px-2 py-1.5 font-mono text-[11px] font-semibold text-kumo-subtle">
              {dstCopy}
            </div>
            <div className="grid grid-cols-1 gap-0.5 pt-1">
              {menu.label && menu.value && (
                <DropdownMenu.Item
                  data-flow-context-action="copy-field"
                  title={menu.value}
                  closeOnClick={false}
                  onClick={() => void copy(menu.value!)}
                  className="text-xs"
                >
                  <CopyIcon size={13} className="shrink-0 text-kumo-subtle" aria-hidden />
                  <span className="truncate">Copy {menu.label}</span>
                </DropdownMenu.Item>
              )}
              {address && address !== menu.value && address !== dstCopy && (
                <DropdownMenu.Item
                  data-flow-context-action="copy-ip"
                  title={address}
                  closeOnClick={false}
                  onClick={() => void copy(address)}
                  className="text-xs"
                >
                  <CopyIcon size={13} className="shrink-0 text-kumo-subtle" aria-hidden />
                  <span className="truncate">Copy IP address</span>
                </DropdownMenu.Item>
              )}
              {manualCopy && (
                <input
                  readOnly
                  aria-label="Select and copy the field value"
                  value={manualCopy.value}
                  ref={manualCopyInput}
                  className="min-w-0 rounded border border-kumo-line px-2 py-1 font-mono text-xs"
                />
              )}
              <DropdownMenu.Item data-flow-context-action="inspect" onClick={onInspect} className="text-xs">
                <EyeIcon size={13} className="shrink-0 text-kumo-subtle" aria-hidden />
                <span className="truncate">Inspect flow</span>
              </DropdownMenu.Item>

              {srcInfo && (
                <>
                  <DropdownMenu.Separator />
                  <DropdownMenu.Item
                    data-flow-context-action="include-source"
                    onClick={() => onFilter(srcInfo.patch, false)}
                    className="text-xs"
                  >
                    <FunnelIcon size={13} className="shrink-0 text-kumo-info" aria-hidden />
                    <span className="truncate">Filter by source ({srcInfo.label})</span>
                  </DropdownMenu.Item>
                  <DropdownMenu.Item
                    variant="danger"
                    data-flow-context-action="exclude-source"
                    onClick={() => onFilter(srcInfo.patch, true)}
                    className="text-xs"
                  >
                    <ProhibitIcon size={13} className="shrink-0" aria-hidden />
                    <span className="truncate">Exclude source ({srcInfo.label})</span>
                  </DropdownMenu.Item>
                </>
              )}

              {dstInfo && (
                <>
                  <DropdownMenu.Separator />
                  <DropdownMenu.Item
                    data-flow-context-action="include-dest"
                    onClick={() => onFilter(dstInfo.patch, false)}
                    className="text-xs"
                  >
                    <FunnelIcon size={13} className="shrink-0 text-kumo-info" aria-hidden />
                    <span className="truncate">Filter by destination ({dstInfo.label})</span>
                  </DropdownMenu.Item>
                  <DropdownMenu.Item
                    variant="danger"
                    data-flow-context-action="exclude-dest"
                    onClick={() => onFilter(dstInfo.patch, true)}
                    className="text-xs"
                  >
                    <ProhibitIcon size={13} className="shrink-0" aria-hidden />
                    <span className="truncate">Exclude destination ({dstInfo.label})</span>
                  </DropdownMenu.Item>
                </>
              )}

              {outInfo && (
                <>
                  <DropdownMenu.Separator />
                  <DropdownMenu.Item
                    data-flow-context-action="include-outbound"
                    onClick={() => onFilter(outInfo.patch, false)}
                    className="text-xs"
                  >
                    <FunnelIcon size={13} className="shrink-0 text-kumo-info" aria-hidden />
                    <span className="truncate">Filter by outbound ({outInfo.label})</span>
                  </DropdownMenu.Item>
                  <DropdownMenu.Item
                    variant="danger"
                    data-flow-context-action="exclude-outbound"
                    onClick={() => onFilter(outInfo.patch, true)}
                    className="text-xs"
                  >
                    <ProhibitIcon size={13} className="shrink-0" aria-hidden />
                    <span className="truncate">Exclude outbound ({outInfo.label})</span>
                  </DropdownMenu.Item>
                </>
              )}

              {ruleFilterPatch && (
                <>
                  <DropdownMenu.Separator />
                  <DropdownMenu.Item
                    data-flow-context-action="include-rule"
                    onClick={() => onFilter(ruleFilterPatch, false)}
                    className="text-xs"
                    title={ruleExpr}
                  >
                    <FunnelIcon size={13} className="shrink-0 text-kumo-info" aria-hidden />
                    <span className="truncate">Filter by rule ({readableRule || ruleExpr})</span>
                  </DropdownMenu.Item>
                </>
              )}

              <DropdownMenu.Separator />
              <DropdownMenu.Item
                data-flow-context-action="copy-dest"
                closeOnClick={false}
                onClick={() => void copy(dstCopy)}
                className="text-xs"
              >
                <CopyIcon size={13} className="shrink-0 text-kumo-subtle" aria-hidden />
                <span className="truncate">Copy destination</span>
              </DropdownMenu.Item>
            </div>
          </DropdownMenu.Popup>
        </DropdownMenu.Positioner>
      </DropdownMenu.Portal>
    </DropdownMenu>
  );
}

interface FlowRowProps {
  flow: FlowRecord;
  compact: boolean;
  narrow?: boolean;
  touchSidebar?: boolean;
  rowHeight: number;
  selected: boolean;
  current: boolean;
  selectionMatched: boolean;
  selectionGroupEnd?: boolean;
  hoverMatched: boolean;
  firstL7?: L7Exchange;
  l7Count: number;
  onRowClick: (flow: FlowRecord, event: ReactMouseEvent<HTMLTableRowElement>) => void;
  onRowContextMenu: (flow: FlowRecord, event: ReactMouseEvent<HTMLTableRowElement>) => void;
  onCheckboxToggle: (flow: FlowRecord) => void;
  onInspectFlow: (flow: FlowRecord) => void;
  onSelectL7: (exchange: L7Exchange, flow: FlowRecord) => void;
}

const FlowRow = memo(function FlowRow({
  flow,
  compact,
  narrow = false,
  touchSidebar = false,
  rowHeight,
  selected,
  current,
  selectionMatched,
  selectionGroupEnd = false,
  hoverMatched,
  firstL7,
  l7Count,
  onRowClick,
  onRowContextMenu,
  onCheckboxToggle,
  onInspectFlow,
  onSelectL7,
}: FlowRowProps) {
  const isInbound = isInboundFlow(flow);
  const deviceLabel = flow.hostname || flow.process_name;
  const srcLabel = (!isInbound && deviceLabel) || flow.source_ip;
  const dstLabel = flowDomainLabel(flow) || (isInbound && deviceLabel) || flow.dest_ip;
  const geoCode = flow.dest_geo?.country_code;
  const totalRate = (flow.upload_rate_bps ?? 0) + (flow.download_rate_bps ?? 0);
  const totalBytes = (flow.upload_bytes ?? 0) + (flow.download_bytes ?? 0);
  const isZeroTraffic = totalRate === 0 && totalBytes === 0;
  const endpoint = formatEndpoint(flow.dest_ip, flow.dest_port, dstLabel);
  const traffic = totalRate > 0 ? rate(totalRate) : bytes(totalBytes);
  const verdictMeta = VERDICT_BADGE_META[flow.verdict];
  const routeLabel = flow.node_name || (flow.outbound && flow.outbound.toLowerCase() !== flow.verdict.toLowerCase() ? flow.outbound : "");
  const latencyLabel =
    flow.dial_ms != null && flow.dial_ms > 0
      ? `${Math.round(flow.dial_ms)} ms`
      : flow.dns_ms != null && flow.dns_ms > 0
        ? `DNS ${Math.round(flow.dns_ms)} ms`
        : "";
  const latencyTitle =
    flow.dial_ms != null && flow.dial_ms > 0
      ? `Duration ${formatDuration(flow.duration_ms)} · Dial ${Math.round(flow.dial_ms)} ms`
      : flow.dns_ms != null && flow.dns_ms > 0
        ? `Duration ${formatDuration(flow.duration_ms)} · DNS ${Math.round(flow.dns_ms)} ms`
        : `Duration ${formatDuration(flow.duration_ms)}`;
  const firstL7Status = firstL7 ? classifyStatus(firstL7.status, firstL7.outcome) : null;
  const ruleText = flow.rule?.expression || flow.rule?.policy || "";
  const readableRule = ruleText ? formatRuleReadable(ruleText) : "";
  const isEmphasized = selected || current || selectionMatched || hoverMatched;
  const rowHighlightCls = current
    ? "bg-kumo-info-tint [--kumo-table-row-bg:var(--color-kumo-info-tint)]"
    : selectionMatched
      ? "bg-kumo-info-tint/65 [--kumo-table-row-bg:var(--color-kumo-info-tint)] shadow-[inset_2px_0_0_var(--color-kumo-brand)]"
      : hoverMatched
        ? "bg-kumo-tint/75 [--kumo-table-row-bg:var(--color-kumo-tint)]"
        : "";
  const groupEndCls = selectionGroupEnd ? "border-b-2 border-kumo-brand/40" : "";
  const selection = (
    <Table.Cell className="relative text-center" onClick={e => e.stopPropagation()}>
      <label className="absolute inset-0 grid cursor-pointer place-items-center">
        <input type="checkbox" aria-label={`Select flow ${dstLabel}`} checked={selected}
          onChange={() => onCheckboxToggle(flow)} className="size-3.5 cursor-pointer accent-kumo-brand" />
      </label>
    </Table.Cell>
  );
  const inspectOnDoubleClick = (event: ReactMouseEvent<HTMLTableRowElement>) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || (event.target as Element).closest("input, button, a")) return;
    onInspectFlow(flow);
  };

  const ingress = flowIngressInterface(flow);
  const egress = flowEgressInterface(flow);
  const withPort = (iface: string) => [iface, flow.bridge_port !== iface && flow.bridge_port].filter(Boolean).join("/");
  const from = isInbound ? ingress : withPort(ingress);
  const to = isInbound ? withPort(egress) : egress;
  const ifacePath = to ? `${from ? from + " " : ""}→ ${to}` : from;
  const dnatLabel = formatDnatTranslation(flow);

  if (compact) {
    return (
      <Table.Row
        variant={isEmphasized ? "selected" : "default"}
        data-flow-id={flow.id}
        aria-current={current || undefined}
        data-flow-selected={selected ? "true" : undefined}
        data-flow-highlighted={selectionMatched || hoverMatched ? "true" : undefined}
        className={`group cursor-pointer [contain:layout_style] hover:bg-kumo-tint ${rowHighlightCls} ${groupEndCls}`}
        style={{ height: rowHeight }}
        onMouseDown={e => {
          if (e.detail >= 2 || e.shiftKey) e.preventDefault();
        }}
        onClick={event => onRowClick(flow, event)}
        onDoubleClick={inspectOnDoubleClick}
        onContextMenu={event => onRowContextMenu(flow, event)}
      >
        {selection}

        {!narrow && (
          <Table.Cell className="whitespace-nowrap font-mono tabular-nums">
            <div className="leading-tight">
              <span data-copy-field="start time" data-copy-value={flow.started_at || flow.updated_at} className="inline-flex items-center gap-1.5 text-[11px] text-kumo-subtle">
                <span
                  className={`inline-block size-1.5 shrink-0 rounded-full ${flow.last_seen_only ? stateDot.closed : stateDot[flow.state]}`}
                  title={flow.last_seen_only ? "Last seen · Final state unknown" : flow.state}
                />
                {formatClock(flow.started_at || flow.updated_at)}
              </span>
              <div data-copy-field="protocol" className="pl-3 text-[10px] uppercase text-kumo-subtle">
                {flow.l7_protocol || flow.protocol}
                {flow.ip_version === 6 ? "6" : ""}
              </div>
            </div>
          </Table.Cell>
        )}

        <Table.Cell
          className="truncate"
          title={`${srcLabel} → ${endpoint}${flow.error ? ` · ${flow.error}` : ""}`}
        >
          <div className="min-w-0 leading-tight">
            <span
              data-copy-field="destination endpoint"
              data-copy-value={endpoint}
              className={`mb-0.5 block truncate font-mono font-medium text-kumo-default ${narrow ? "text-[13px]" : "text-[11.5px]"}`}
            >
              {endpoint}
            </span>
            <div className="flex min-w-0 items-center gap-1">
              {narrow && (
                <>
                  {!touchSidebar && <time data-copy-field="start time" data-copy-value={flow.started_at || flow.updated_at} className="font-mono text-xs text-kumo-subtle" dateTime={flow.started_at || flow.updated_at}>
                    {formatClock(flow.started_at || flow.updated_at)}
                  </time>}
                  <Badge data-copy-field="verdict" variant={verdictMeta.variant} className={`${touchSidebar ? "h-4 px-1.5 text-[10px]" : ""} ${verdictMeta.warningText ? "text-kumo-default" : ""}`}>
                    {flow.verdict}
                  </Badge>
                </>
              )}
              {isInbound && (
                <span
                  data-copy-field="direction"
                  data-copy-value="inbound"
                  title="Inbound WAN flow"
                  className="inline-flex shrink-0 items-center rounded bg-kumo-info-tint px-1 py-0 font-mono text-[9.5px] font-semibold text-kumo-info"
                >
                  IN
                </span>
              )}
              {dnatLabel && (
                <span
                  data-copy-field="DNAT translation"
                  data-copy-value={dnatLabel}
                  title={dnatLabel}
                  className="min-w-0 truncate rounded bg-kumo-recessed px-1 py-0 font-mono text-[9.5px] text-kumo-subtle ring-1 ring-inset ring-kumo-hairline"
                >
                  DNAT {dnatLabel}
                </span>
              )}
              {flow.error && (
                <span
                  title={flow.error}
                  className="inline-flex shrink-0 items-center gap-0.5 rounded bg-kumo-danger-tint px-1 py-0 font-mono text-[9.5px] font-semibold text-kumo-danger"
                >
                  <WarningCircleIcon size={9} aria-hidden />
                  Err
                </span>
              )}
              {(!narrow || touchSidebar) && geoCode && (
                <span data-copy-field="country" data-copy-value={geoCode} title={flow.dest_geo?.country_name || geoCode} className="shrink-0 rounded bg-kumo-recessed px-1 font-mono text-[10px] text-kumo-badge-neutral-subtle ring ring-kumo-hairline">
                  {formatCountryBadge(geoCode)}
                </span>
              )}
              {flow.dns_count && flow.dns_count > 0 ? (
                <span
                  data-copy-field="DNS status" data-copy-value={[flow.dns_rcode, flow.dns_upstream].filter(Boolean).join(" · ") || String(flow.dns_count)}
                  title={`Correlated DNS (${flow.dns_count})${flow.dns_rcode ? ` · ${flow.dns_rcode}` : ""}${flow.dns_upstream ? ` · ${flow.dns_upstream}` : ""}`}
                  className={`min-w-0 truncate rounded px-1 py-0 font-mono text-[9.5px] font-semibold ${
                    flow.dns_rcode && flow.dns_rcode.toUpperCase() !== "NOERROR"
                      ? "bg-kumo-danger-tint text-kumo-danger"
                      : "bg-kumo-recessed text-kumo-badge-neutral-subtle ring ring-kumo-hairline"
                  }`}
                >
                  {flow.dns_rcode && flow.dns_rcode.toUpperCase() !== "NOERROR"
                    ? flow.dns_rcode
                    : flow.dns_count > 1
                      ? `DNS ${flow.dns_count}`
                      : "DNS"}
                </span>
              ) : null}
              {firstL7 && firstL7Status && (
                <button
                  type="button"
                  onClick={e => {
                    e.stopPropagation();
                    onSelectL7(firstL7, flow);
                  }}
                  data-copy-field="L7 status"
                  title="Inspect captured L7 exchange"
                  className="inline-flex shrink-0 cursor-pointer items-center gap-0.5 rounded bg-kumo-info-tint px-1 py-0 font-mono text-[10px] font-semibold text-kumo-info hover:opacity-85"
                >
                  {formatProtocolLabel(firstL7)} {firstL7Status.label}
                  {l7Count > 1 ? ` +${l7Count - 1}` : ""}
                </button>
              )}
            </div>
            <div className={`mt-0.5 flex items-center gap-1.5 truncate text-kumo-subtle ${narrow && !touchSidebar ? "text-xs" : "text-[10.5px]"}`}>
              <span data-copy-field="source" className="truncate">{srcLabel}</span>
              <span>·</span>
              <span data-copy-field={narrow ? "route" : "datapath"} className="truncate">{narrow ? flow.node_name || flow.outbound || flow.datapath : flow.datapath}</span>
              {!narrow && ifacePath && (
                <>
                  <span>·</span>
                  <span data-copy-field="interfaces" title={ifacePath} className="truncate font-mono text-[10px]">{ifacePath}</span>
                </>
              )}
              {narrow && !touchSidebar && <span data-copy-field="traffic" data-copy-value={traffic} className="shrink-0 tabular-nums">· {traffic}</span>}
              {flow.has_keylog && (
                <KeyIcon size={10} className="shrink-0 text-kumo-info" aria-label="TLS keylog available" />
              )}
            </div>
          </div>
        </Table.Cell>

        {!narrow && (
          <Table.Cell className="truncate">
            <div className="min-w-0 leading-tight">
              <div className="flex min-w-0 items-center gap-1">
                <Badge data-copy-field="verdict"
                  variant={verdictMeta.variant}
                  className={verdictMeta.warningText ? "text-kumo-default" : undefined}
                >
                  {flow.verdict}
                </Badge>
                {routeLabel && (
                  <span data-copy-field={flow.node_name ? "node" : "outbound"}
                    className="min-w-0 truncate text-[10.5px] text-kumo-default"
                    title={flow.node_name ? `${flow.outbound} · ${flow.node_name}` : flow.outbound}
                  >
                    {routeLabel}
                  </span>
                )}
              </div>
              {readableRule && (
                <div className="mt-0.5 flex min-w-0">
                  <span data-copy-field="rule" data-copy-value={ruleText}
                    className="flow-rule-chip max-w-full truncate rounded bg-kumo-recessed px-1 py-0 font-mono text-[9.5px] text-kumo-badge-neutral-subtle ring-1 ring-inset ring-kumo-hairline"
                    title={ruleText}
                  >
                    {readableRule}
                  </span>
                </div>
              )}
            </div>
          </Table.Cell>
        )}

        <Table.Cell className="whitespace-nowrap pr-3 text-right font-mono tabular-nums">
          <div className="flex items-center justify-end gap-1">
            {!narrow && (
              <div className="leading-tight">
                <div
                  data-copy-field="traffic"
                  className={`text-[11px] ${isZeroTraffic ? "text-kumo-subtle" : "font-medium text-kumo-default"}`}
                >
                  {traffic}
                </div>
                <div
                  data-copy-field="duration"
                  title={latencyTitle}
                  className="mt-0.5 text-[10px] text-kumo-subtle"
                >
                  {formatDuration(flow.duration_ms)}
                  {latencyLabel ? ` · ${latencyLabel}` : ""}
                </div>
              </div>
            )}
            <button
              type="button"
              data-flow-inspect={flow.id}
              data-flow-metrics={touchSidebar || undefined}
              aria-label={`Inspect flow ${dstLabel}`}
              title="Inspect flow details (or double-click row)"
              onClick={e => {
                e.stopPropagation();
                onInspectFlow(flow);
              }}
              className={`inline-flex shrink-0 cursor-pointer items-center justify-center rounded text-kumo-default/70 transition-opacity hover:bg-kumo-control hover:text-kumo-default focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                touchSidebar ? "h-11 w-full flex-col items-end gap-0.5 leading-tight" : narrow ? "size-11 bg-kumo-control ring-1 ring-inset ring-kumo-line" : selected ? "size-5 opacity-100" : "size-5 opacity-70 group-hover:opacity-100"
              }`}
            >
              {touchSidebar ? <>
                <span data-copy-field="traffic" className="text-[11px] text-kumo-default">{traffic}</span>
                <time data-copy-field="start time" data-copy-value={flow.started_at || flow.updated_at} dateTime={flow.started_at || flow.updated_at} className="inline-flex items-center gap-1 text-[10px]">
                  <span className={`size-1.5 rounded-full ${flow.last_seen_only ? stateDot.closed : stateDot[flow.state]}`} title={flow.last_seen_only ? "Last seen · Final state unknown" : flow.state} />
                  {formatClock(flow.started_at || flow.updated_at)}
                </time>
              </> : <EyeIcon size={narrow ? 16 : 12} aria-hidden />}
            </button>
          </div>
        </Table.Cell>
      </Table.Row>
    );
  }

  return (
    <Table.Row
      variant={isEmphasized ? "selected" : "default"}
      data-flow-id={flow.id}
      aria-current={current || undefined}
      data-flow-selected={selected ? "true" : undefined}
      data-flow-highlighted={selectionMatched || hoverMatched ? "true" : undefined}
      className={`group cursor-pointer [contain:layout_style] hover:bg-kumo-tint ${rowHighlightCls} ${groupEndCls}`}
      style={{ height: rowHeight }}
      onMouseDown={e => {
        if (e.detail >= 2 || e.shiftKey) e.preventDefault();
      }}
      onClick={event => onRowClick(flow, event)}
      onDoubleClick={inspectOnDoubleClick}
      onContextMenu={event => onRowContextMenu(flow, event)}
    >
      {selection}

      <Table.Cell className="whitespace-nowrap font-mono tabular-nums text-kumo-subtle">
        <div className="leading-tight">
          <span data-copy-field="start time" data-copy-value={flow.started_at || flow.updated_at} className="inline-flex items-center gap-1.5 text-[11px]">
            <span
              className={`inline-block size-1.5 shrink-0 rounded-full ${flow.last_seen_only ? stateDot.closed : stateDot[flow.state]}`}
              title={flow.last_seen_only ? "Last seen · Final state unknown" : flow.state}
            />
            {formatClock(flow.started_at || flow.updated_at)}
          </span>
          <div data-copy-field="protocol" className="pl-3 text-[10px] uppercase text-kumo-subtle">
            {flow.l7_protocol || flow.protocol}
            {flow.ip_version === 6 ? "6" : ""}
          </div>
        </div>
      </Table.Cell>

      <Table.Cell
        className="truncate"
        title={`${srcLabel} (${formatEndpoint(flow.source_ip, flow.source_port)})${!isInbound && flow.mac ? ` · ${flow.mac}` : ""}`}
      >
        <div className="min-w-0 leading-tight">
          <div data-copy-field="source endpoint" data-copy-value={formatEndpoint(flow.source_ip, flow.source_port, srcLabel)} className="truncate font-medium text-kumo-default">
            {formatEndpoint(flow.source_ip, flow.source_port, srcLabel)}
          </div>
          <div className="mt-0.5 flex items-center gap-1 truncate text-[10px] text-kumo-subtle">
            <span data-copy-field="datapath" className="truncate">{flow.datapath}</span>
            {ifacePath && (
              <span data-copy-field="interfaces" title={ifacePath} className="truncate font-mono">· {ifacePath}</span>
            )}
            {!isInbound && flow.process_name && flow.hostname && (
              <span data-copy-field="process" data-copy-value={flow.process_name} className="truncate">· {flow.process_name}</span>
            )}
            {flow.has_keylog && (
              <KeyIcon size={10} className="shrink-0 text-kumo-info" aria-label="TLS keylog available" />
            )}
          </div>
        </div>
      </Table.Cell>

      <Table.Cell
        className="truncate"
        title={`${endpoint}${geoCode ? ` · ${geoCode}` : ""}${flow.error ? ` · ${flow.error}` : ""}`}
      >
        <span
          data-copy-field="destination endpoint"
          data-copy-value={endpoint}
          className="block truncate font-mono text-[11.5px] text-kumo-default"
        >
          {endpoint}
        </span>
        <span className="flex max-w-full items-center gap-1.5 empty:hidden">
          {isInbound && (
            <span
              data-copy-field="direction"
              data-copy-value="inbound"
              title="Inbound WAN flow"
              className="inline-flex shrink-0 items-center rounded bg-kumo-info-tint px-1 py-0.5 font-mono text-[10px] font-semibold text-kumo-info"
            >
              IN
            </span>
          )}
          {dnatLabel && (
            <span
              data-copy-field="DNAT translation"
              data-copy-value={dnatLabel}
              title={dnatLabel}
              className="min-w-0 truncate rounded bg-kumo-recessed px-1 py-0.5 font-mono text-[10px] text-kumo-subtle ring-1 ring-inset ring-kumo-hairline"
            >
              DNAT {dnatLabel}
            </span>
          )}
          {flow.error && (
            <span
              title={flow.error}
              className="inline-flex shrink-0 items-center gap-0.5 rounded bg-kumo-danger-tint px-1 py-0.5 font-mono text-[10px] font-semibold text-kumo-danger"
            >
              <WarningCircleIcon size={10} aria-hidden />
              Err
            </span>
          )}
          {geoCode && (
            <span data-copy-field="country" data-copy-value={geoCode} className="shrink-0 rounded bg-kumo-recessed px-1 py-0.5 font-mono text-[10px] font-medium text-kumo-badge-neutral-subtle ring ring-kumo-hairline">
              {formatCountryBadge(geoCode)}
            </span>
          )}
          {flow.dns_count && flow.dns_count > 0 ? (
            <span
              data-copy-field="DNS status" data-copy-value={[flow.dns_rcode, flow.dns_upstream].filter(Boolean).join(" · ") || String(flow.dns_count)}
              title={`Correlated DNS (${flow.dns_count})${flow.dns_rcode ? ` · ${flow.dns_rcode}` : ""}${flow.dns_upstream ? ` · ${flow.dns_upstream}` : ""}`}
              className={`inline-flex shrink-0 items-center rounded px-1 py-0.5 font-mono text-[10px] font-semibold ${
                flow.dns_rcode && flow.dns_rcode.toUpperCase() !== "NOERROR"
                  ? "bg-kumo-danger-tint text-kumo-danger"
                  : "bg-kumo-recessed text-kumo-badge-neutral-subtle ring ring-kumo-hairline"
              }`}
            >
              {flow.dns_rcode && flow.dns_rcode.toUpperCase() !== "NOERROR"
                ? flow.dns_rcode
                : flow.dns_count > 1
                  ? `DNS ${flow.dns_count}`
                  : "DNS"}
            </span>
          ) : null}
          {firstL7 && firstL7Status && (
            <button
              type="button"
              onClick={e => {
                e.stopPropagation();
                onSelectL7(firstL7, flow);
              }}
              data-copy-field="L7 status"
              title="Inspect captured L7 exchange"
              className="inline-flex shrink-0 cursor-pointer items-center gap-0.5 rounded bg-kumo-info-tint px-1.5 py-0.5 font-mono text-[10px] font-semibold text-kumo-info hover:opacity-85"
            >
              {formatProtocolLabel(firstL7)} {firstL7Status.label}
              {l7Count > 1 ? ` +${l7Count - 1}` : ""}
            </button>
          )}
        </span>
      </Table.Cell>

      <Table.Cell data-copy-field="rule" data-copy-value={ruleText} className="truncate" title={ruleText || "—"}>
        {readableRule ? (
          <span className="flow-rule-chip inline-block max-w-full truncate rounded bg-kumo-recessed px-1.5 py-0.5 font-mono text-[10px] text-kumo-badge-neutral-subtle ring-1 ring-inset ring-kumo-hairline">
            {readableRule}
          </span>
        ) : (
          <span className="text-kumo-subtle">—</span>
        )}
      </Table.Cell>

      <Table.Cell className="truncate">
        <span className="inline-flex max-w-full items-center gap-1.5">
          <Badge data-copy-field="verdict"
            variant={verdictMeta.variant}
            className={verdictMeta.warningText ? "text-kumo-default" : undefined}
          >
            {flow.verdict}
          </Badge>
          {routeLabel && (
            <span data-copy-field={flow.node_name ? "node" : "outbound"}
              className="min-w-0 truncate text-kumo-default"
              title={flow.node_name ? `${flow.outbound} · ${flow.node_name}` : flow.outbound}
            >
              {routeLabel}
            </span>
          )}
        </span>
      </Table.Cell>

      <Table.Cell className="whitespace-nowrap pr-3 text-right font-mono tabular-nums">
        <div className="flex items-center justify-end gap-1">
          <div className="leading-tight">
            <div data-copy-field="traffic"
              className={`text-[11px] ${isZeroTraffic ? "text-kumo-subtle" : "font-medium text-kumo-default"}`}
              title={`↑ ${bytes(flow.upload_bytes)} · ↓ ${bytes(flow.download_bytes)}`}
            >
              {traffic}
            </div>
            <div data-copy-field="duration" title={latencyTitle} className="mt-0.5 text-[10px] text-kumo-subtle">
              {formatDuration(flow.duration_ms)}
              {latencyLabel ? ` · ${latencyLabel}` : ""}
            </div>
          </div>
          <button
            type="button"
            data-flow-inspect={flow.id}
            aria-label={`Inspect flow ${dstLabel}`}
            title="Inspect flow details (or double-click row)"
            onClick={e => {
              e.stopPropagation();
              onInspectFlow(flow);
            }}
            className={`inline-flex size-5 shrink-0 cursor-pointer items-center justify-center rounded text-kumo-default/70 transition-opacity hover:bg-kumo-control hover:text-kumo-default focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
              selected ? "opacity-100" : "opacity-70 group-hover:opacity-100"
            }`}
          >
            <EyeIcon size={12} aria-hidden />
          </button>
        </div>
      </Table.Cell>
    </Table.Row>
  );
});
