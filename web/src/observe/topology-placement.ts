import type { LayoutGroupFrame, LayoutNode, Point2D, TopologyColumn } from "./topology-layout.ts";

interface Box extends Point2D {
  width: number;
  height: number;
}

export interface SlotTableState {
  /** Pinned 2D slot index (`row * cols + col`) per node ID for in-place slot reuse. */
  slots: Map<string, number>;
  /** Column count for which the slot indices were allocated. */
  cols: number;
  /** High-water mark of rows used, with cooldown tick for calm ratchet shrinking. */
  ratchetRows: number;
  /** Layout tick when row demand first dropped below ratchetRows. */
  shrinkSinceTick?: number;
  /** Last layout tick when this slot table was actively used (for stale-key eviction). */
  lastSeenTick?: number;
}

export interface BandHeightRatchet {
  height: number;
  shrinkSinceTick?: number;
  lastSeenTick?: number;
}

export interface GeoShelfSlotState {
  geoCode: string;
  cols: number;
  vacatedSinceTick?: number;
}

export interface GeoShelfPlanState {
  clusterMaxCols: number;
  shelves: GeoShelfSlotState[][];
  shelfHeights: BandHeightRatchet[];
}

export interface GridColLatch {
  cols: number;
  shrinkSinceTick?: number;
}

export interface TopologyPlacementCache {
  /** Monotonic layout tick counter incremented per computeTopologyLayout call with a cache. */
  tick?: number;
  /** Latched destination grid column budget (prevents 5<->6 col oscillation under live churn). */
  bandMaxCols?: { cols: number; availableWidth: number; destGroupBy: "outbound" | "geo"; shrinkSinceTick?: number };
  /** Latched left-column Source/WAN grid widths (prevents 1<->2<->3 horizontal column-width jumps on 4<->5 / 8<->9 counts). */
  sourceGridCols?: {
    availableWidth: number;
    lan: GridColLatch;
    local: GridColLatch;
    wan: GridColLatch;
  };
  /** Latched Col 0 Inbound WAN per-interface vertical slot budget (`6/8/12/16/20/24`) cooled via SHRINK_COOLDOWN_TICKS. */
  wanBudget?: {
    availableWidth: number;
    slots: number;
    shrinkSinceTick?: number;
  };
  /** Latched outbound hub vertical coordinates for calm deadband damping (>= 44px threshold). */
  hubYPositions?: Map<string, number>;
  /** Sticky vertical slot ranks for `By Outbound` destination bands (`cluster:<hubId>` and `cluster:shared`) so live contributor churn never re-splices bands mid-column. */
  destBandOrder?: Map<string, number>;
  /** Per-band / per-shelf 2D slot tables for in-place slot reuse (zero col-0 pileups). */
  slotTables?: Map<string, SlotTableState>;
  /** Latched per-band Geo-subframe mode (prevents flat <-> Geo-subframe teleporting). */
  bandGeoMode?: Map<string, boolean>;
  /** Sticky per-band Geo shelf assignments, column widths, and ratcheted shelf heights. */
  geoShelfPlans?: Map<string, GeoShelfPlanState>;
  /** Ratchet heights per band ID so downstream bands do not bounce on transient 1-row dips. */
  bandHeights?: Map<string, BandHeightRatchet>;
  /** Remember promoted country Direct-IP buckets (`parentSig|cc`) to prevent 2<->3 IP oscillation. */
  promotedIpBuckets?: Set<string>;
  /** Latched vertical order of Source zones (`LAN` vs `Local`) to prevent crossings without flip-flopping. */
  sourceZoneOrder?: "lan-first" | "local-first";
  /** Last applied Source-column vertical offset for micro-jitter deadband damping. */
  sourceOffset?: number;
  /** Last applied Inbound WAN Col 0 vertical offset for micro-jitter deadband damping. */
  wanOffset?: number;
  /** Signature of explicitly expanded eTLD+1 sites so toggling expand/collapse triggers a clean neighbor reflow. */
  expandedSitesKey?: string;
  /** Previous frame/block positions used strictly for stationary anchor locking (zero cumulative drift). */
  blocks?: Map<string, Point2D>;
  cards?: Map<string, Point2D & { block: string; region?: string }>;
  lanes?: Map<TopologyColumn, number>;
  frameOrder?: Map<string, number>;
  /** Remember promoted standalone geo shelf codes per parent cluster frame to prevent threshold oscillation. */
  standaloneGeo?: Map<string, Set<string>>;
  /** Remember resolved non-MAC/non-IP hostnames per source node ID so IPv6/kernel flows never overwrite device titles. */
  knownLabels?: Map<string, string>;
}

/** Calm shrink cooldown (~26.6s at 950ms steady-state SSE coalescing) eliminating <10s back-and-forth oscillation. */
export const SHRINK_COOLDOWN_TICKS = 28;

/**
 * Latches a grid column count across live SSE ticks: grows immediately on real traffic expansion,
 * and holds the latched column count across transient dips until `cooldownTicks` consecutive
 * quieter ticks elapse (unless a massive structural collapse drops `>= 4` cols all the way to `1`).
 */
export function latchGridCols(
  prev: GridColLatch | undefined,
  desiredCols: number,
  tick: number,
  cooldownTicks = SHRINK_COOLDOWN_TICKS,
): GridColLatch {
  const safeDesired = Math.max(1, desiredCols);
  if (!prev || safeDesired >= prev.cols) {
    return { cols: safeDesired };
  }
  if (safeDesired === 1 && prev.cols >= 4) {
    return { cols: safeDesired };
  }
  if (prev.shrinkSinceTick === undefined) {
    return { cols: prev.cols, shrinkSinceTick: tick };
  }
  if (tick - prev.shrinkSinceTick >= cooldownTicks) {
    return { cols: safeDesired };
  }
  return prev;
}

/** Maximum mounted HTML service cards before distant views switch resting cards to Canvas LOD proxies. */
export const CANVAS_CARD_LOD_THRESHOLD = 100;
/** On-screen card count above which fitted/overview views always engage pure Canvas proxy LOD. */
export const CANVAS_CARD_LOD_DENSE_COUNT = 150;
/** Zoom scale below which medium-dense views (>100 on-screen cards) engage pure Canvas proxy LOD. */
export const CANVAS_CARD_LOD_MAX_OVERVIEW_SCALE = 0.38;
/** Minimum zoom scale at which dense expanded graphs transition on-screen cards to readable HTML DOM cards. */
export const ZOOM_DOM_MIN_SCALE = 0.42;
/** Maximum non-interactive on-screen HTML cards mounted in zoomed-in hybrid LOD mode (keeps DOM <= ~2,500 nodes). */
export const MAX_ZOOM_DOM_CARDS = 80;
const MAX_REFLOW_EXIT_GRAPH_NODES = 100;

/**
 * Pure guard deciding whether departed cards should spawn animated exiting ghosts.
 * Skips spawning ghosts when the tab is hidden (`document.hidden`), reduced motion is on,
 * the layout mode changed, or the graph is dense (> 100 nodes).
 */
export function shouldSpawnExitingCards(params: {
  documentHidden: boolean;
  sameMode: boolean;
  active: boolean;
  reducedMotion: boolean;
  beforeNodeCount: number;
  afterNodeCount: number;
}): boolean {
  return (
    !params.documentHidden &&
    params.sameMode &&
    params.active &&
    !params.reducedMotion &&
    params.beforeNodeCount > 0 &&
    params.afterNodeCount <= MAX_REFLOW_EXIT_GRAPH_NODES
  );
}

export type CardLodMode = "dom" | "hybrid" | "canvas";

/**
 * Classifies card rendering mode across default widescreen loads, dense expanded overviews,
 * and zoomed-in exploration:
 * - `"dom"`: normal views & default `2560px` loads (`<= 150` on-screen cards at `scale >= 0.38`)
 *   render 100% crisp readable HTML cards (never blank wireframes on initial load).
 * - `"canvas"`: genuinely dense (`> 150` on-screen cards) or distant (`> 100` cards at `scale < 0.38`)
 *   overview graphs render resting cards via Canvas card proxies.
 * - `"hybrid"`: zooming into a dense graph (`scale >= 0.42` past fit) mounts up to `80` strictly
 *   on-screen cards closest to viewport center as readable HTML cards while peripheral cards stay Canvas proxies.
 */
export function resolveCardLodMode(params: {
  strictlyOnScreenCount: number;
  visibleCount: number;
  scale: number;
  defaultFitScale: number;
}): CardLodMode {
  const { strictlyOnScreenCount, visibleCount, scale, defaultFitScale } = params;
  const isFittedOverview = defaultFitScale > 0 && scale <= defaultFitScale * 1.08;
  const isZoomedIn = scale >= ZOOM_DOM_MIN_SCALE && !isFittedOverview;
  const qualifiesForCanvasOverview =
    strictlyOnScreenCount > CANVAS_CARD_LOD_DENSE_COUNT ||
    (strictlyOnScreenCount > CANVAS_CARD_LOD_THRESHOLD && scale < CANVAS_CARD_LOD_MAX_OVERVIEW_SCALE);

  if (qualifiesForCanvasOverview && !isZoomedIn) {
    return "canvas";
  }
  if (visibleCount > CANVAS_CARD_LOD_DENSE_COUNT || (isZoomedIn && visibleCount > CANVAS_CARD_LOD_THRESHOLD)) {
    return "hybrid";
  }
  return "dom";
}

export interface CameraFlightTransform {
  x: number;
  y: number;
  scale: number;
}

export interface CameraFlightState {
  from: CameraFlightTransform;
  to: CameraFlightTransform;
  startMs: number;
  durationMs: number;
}

/** Exact analytical evaluator for a 1D cubic-bezier easing curve `cubic-bezier(x1, y1, x2, y2)`. */
function evaluateCubicBezierEase(t: number, x1: number, y1: number, x2: number, y2: number): number {
  if (t <= 0) return 0;
  if (t >= 1) return 1;
  const cx = 3 * x1;
  const bx = 3 * (x2 - x1) - cx;
  const ax = 1 - cx - bx;
  let u = t;
  for (let i = 0; i < 6; i++) {
    const x = ((ax * u + bx) * u + cx) * u - t;
    const dx = (3 * ax * u + 2 * bx) * u + cx;
    if (Math.abs(x) < 1e-6 || Math.abs(dx) < 1e-6) break;
    u = Math.max(0, Math.min(1, u - x / dx));
  }
  const cy = 3 * y1;
  const by = 3 * (y2 - y1) - cy;
  const ay = 1 - cy - by;
  return ((ay * u + by) * u + cy) * u;
}

/** Exact analytical evaluator for `moveCamera`'s `cubic-bezier(0.22, 0.68, 0.18, 1)` flight curve. */
export function evaluateCameraEase(t: number): number {
  return evaluateCubicBezierEase(t, 0.22, 0.68, 0.18, 1);
}

/**
 * Pure analytical camera flight transform at `nowMs` (zero `getBoundingClientRect()` or `getComputedStyle()`).
 * Returns `null` once the flight has elapsed so callers fall back to `liveTransformRef.current`.
 */
export function evaluateCameraFlight(
  flight: CameraFlightState | null | undefined,
  nowMs: number,
): CameraFlightTransform | null {
  if (!flight || flight.durationMs <= 0) return null;
  const rawT = (nowMs - flight.startMs) / flight.durationMs;
  if (rawT >= 1) return null;
  const p = evaluateCameraEase(rawT <= 0 ? 0 : rawT);
  return {
    x: flight.from.x + (flight.to.x - flight.from.x) * p,
    y: flight.from.y + (flight.to.y - flight.from.y) * p,
    scale: flight.from.scale + (flight.to.scale - flight.from.scale) * p,
  };
}

/**
 * Fast O(N) mathematical AABB hit-test against layout cards in world coordinates.
 * Used in dense Canvas LOD mode (>100 visible cards) so hovering, clicking, dragging,
 * and right-clicking proxy cards works with zero mounted resting DOM nodes.
 */
export function hitTestLayoutNode(
  nodes: readonly LayoutNode[],
  worldX: number,
  worldY: number,
): LayoutNode | null {
  for (let i = nodes.length - 1; i >= 0; i--) {
    const item = nodes[i]!;
    if (
      worldX >= item.x &&
      worldX <= item.x + item.width &&
      worldY >= item.y &&
      worldY <= item.y + item.height
    ) {
      return item;
    }
  }
  return null;
}

/**
 * Selects up to `maxDomCards` readable HTML cards for zoomed-in hybrid LOD mode (`scale >= 0.42`),
 * prioritizing interactive cards first, then cards strictly intersecting the viewport sorted by
 * distance to the viewport center so every card in focus shows crisp labels while peripheral cards
 * stay lightweight Canvas proxies.
 */
export function selectZoomedDomCardIds(
  nodes: readonly LayoutNode[],
  viewMinX: number,
  viewMinY: number,
  viewMaxX: number,
  viewMaxY: number,
  interactiveIds: ReadonlySet<string>,
  maxDomCards = MAX_ZOOM_DOM_CARDS,
): Set<string> {
  const selected = new Set<string>(interactiveIds);
  const centerX = (viewMinX + viewMaxX) * 0.5;
  const centerY = (viewMinY + viewMaxY) * 0.5;
  const candidates: Array<{ id: string; onScreen: boolean; distSq: number }> = [];

  for (let i = 0; i < nodes.length; i++) {
    const item = nodes[i]!;
    const id = item.node.id;
    if (selected.has(id)) continue;
    const onScreen =
      item.x + item.width >= viewMinX &&
      item.x <= viewMaxX &&
      item.y + item.height >= viewMinY &&
      item.y <= viewMaxY;
    const cx = item.x + item.width * 0.5;
    const cy = item.y + item.height * 0.5;
    const dx = cx - centerX;
    const dy = cy - centerY;
    candidates.push({ id, onScreen, distSq: dx * dx + dy * dy });
  }

  candidates.sort((a, b) => {
    if (a.onScreen !== b.onScreen) return a.onScreen ? -1 : 1;
    return a.distSq - b.distSq;
  });

  const remainingBudget = Math.max(0, maxDomCards - selected.size);
  const limit = Math.min(remainingBudget, candidates.length);
  for (let i = 0; i < limit; i++) {
    selected.add(candidates[i]!.id);
  }
  return selected;
}

/** Convert screen displacement into the world's committed coordinates so release preserves the gesture pose. */
export function computeGpuGestureTransform(
  base: { x: number; y: number; scale: number },
  cur: { x: number; y: number; scale: number },
): { dx: number; dy: number; relScale: number; css: string } {
  const baseScale = base.scale > 0 ? base.scale : 1;
  const relScale = cur.scale / baseScale;
  const dx = (cur.x - base.x) / baseScale;
  const dy = (cur.y - base.y) / baseScale;
  return { dx, dy, relScale, css: `translate3d(${dx}px, ${dy}px, 0) scale(${relScale})` };
}

export interface StableSlotAssignment {
  /** Row-major 2D cell coordinates for each node ID. */
  coords: Map<string, { row: number; col: number }>;
  /** Exact number of non-empty rows occupied by current nodes. */
  rowCount: number;
  /** Number of actual distinct columns used (`<= cols`). */
  usedCols: number;
}

/**
 * Deterministic 2D In-Place Slot Table:
 * - Incumbent cards stay pinned in their exact `(row, col)` cell across live ticks.
 * - When a card departs, its freed cell is reused in-place by the next newly arriving card
 *   instead of shifting every neighbor or piling everything into column 0.
 * - Guarantees ZERO multi-column voids: completely empty interior rows collapse vertically,
 *   and if interior holes exceed 1-2 cells, only the tail-most card(s) fill the earliest holes.
 */
export function allocateStableSlots(
  tableKey: string,
  nodeIds: readonly string[],
  cols: number,
  cache?: TopologyPlacementCache,
): StableSlotAssignment {
  const coords = new Map<string, { row: number; col: number }>();
  const count = nodeIds.length;
  if (count === 0) {
    cache?.slotTables?.delete(tableKey);
    return { coords, rowCount: 0, usedCols: 0 };
  }
  const safeCols = cache ? Math.max(1, cols) : Math.max(1, Math.min(cols, count));
  if (!cache || safeCols <= 1) {
    for (let i = 0; i < count; i++) {
      coords.set(nodeIds[i]!, { row: Math.floor(i / safeCols), col: i % safeCols });
    }
    return { coords, rowCount: Math.ceil(count / safeCols), usedCols: Math.min(safeCols, count) };
  }

  const tables = (cache.slotTables ??= new Map<string, SlotTableState>());
  const tick = cache.tick ?? 0;
  let state = tables.get(tableKey);

  // Fresh table or changed column geometry -> dense row-major initialization.
  if (!state || state.cols !== safeCols) {
    const slots = new Map<string, number>();
    for (let i = 0; i < count; i++) {
      slots.set(nodeIds[i]!, i);
      coords.set(nodeIds[i]!, { row: Math.floor(i / safeCols), col: i % safeCols });
    }
    const rowCount = Math.ceil(count / safeCols);
    tables.set(tableKey, { slots, cols: safeCols, ratchetRows: rowCount, lastSeenTick: tick });
    return { coords, rowCount, usedCols: Math.max(1, Math.min(safeCols, count)) };
  }

  // 1. Retain incumbent cards in their exact `(row, col)` slots whenever within bounded capacity.
  const minRowsNeeded = Math.ceil(count / safeCols);
  const maxAllowedRows = Math.max(minRowsNeeded, Math.min(minRowsNeeded + 1, state.ratchetRows));
  const maxSlotExclusive = maxAllowedRows * safeCols;

  const slotToId = new Map<number, string>();
  const unassigned: string[] = [];

  for (const id of nodeIds) {
    const prev = state.slots.get(id);
    if (prev !== undefined && prev >= 0 && prev < maxSlotExclusive && !slotToId.has(prev)) {
      slotToId.set(prev, id);
    } else {
      unassigned.push(id);
    }
  }

  // 2. Fill freed interior holes in-place with newly arriving cards before appending at the tail.
  let nextFree = 0;
  for (const id of unassigned) {
    while (slotToId.has(nextFree)) nextFree++;
    slotToId.set(nextFree, id);
    nextFree++;
  }

  // 3. Anti-void compaction:
  //    a) Remove any completely empty interior rows (vertical shift only, zero horizontal jump).
  const currentMaxSlot = Math.max(...slotToId.keys());
  const rawRows = Math.floor(currentMaxSlot / safeCols) + 1;
  const nonEmptyRows: number[] = [];
  for (let r = 0; r < rawRows; r++) {
    let hasAny = false;
    for (let c = 0; c < safeCols; c++) {
      if (slotToId.has(r * safeCols + c)) {
        hasAny = true;
        break;
      }
    }
    if (hasAny) nonEmptyRows.push(r);
  }
  if (nonEmptyRows.length < rawRows) {
    const compacted = new Map<number, string>();
    nonEmptyRows.forEach((oldRow, newRow) => {
      for (let c = 0; c < safeCols; c++) {
        const id = slotToId.get(oldRow * safeCols + c);
        if (id !== undefined) compacted.set(newRow * safeCols + c, id);
      }
    });
    slotToId.clear();
    for (const [s, id] of compacted) slotToId.set(s, id);
  }

  //    b) Dense zero-void compaction: whenever a card actually exits after its visible cooling
  //       grace period, pull trailing cards into the earliest interior holes immediately whenever
  //       a trailing row can collapse, column depths differ by >1 row, or >=2 interior holes open —
  //       eliminating Swiss-cheese voids & lopsided columns while avoiding pointless 232px horizontal
  //       shuffles on a single 1-cell slot waiting for in-place reuse!
  const compactTailIntoHoles = () => {
    while (true) {
      const maxSlot = Math.max(...slotToId.keys());
      const lastRow = Math.floor(maxSlot / safeCols);
      if (lastRow === 0) {
        // Keep single-row bands hugging column 0 if leading left columns became empty.
        if (!slotToId.has(0) && maxSlot >= 1) {
          const tailId = slotToId.get(maxSlot)!;
          slotToId.delete(maxSlot);
          slotToId.set(0, tailId);
          continue;
        }
        break;
      }
      const holesBeforeLastRow: number[] = [];
      for (let s = 0; s < lastRow * safeCols; s++) {
        if (!slotToId.has(s)) holesBeforeLastRow.push(s);
      }
      if (holesBeforeLastRow.length === 0) break;

      let minColHeight = Infinity;
      let maxColHeight = 0;
      for (let c = 0; c < safeCols; c++) {
        let colDepth = 0;
        for (let r = lastRow; r >= 0; r--) {
          if (slotToId.has(r * safeCols + c)) {
            colDepth = r + 1;
            break;
          }
        }
        if (colDepth < minColHeight) minColHeight = colDepth;
        if (colDepth > maxColHeight) maxColHeight = colDepth;
      }
      const lopsidedColumns = maxColHeight - minColHeight > 1;
      let tailRowCount = 0;
      for (let c = 0; c < safeCols; c++) {
        if (slotToId.has(lastRow * safeCols + c)) tailRowCount++;
      }
      const canDropRow = tailRowCount <= holesBeforeLastRow.length;
      if (!lopsidedColumns && !canDropRow && holesBeforeLastRow.length < 2) break;

      const hole = holesBeforeLastRow[0]!;
      const tailId = slotToId.get(maxSlot)!;
      slotToId.delete(maxSlot);
      slotToId.set(hole, tailId);
    }
  };
  compactTailIntoHoles();

  // 4. Persist updated dense slot assignments cleanly (no invisible empty ratchet rows).
  const nextSlots = new Map<string, number>();
  let maxRow = 0;
  let maxCol = 0;
  for (const [slot, id] of slotToId) {
    const row = Math.floor(slot / safeCols);
    const col = slot % safeCols;
    nextSlots.set(id, slot);
    coords.set(id, { row, col });
    if (row > maxRow) maxRow = row;
    if (col > maxCol) maxCol = col;
  }

  const rowCount = maxRow + 1;
  tables.set(tableKey, { slots: nextSlots, cols: safeCols, ratchetRows: rowCount, lastSeenTick: tick });
  return { coords, rowCount, usedCols: maxCol + 1 };
}

const MAX_KNOWN_LABELS = 512;
const MAX_SLOT_TABLES = 128;
const MAX_BAND_CACHE_ENTRIES = 64;
const SLOT_TABLE_STALE_TICKS = 36;

/**
 * Record a resolved non-raw device hostname in `placementCache.knownLabels` with strict LRU eviction
 * so long-running high-churn sessions never leak unbounded source IDs.
 */
export function rememberKnownLabel(cache: TopologyPlacementCache, nodeId: string, label: string): void {
  const map = (cache.knownLabels ??= new Map<string, string>());
  if (map.has(nodeId)) map.delete(nodeId);
  map.set(nodeId, label);
  while (map.size > MAX_KNOWN_LABELS) {
    const oldestKey = map.keys().next().value;
    if (oldestKey === undefined) break;
    map.delete(oldestKey);
  }
}

/**
 * Prune departed group/shelf/band entries from `TopologyPlacementCache` every layout pass
 * so transient P2P Geo clusters, subframes, and dynamic bands never accumulate unbounded heap.
 */
export function prunePlacementCache(
  cache: TopologyPlacementCache,
  activeGroupIds: ReadonlySet<string>,
): void {
  const tick = cache.tick ?? 0;

  if (cache.slotTables) {
    for (const [key, state] of cache.slotTables) {
      const seen = state.lastSeenTick ?? 0;
      if (tick - seen > SLOT_TABLE_STALE_TICKS) {
        cache.slotTables.delete(key);
      }
    }
    while (cache.slotTables.size > MAX_SLOT_TABLES) {
      const oldestKey = cache.slotTables.keys().next().value;
      if (oldestKey === undefined) break;
      cache.slotTables.delete(oldestKey);
    }
  }

  const pruneByActiveGroups = <V>(map: Map<string, V> | undefined, maxSize: number) => {
    if (!map) return;
    for (const key of map.keys()) {
      if (!activeGroupIds.has(key)) map.delete(key);
    }
    while (map.size > maxSize) {
      const oldestKey = map.keys().next().value;
      if (oldestKey === undefined) break;
      map.delete(oldestKey);
    }
  };

  pruneByActiveGroups(cache.bandGeoMode, MAX_BAND_CACHE_ENTRIES);
  pruneByActiveGroups(cache.standaloneGeo, MAX_BAND_CACHE_ENTRIES);
  pruneByActiveGroups(cache.geoShelfPlans, MAX_BAND_CACHE_ENTRIES);
  pruneByActiveGroups(cache.bandHeights, MAX_BAND_CACHE_ENTRIES);

  if (cache.knownLabels && cache.knownLabels.size > MAX_KNOWN_LABELS) {
    while (cache.knownLabels.size > MAX_KNOWN_LABELS) {
      const oldestKey = cache.knownLabels.keys().next().value;
      if (oldestKey === undefined) break;
      cache.knownLabels.delete(oldestKey);
    }
  }
}

/**
 * Anchor-only placement stabilization (ZERO cumulative viewport drift!):
 * - During steady-state live updates (no active hover/selection/drag anchor), trusts the
 *   origin-anchored Banded Shelf-Grid layout directly so blocks NEVER drift apart or leave voids.
 * - Whenever the user hovers, focuses, selects, or drags a card (`anchors.size > 0`),
 *   locks the anchored card(s) and their containing frame(s) at their exact previous world
 *   coordinates and resolves any overlap minimally around them.
 */
export function stabilizeTopologyPlacement(
  nodes: LayoutNode[],
  groups: LayoutGroupFrame[],
  cache: TopologyPlacementCache,
  anchors: ReadonlySet<string> | undefined,
  gap: number,
  _viewportHeight: number,
): boolean {
  const frames = new Map<string, LayoutGroupFrame>();
  const regions = new Map<string, string>();
  for (const group of groups) {
    for (const id of group.nodeIds) {
      if (group.parentGroupId) regions.set(id, group.id);
      else frames.set(id, group);
    }
  }
  const lanes = new Map<TopologyColumn, number>();
  const blocks = new Map<string, { box: Box; nodes: LayoutNode[]; column: TopologyColumn }>();
  for (const card of nodes) {
    const frame = frames.get(card.node.id);
    const key = frame?.id ?? card.node.id;
    const column = card.node.column;
    lanes.set(column, Math.min(lanes.get(column) ?? Infinity, card.x));
    const block = blocks.get(key);
    if (block) block.nodes.push(card);
    else blocks.set(key, { box: frame ?? card, nodes: [card], column });
  }

  const hasActiveAnchors = Boolean(anchors?.size && cache.blocks && cache.cards);
  if (!hasActiveAnchors) {
    // Steady-state live update: record fresh anchored positions without cumulative block drift.
    const nextBlocks = new Map<string, Point2D>();
    const nextCards: NonNullable<TopologyPlacementCache["cards"]> = new Map();
    for (const [key, block] of blocks) {
      nextBlocks.set(key, { x: block.box.x, y: block.box.y });
      for (const card of block.nodes) {
        nextCards.set(card.node.id, { x: card.x, y: card.y, block: key, region: regions.get(card.node.id) });
      }
    }
    cache.blocks = nextBlocks;
    cache.cards = nextCards;
    cache.lanes = lanes;
    cache.frameOrder = new Map(groups.map((frame, i) => [frame.id, i]));
    return false;
  }

  // Active inspection / selection / drag: pin anchored blocks strictly to their previous coordinates
  // and keep non-anchored blocks at their natural positions (resolving collisions around pinned blocks).
  const ranks = new Map(Array.from(anchors ?? [], (id, i) => [id, i]));
  const plans = Array.from(blocks, ([key, block]) => {
    const { box } = block;
    let x = box.x;
    let y = box.y;
    let rank = Infinity;
    for (const card of block.nodes) {
      const id = card.node.id;
      const priority = ranks.get(id);
      const prev = cache.cards?.get(id);
      if (priority === undefined || priority >= rank || prev?.block !== key || prev.region !== regions.get(id)) continue;
      x = box.x + prev.x - card.x;
      y = box.y + prev.y - card.y;
      rank = priority;
    }
    return { ...block, key, x, y, rank };
  });

  const anyPinned = plans.some(p => p.rank !== Infinity);
  if (anyPinned) {
    plans.sort((a, b) => a.rank - b.rank || a.y - b.y || a.x - b.x);
    const placed: Box[] = [];
    for (const plan of plans) {
      const { box } = plan;
      plan.x = Math.max(0, plan.x);
      plan.y = Math.max(0, plan.y);
      const intervals = placed
        .filter(b => plan.x < b.x + b.width + gap && plan.x + box.width + gap > b.x)
        .map(b => ({ start: b.y - gap - box.height, end: b.y + b.height + gap }))
        .sort((a, b) => a.start - b.start);
      let low = Infinity;
      let high = -Infinity;
      for (const { start, end } of intervals) {
        if (start >= high) {
          if (plan.y > low && plan.y < high) break;
          low = start;
        }
        high = Math.max(high, end);
      }
      if (plan.y > low && plan.y < high) {
        plan.y = low >= 0 && plan.y - low <= high - plan.y ? low : high;
      }
      placed.push({ x: plan.x, y: plan.y, width: box.width, height: box.height });
    }
  }

  const nextBlocks = new Map<string, Point2D>();
  const nextCards: NonNullable<TopologyPlacementCache["cards"]> = new Map();
  let moved = false;
  for (const { key, box, nodes: members, x, y } of plans) {
    const dx = x - box.x;
    const dy = y - box.y;
    nextBlocks.set(key, { x, y });
    for (const card of members) {
      card.x += dx;
      card.y += dy;
      nextCards.set(card.node.id, { x: card.x, y: card.y, block: key, region: regions.get(card.node.id) });
    }
    if (dx || dy) moved = true;
  }
  cache.blocks = nextBlocks;
  cache.cards = nextCards;
  cache.lanes = lanes;
  cache.frameOrder = new Map(groups.map((frame, i) => [frame.id, i]));
  return moved;
}
