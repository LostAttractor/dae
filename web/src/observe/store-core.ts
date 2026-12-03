import { compareObserveTimes } from "./observe-time.ts";
import { isActiveFlow, lastSeenFlow } from "./types.ts";
import type { ObserveHistory } from "./session-history.ts";
import { matchesL7Exchange } from "./inspect-helpers.ts";
import {
  appendFilterRule,
  createFlowMatcher,
  dnsFilterKey,
  filterKey,
  canMatchFlowLocally,
  canMatchDNSLocally,
  canMatchL7Locally,
  l7FilterKey,
  normalizeDNSFilter,
  normalizeFilter,
  normalizeL7Filter,
  matchesDNSQuery,
  parseQuickFilterToken,
  queryFilterKey,
  windowDurationMs,
} from "./filter.ts";
import type { ObserveStreamClient } from "./sse-parser.ts";
import type {
  DNSFilter,
  DNSQueryRecord,
  DNSQueryRequest,
  DNSQueryResponse,
  FlowFilter,
  FlowQueryRequest,
  FlowQueryResponse,
  FlowRecord,
  FlowSortMode,
  L7Exchange,
  L7Filter,
  L7QueryRequest,
  L7QueryResponse,
  ObserveCapabilities,
  ObserveChannel,
  ObserveQueryRange,
  ObserveSettingsRequest,
  ObserveStatsResponse,
  ObserveStore,
  ObserveStoreState,
  ObserveStreamEvent,
  ObserveStreamRequest,
  ObserveTimeWindow,
  ObserveWindow,
  StreamStatus,
  TopologyResponse,
} from "./types.ts";

export const MAX_FLOWS = 2000;
export const MAX_L7_EXCHANGES = 1000;
export const MAX_DNS_QUERIES = 2000;
const BATCH_INTERVAL_MS = 250;

export type ObserveRequestFn = <T = unknown>(
  path: string,
  method?: "GET" | "POST" | "PUT" | "DELETE",
  body?: unknown,
  headers?: Record<string, string>,
) => Promise<T>;

export interface StreamFactoryOptions {
  requestBody: ObserveStreamRequest;
  onEvent: (event: ObserveStreamEvent) => void;
  onStatus: (status: StreamStatus, error?: string | null) => void;
}

export interface CreateObserveStoreCoreOptions {
  history?: ObserveHistory;
  requestFn: ObserveRequestFn;
  createStream: (options: StreamFactoryOptions) => Pick<ObserveStreamClient, "start" | "stop" | "setPaused">;
  scheduleFrame?: (callback: () => void) => () => void;
  batchIntervalMs?: number;
  maxFlows?: number;
  maxL7?: number;
  maxDNS?: number;
}

interface FlowEntry {
  flow: FlowRecord;
  startedTs: number;
  updatedTs: number;
  revision: number;
}

interface L7Entry {
  exchange: L7Exchange;
  ts: number;
  revision?: number;
}

interface DNSEntry {
  query: DNSQueryRecord;
  ts: number;
  revision?: number;
}

function parseTimestamp(iso: string | undefined): number {
  if (!iso) return 0;
  const ts = Date.parse(iso);
  return Number.isFinite(ts) ? ts : 0;
}

function compareFlowIDDesc(a: string, b: string): number {
  return b.length - a.length || (b > a ? 1 : b < a ? -1 : 0);
}

function compareFlowEntryTimelineDesc(a: FlowEntry, b: FlowEntry): number {
  if (b.startedTs !== a.startedTs) return b.startedTs - a.startedTs;
  if (b.flow.flow_id !== a.flow.flow_id) return compareFlowIDDesc(a.flow.flow_id, b.flow.flow_id);
  return b.flow.id > a.flow.id ? 1 : b.flow.id < a.flow.id ? -1 : 0;
}

function compareFlowEntryRecencyAsc(a: FlowEntry, b: FlowEntry): number {
  if (a.updatedTs !== b.updatedTs) return a.updatedTs - b.updatedTs;
  if (a.startedTs !== b.startedTs) return a.startedTs - b.startedTs;
  return compareFlowIDDesc(b.flow.flow_id, a.flow.flow_id);
}

const flowSortTsCache = new WeakMap<FlowRecord, number>();

function cachedFlowSortTs(flow: FlowRecord): number {
  const cached = flowSortTsCache.get(flow);
  if (cached !== undefined) return cached;
  const ts = parseTimestamp(flow.started_at) || parseTimestamp(flow.updated_at);
  flowSortTsCache.set(flow, ts);
  return ts;
}

/** Deterministic flow list comparator supporting Timeline, Top Rate, and Top Bytes modes. */
export function sortFlows(flows: readonly FlowRecord[], mode: FlowSortMode): FlowRecord[] {
  if (mode === "timeline") {
    return [...flows].sort((a, b) => {
      const sa = cachedFlowSortTs(a);
      const sb = cachedFlowSortTs(b);
      if (sb !== sa) return sb - sa;
      if (b.flow_id !== a.flow_id) return compareFlowIDDesc(a.flow_id, b.flow_id);
      return b.id > a.id ? 1 : b.id < a.id ? -1 : 0;
    });
  }
  if (mode === "rate") {
    return [...flows].sort((a, b) => {
      const aActive = isActiveFlow(a) ? 1 : 0;
      const bActive = isActiveFlow(b) ? 1 : 0;
      if (aActive !== bActive) return bActive - aActive;
      const aRate = (a.upload_rate_bps || 0) + (a.download_rate_bps || 0);
      const bRate = (b.upload_rate_bps || 0) + (b.download_rate_bps || 0);
      if (bRate !== aRate) return bRate - aRate;
      const aBytes = (a.upload_bytes || 0) + (a.download_bytes || 0);
      const bBytes = (b.upload_bytes || 0) + (b.download_bytes || 0);
      if (bBytes !== aBytes) return bBytes - aBytes;
      const sa = cachedFlowSortTs(a);
      const sb = cachedFlowSortTs(b);
      if (sb !== sa) return sb - sa;
      return compareFlowIDDesc(a.flow_id, b.flow_id);
    });
  }
  return [...flows].sort((a, b) => {
    const aBytes = (a.upload_bytes || 0) + (a.download_bytes || 0);
    const bBytes = (b.upload_bytes || 0) + (b.download_bytes || 0);
    if (bBytes !== aBytes) return bBytes - aBytes;
    const aRate = (a.upload_rate_bps || 0) + (a.download_rate_bps || 0);
    const bRate = (b.upload_rate_bps || 0) + (b.download_rate_bps || 0);
    if (bRate !== aRate) return bRate - aRate;
    const sa = cachedFlowSortTs(a);
    const sb = cachedFlowSortTs(b);
    if (sb !== sa) return sb - sa;
    return compareFlowIDDesc(a.flow_id, b.flow_id);
  });
}

function compareL7EntryDesc(a: L7Entry, b: L7Entry): number {
  if (b.ts !== a.ts) return b.ts - a.ts;
  return b.exchange.id > a.exchange.id ? 1 : b.exchange.id < a.exchange.id ? -1 : 0;
}

function compareDNSEntryDesc(a: DNSEntry, b: DNSEntry): number {
  if (b.ts !== a.ts) return b.ts - a.ts;
  return b.query.id > a.query.id ? 1 : b.query.id < a.query.id ? -1 : 0;
}

/** Merge two already-sorted descending arrays in O(N + k) without full O(N log N) re-sorting. */
function mergeSortedDesc<T>(
  incoming: readonly T[],
  existing: readonly T[],
  compare: (a: T, b: T) => number,
): T[] {
  if (incoming.length === 0) return existing.slice();
  if (existing.length === 0) return incoming.slice();
  // Fast path: all incoming items are strictly newer than the head of existing -> O(k + N) prepend.
  if (compare(incoming[incoming.length - 1]!, existing[0]!) <= 0) {
    const out = new Array<T>(incoming.length + existing.length);
    for (let i = 0; i < incoming.length; i++) out[i] = incoming[i]!;
    for (let j = 0; j < existing.length; j++) out[incoming.length + j] = existing[j]!;
    return out;
  }
  const out = new Array<T>(incoming.length + existing.length);
  let i = 0;
  let j = 0;
  let k = 0;
  while (i < incoming.length && j < existing.length) {
    if (compare(incoming[i]!, existing[j]!) <= 0) {
      out[k++] = incoming[i++]!;
    } else {
      out[k++] = existing[j++]!;
    }
  }
  while (i < incoming.length) out[k++] = incoming[i++]!;
  while (j < existing.length) out[k++] = existing[j++]!;
  return out;
}

export function createObserveStoreCore(options: CreateObserveStoreCoreOptions): ObserveStore {
  const { requestFn, createStream, scheduleFrame, history } = options;
  const now = () => history?.serverNow() ?? Date.now();
  const batchMs = options.batchIntervalMs ?? BATCH_INTERVAL_MS;
  const maxFlows = options.maxFlows ?? MAX_FLOWS;
  const maxL7 = options.maxL7 ?? MAX_L7_EXCHANGES;
  const maxDNS = options.maxDNS ?? MAX_DNS_QUERIES;

  const listeners = new Set<() => void>();

  // Indexed append-only flow buffer: O(1) in-place updates for existing IDs, incremental prepend/merge for new flows.
  const flowMap = new Map<string, FlowEntry>();
  let orderedFlowEntries: FlowEntry[] = [];
  let orderedFlows: FlowRecord[] = [];
  const flowIndexById = new Map<string, number>();
  let pendingNewFlowIds = new Set<string>();
  let needsFlowCompaction = false;
  let needsFlowIndexRebuild = false;

  // Indexed L7 and DNS buffers.
  const l7Map = new Map<string, L7Entry>();
  let orderedL7Entries: L7Entry[] = [];
  let pendingNewL7Ids = new Set<string>();

  const dnsMap = new Map<string, DNSEntry>();
  let orderedDNSEntries: DNSEntry[] = [];
  let pendingNewDNSIds = new Set<string>();

  let state: ObserveStoreState = {
    flows: [],
    serverFlowTotal: null,
    nextFlowCursor: null,
    serverFlowActive: null,
    l7Exchanges: [],
    dnsQueries: [],
    topology: null,
    topologyStreamStatus: "waiting",
    topologyColumnLimits: {},
    topologyMaxNodes: 96,
    stats: null,
    capabilities: null,
    filter: {},
    pinnedFilter: {},
    filterDraft: "",
    filterDraftError: null,
    l7Filter: {},
    dnsFilter: {},
    window: "15m",
    liveWindow: "15m",
    paused: false,
    streamStatus: "idle",
    streamError: null,
    droppedCount: 0,
    eventsPerSec: 0,
    lastSeq: 0,
    generation: 0,
    selectedFlowId: null,
    selectedFlowIds: new Set<string>(),
    selectedL7Id: null,
    selectedDNSId: null,
  };

  let activeChannels: ObserveChannel[] = [];
  let stream: Pick<ObserveStreamClient, "start" | "stop" | "setPaused"> | null = null;
  let unsubscribeMetadata: (() => void) | undefined;
  let streamRevision = 0;
  let dirtyFlows = false;
  let dirtyL7 = false;
  let dirtyDNS = false;
  let pendingTopology: TopologyResponse | null | undefined;
  let pendingStats: ObserveStatsResponse | null | undefined;
  const snapshotTimes = new Map<"stats" | "topology", { key: string; time: string }>();
  function acceptSnapshot(channel: "stats" | "topology", key: string, observedAt: string): boolean {
    const last = snapshotTimes.get(channel);
    if (last?.key === key && compareObserveTimes(observedAt, last.time) < 0) return false;
    snapshotTimes.set(channel, { key, time: observedAt });
    return true;
  }
  let pendingDropped = 0;
  let pendingGeneration = 0;
  let pendingSeq = 0;
  let eventRevision = 0;
  let completeSnapshotRevision = 0;
  let completeSnapshotTime = "";
  let pausedActiveIds: Set<string> | undefined;
  const pausedFlowRemovals = new Set<string>();
  let flushTimer: ReturnType<typeof setTimeout> | null = null;
  let draftTimer: ReturnType<typeof setTimeout> | undefined;
  let appliedDraftRule: Partial<FlowFilter> = {};
  let composingDraft = false;
  let draftRevision = 0;
  let draftValidation: Promise<unknown> | undefined;
  let cancelScheduledFrame: (() => void) | null = null;

  // Amortized O(1) sliding-window event rate queue (head-index instead of shift()).
  const eventTimestamps: number[] = [];
  let eventTsHead = 0;

  // Monotonic sequence guards prevent out-of-order async responses from overwriting newer state.
  let flowsReqSeq = 0;
  let pendingQueryRemovals: Set<string> | undefined;
  let l7ReqSeq = 0;
  let dnsReqSeq = 0;
  let statsReqSeq = 0;
  let topoReqSeq = 0;
  let capReqSeq = 0;
  let kernelWrite: {
    request: Promise<ObserveCapabilities>;
    confirmed: Partial<ObserveCapabilities>;
  } | undefined;

  function publishCapabilities(cap: ObserveCapabilities, generation: number) {
    if (state.generation === generation || state.generation === cap.generation) {
      commit({ capabilities: cap, generation: cap.generation || state.generation });
    }
  }

  // HTTP requests already running when Pause is pressed may still complete. Hold
  // at most one result per view until Resume. Explicit queries made while paused
  // (e.g. selecting another window) are allowed to show their requested range.
  const heldViews = new Map<ObserveChannel, () => void>();
  function publishView(channel: ObserveChannel, requestedWhilePaused: boolean, apply: () => void) {
    if (state.paused && !requestedWhilePaused) heldViews.set(channel, apply);
    else apply();
  }

  function notify() {
    for (const listener of listeners) listener();
  }

  function commit(patch: Partial<ObserveStoreState>) {
    state = { ...state, ...patch };
    notify();
  }

  function isFlowProtected(id: string): boolean {
    return state.selectedFlowIds.has(id) || state.selectedFlowId === id;
  }

  function rebuildFlowIndex() {
    flowIndexById.clear();
    orderedFlows = new Array<FlowRecord>(orderedFlowEntries.length);
    for (let i = 0; i < orderedFlowEntries.length; i++) {
      const entry = orderedFlowEntries[i]!;
      flowIndexById.set(entry.flow.id, i);
      orderedFlows[i] = entry.flow;
    }
    needsFlowIndexRebuild = false;
  }

  function resetFlowsFromMap() {
    const entries = [...flowMap.values()];
    entries.sort(compareFlowEntryTimelineDesc);
    orderedFlowEntries = entries;
    pendingNewFlowIds.clear();
    needsFlowCompaction = false;
    evictOverflowFlows();
    rebuildFlowIndex();
  }

  /** Insert entry into a tiny ascending-recency top-K eviction buffer (size <= k) in O(k) with zero sort. */
  function insertOldestCandidate(buf: FlowEntry[], entry: FlowEntry, k: number) {
    if (buf.length === k && compareFlowEntryRecencyAsc(entry, buf[k - 1]!) >= 0) return;
    let pos = buf.length < k ? buf.length : k - 1;
    while (pos > 0 && compareFlowEntryRecencyAsc(entry, buf[pos - 1]!) < 0) {
      if (pos < k) buf[pos] = buf[pos - 1]!;
      pos--;
    }
    buf[pos] = entry;
  }

  /**
   * Append-only cap enforcement: ONLY evicts when buffer exceeds `maxFlows`.
   * NEVER evicts any selected flow! Prefers evicting oldest unselected closed/blocked flows first,
   * and only touches oldest unselected active flows if unselected active flows alone exceed remaining cap.
   * Uses O(N) top-k selection for typical small per-tick overflows (excess <= 32) instead of O(N log N) sorting.
   */
  function evictOverflowFlows() {
    if (orderedFlowEntries.length <= maxFlows) return;
    const excess = orderedFlowEntries.length - maxFlows;
    const toEvict = new Set<string>();

    if (excess <= 32) {
      const oldestClosed: FlowEntry[] = [];
      const oldestActive: FlowEntry[] = [];
      for (let i = 0; i < orderedFlowEntries.length; i++) {
        const entry = orderedFlowEntries[i]!;
        if (isFlowProtected(entry.flow.id)) continue;
        if (isActiveFlow(entry.flow)) {
          if (oldestClosed.length < excess) insertOldestCandidate(oldestActive, entry, excess);
        } else {
          insertOldestCandidate(oldestClosed, entry, excess);
        }
      }
      for (let i = 0; i < oldestClosed.length && toEvict.size < excess; i++) {
        toEvict.add(oldestClosed[i]!.flow.id);
      }
      for (let i = 0; i < oldestActive.length && toEvict.size < excess; i++) {
        toEvict.add(oldestActive[i]!.flow.id);
      }
    } else {
      const unselectedClosed: FlowEntry[] = [];
      const unselectedActive: FlowEntry[] = [];
      for (let i = 0; i < orderedFlowEntries.length; i++) {
        const entry = orderedFlowEntries[i]!;
        if (isFlowProtected(entry.flow.id)) continue;
        if (isActiveFlow(entry.flow)) unselectedActive.push(entry);
        else unselectedClosed.push(entry);
      }
      if (unselectedClosed.length > 0) {
        unselectedClosed.sort(compareFlowEntryRecencyAsc);
        for (let i = 0; i < unselectedClosed.length && toEvict.size < excess; i++) {
          toEvict.add(unselectedClosed[i]!.flow.id);
        }
      }
      if (toEvict.size < excess && unselectedActive.length > 0) {
        unselectedActive.sort(compareFlowEntryRecencyAsc);
        for (let i = 0; i < unselectedActive.length && toEvict.size < excess; i++) {
          toEvict.add(unselectedActive[i]!.flow.id);
        }
      }
    }

    if (toEvict.size === 0) return;
    for (const id of toEvict) flowMap.delete(id);
    orderedFlowEntries = orderedFlowEntries.filter(entry => !toEvict.has(entry.flow.id));
    needsFlowIndexRebuild = true;
  }

  function materializeFlows(): FlowRecord[] {
    if (needsFlowCompaction) {
      orderedFlowEntries = orderedFlowEntries.filter(entry => flowMap.get(entry.flow.id) === entry);
      needsFlowCompaction = false;
      needsFlowIndexRebuild = true;
    }
    if (pendingNewFlowIds.size > 0) {
      const incoming: FlowEntry[] = [];
      for (const id of pendingNewFlowIds) {
        const entry = flowMap.get(id);
        if (entry) incoming.push(entry);
      }
      pendingNewFlowIds.clear();
      if (incoming.length > 0) {
        if (incoming.length > 1) incoming.sort(compareFlowEntryTimelineDesc);
        orderedFlowEntries = mergeSortedDesc(incoming, orderedFlowEntries, compareFlowEntryTimelineDesc);
        needsFlowIndexRebuild = true;
      }
    }
    if (orderedFlowEntries.length > maxFlows) {
      evictOverflowFlows();
    }
    if (needsFlowIndexRebuild) {
      rebuildFlowIndex();
    }
    return orderedFlows.slice();
  }

  function materializeL7(): L7Exchange[] {
    if (pendingNewL7Ids.size > 0) {
      const incoming: L7Entry[] = [];
      for (const id of pendingNewL7Ids) {
        const entry = l7Map.get(id);
        if (entry) incoming.push(entry);
      }
      pendingNewL7Ids.clear();
      if (incoming.length > 0) {
        if (incoming.length > 1) incoming.sort(compareL7EntryDesc);
        orderedL7Entries = mergeSortedDesc(incoming, orderedL7Entries, compareL7EntryDesc);
      }
    }
    if (orderedL7Entries.length > maxL7) {
      for (let i = maxL7; i < orderedL7Entries.length; i++) {
        l7Map.delete(orderedL7Entries[i]!.exchange.id);
      }
      orderedL7Entries = orderedL7Entries.slice(0, maxL7);
    }
    return orderedL7Entries.map(entry => entry.exchange);
  }

  function materializeDNS(): DNSQueryRecord[] {
    if (pendingNewDNSIds.size > 0) {
      const incoming: DNSEntry[] = [];
      for (const id of pendingNewDNSIds) {
        const entry = dnsMap.get(id);
        if (entry) incoming.push(entry);
      }
      pendingNewDNSIds.clear();
      if (incoming.length > 0) {
        if (incoming.length > 1) incoming.sort(compareDNSEntryDesc);
        orderedDNSEntries = mergeSortedDesc(incoming, orderedDNSEntries, compareDNSEntryDesc);
      }
    }
    if (orderedDNSEntries.length > maxDNS) {
      for (let i = maxDNS; i < orderedDNSEntries.length; i++) {
        dnsMap.delete(orderedDNSEntries[i]!.query.id);
      }
      orderedDNSEntries = orderedDNSEntries.slice(0, maxDNS);
    }
    return orderedDNSEntries.map(entry => entry.query);
  }

  function computeEventsPerSec(now: number): number {
    const cutoff = now - 1000;
    while (eventTsHead < eventTimestamps.length && eventTimestamps[eventTsHead]! < cutoff) {
      eventTsHead++;
    }
    const count = eventTimestamps.length - eventTsHead;
    if (count === 0) {
      eventTimestamps.length = 0;
      eventTsHead = 0;
    } else if (eventTsHead > 512 && eventTsHead * 2 >= eventTimestamps.length) {
      eventTimestamps.splice(0, eventTsHead);
      eventTsHead = 0;
    }
    return count;
  }

  let activeFlowMatcher: ((flow: FlowRecord) => boolean) | null = () => true;

  /** O(1) in-place update for existing flow IDs; queues newly opened IDs for O(k) prepend/merge. */
  function upsertFlowEntry(flow: FlowRecord, revision: number) {
    const prev = flowMap.get(flow.id);
    const updatedTs = parseTimestamp(flow.updated_at);
    if (prev) {
      const delta = updatedTs - prev.updatedTs || compareObserveTimes(flow.updated_at, prev.flow.updated_at);
      if (
        delta < 0 ||
        (delta === 0 &&
          (revision < prev.revision || (prev.flow.state !== "active" && isActiveFlow(flow))))
      ) return false;
      // Preserve original startedTs so Timeline row slot NEVER shifts on live updates!
      prev.flow = flow;
      prev.updatedTs = updatedTs;
      prev.revision = revision;
      const idx = flowIndexById.get(flow.id);
      if (idx !== undefined && !needsFlowIndexRebuild) {
        orderedFlows[idx] = flow;
      }
      return false;
    }
    const startedTs = parseTimestamp(flow.started_at) || updatedTs;
    flowSortTsCache.set(flow, startedTs);
    flowMap.set(flow.id, { flow, startedTs, updatedTs, revision });
    pendingNewFlowIds.add(flow.id);
    return true;
  }

  function deleteFlowById(id: string): boolean {
    if (!flowMap.delete(id)) return false;
    pendingNewFlowIds.delete(id);
    if (flowIndexById.has(id)) {
      needsFlowCompaction = true;
      needsFlowIndexRebuild = true;
    }
    return true;
  }

  function removeFlow(id: string) {
    if (deleteFlowById(id)) dirtyFlows = true;
    if (isFlowProtected(id)) {
      const selected = new Set(state.selectedFlowIds);
      selected.delete(id);
      commitSelectionSet(selected, state.selectedFlowId);
    }
  }

  function reconcileActiveFlows(ids: Set<string>, timestamp: string, revision: number) {
    for (const [id, entry] of flowMap) {
      if (!isActiveFlow(entry.flow) ||
          compareObserveTimes(entry.flow.updated_at, timestamp) > 0 || ids.has(id)) continue;
      const saved = history?.get("flow", id);
      if (saved && activeFlowMatcher?.(saved) &&
          (!isActiveFlow(saved) || compareObserveTimes(saved.updated_at, timestamp) > 0)) {
        upsertFlowEntry(saved, revision);
      } else if (isFlowProtected(id)) {
        upsertFlowEntry(lastSeenFlow(entry.flow), revision);
      } else {
        deleteFlowById(id);
      }
    }
  }

  function upsertL7Entry(exchange: L7Exchange, revision?: number) {
    const prev = l7Map.get(exchange.id);
    const ts = parseTimestamp(exchange.started_at);
    if (prev) {
      if ((ts - prev.ts || compareObserveTimes(exchange.started_at, prev.exchange.started_at)) < 0) return;
      prev.exchange = exchange;
      prev.ts = ts;
      if (revision !== undefined) prev.revision = revision;
      return;
    }
    l7Map.set(exchange.id, { exchange, ts, revision });
    pendingNewL7Ids.add(exchange.id);
  }

  function upsertDNSEntry(query: DNSQueryRecord, revision?: number) {
    const prev = dnsMap.get(query.id);
    const ts = parseTimestamp(query.timestamp);
    if (prev) {
      if ((ts - prev.ts || compareObserveTimes(query.timestamp, prev.query.timestamp)) < 0) return;
      prev.query = query;
      prev.ts = ts;
      if (revision !== undefined) prev.revision = revision;
      return;
    }
    dnsMap.set(query.id, { query, ts, revision });
    pendingNewDNSIds.add(query.id);
  }

  function flushPending(firstTopologyFrame = false) {
    flushTimer = null;
    cancelScheduledFrame = null;
    const now = Date.now();
    const nextEventsPerSec = computeEventsPerSec(now);
    const patch: Partial<ObserveStoreState> = {};
    let changed = false;
    if (nextEventsPerSec !== state.eventsPerSec) {
      patch.eventsPerSec = nextEventsPerSec;
      changed = true;
    }
    if (dirtyFlows) {
      patch.flows = materializeFlows();
      patch.serverFlowTotal = null;
      patch.serverFlowActive = null;
      dirtyFlows = false;
      changed = true;
    }
    if (dirtyL7) {
      patch.l7Exchanges = materializeL7();
      dirtyL7 = false;
      changed = true;
    }
    if (dirtyDNS) {
      patch.dnsQueries = materializeDNS();
      dirtyDNS = false;
      changed = true;
    }
    if (pendingTopology !== undefined) {
      patch.topology = pendingTopology;
      if (firstTopologyFrame) patch.topologyStreamStatus = "live";
      pendingTopology = undefined;
      changed = true;
    }
    if (pendingStats !== undefined) {
      patch.stats = pendingStats;
      pendingStats = undefined;
      changed = true;
    }
    if (pendingDropped > 0) {
      patch.droppedCount = state.droppedCount + pendingDropped;
      pendingDropped = 0;
      changed = true;
    }
    if (pendingGeneration > 0 && pendingGeneration !== state.generation) {
      patch.generation = pendingGeneration;
      pendingGeneration = 0;
      changed = true;
    }
    if (pendingSeq > state.lastSeq) {
      patch.lastSeq = pendingSeq;
      changed = true;
    }
    if (changed) commit(patch);
  }

  function scheduleFlush() {
    if (flushTimer !== null || cancelScheduledFrame !== null) return;
    if (batchMs <= 0) {
      flushPending();
      return;
    }
    flushTimer = setTimeout(() => {
      flushTimer = null;
      if (scheduleFrame) {
        cancelScheduledFrame = scheduleFrame(() => flushPending());
      } else {
        flushPending();
      }
    }, batchMs);
  }

  function cancelFlush() {
    if (flushTimer !== null) {
      clearTimeout(flushTimer);
      flushTimer = null;
    }
    if (cancelScheduledFrame) {
      cancelScheduledFrame();
      cancelScheduledFrame = null;
    }
  }

  function ingestEvent(event: ObserveStreamEvent, alreadyRecorded = false) {
    if (state.paused) return;
    const now = Date.now();
    if (!alreadyRecorded && history) {
      history.observeServerTime(event.timestamp);
      event = history.record(event, queryFilterKey(state.filter) === "{}");
    }
    eventTimestamps.push(now);
    if (event.seq > pendingSeq) pendingSeq = event.seq;
    if (event.generation && event.generation > 0) pendingGeneration = event.generation;

    switch (event.type) {
      case "flow_snapshot": {
        const records = event.flows ?? [];
        const revision = ++eventRevision;
        for (const flow of records) {
          if (!activeFlowMatcher || activeFlowMatcher(flow)) {
            upsertFlowEntry(flow, revision);
          }
        }
        if (event.flow_snapshot_active_complete) {
          completeSnapshotRevision = revision;
          completeSnapshotTime = event.timestamp;
          reconcileActiveFlows(new Set(records.map(flow => flow.id)), event.timestamp, revision);
        }
        dirtyFlows = true;
        break;
      }
      case "flow_batch": {
        const revision = ++eventRevision;
        for (const flow of event.flows ?? []) {
          if (!activeFlowMatcher || activeFlowMatcher(flow)) {
            upsertFlowEntry(flow, revision);
            dirtyFlows = true;
          } else if (!isFlowProtected(flow.id) && deleteFlowById(flow.id)) {
            dirtyFlows = true;
          }
        }
        for (const id of event.removed_flow_ids ?? []) {
          pendingQueryRemovals?.add(id);
          removeFlow(id);
        }
        break;
      }
      case "flow_remove":
        if (event.flow_id) {
          const id = event.flow_id;
          pendingQueryRemovals?.add(id);
          removeFlow(id);
          dirtyFlows = true;
        }
        break;
      case "flow_open":
      case "flow_update":
      case "flow_close":
        if (event.flow) {
          if (!activeFlowMatcher || activeFlowMatcher(event.flow)) {
            upsertFlowEntry(event.flow, ++eventRevision);
            dirtyFlows = true;
          } else if (!isFlowProtected(event.flow.id) && deleteFlowById(event.flow.id)) {
            dirtyFlows = true;
          }
        }
        break;
      case "topology":
        if (event.topology) {
          const key = topologyKey();
          if (!acceptSnapshot("topology", key, event.topology.observed_at)) {
            // A shared subscription can replay a sample older than a manual refresh.
            if (state.topologyStreamStatus === "disconnected") commit({ topologyStreamStatus: "waiting" });
            break;
          }
          history?.put("topology", key, event.topology);
          pendingTopology = history?.get("topology", key) ?? event.topology;
          if (state.topologyStreamStatus !== "live" || !state.topology) {
            cancelFlush();
            flushPending(true);
            return;
          }
        }
        break;
      case "stats":
        if (event.stats) {
          const key = statsKey();
          if (!acceptSnapshot("stats", key, event.stats.observed_at)) break;
          history?.put("stats", key, event.stats);
          pendingStats = history?.get("stats", key) ?? event.stats;
        }
        break;
      case "l7":
        if (event.l7) {
          upsertL7Entry(event.l7, ++eventRevision);
          dirtyL7 = true;
        }
        break;
      case "dns":
        if (event.dns) {
          upsertDNSEntry(event.dns, ++eventRevision);
          dirtyDNS = true;
        }
        break;
      case "dropped":
        if (event.dropped && event.dropped > 0) pendingDropped += event.dropped;
        break;
      case "reload":
      case "heartbeat":
        break;
    }
    scheduleFlush();
  }

  function restartStreamIfActive() {
    if (!activeChannels.length) return;
    const channels = [...activeChannels];
    startStream(channels, true);
  }

  function sanitizeColumnLimits(limits: Record<string, number>): Record<string, number> {
    const out: Record<string, number> = {};
    for (const key of Object.keys(limits).sort()) {
      const val = Math.floor(limits[key]!);
      if (Number.isFinite(val) && val > 0) out[key] = val;
    }
    return out;
  }

  function computeEffectiveMaxNodes(limits: Record<string, number>, explicit?: number): number {
    const sum = Object.values(limits).reduce((acc, v) => acc + v, 0);
    return Math.max(explicit ?? 96, sum > 0 ? sum + 16 : 96);
  }

  function applyRollingWindow<T extends { since?: string; until?: string; window?: ObserveTimeWindow }>(
    base: T,
    win: ObserveTimeWindow,
  ): T {
    if (base.since || base.until || base.window) return base;
    return { ...base, window: win };
  }

  function statsKey(window = state.window, filter = state.filter) {
    return JSON.stringify([window, queryFilterKey(filter)]);
  }
  function topologyKey(window = state.liveWindow, filter = state.filter, limits = state.topologyColumnLimits, max = state.topologyMaxNodes) {
    return JSON.stringify([window, queryFilterKey(filter), limits, max]);
  }

  function restoreFlows(filter = state.filter, win = state.liveWindow, nowMs = now()) {
    if (!history || !canMatchFlowLocally(filter)) return false;
    const matches = createFlowMatcher(applyRollingWindow(filter, win), () => nowMs);
    const matchesSelection = createFlowMatcher(filter, () => nowMs);
    let removed = false;
    for (const row of history.rows("flow")) {
      if (matches(row) || isFlowProtected(row.id) && matchesSelection(row)) upsertFlowEntry(row, eventRevision);
      else if (flowMap.delete(row.id)) removed = true;
    }
    if (removed) resetFlowsFromMap();
    return removed;
  }
  function restoreL7(filter = state.l7Filter, win = state.liveWindow, fillMissing = false, nowMs = now()) {
    if (!history || !canMatchL7Locally(filter)) return;
    const match = applyRollingWindow(filter, win);
    for (const row of history.rows("l7")) if ((!fillMissing || !l7Map.has(row.id)) && matchesL7Exchange(row, match, false, nowMs)) upsertL7Entry(row);
  }
  function restoreDNS(filter = state.dnsFilter, win = state.liveWindow, fillMissing = false, nowMs = now()) {
    if (!history || !canMatchDNSLocally(filter)) return;
    const match = applyRollingWindow(filter, win);
    for (const row of history.rows("dns")) if ((!fillMissing || !dnsMap.has(row.id)) && matchesDNSQuery(row, match, false, nowMs)) upsertDNSEntry(row);
  }

  function startStream(channels: ObserveChannel[], restart = false) {
    const requested = [...new Set(channels)];
    if (!requested.length) {
      stopStream();
      return;
    }
    if (!restart && activeChannels.length === requested.length && requested.every((c, i) => activeChannels[i] === c)) return;
    ++streamRevision;
    stream?.stop();
    stream = null;
    activeChannels = requested;
    if (requested.includes("topology")) {
      const key = topologyKey();
      const cached = !state.paused && history?.get("topology", key);
      if (cached) acceptSnapshot("topology", key, cached.observed_at);
      commit({ topologyStreamStatus: "waiting", ...(cached ? { topology: cached } : {}) });
    }

    const filter = normalizeFilter(state.filter);
    const isStatsOnly = requested.length === 1 && requested[0] === "stats";
    const l7Filter = normalizeL7Filter(state.l7Filter);
    const dnsFilter = normalizeDNSFilter(state.dnsFilter);
    if (history && activeFlowMatcher) activeFlowMatcher = createFlowMatcher(applyRollingWindow(filter, state.liveWindow), now);
    const streamFlowFilter = isStatsOnly ? filter : applyRollingWindow(filter, state.liveWindow);
    const streamL7Filter = applyRollingWindow(l7Filter, state.liveWindow);
    const streamDNSFilter = applyRollingWindow(dnsFilter, state.liveWindow);
    // The panel's continuous metadata subscription spans Live, Traffic & Map, and Overview.
    // Only server-dependent predicates need a second, filtered copy of these events.
    const usesMetadata = Boolean(history && requested.includes("flows"));
    const normalizedChannels = usesMetadata ? requested.filter(channel => {
      if (channel === "flows") return !activeFlowMatcher;
      if (channel === "l7") return !canMatchL7Locally(l7Filter);
      if (channel === "dns") return !canMatchDNSLocally(dnsFilter);
      return true;
    }) : requested;
    unsubscribeMetadata?.();
    unsubscribeMetadata = undefined;
    let viewStatus: StreamStatus = normalizedChannels.length ? "connecting" : "live";
    let viewError: string | null = null;
    const reportStatus = () => {
      if (state.paused) { setStreamStatus("paused"); return; }
      const metadata = usesMetadata ? history : undefined;
      for (const status of ["error", "reconnecting", "connecting", "idle", "paused"] as const) {
        if (viewStatus === status) { setStreamStatus(status, viewError); return; }
        if (metadata?.streamStatus === status) { setStreamStatus(status, metadata.streamError); return; }
      }
      setStreamStatus("live");
    };
    if (usesMetadata && history) {
      const groups = ["flow", "l7", "dns"] as const;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let restoredWithRouterTime = false;
      const restoreMetadata = () => {
        restoredWithRouterTime = history.serverNow() !== undefined;
        restoreFlows();
        restoreL7();
        restoreDNS();
        commit({ flows: materializeFlows(), dnsQueries: materializeDNS(), l7Exchanges: materializeL7() });
      };
      // Give input and paint a turn between cold storage groups. Live events can load their own group first.
      const restoreWhenReady = () => {
        timer = undefined;
        if (state.paused) return;
        const group = groups.find(group => history.hasUnread(group));
        if (group) {
          timer = setTimeout(() => {
            if (!state.paused) history.restoreGroup(group);
            restoreWhenReady();
          }, 0);
        } else restoreMetadata();
      };
      const unsubscribe = history.subscribe(event => {
        if (timer === undefined && !state.paused && !restoredWithRouterTime && history.serverNow() !== undefined) restoreWhenReady();
        const nowMs = now();
        if (event.type.startsWith("flow_") && !activeFlowMatcher ||
            event.l7 && (!canMatchL7Locally(state.l7Filter) || !matchesL7Exchange(event.l7, applyRollingWindow(state.l7Filter, state.liveWindow), false, nowMs)) ||
            event.dns && (!canMatchDNSLocally(state.dnsFilter) || !matchesDNSQuery(event.dns, applyRollingWindow(state.dnsFilter, state.liveWindow), false, nowMs))) return;
        if (state.paused) {
          // The tab cache can evict rows while the view is frozen.
          // Only explicit removals supersede the view or an in-flight query.
          if (event.flow) pausedFlowRemovals.delete(event.flow.id);
          for (const flow of event.flows ?? []) pausedFlowRemovals.delete(flow.id);
          const removed = event.type === "flow_remove"
            ? (event.flow_id ? [event.flow_id] : [])
            : (event.removed_flow_ids ?? []);
          for (const id of removed) {
            if (flowMap.has(id)) pausedFlowRemovals.add(id);
            pendingQueryRemovals?.add(id);
          }
          if (pendingQueryRemovals && pendingQueryRemovals.size > maxFlows) {
            ++flowsReqSeq;
            pendingQueryRemovals = undefined;
          }
          if (event.type === "flow_snapshot" && event.flow_snapshot_active_complete) {
            pausedActiveIds = new Set(event.flows?.map(flow => flow.id));
            completeSnapshotRevision = ++eventRevision;
            completeSnapshotTime = event.timestamp;
          }
          return;
        }
        ingestEvent(event, true);
      }, reportStatus);
      unsubscribeMetadata = () => { clearTimeout(timer); unsubscribe(); };
      restoreWhenReady();
    }
    if (!normalizedChannels.length) return;
    const hasColumnLimits = Object.keys(state.topologyColumnLimits).length > 0;
    const streamWindow: ObserveTimeWindow = isStatsOnly ? state.window : state.liveWindow;
    const revision = ++streamRevision;
    stream = createStream({
      requestBody: {
        channels: normalizedChannels,
        ...(Object.keys(streamFlowFilter).length ? { filter: streamFlowFilter } : {}),
        ...(normalizedChannels.includes("l7") ? { l7_filter: streamL7Filter } : {}),
        ...(normalizedChannels.includes("dns") ? { dns_filter: streamDNSFilter } : {}),
        window: streamWindow,
        ...(normalizedChannels.includes("topology")
          ? {
              topology_max_nodes: state.topologyMaxNodes,
              ...(hasColumnLimits ? { topology_column_limits: state.topologyColumnLimits } : {}),
            }
          : {}),
        throttle_ms: isStatsOnly ? 3000 : 350,
        ...(normalizedChannels.includes("flows") ? { batch_ms: 200 } : {}),
        snapshot: !isStatsOnly,
      },
      onEvent: event => {
        if (revision !== streamRevision) return;
        if (event.type.startsWith("flow_") && !normalizedChannels.includes("flows") ||
            event.l7 && !normalizedChannels.includes("l7") || event.dns && !normalizedChannels.includes("dns")) return;
        ingestEvent(event);
      },
      onStatus: (status, error) => {
        if (revision !== streamRevision) return;
        if (!state.paused && normalizedChannels.includes("topology")) {
          if ((status === "reconnecting" || status === "error") && state.topologyStreamStatus !== "disconnected") {
            commit({ topologyStreamStatus: "disconnected" });
          } else if (status === "connecting" && state.topologyStreamStatus === "live") {
            commit({ topologyStreamStatus: "waiting" });
          }
        }
        viewStatus = status;
        viewError = error ?? null;
        reportStatus();
      },
    });
    stream.setPaused(state.paused);
    stream.start();
  }

  function stopStream() {
    activeChannels = [];
    ++streamRevision;
    unsubscribeMetadata?.();
    unsubscribeMetadata = undefined;
    stream?.stop();
    stream = null;
    setStreamStatus("idle");
  }

  function setStreamStatus(status: StreamStatus, error: string | null = null) {
    if (state.streamStatus === status && state.streamError === error) return;
    commit({ streamStatus: status, streamError: error });
  }

  function updateFlowFilter(nextNormalized: FlowFilter, win = state.liveWindow): Partial<ObserveStoreState> {
    activeFlowMatcher = canMatchFlowLocally(nextNormalized)
      ? createFlowMatcher(history ? applyRollingWindow(nextNormalized, win) : nextNormalized, now)
      : null;
    flowsReqSeq++;
    statsReqSeq++;
    topoReqSeq++;
    pendingStats = undefined;
    pendingTopology = undefined;
    if (!activeFlowMatcher) {
      // Clear buffered rows when matching requires context available only on the server.
      flowMap.clear();
      orderedFlowEntries = [];
      orderedFlows = [];
      flowIndexById.clear();
      pendingNewFlowIds.clear();
      needsFlowCompaction = false;
      needsFlowIndexRebuild = false;
    } else {
      // Immediately prune mismatched flows from client buffer so stale rows never disagree with server.
      for (const [id, entry] of flowMap) {
        if (!activeFlowMatcher(entry.flow)) flowMap.delete(id);
      }
      restoreFlows(nextNormalized, win);
      resetFlowsFromMap();
    }
    dirtyFlows = false;
    return {
      filter: nextNormalized,
      flows: orderedFlows.slice(),
      serverFlowTotal: null,
      nextFlowCursor: null,
      serverFlowActive: null,
      stats: null,
      topology: null,
    };
  }

  /**
   * Explicit manual Apply / Trim on the browser append-only debug buffer:
   * - For `1m | 15m | 1h | 24h`, trims closed unselected flows (and L7/DNS) older than the cutoff.
   * - Active flows AND selected flows are NEVER trimmed!
   * - For `all`, keeps everything captured with zero trimming.
   */
  function trimWindowState(liveWindow: ObserveTimeWindow, nowMs: number): Partial<ObserveStoreState> | undefined {
    const dur = windowDurationMs(liveWindow);
    const windowChanged = state.liveWindow !== liveWindow;

    let flowsChanged = false;
    let l7Changed = false;
    let dnsChanged = false;

    if (windowChanged && history) {
      flowsChanged = restoreFlows(state.filter, liveWindow, nowMs);
      restoreL7(state.l7Filter, liveWindow, false, nowMs);
      restoreDNS(state.dnsFilter, liveWindow, false, nowMs);
      if (pendingNewFlowIds.size) { materializeFlows(); flowsChanged = true; }
      if (pendingNewL7Ids.size) { materializeL7(); l7Changed = true; }
      if (pendingNewDNSIds.size) { materializeDNS(); dnsChanged = true; }
    }
    if (dur !== null) {
      const cutoff = nowMs - dur;
      // Materialize pending new entries & deferred deletions first so trimming sees the complete buffer.
      if (pendingNewFlowIds.size > 0 || needsFlowCompaction) materializeFlows();
      for (const [id, entry] of flowMap) {
        if (isActiveFlow(entry.flow) || isFlowProtected(id)) continue;
        const ts = entry.updatedTs || entry.startedTs;
        if (ts > 0 && ts < cutoff) {
          flowMap.delete(id);
          flowsChanged = true;
        }
      }
      if (flowsChanged) {
        orderedFlowEntries = orderedFlowEntries.filter(entry => flowMap.has(entry.flow.id));
        rebuildFlowIndex();
      }

      if (pendingNewL7Ids.size > 0) materializeL7();
      for (const [id, entry] of l7Map) {
        if (id === state.selectedL7Id) continue;
        if (entry.ts > 0 && entry.ts < cutoff) {
          l7Map.delete(id);
          l7Changed = true;
        }
      }
      if (l7Changed) {
        orderedL7Entries = orderedL7Entries.filter(entry => l7Map.has(entry.exchange.id));
      }

      if (pendingNewDNSIds.size > 0) materializeDNS();
      for (const [id, entry] of dnsMap) {
        if (id === state.selectedDNSId) continue;
        if (entry.ts > 0 && entry.ts < cutoff) {
          dnsMap.delete(id);
          dnsChanged = true;
        }
      }
      if (dnsChanged) {
        orderedDNSEntries = orderedDNSEntries.filter(entry => dnsMap.has(entry.query.id));
      }
    }

    if (!windowChanged && !flowsChanged && !l7Changed && !dnsChanged) return;

    if (windowChanged) {
      flowsReqSeq++;
      l7ReqSeq++;
      dnsReqSeq++;
      topoReqSeq++;
      pendingTopology = undefined;
    }

    return {
      liveWindow,
      ...(windowChanged
        ? { topology: null, serverFlowTotal: null, serverFlowActive: null, nextFlowCursor: null }
        : {}),
      ...(flowsChanged ? { flows: orderedFlows.slice() } : {}),
      ...(l7Changed ? { l7Exchanges: orderedL7Entries.map(e => e.exchange) } : {}),
      ...(dnsChanged ? { dnsQueries: orderedDNSEntries.map(e => e.query) } : {}),
    };
  }

  function applyTimeWindowTrim(liveWindow: ObserveTimeWindow, nowMs = now()) {
    const changed = state.liveWindow !== liveWindow;
    const patch = trimWindowState(liveWindow, nowMs);
    if (patch) commit(patch);
    if (changed && activeChannels.some(channel => channel !== "stats")) restartStreamIfActive();
  }

  function applyEditor(pinned: FlowFilter, draft: string, rule: Partial<FlowFilter>, range?: ObserveQueryRange, error = state.filterDraftError) {
    const patch: Partial<ObserveStoreState> = {};
    let reconnect = false;
    if (range?.liveWindow && range.liveWindow !== state.liveWindow) {
      Object.assign(patch, trimWindowState(range.liveWindow, now()));
      reconnect = activeChannels.some(channel => channel !== "stats");
    }
    if (range?.window && range.window !== state.window) {
      statsReqSeq++;
      pendingStats = undefined;
      patch.window = range.window;
      patch.stats = null;
      reconnect ||= activeChannels.includes("stats");
    }
    appliedDraftRule = rule;
    if (filterKey(pinned) !== filterKey(state.pinnedFilter)) patch.pinnedFilter = pinned;
    if (draft !== state.filterDraft) patch.filterDraft = draft;
    if (error !== state.filterDraftError) patch.filterDraftError = error;
    const effective = appendFilterRule(pinned, rule);
    if (queryFilterKey(effective) !== queryFilterKey(state.filter)) {
      Object.assign(patch, updateFlowFilter(effective, range?.liveWindow));
      reconnect = true;
    }
    if (Object.keys(patch).length) commit(patch);
    if (reconnect) restartStreamIfActive();
  }

  function cancelDraftTimer() {
    clearTimeout(draftTimer);
    draftTimer = undefined;
  }

  function resetDraftWork() {
    cancelDraftTimer();
    draftRevision++;
    draftValidation = undefined;
    composingDraft = false;
  }

  async function applyDraft(pin: boolean) {
    const { filterDraft: draft } = state;
    if (composingDraft || !draft.trim()) return false;
    const revision = draftRevision;
    let rule: Partial<FlowFilter>;
    try {
      rule = parseQuickFilterToken(draft);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      applyEditor(state.pinnedFilter, draft, {}, undefined, pin ? message : null);
      return false;
    }
    if (!canMatchFlowLocally(rule) && filterKey(rule) !== filterKey(appliedDraftRule)) {
      try {
        // Let the same Go compiler used by the live stream validate context-dependent predicates.
        // Never replace the live stream or its buffered rows with this probe's response.
        draftValidation ??= requestFn("/api/moon/flows/query", "POST", { filter: rule, limit: 1 });
        await draftValidation;
      } catch (error) {
        if (revision !== draftRevision) return false;
        draftValidation = undefined;
        applyEditor(state.pinnedFilter, draft, {}, undefined, error instanceof Error ? error.message : String(error));
        return false;
      }
      if (revision !== draftRevision) return false;
    }
    if (pin) {
      resetDraftWork();
      applyEditor(appendFilterRule(state.pinnedFilter, rule), "", {}, undefined, null);
    } else {
      applyEditor(state.pinnedFilter, draft, rule, undefined, null);
    }
    return true;
  }

  function setFilterAndDraft(next: FlowFilter, draft: string, range?: ObserveQueryRange) {
    const pinned = normalizeFilter(next);
    if (draft === state.filterDraft && filterKey(pinned) === filterKey(state.pinnedFilter)) {
      applyEditor(pinned, draft, appliedDraftRule, range);
      return;
    }
    resetDraftWork();
    let rule: Partial<FlowFilter>;
    try {
      rule = parseQuickFilterToken(draft);
    } catch {
      applyEditor(pinned, draft, {}, range, null);
      return;
    }
    if (!canMatchFlowLocally(rule) && filterKey(rule) !== filterKey(appliedDraftRule) &&
        queryFilterKey(appendFilterRule(pinned, rule)) !== queryFilterKey(state.filter)) {
      applyEditor(pinned, draft, {}, range, null);
      void applyDraft(false);
    } else {
      applyEditor(pinned, draft, rule, range, null);
    }
  }

  function commitSelectionSet(nextSet: Set<string>, primaryId: string | null) {
    const resolvedPrimary =
      primaryId && nextSet.has(primaryId)
        ? primaryId
        : nextSet.size > 0
          ? [...nextSet][nextSet.size - 1]!
          : null;
    commit({
      selectedFlowIds: nextSet,
      selectedFlowId: resolvedPrimary,
    });
  }

  function setL7Filter(next: L7Filter) {
    const filter = normalizeL7Filter(next);
    if (l7FilterKey(state.l7Filter) === l7FilterKey(filter)) return;
    l7ReqSeq++;
    if (!canMatchL7Locally(filter)) {
      l7Map.clear();
      orderedL7Entries = [];
      pendingNewL7Ids.clear();
    }
    commit({ l7Filter: filter, l7Exchanges: materializeL7() });
    restartStreamIfActive();
  }

  function setDNSFilter(next: DNSFilter) {
    const filter = normalizeDNSFilter(next);
    if (dnsFilterKey(state.dnsFilter) === dnsFilterKey(filter)) return;
    dnsReqSeq++;
    if (!canMatchDNSLocally(filter)) {
      dnsMap.clear();
      orderedDNSEntries = [];
      pendingNewDNSIds.clear();
    }
    commit({ dnsFilter: filter, dnsQueries: materializeDNS() });
    restartStreamIfActive();
  }

  return {
    getState: () => state,
    now,
    subscribe: listener => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    setFilter: next => applyEditor(normalizeFilter(next), state.filterDraft, appliedDraftRule),
    patchFilter: patch => applyEditor(normalizeFilter({ ...state.pinnedFilter, ...patch }), state.filterDraft, appliedDraftRule),
    setFilterAndDraft,
    setFilterDraft: (text, composing = false) => {
      if (text === state.filterDraft && composingDraft === composing) return;
      resetDraftWork();
      composingDraft = composing;
      if (!composing && !text.trim()) {
        applyEditor(state.pinnedFilter, text, {}, undefined, null);
        return;
      }
      if (!composing) draftTimer = setTimeout(() => {
        draftTimer = undefined;
        void applyDraft(false);
      }, 180);
      commit({ filterDraft: text, filterDraftError: null });
    },
    commitFilterDraft: () => {
      cancelDraftTimer();
      return applyDraft(true);
    },
    resetFilter: () => setFilterAndDraft({}, ""),
    setL7Filter,
    patchL7Filter: patch => setL7Filter({ ...state.l7Filter, ...patch }),
    resetL7Filter: () => setL7Filter({}),
    setDNSFilter,
    patchDNSFilter: patch => setDNSFilter({ ...state.dnsFilter, ...patch }),
    resetDNSFilter: () => setDNSFilter({}),
    setWindow: window => {
      if (state.window === window) return;
      statsReqSeq++;
      pendingStats = undefined;
      commit({ window, stats: null });
      if (activeChannels.includes("stats")) restartStreamIfActive();
    },
    setLiveWindow: (liveWindow: ObserveTimeWindow) => {
      applyTimeWindowTrim(liveWindow);
    },
    applyTimeWindowTrim,
    setTopologyLimits: (columnLimits, maxNodes) => {
      const sanitized = sanitizeColumnLimits(columnLimits);
      const nextMax = computeEffectiveMaxNodes(sanitized, maxNodes);
      if (
        JSON.stringify(state.topologyColumnLimits) === JSON.stringify(sanitized) &&
        state.topologyMaxNodes === nextMax
      ) {
        return;
      }
      topoReqSeq++;
      pendingTopology = undefined;
      commit({ topologyColumnLimits: sanitized, topologyMaxNodes: nextMax });
      if (activeChannels.includes("topology")) restartStreamIfActive();
    },
    setPaused: paused => {
      if (state.paused === paused) return;
      if (paused) {
        cancelFlush();
        flushPending();
      }
      commit({
        paused,
        streamStatus: paused ? "paused" : state.streamStatus,
        ...(!paused && activeChannels.includes("topology") ? { topologyStreamStatus: "waiting" } : {}),
      });
      if (!paused) {
        for (const apply of heldViews.values()) apply();
        heldViews.clear();
        for (const id of pausedFlowRemovals) removeFlow(id);
        pausedFlowRemovals.clear();
        if (pausedActiveIds) {
          reconcileActiveFlows(pausedActiveIds, completeSnapshotTime, completeSnapshotRevision);
          pausedActiveIds = undefined;
        }
      }
      if (paused || !history || !activeChannels.includes("flows")) stream?.setPaused(paused);
      if (!paused && history && activeChannels.includes("flows")) {
        restartStreamIfActive();
      }
    },
    clear: () => {
      heldViews.clear();
      pendingQueryRemovals = undefined;
      pausedFlowRemovals.clear();
      pausedActiveIds = undefined;
      history?.clearObserve();
      cancelFlush();
      flowsReqSeq++;
      l7ReqSeq++;
      dnsReqSeq++;
      statsReqSeq++;
      topoReqSeq++;
      flowMap.clear();
      orderedFlowEntries = [];
      orderedFlows = [];
      flowIndexById.clear();
      pendingNewFlowIds.clear();
      needsFlowCompaction = false;
      needsFlowIndexRebuild = false;
      l7Map.clear();
      orderedL7Entries = [];
      pendingNewL7Ids.clear();
      dnsMap.clear();
      orderedDNSEntries = [];
      pendingNewDNSIds.clear();
      dirtyFlows = false;
      dirtyL7 = false;
      dirtyDNS = false;
      pendingTopology = undefined;
      pendingStats = undefined;
      pendingDropped = 0;
      pendingGeneration = 0;
      snapshotTimes.clear();
      pendingSeq = 0;
      eventTimestamps.length = 0;
      eventTsHead = 0;
      commit({
        flows: [],
        serverFlowTotal: null,
        nextFlowCursor: null,
        serverFlowActive: null,
        l7Exchanges: [],
        dnsQueries: [],
        topology: null,
        stats: null,
        droppedCount: 0,
        eventsPerSec: 0,
        selectedFlowId: null,
        selectedFlowIds: new Set<string>(),
        selectedL7Id: null,
        selectedDNSId: null,
      });
    },
    selectFlow: id => {
      if (id === null) {
        if (state.selectedFlowId === null && state.selectedFlowIds.size === 0) return;
        commit({ selectedFlowId: null, selectedFlowIds: new Set<string>() });
        return;
      }
      if (state.selectedFlowId === id && state.selectedFlowIds.size === 1 && state.selectedFlowIds.has(id)) {
        return;
      }
      commitSelectionSet(new Set<string>([id]), id);
    },
    setSelectedFlowIds: ids => {
      const next = new Set<string>(ids);
      commitSelectionSet(next, state.selectedFlowId && next.has(state.selectedFlowId) ? state.selectedFlowId : null);
    },
    toggleSelectFlow: (id, opts) => {
      if (opts?.rangeIds && opts.rangeIds.length > 0) {
        const next = new Set<string>(state.selectedFlowIds);
        for (const rid of opts.rangeIds) next.add(rid);
        commitSelectionSet(next, id);
        return;
      }
      if (opts?.multi) {
        const next = new Set<string>(state.selectedFlowIds);
        if (next.has(id)) next.delete(id);
        else next.add(id);
        commitSelectionSet(next, next.has(id) ? id : null);
        return;
      }
      // Plain single-click toggle: if it's the sole selected item, deselect; otherwise select only it.
      if (state.selectedFlowIds.size === 1 && state.selectedFlowIds.has(id)) {
        commit({ selectedFlowId: null, selectedFlowIds: new Set<string>() });
      } else {
        commitSelectionSet(new Set<string>([id]), id);
      }
    },
    clearSelectedFlows: () => {
      if (state.selectedFlowIds.size === 0 && state.selectedFlowId === null) return;
      commit({ selectedFlowId: null, selectedFlowIds: new Set<string>() });
    },
    selectL7: id => {
      if (state.selectedL7Id === id) return;
      commit({ selectedL7Id: id });
    },
    selectDNS: id => {
      if (state.selectedDNSId === id) return;
      commit({ selectedDNSId: id });
    },
    ingestEvent,
    setStreamStatus,
    startStream,
    stopStream,
    refreshCapabilities: async confirmed => {
      if (confirmed) {
        if (kernelWrite) Object.assign(kernelWrite.confirmed, confirmed);
        if (state.capabilities) commit({ capabilities: { ...state.capabilities, ...confirmed } });
      }
      const seq = ++capReqSeq;
      const generation = state.generation;
      try {
        // A reconnect can activate kernel capture while its settings response is in flight.
        if (kernelWrite) await kernelWrite.request.catch(() => {});
        if (seq !== capReqSeq) return null;
        const cap = await requestFn<ObserveCapabilities>("/api/moon/capabilities");
        if (seq === capReqSeq) publishCapabilities(cap, generation);
        return cap;
      } catch {
        return null;
      }
    },
    setKernelFlowEvents: async enabled => {
      capReqSeq++;
      const generation = state.generation;
      const body: ObserveSettingsRequest = { kernel_flow_events: enabled };
      const write = {
        request: requestFn<ObserveCapabilities>("/api/moon/settings", "PUT", body),
        confirmed: {},
      };
      kernelWrite = write;
      try {
        const cap = await write.request;
        if (kernelWrite === write) {
          const latest = state.capabilities?.generation === cap.generation ? { ...cap, ...write.confirmed } : cap;
          publishCapabilities(latest, generation);
        }
        return cap;
      } finally {
        if (kernelWrite === write) kernelWrite = undefined;
      }
    },
    queryFlows: async (req = {}) => {
      const requestedWhilePaused = state.paused;
      const seq = ++flowsReqSeq;
      const revision = eventRevision;
      const baseFilter = req.filter ? normalizeFilter(req.filter) : normalizeFilter(state.filter);
      const effectiveFilter = applyRollingWindow(baseFilter, state.liveWindow);
      const limit = req.limit ?? 500;
      const payload: FlowQueryRequest = {
        limit: req.cursor ? Math.min(limit, Math.max(1, maxFlows - flowMap.size)) : limit,
        sort_by: req.sort_by ?? "started_at",
        order: req.order ?? "desc",
        ...(req.cursor ? { cursor: req.cursor } : {}),
        ...(Object.keys(effectiveFilter).length ? { filter: effectiveFilter } : {}),
      };
      const removals = new Set<string>();
      pendingQueryRemovals = removals;
      let res: FlowQueryResponse;
      try {
        res = await requestFn<FlowQueryResponse>("/api/moon/flows/query", "POST", payload);
      } catch (error) {
        if (pendingQueryRemovals === removals) pendingQueryRemovals = undefined;
        throw error;
      }
      const appendedIds: string[] = [];
      if (seq !== flowsReqSeq) {
        if (pendingQueryRemovals === removals) pendingQueryRemovals = undefined;
        return { ...res, appendedIds };
      }
      publishView("flows", requestedWhilePaused, () => {
        if (pendingQueryRemovals === removals) pendingQueryRemovals = undefined;
        if (seq !== flowsReqSeq) return;
        history?.observeServerTime(res.observed_at);
        const snapshotCoversResponse = completeSnapshotRevision > revision &&
          compareObserveTimes(res.observed_at, completeSnapshotTime) <= 0;
        let nextCursor = res.next_cursor ?? null;
        for (const flow of res.flows) {
          if (removals.has(flow.id)) continue;
          if (req.automatic && history && !history.acceptsAutomaticFlow(flow)) continue;
          const present = history?.get("flow", flow.id) ?? flowMap.get(flow.id)?.flow;
          if (snapshotCoversResponse && isActiveFlow(flow) && (!present || !isActiveFlow(present))) continue;
          if (req.cursor && flowMap.size >= maxFlows && !flowMap.has(flow.id)) {
            // A live event may have filled the remaining space while this page was pending.
            nextCursor = req.cursor;
            break;
          }
          history?.put("flow", flow.id, flow);
          if (upsertFlowEntry(flow, revision) && req.cursor) appendedIds.push(flow.id);
        }
        dirtyFlows = false;
        commit({
          flows: materializeFlows(),
          serverFlowTotal: removals.size || (req.automatic && history?.hasClearedFlowHistory) ? null : (res.total ?? res.flows.length),
          nextFlowCursor: nextCursor,
          serverFlowActive: removals.size ? null : (res.active ?? null),
          generation: res.generation || state.generation,
        });
      });
      return { ...res, appendedIds: appendedIds.filter(id => flowMap.has(id)) };
    },
    queryL7: async (req = {}) => {
      const requestedWhilePaused = state.paused;
      const seq = ++l7ReqSeq;
      const revision = eventRevision;
      const rawRevision = history?.streamRevision ?? 0;
      const baseFilter = req.filter ? normalizeL7Filter(req.filter) : normalizeL7Filter(state.l7Filter);
      const effectiveFilter = applyRollingWindow(baseFilter, state.liveWindow);
      const payload: L7QueryRequest = {
        limit: req.limit ?? 200,
        ...(req.cursor ? { cursor: req.cursor } : {}),
        ...(Object.keys(effectiveFilter).length ? { filter: effectiveFilter } : {}),
      };
      const res = await requestFn<L7QueryResponse>("/api/moon/l7/query", "POST", payload);
      history?.observeServerTime(res.observed_at);
      if (seq !== l7ReqSeq) return res;
      publishView("l7", requestedWhilePaused, () => {
        if (seq !== l7ReqSeq) return;
        for (const [id, entry] of l7Map) {
          if ((entry.revision ?? 0) <= revision) l7Map.delete(id);
        }
        for (const item of res.exchanges) {
          if (l7Map.has(item.id)) continue; // An update arrived after the request started.
          if (req.automatic && history && !history.acceptsAutomaticTime(item.started_at, item.duration_ms)) continue;
          upsertL7Entry(history?.mergeQueryRow("l7", item, rawRevision) ?? item);
        }
        restoreL7(baseFilter, state.liveWindow, true);
        orderedL7Entries = [...l7Map.values()].sort(compareL7EntryDesc);
        pendingNewL7Ids.clear();
        dirtyL7 = false;
        commit({ l7Exchanges: materializeL7() });
      });
      return res;
    },
    queryDNS: async (req = {}) => {
      const requestedWhilePaused = state.paused;
      const seq = ++dnsReqSeq;
      const revision = eventRevision;
      const rawRevision = history?.streamRevision ?? 0;
      const baseFilter = req.filter ? normalizeDNSFilter(req.filter) : normalizeDNSFilter(state.dnsFilter);
      const effectiveFilter = applyRollingWindow(baseFilter, state.liveWindow);
      const payload: DNSQueryRequest = {
        limit: req.limit ?? 200,
        ...(req.cursor ? { cursor: req.cursor } : {}),
        ...(Object.keys(effectiveFilter).length ? { filter: effectiveFilter } : {}),
      };
      const res = await requestFn<DNSQueryResponse>("/api/moon/dns/query", "POST", payload);
      history?.observeServerTime(res.observed_at);
      if (seq !== dnsReqSeq) return res;
      publishView("dns", requestedWhilePaused, () => {
        if (seq !== dnsReqSeq) return;
        for (const [id, entry] of dnsMap) {
          if ((entry.revision ?? 0) <= revision) dnsMap.delete(id);
        }
        for (const item of res.queries) {
          if (dnsMap.has(item.id)) continue;
          if (req.automatic && history && !history.acceptsAutomaticTime(item.timestamp, item.duration_ms)) continue;
          upsertDNSEntry(history?.mergeQueryRow("dns", item, rawRevision) ?? item);
        }
        restoreDNS(baseFilter, state.liveWindow, true);
        orderedDNSEntries = [...dnsMap.values()].sort(compareDNSEntryDesc);
        pendingNewDNSIds.clear();
        dirtyDNS = false;
        commit({ dnsQueries: materializeDNS() });
      });
      return res;
    },
    fetchStats: async (window = state.window, filter = state.filter) => {
      const requestedWhilePaused = state.paused;
      const seq = ++statsReqSeq;
      const normalized = normalizeFilter(filter);
      const key = statsKey(window, normalized);
      const cached = history?.get("stats", key);
      if (cached) commit({ stats: cached });
      const res = await requestFn<ObserveStatsResponse>("/api/moon/stats", "POST", {
        window,
        ...(Object.keys(normalized).length ? { filter: normalized } : {}),
      });
      if (seq !== statsReqSeq) return res;
      publishView("stats", requestedWhilePaused, () => {
        if (seq !== statsReqSeq || !acceptSnapshot("stats", key, res.observed_at)) return;
        pendingStats = undefined;
        history?.put("stats", key, res);
        commit({ stats: history?.get("stats", key) ?? res, generation: res.generation || state.generation });
      });
      return res;
    },
    fetchTopology: async (window = state.liveWindow, filter = state.filter, topoOptions = {}) => {
      const requestedWhilePaused = state.paused;
      const seq = ++topoReqSeq;
      const normalized = normalizeFilter(filter);
      const limits = topoOptions.columnLimits
        ? sanitizeColumnLimits(topoOptions.columnLimits)
        : state.topologyColumnLimits;
      const maxNodes = computeEffectiveMaxNodes(limits, topoOptions.maxNodes ?? state.topologyMaxNodes);
      const key = topologyKey(window, normalized, limits, maxNodes);
      const cached = history?.get("topology", key);
      if (cached) commit({ topology: cached });
      const res = await requestFn<TopologyResponse>("/api/moon/topology", "POST", {
        window,
        max_nodes: maxNodes,
        ...(Object.keys(limits).length ? { column_limits: limits } : {}),
        ...(Object.keys(normalized).length ? { filter: normalized } : {}),
      });
      if (seq !== topoReqSeq) return res;
      publishView("topology", requestedWhilePaused, () => {
        if (seq !== topoReqSeq || !acceptSnapshot("topology", key, res.observed_at)) return;
        pendingTopology = undefined;
        history?.put("topology", key, res);
        commit({ topology: history?.get("topology", key) ?? res, generation: res.generation || state.generation });
      });
      return res;
    },
    destroy: () => {
      heldViews.clear();
      pendingQueryRemovals = undefined;
      resetDraftWork();
      cancelFlush();
      stopStream();
      flowsReqSeq++;
      l7ReqSeq++;
      dnsReqSeq++;
      statsReqSeq++;
      topoReqSeq++;
      capReqSeq++;
      kernelWrite = undefined;
      listeners.clear();
    },
  };
}
