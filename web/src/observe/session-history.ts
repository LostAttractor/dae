import { readSamples, rememberCounters, type CounterSample } from "./flow-samples.ts";
import { normalizeDeviceIdentity } from "./filter.ts";
import { compareObserveTimes } from "./observe-time.ts";
import { isActiveFlow, lastSeenFlow } from "./types.ts";
import type { DNSQueryRecord, FlowRecord, L7Exchange, ObserveStatsResponse, ObserveStreamEvent, StreamStatus, TopologyResponse } from "./types.ts";

const PREFIX = "dae.observe.v1/";
const SCOPE_KEY = PREFIX + "scope";
const CLEAR_KEY = PREFIX + "cleared-through";
type RecordGroups = {
  flow: FlowRecord;
  dns: DNSQueryRecord;
  l7: L7Exchange;
  stats: ObserveStatsResponse;
  topology: TopologyResponse;
};
type Group = keyof RecordGroups;
// Each budget counts UTF-16 code units, including the storage keys. Leave room for other tab state.
const budgets = { flow: [2000, 650_000], dns: [2000, 350_000], l7: [1000, 350_000], stats: [4, 210_000], topology: [4, 230_000] } as const;
const SESSION_FLUSH_INTERVAL_MS = 5000;

function dataTime(record: RecordGroups[Group]) {
  if ("updated_at" in record) return record.updated_at;
  if ("timestamp" in record) return record.timestamp;
  if ("started_at" in record) return record.started_at;
  return record.observed_at;
}

function urlWithoutQuery(value: string) {
  if (!value) return "";
  const schemeIdx = value.indexOf("://");
  if (!value.startsWith("//") && schemeIdx === -1) {
    const q = value.indexOf("?");
    const h = value.indexOf("#");
    const cut = q === -1 ? h : h === -1 ? q : Math.min(q, h);
    return cut === -1 ? value : value.slice(0, cut);
  }
  const authStart = value.startsWith("//") ? 2 : schemeIdx + 3;
  const pathStart = value.indexOf("/", authStart);
  const authEnd = pathStart === -1 ? value.length : pathStart;
  // Fast path: standard absolute URL without embedded credentials (avoids hot `new URL` allocations).
  if (schemeIdx !== -1 && value.indexOf("@", authStart) === -1 || (value.indexOf("@", authStart) >= authEnd && schemeIdx !== -1)) {
    const q = value.indexOf("?", authStart);
    const h = value.indexOf("#", authStart);
    const cut = q === -1 ? h : h === -1 ? q : Math.min(q, h);
    const base = cut === -1 ? value : value.slice(0, cut);
    if (pathStart === -1 || (cut !== -1 && cut < pathStart)) return `${base}/`;
    return base;
  }
  try {
    const url = new URL(value, "https://invalid.example");
    return url.origin + url.pathname;
  } catch { return ""; }
}

// This is the durable L7 summary. HTTP credentials, query strings, arbitrary errors, and
// any future detail/payload fields must never leak into sessionStorage via object spread.
function persistedExchange(row: L7Exchange): L7Exchange {
  const { id, flow_id, started_at, duration_ms, scheme, protocol, kind, method, host, status,
    outcome, content_type, request_bytes, response_bytes, plugin_mutated, local_response, sni,
    alpn, connection_id, connection_host, coalesced, has_request_body, has_response_body } = row;
  const client = row.client;
  const upstream = row.upstream;
  return {
    id, flow_id, started_at, duration_ms, scheme, protocol, kind, method, host, status,
    outcome, content_type, request_bytes, response_bytes, plugin_mutated, local_response, sni,
    alpn, connection_id, connection_host, coalesced, has_request_body, has_response_body,
    path: urlWithoutQuery(row.path), url: urlWithoutQuery(row.url),
    client: client && { hostname: client.hostname, ifindex: client.ifindex, mac: client.mac, pid: client.pid,
      process_name: client.process_name, source_ip: client.source_ip, source_port: client.source_port },
    upstream: upstream && { dialer: upstream.dialer, direct: upstream.direct, mark: upstream.mark,
      original_outbound: upstream.original_outbound, outbound: upstream.outbound, policy: upstream.policy,
      reused: upstream.reused, target: upstream.target && urlWithoutQuery(upstream.target) },
  };
}

function storageKeys(storage: Storage) {
  const keys: string[] = [];
  for (let i = 0; i < storage.length; i++) {
    const key = storage.key(i);
    if (key?.startsWith(PREFIX)) keys.push(key);
  }
  return keys;
}

/** One authorized tab. Only typed stream summaries and aggregate snapshots enter this cache. */
export class ObserveHistory {
  private groups = {
    flow: new Map<string, FlowRecord>(), dns: new Map<string, DNSQueryRecord>(), l7: new Map<string, L7Exchange>(),
    stats: new Map<string, ObserveStatsResponse>(), topology: new Map<string, TopologyResponse>(),
  };
  // L7/DNS rows have an observation start time, but no last-modified time.
  // Remember stream arrivals so a pending query cannot replace a newer live row.
  private samples = new WeakMap<FlowRecord, CounterSample[]>();
  private arrivals = new WeakMap<L7Exchange | DNSQueryRecord, number>();
  streamRevision = 0;
  private unread = new Map<Group, string[]>();
  private sizes = new Map<string, number>();
  private totals = { flow: 0, dns: 0, l7: 0, stats: 0, topology: 0 };
  private pending = new Map<string, Group>();
  private persisted = new Set<string>();
  private timer?: ReturnType<typeof setTimeout>;
  private closed = false;
  private clearedThrough?: number;
  private serverTime?: { timestamp: number; receivedAt: number };
  private activeFlowDevices?: Map<string, string>;
  streamStatus: StreamStatus = "idle";
  streamError: string | null = null;
  private subscribers = new Set<{
    event: (event: ObserveStreamEvent) => void;
    status: (status: StreamStatus, error: string | null) => void;
    onClear?: () => void;
  }>();

  subscribe(event: (event: ObserveStreamEvent) => void, status: (status: StreamStatus, error: string | null) => void, onClear?: () => void) {
    const subscriber = { event, status, onClear };
    this.subscribers.add(subscriber);
    status(this.streamStatus, this.streamError);
    return () => { this.subscribers.delete(subscriber); };
  }
  setStatus(status: StreamStatus, error: string | null = null) {
    if (this.closed) return;
    if (status !== "live") this.activeFlowDevices = undefined;
    this.streamStatus = status;
    this.streamError = error;
    for (const sub of this.subscribers) sub.status(status, error);
  }
  receive(incoming: ObserveStreamEvent) {
    if (this.closed || incoming.type === "topology" || incoming.type === "stats") return;
    this.observeServerTime(incoming.timestamp);
    const event = this.record(incoming, true);
    this.updateActiveFlowDevices(event);
    for (const sub of this.subscribers) sub.event(event);
  }

  activeFlowCount(mac?: string): number | undefined {
    if (!this.activeFlowDevices) return;
    if (!mac) return this.activeFlowDevices.size;
    let count = 0;
    for (const device of this.activeFlowDevices.values()) if (device === mac) count++;
    return count;
  }

  private updateActiveFlowDevices(event: ObserveStreamEvent) {
    if (event.type === "flow_snapshot") {
      this.activeFlowDevices = event.flow_snapshot_active_complete ? new Map() : undefined;
    } else if (event.type === "dropped") {
      this.activeFlowDevices = undefined;
    }
    const devices = this.activeFlowDevices;
    if (!devices) return;
    const update = (flow: FlowRecord) => {
      if (isActiveFlow(flow)) devices.set(flow.id, normalizeDeviceIdentity(flow.mac ?? ""));
      else devices.delete(flow.id);
    };
    if (event.type === "flow_snapshot") {
      for (const flow of event.flows ?? []) update(this.get("flow", flow.id) ?? flow);
      for (const flow of this.rows("flow")) {
        if (compareObserveTimes(flow.updated_at, event.timestamp) > 0) update(flow);
      }
    } else if (event.type === "flow_batch") {
      for (const flow of event.flows ?? []) if (this.get("flow", flow.id) === flow) update(flow);
      for (const id of event.removed_flow_ids ?? []) devices.delete(id);
    } else if (event.type === "flow_remove" && event.flow_id) {
      devices.delete(event.flow_id);
    } else if (event.flow && this.get("flow", event.flow.id) === event.flow) {
      update(event.flow);
    }
    if (devices.size > 5000) this.activeFlowDevices = undefined;
  }

  constructor(private storage?: Storage) {
    if (!storage) return;
    const cleared = storage.getItem(CLEAR_KEY);
    if (cleared && Number.isFinite(Number(cleared))) this.clearedThrough = Number(cleared);
    for (const key of storageKeys(storage)) {
      if (key === SCOPE_KEY || key === CLEAR_KEY) continue;
      const split = key.indexOf("/", PREFIX.length);
      const group = key.slice(PREFIX.length, split) as Group;
      const id = key.slice(split + 1);
      if (!Object.hasOwn(budgets, group) || !id || split < 0) {
        storage.removeItem(key);
        continue;
      }
      const keys = this.unread.get(group);
      if (keys) keys.push(key);
      else this.unread.set(group, [key]);
    }
  }

  hasUnread(group: Group) { return this.unread.has(group); }

  restoreGroup(group: Group) {
    const keys = this.unread.get(group);
    if (!keys) return;
    this.unread.delete(group);
    const map = this.groups[group] as Map<string, RecordGroups[Group]>;
    const storage = this.storage!;
    for (const key of keys) {
      const id = key.slice(PREFIX.length + group.length + 1);
      try {
        const raw = storage.getItem(key);
        if (!raw) throw new Error();
        const record = JSON.parse(raw) as RecordGroups[Group];
        if (!Number.isFinite(Date.parse(dataTime(record))) || (group === "flow" || group === "dns" || group === "l7") && (!("id" in record) || record.id !== id)) throw new Error();
        if (group === "flow" && "state" in record) {
          const { tab_counter_samples, ...flow } = record as FlowRecord & { tab_counter_samples?: unknown };
          const restored = isActiveFlow(flow) ? lastSeenFlow(flow) : flow;
          const samples = readSamples(tab_counter_samples, restored);
          if (samples) this.samples.set(restored, samples);
          this.groups.flow.set(id, restored);
        } else map.set(id, record);
        this.sizes.set(key, raw.length + key.length);
        this.persisted.add(key);
        this.totals[group] += raw.length + key.length;
      } catch { storage.removeItem(key); }
    }
    const rows = [...map.entries()].sort((a, b) => compareObserveTimes(dataTime(a[1]), dataTime(b[1])));
    map.clear();
    for (const [id, row] of rows) map.set(id, row);
    this.trim(group);
  }

  private map<G extends Group>(group: G): Map<string, RecordGroups[G]> {
    this.restoreGroup(group);
    return this.groups[group] as Map<string, RecordGroups[G]>;
  }
  rows<G extends Group>(group: G): IterableIterator<RecordGroups[G]> { return this.map(group).values(); }
  get<G extends Group>(group: G, id: string) { return this.map(group).get(id); }

  counterSamples(flow: FlowRecord) { return this.samples.get(flow); }

  mergeQueryRow<G extends "dns" | "l7">(group: G, row: RecordGroups[G], revision: number): RecordGroups[G] {
    const current = this.get(group, row.id);
    if (current && (this.arrivals.get(current) ?? 0) > revision) return current;
    this.put(group, row.id, row);
    return this.get(group, row.id) ?? row;
  }

  put<G extends Group>(group: G, id: string, row: RecordGroups[G]) {
    if (this.closed || !id) return;
    const map = this.map(group);
    const prev = map.get(id);
    if (prev) {
      if (prev === row) return;
      const delta = compareObserveTimes(dataTime(row), dataTime(prev));
      if (delta < 0 || delta === 0 && "state" in prev && prev.state !== "active" && "state" in row && row.state === "active") return;
      if (group === "flow" && "state" in prev && "state" in row) {
        const samples = rememberCounters(this.samples.get(prev) ?? [], prev, row);
        if (samples.length) this.samples.set(row, samples);
        this.samples.delete(prev);
      }
      map.delete(id);
    }
    map.set(id, row);
    this.mark(group, id);
    this.trim(group);
  }

  drop(group: Group, id: string) {
    if (this.closed || !this.map(group).delete(id)) return;
    const key = PREFIX + group + "/" + id;
    const previousSize = this.sizes.get(key);
    this.totals[group] -= previousSize ?? 0;
    this.sizes.delete(key);
    if (this.persisted.has(key)) this.mark(group, id);
    else this.pending.delete(key);
  }

  private mark(group: Group, id: string) {
    if (!this.storage) return;
    this.pending.set(PREFIX + group + "/" + id, group);
    this.timer ??= setTimeout(this.flush, SESSION_FLUSH_INTERVAL_MS);
  }

  private trim(group: Group) {
    const [n, chars] = budgets[group];
    const map = this.map(group);
    while (map.size > n || this.totals[group] > chars) this.drop(group, map.keys().next().value!);
  }

  flush = () => {
    clearTimeout(this.timer);
    this.timer = undefined;
    if (this.closed || !this.storage) return;
    // Coalesce repeated counter updates and serialize only changed rows. Remove evictions first to free quota.
    const writes = new Map<string, string>();
    for (const [key, group] of this.pending) {
      const row = this.map(group).get(key.slice(PREFIX.length + group.length + 1));
      if (!row) continue;
      const samples = group === "flow" && "state" in row ? this.samples.get(row) : undefined;
      const raw = JSON.stringify(samples ? { ...row, tab_counter_samples: samples }
        : group === "l7" ? persistedExchange(row as L7Exchange) : row);
      const size = raw.length + key.length;
      this.totals[group] += size - (this.sizes.get(key) ?? 0);
      this.sizes.set(key, size);
      writes.set(key, raw);
    }
    for (const group of new Set(this.pending.values())) this.trim(group);
    for (const key of this.pending.keys()) {
      if (!this.sizes.has(key)) {
        this.storage.removeItem(key);
        this.persisted.delete(key);
      }
    }
    this.pending.clear();
    for (const [key, raw] of writes) {
      if (!this.sizes.has(key)) continue;
      try { this.storage.setItem(key, raw); this.persisted.add(key); }
      catch {
        // Quota can also be consumed by another app on the same origin: roll back byte accounting so totals never leak.
        this.storage.removeItem(key);
        this.persisted.delete(key);
        const split = key.indexOf("/", PREFIX.length);
        const group = key.slice(PREFIX.length, split) as Group;
        const failedSize = this.sizes.get(key) ?? 0;
        if (Object.hasOwn(this.totals, group)) {
          this.totals[group] = Math.max(0, this.totals[group] - failedSize);
        }
        this.sizes.delete(key);
      }
    }
  };

  observeServerTime(observedAt: string) {
    const timestamp = Date.parse(observedAt);
    if (Number.isFinite(timestamp) && timestamp > (this.serverTime?.timestamp ?? -Infinity)) {
      this.serverTime = { timestamp, receivedAt: performance.now() };
    }
  }

  serverNow() {
    const time = this.serverTime;
    return time && time.timestamp + (performance.now() - time.receivedAt);
  }

  get hasClearedFlowHistory(): boolean { return this.clearedThrough !== undefined; }

  acceptsAutomaticTime(timestamp: string, durationMS = 0): boolean {
    return this.clearedThrough === undefined || Date.parse(timestamp) + durationMS > this.clearedThrough;
  }

  acceptsAutomaticFlow(flow: FlowRecord): boolean {
    return isActiveFlow(flow) || this.acceptsAutomaticTime(flow.closed_at || flow.updated_at);
  }

  record(event: ObserveStreamEvent, fullFlowScope: boolean) {
    if (event.type === "flow_snapshot") {
      const incoming = event.flows ?? [];
      // Automatic snapshots must not restore cleared completed history.
      const rows = this.hasClearedFlowHistory ? incoming.filter(row => this.acceptsAutomaticFlow(row)) : incoming;
      if (rows.length !== incoming.length) event = { ...event, flows: rows };
      for (const row of rows) this.put("flow", row.id, row);
      if (fullFlowScope && event.flow_snapshot_active_complete) {
        const seen = new Set(rows.map(row => row.id));
        for (const row of this.rows("flow")) {
          if (isActiveFlow(row) && compareObserveTimes(dataTime(row), event.timestamp) <= 0 && !seen.has(row.id)) this.put("flow", row.id, lastSeenFlow(row));
        }
      }
    } else if (event.type === "flow_batch") {
      for (const row of event.flows ?? []) this.put("flow", row.id, row);
      if (fullFlowScope) {
        for (const id of event.removed_flow_ids ?? []) this.drop("flow", id);
      }
    } else if (event.type === "flow_remove" && fullFlowScope && event.flow_id) this.drop("flow", event.flow_id);
    else if ((event.type === "flow_open" || event.type === "flow_update" || event.type === "flow_close") && event.flow) this.put("flow", event.flow.id, event.flow);
    else if (event.type === "dns" && event.dns) {
      this.arrivals.set(event.dns, ++this.streamRevision);
      this.put("dns", event.dns.id, event.dns);
    } else if (event.type === "l7" && event.l7) {
      this.arrivals.set(event.l7, ++this.streamRevision);
      this.put("l7", event.l7.id, event.l7);
    }
    return event;
  }

  private clearGroups(keepOverview: boolean) {
    for (const [group, keys] of this.unread) {
      const keep = [];
      for (const key of keys) {
        if (keepOverview && key.startsWith(PREFIX + "stats/overview/")) keep.push(key);
        else this.storage?.removeItem(key);
      }
      if (keep.length) this.unread.set(group, keep);
      else this.unread.delete(group);
    }
    for (const group of Object.keys(budgets) as Group[]) {
      for (const id of this.groups[group].keys()) {
        if (keepOverview && group === "stats" && id.startsWith("overview/")) continue;
        this.drop(group, id);
      }
    }
    this.flush();
  }

  clear() {
    this.clearedThrough = undefined;
    this.storage?.removeItem(CLEAR_KEY);
    this.clearGroups(false);
  }
  /** Clear Observe workspace history while preserving Overview's independent stats snapshots. */
  clearObserve() {
    // The browser's wall clock can disagree with the router's flow timestamps.
    this.clearedThrough = this.serverNow() ?? Date.now();
    this.clearGroups(true);
    try { this.storage?.setItem(CLEAR_KEY, String(this.clearedThrough)); }
    catch { /* Keep the cutoff in memory if storage is full. */ }
    for (const sub of this.subscribers) sub.onClear?.();
  }
  close() {
    clearTimeout(this.timer);
    this.closed = true;
    this.unread.clear();
    this.subscribers.clear();
    this.pending.clear();
    for (const map of Object.values(this.groups)) map.clear();
  }
}

let current: ObserveHistory | undefined;
let identity: string | null | undefined;
let tabStorage: Storage | undefined;
export function currentObserveHistory() {
  if (identity && !current) {
    try { current = new ObserveHistory(tabStorage); }
    catch { current = new ObserveHistory(); }
  }
  return current;
}
export function flushObserveHistory() { current?.flush(); }
export function setObserveIdentity(next: string | null, persistent: boolean, allowRestore = true) {
  if (identity === next) return false;
  current?.close();
  current = undefined;
  identity = next;
  tabStorage = undefined;
  try {
    const storage = globalThis.sessionStorage;
    if (!allowRestore || !persistent || !next || storage.getItem(SCOPE_KEY) !== next) {
      for (const key of storageKeys(storage)) storage.removeItem(key);
      if (persistent && next) storage.setItem(SCOPE_KEY, next);
    }
    if (persistent && next) tabStorage = storage;
  } catch { /* Storage can be unavailable in private browsing. */ }
  return true;
}
