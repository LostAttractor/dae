import type { components } from "./api.generated.ts";
import { normalizeDeviceIdentity, normalizeDomainPatterns, normalizeRuleSelector, predicateRules, searchRules } from "./observe/filter.ts";
import type { TrafficChartMode } from "./traffic-data.ts";

type FlowFilter = components["schemas"]["FlowFilter"];
type FlowFilterExclude = components["schemas"]["FlowFilterExclude"];
type ObserveSection = "topology" | "flows" | "traffic" | "inspect";
type Route = "overview" | `observe/${ObserveSection}` | "explain";
type TrafficWindow = "1m" | "15m" | "1h" | "24h";
type TimeWindowValue = TrafficWindow | "all";
type FlowVerdict = NonNullable<FlowFilter["verdicts"]>[number];
type FlowDatapath = NonNullable<FlowFilter["datapaths"]>[number];
type FlowProtocol = NonNullable<FlowFilter["protocols"]>[number];
type FlowL7Protocol = NonNullable<FlowFilter["l7_protocols"]>[number];

export type OverviewScope = "device" | "global";
export type OverviewTopCategory = "devices" | "domains" | "countries" | "nodes";
export type ObserveSplitMode = "side" | "stack";
export type ObserveDestGroupBy = "outbound" | "geo";
export type ObserveLogMode = "all" | "l7" | "dns" | "mitm" | "block" | "kernel" | "userspace";
export type ObserveSortMode = "timeline" | "rate" | "bytes";
export type ObserveMapMode = "globe" | "2d";
export type ObserveArcBudget = "top24" | "top60" | "all";

export interface OverviewURLState {
  scope: OverviewScope;
  window: TrafficWindow;
  top?: OverviewTopCategory;
  chart: TrafficChartMode;
}

export interface ObserveLiveSettings {
  showPolicy: boolean;
  destGroupBy: ObserveDestGroupBy;
  splitMode: ObserveSplitMode;
  logCollapsed: boolean;
  logMode: ObserveLogMode;
  sortMode: ObserveSortMode;
}

export interface ObserveTrafficSettings {
  mapMode: ObserveMapMode;
  arcBudget: ObserveArcBudget;
  seriesMode: TrafficChartMode;
}

export interface ObserveURLState {
  window: TimeWindowValue;
  filter: FlowFilter;
  draft?: string;
  live: ObserveLiveSettings;
  traffic: ObserveTrafficSettings;
}

export interface ParsedHashLocation {
  route: Route;
  params: URLSearchParams;
  /** True when the hash used an alias (e.g. #observe) or invalid route that should be canonicalized. */
  canonicalize: boolean;
  /** True when the route segment was not recognized. */
  invalid: boolean;
}

export const VALID_ROUTES: readonly Route[] = [
  "overview",
  "observe/topology",
  "observe/flows",
  "observe/traffic",
  "observe/inspect",
  "explain",
] as const;

const VALID_ROUTE_SET = new Set<string>(VALID_ROUTES);
const VALID_TRAFFIC_WINDOWS = new Set<string>(["1m", "15m", "1h", "24h"]);
const VALID_OBSERVE_WINDOWS = new Set<string>(["1m", "15m", "1h", "24h", "all"]);
const VALID_OVERVIEW_TOP = new Set<string>(["devices", "domains", "countries", "nodes"]);
const VALID_VERDICTS = new Set<string>(["direct", "proxy", "block", "mitm"]);
const VALID_DATAPATHS = new Set<string>(["kernel", "userspace", "mitm"]);
const VALID_PROTOCOLS = new Set<string>(["tcp", "udp"]);
const VALID_L7_PROTOCOLS = new Set<string>(["http", "h2", "h3", "ws", "grpc"]);
const VALID_DIRECTIONS = new Set<string>(["outbound", "inbound"]);
const VALID_LOG_MODES = new Set<string>(["all", "l7", "dns", "mitm", "block", "kernel", "userspace"]);
const VALID_SORT_MODES = new Set<string>(["timeline", "rate", "bytes"]);
const VALID_ARC_BUDGETS = new Set<string>(["top24", "top60", "all"]);

export const DEFAULT_OVERVIEW_SCOPE: OverviewScope = "device";
export const DEFAULT_OVERVIEW_WINDOW: TrafficWindow = "1m";
export const DEFAULT_OVERVIEW_CHART: TrafficChartMode = "direction";

export const DEFAULT_OBSERVE_WINDOW: TimeWindowValue = "15m";

export const DEFAULT_OBSERVE_LIVE_SETTINGS: Readonly<ObserveLiveSettings> = {
  showPolicy: false,
  destGroupBy: "outbound",
  splitMode: "side",
  logCollapsed: false,
  logMode: "all",
  sortMode: "timeline",
};

export const DEFAULT_OBSERVE_TRAFFIC_SETTINGS: Readonly<ObserveTrafficSettings> = {
  mapMode: "globe",
  arcBudget: "top24",
  seriesMode: "direction",
};

export function isValidRoute(value: string): value is Route {
  return VALID_ROUTE_SET.has(value);
}

export function defaultOverviewTopCategory(scope: OverviewScope): OverviewTopCategory {
  return scope === "global" ? "devices" : "domains";
}

export function defaultObserveLogMode(section?: ObserveSection): ObserveLogMode {
  return section === "inspect" ? "l7" : "all";
}

export function parseHashLocation(hash: string): ParsedHashLocation {
  const withoutHash = hash.startsWith("#") ? hash.slice(1) : hash;
  const queryIdx = withoutHash.indexOf("?");
  const rawRoute = queryIdx >= 0 ? withoutHash.slice(0, queryIdx) : withoutHash;
  const rawQuery = queryIdx >= 0 ? withoutHash.slice(queryIdx + 1) : "";
  const params = new URLSearchParams(rawQuery);

  if (rawRoute === "") {
    return {
      route: "overview",
      params,
      canonicalize: rawQuery.length > 0,
      invalid: false,
    };
  }
  if (rawRoute === "observe") {
    return {
      route: "observe/topology",
      params,
      canonicalize: true,
      invalid: false,
    };
  }
  if (isValidRoute(rawRoute)) {
    return {
      route: rawRoute,
      params,
      canonicalize: false,
      invalid: false,
    };
  }
  return {
    route: "overview",
    params: new URLSearchParams(),
    canonicalize: true,
    invalid: true,
  };
}

export function formatHashLocation(route: Route, params?: URLSearchParams): string {
  const qs = params?.toString() ?? "";
  return qs ? `#${route}?${qs}` : `#${route}`;
}

export function overviewObserveHref(section: ObserveSection, window: TrafficWindow, mac?: string): string {
  const params = encodeObserveParams({ window, filter: mac ? { device_ids: [mac] } : {} }, section);
  return formatHashLocation(`observe/${section}`, params);
}

interface BrowserLocationHistory {
  location?: { hash: string };
  history?: { replaceState: (data: unknown, unused: string, url?: string | null) => void };
}

const hashReplaceListeners = new Set<(nextHash: string) => void>();

export function subscribeHashReplace(listener: (nextHash: string) => void): () => void {
  hashReplaceListeners.add(listener);
  return () => { hashReplaceListeners.delete(listener); };
}

export function replaceHashParams(route: Route, params: URLSearchParams): boolean {
  const env = globalThis as unknown as BrowserLocationHistory;
  const loc = env.location;
  const hist = env.history;
  if (!loc || !hist) return false;
  const next = formatHashLocation(route, params);
  if (route === "overview" && next === "#overview" && (loc.hash === "" || loc.hash === "#")) {
    return false;
  }
  if (loc.hash === next) return false;
  hist.replaceState(null, "", next);
  for (const listener of hashReplaceListeners) listener(next);
  return true;
}

export function encodeOverviewParams(state: Partial<OverviewURLState>): URLSearchParams {
  const params = new URLSearchParams();
  const scope: OverviewScope = state.scope === "global" ? "global" : DEFAULT_OVERVIEW_SCOPE;
  if (scope !== DEFAULT_OVERVIEW_SCOPE) params.set("scope", scope);

  const win: TrafficWindow =
    state.window && VALID_TRAFFIC_WINDOWS.has(state.window) ? state.window : DEFAULT_OVERVIEW_WINDOW;
  if (win !== DEFAULT_OVERVIEW_WINDOW) params.set("w", win);

  const defaultTop = defaultOverviewTopCategory(scope);
  if (
    state.top &&
    VALID_OVERVIEW_TOP.has(state.top) &&
    state.top !== defaultTop &&
    !(scope === "device" && state.top === "devices")
  ) {
    params.set("top", state.top);
  }

  const chart: TrafficChartMode = state.chart === "datapath" ? "datapath" : DEFAULT_OVERVIEW_CHART;
  if (chart !== DEFAULT_OVERVIEW_CHART) params.set("chart", chart);

  return params;
}

export function decodeOverviewParams(params: URLSearchParams): OverviewURLState {
  const scope: OverviewScope = params.get("scope") === "global" ? "global" : DEFAULT_OVERVIEW_SCOPE;
  const rawWin = params.get("w");
  const window: TrafficWindow =
    rawWin && VALID_TRAFFIC_WINDOWS.has(rawWin) ? (rawWin as TrafficWindow) : DEFAULT_OVERVIEW_WINDOW;
  const rawTop = params.get("top");
  let top: OverviewTopCategory | undefined =
    rawTop && VALID_OVERVIEW_TOP.has(rawTop) ? (rawTop as OverviewTopCategory) : undefined;
  if (scope === "device" && top === "devices") top = undefined;
  const chart: TrafficChartMode =
    params.get("chart") === "datapath" ? "datapath" : DEFAULT_OVERVIEW_CHART;

  return {
    scope,
    window,
    ...(top ? { top } : {}),
    chart,
  };
}

export function overviewStatesEqual(a: OverviewURLState, b: OverviewURLState): boolean {
  return a.scope === b.scope && a.window === b.window && a.top === b.top && a.chart === b.chart;
}

function dedupeStrings(values?: readonly string[]): string[] | undefined {
  if (!values?.length) return undefined;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of values) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(trimmed);
    }
  }
  return out.length ? out : undefined;
}

function dedupeIntegers(
  values?: readonly number[],
  min = 0,
  max = Number.MAX_SAFE_INTEGER,
): number[] | undefined {
  if (!values?.length) return undefined;
  const seen = new Set<number>();
  const out: number[] = [];
  for (const v of values) {
    if (!Number.isInteger(v) || v < min || v > max) continue;
    if (!seen.has(v)) {
      seen.add(v);
      out.push(v);
    }
  }
  return out.length ? out : undefined;
}

function parseStrictInts(
  values: readonly string[],
  min: number,
  max: number,
): number[] | undefined {
  if (!values.length) return undefined;
  const parsed: number[] = [];
  for (const raw of values) {
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) continue;
    const num = Number(trimmed);
    if (Number.isSafeInteger(num) && num >= min && num <= max) {
      parsed.push(num);
    }
  }
  return dedupeIntegers(parsed, min, max);
}

function parseEnumList<T extends string>(
  values: readonly string[],
  allowed: ReadonlySet<string>,
): T[] | undefined {
  if (!values.length) return undefined;
  const out: string[] = [];
  for (const raw of values) {
    const lower = raw.trim().toLowerCase();
    if (allowed.has(lower)) out.push(lower);
  }
  return dedupeStrings(out) as T[] | undefined;
}

function parseOptionalBool(raw: string | null): boolean | undefined {
  if (raw === null) return undefined;
  const lower = raw.trim().toLowerCase();
  if (lower === "1" || lower === "true") return true;
  if (lower === "0" || lower === "false") return false;
  return undefined;
}

function parseOptionalTimestamp(raw: string | null): string | undefined {
  const trimmed = raw?.trim();
  if (!trimmed) return undefined;
  return Number.isFinite(Date.parse(trimmed)) ? trimmed : undefined;
}

function appendAll(params: URLSearchParams, key: string, values?: readonly (string | number)[]) {
  if (!values?.length) return;
  for (const value of values) params.append(key, String(value));
}

function parseRuleSelector(raw: string | null): FlowFilter["rule"] {
  if (!raw) return undefined;
  try {
    return normalizeRuleSelector(JSON.parse(raw));
  } catch {
    return undefined;
  }
}

function normalizeExcludeDims(raw?: FlowFilterExclude): FlowFilterExclude | undefined {
  if (!raw) return undefined;
  const out: FlowFilterExclude = {};
  const verdicts = parseEnumList<FlowVerdict>(raw.verdicts ?? [], VALID_VERDICTS);
  if (verdicts) out.verdicts = verdicts;
  const datapaths = parseEnumList<FlowDatapath>(raw.datapaths ?? [], VALID_DATAPATHS);
  if (datapaths) out.datapaths = datapaths;
  const protocols = parseEnumList<FlowProtocol>(raw.protocols ?? [], VALID_PROTOCOLS);
  if (protocols) out.protocols = protocols;
  const outbounds = dedupeStrings(raw.outbounds);
  if (outbounds) out.outbounds = outbounds;
  const effectiveOutbounds = dedupeStrings(raw.effective_outbounds);
  if (effectiveOutbounds) out.effective_outbounds = effectiveOutbounds;
  const nodes = dedupeStrings(raw.nodes);
  if (nodes) out.nodes = nodes;
  const deviceIDs = dedupeStrings(raw.device_ids?.map(normalizeDeviceIdentity));
  if (deviceIDs) out.device_ids = deviceIDs;
  const macs = dedupeStrings(raw.macs?.map(v => v.toLowerCase().replaceAll("-", ":")));
  if (macs) out.macs = macs;
  const sourceIPs = dedupeStrings(raw.source_ips);
  if (sourceIPs) out.source_ips = sourceIPs;
  const destIPs = dedupeStrings(raw.dest_ips);
  if (destIPs) out.dest_ips = destIPs;
  const ports = dedupeIntegers(raw.ports, 1, 65535);
  if (ports) out.ports = ports;
  const destPorts = dedupeIntegers(raw.dest_ports, 1, 65535);
  if (destPorts) out.dest_ports = destPorts;
  const domains = normalizeDomainPatterns(raw.domains);
  if (domains) out.domains = domains;
  const processes = dedupeStrings(raw.processes);
  if (processes) out.processes = processes;
  const countries = dedupeStrings(raw.countries)?.map(v => v.toUpperCase());
  if (countries) out.countries = countries;
  const asns = dedupeIntegers(raw.asns, 0);
  if (asns) out.asns = asns;
  const l7Protocols = parseEnumList<FlowL7Protocol>(raw.l7_protocols ?? [], VALID_L7_PROTOCOLS);
  if (l7Protocols) out.l7_protocols = l7Protocols;
  const directions = parseEnumList<"outbound" | "inbound">(raw.directions ?? [], VALID_DIRECTIONS);
  if (directions) out.directions = directions;
  const ingressIfaces = dedupeStrings(raw.ingress_interfaces);
  if (ingressIfaces) out.ingress_interfaces = ingressIfaces;
  const bridgePorts = dedupeStrings(raw.bridge_ports);
  if (bridgePorts) out.bridge_ports = bridgePorts;
  const egressIfaces = dedupeStrings(raw.egress_interfaces);
  if (egressIfaces) out.egress_interfaces = egressIfaces;
  if (typeof raw.has_domain === "boolean") out.has_domain = raw.has_domain;
  if (typeof raw.has_mac === "boolean") out.has_mac = raw.has_mac;
  if (typeof raw.has_error === "boolean") out.has_error = raw.has_error;
  if (typeof raw.has_keylog === "boolean") out.has_keylog = raw.has_keylog;
  if (raw.mitm_only === true) out.mitm_only = true;
  const rule = normalizeRuleSelector(raw.rule);
  if (rule) out.rule = rule;
  const [search, ...extraSearches] = searchRules(raw);
  if (search) out.search = search;
  if (extraSearches.length) out.search_terms = extraSearches;
  return Object.keys(out).length ? out : undefined;
}

function normalizeObserveFilter(filter: FlowFilter): FlowFilter {
  const out: FlowFilter = normalizeExcludeDims(filter) ?? {};
  if (filter.active_only) out.active_only = true;
  const [expr, ...extraExpressions] = predicateRules(filter);
  if (expr) out.expr = expr;
  if (extraExpressions.length) out.expressions = extraExpressions;
  const exclude = normalizeExcludeDims(filter.exclude);
  if (exclude) out.exclude = exclude;
  const paths = filter.exclude_paths?.flatMap(path => normalizeExcludeDims(path) ?? []);
  if (paths?.length) out.exclude_paths = paths;
  const since = filter.since?.trim();
  if (since) out.since = since;
  const until = filter.until?.trim();
  if (until) out.until = until;
  return out;
}

export function encodeObserveParams(
  state: Partial<ObserveURLState>,
  section?: ObserveSection,
): URLSearchParams {
  const params = new URLSearchParams();

  const rawWin = state.window;
  const win: TimeWindowValue =
    rawWin && VALID_OBSERVE_WINDOWS.has(rawWin) ? rawWin : DEFAULT_OBSERVE_WINDOW;
  const effectiveWin: TimeWindowValue = section === "traffic" && win === "all" ? "24h" : win;
  if (effectiveWin !== DEFAULT_OBSERVE_WINDOW) params.set("w", effectiveWin);

  if (state.draft) params.set("draft", state.draft);
  const filter = normalizeObserveFilter(state.filter ?? {});
  appendAll(params, "v", filter.verdicts);
  appendAll(params, "dp", filter.datapaths);
  appendAll(params, "proto", filter.protocols);
  appendAll(params, "out", filter.outbounds);
  appendAll(params, "effective_out", filter.effective_outbounds);
  appendAll(params, "node", filter.nodes);
  appendAll(params, "device", filter.device_ids);
  appendAll(params, "mac", filter.macs);
  appendAll(params, "src", filter.source_ips);
  appendAll(params, "dst", filter.dest_ips);
  appendAll(params, "port", filter.ports);
  appendAll(params, "dport", filter.dest_ports);
  appendAll(params, "dom", filter.domains);
  appendAll(params, "proc", filter.processes);
  appendAll(params, "cc", filter.countries);
  appendAll(params, "asn", filter.asns);
  appendAll(params, "l7", filter.l7_protocols);
  appendAll(params, "dir", filter.directions);
  appendAll(params, "in", filter.ingress_interfaces);
  appendAll(params, "bport", filter.bridge_ports);
  appendAll(params, "egress", filter.egress_interfaces);
  if (filter.active_only) params.set("active", "1");
  if (filter.mitm_only) params.set("mitm", "1");
  if (typeof filter.has_domain === "boolean") params.set("has_dom", filter.has_domain ? "1" : "0");
  if (typeof filter.has_mac === "boolean") params.set("has_mac", filter.has_mac ? "1" : "0");
  if (typeof filter.has_error === "boolean") params.set("err", filter.has_error ? "1" : "0");
  if (typeof filter.has_keylog === "boolean") params.set("kl", filter.has_keylog ? "1" : "0");
  if (filter.search) params.set("q", filter.search);
  appendAll(params, "q", filter.search_terms);
  if (filter.expr) params.set("expr", filter.expr);
  appendAll(params, "expr", filter.expressions);
  if (filter.rule) params.set("rule", JSON.stringify(filter.rule));
  if (filter.since) params.set("since", filter.since);
  if (filter.until) params.set("until", filter.until);

  const ex = filter.exclude;
  if (ex) {
    appendAll(params, "x_v", ex.verdicts);
    appendAll(params, "x_dp", ex.datapaths);
    appendAll(params, "x_proto", ex.protocols);
    appendAll(params, "x_out", ex.outbounds);
    appendAll(params, "x_effective_out", ex.effective_outbounds);
    appendAll(params, "x_node", ex.nodes);
    appendAll(params, "x_device", ex.device_ids);
    appendAll(params, "x_mac", ex.macs);
    appendAll(params, "x_src", ex.source_ips);
    appendAll(params, "x_dst", ex.dest_ips);
    appendAll(params, "x_port", ex.ports);
    appendAll(params, "x_dport", ex.dest_ports);
    appendAll(params, "x_dom", ex.domains);
    appendAll(params, "x_proc", ex.processes);
    appendAll(params, "x_cc", ex.countries);
    appendAll(params, "x_asn", ex.asns);
    appendAll(params, "x_l7", ex.l7_protocols);
    appendAll(params, "x_dir", ex.directions);
    appendAll(params, "x_in", ex.ingress_interfaces);
    appendAll(params, "x_bport", ex.bridge_ports);
    appendAll(params, "x_egress", ex.egress_interfaces);
    if (typeof ex.has_domain === "boolean") params.set("x_has_dom", ex.has_domain ? "1" : "0");
    if (typeof ex.has_mac === "boolean") params.set("x_has_mac", ex.has_mac ? "1" : "0");
    if (typeof ex.has_error === "boolean") params.set("x_err", ex.has_error ? "1" : "0");
    if (typeof ex.has_keylog === "boolean") params.set("x_kl", ex.has_keylog ? "1" : "0");
    if (ex.search) params.set("x_q", ex.search);
    appendAll(params, "x_q", ex.search_terms);
    if (ex.mitm_only) params.set("x_mitm", "1");
    if (ex.rule) params.set("x_rule", JSON.stringify(ex.rule));
  }
  appendAll(params, "x_path", filter.exclude_paths?.map(path => JSON.stringify(path)));

  if (section === undefined || section !== "traffic") {
    const live = state.live;
    if (live) {
      if (live.showPolicy) params.set("rules", "1");
      if (live.destGroupBy === "geo") params.set("group", "geo");
      if (live.splitMode === "stack") params.set("split", "stack");
      if (live.logCollapsed) params.set("log", "0");
      const defaultMode = defaultObserveLogMode(section);
      if (live.logMode && VALID_LOG_MODES.has(live.logMode) && live.logMode !== defaultMode) {
        params.set("mode", live.logMode);
      }
      if (live.sortMode && VALID_SORT_MODES.has(live.sortMode) && live.sortMode !== "timeline") {
        params.set("sort", live.sortMode);
      }
    }
  }

  if (section === undefined || section === "traffic") {
    const traffic = state.traffic;
    if (traffic) {
      if (traffic.mapMode === "2d") params.set("map", "2d");
      if (
        traffic.arcBudget &&
        VALID_ARC_BUDGETS.has(traffic.arcBudget) &&
        traffic.arcBudget !== DEFAULT_OBSERVE_TRAFFIC_SETTINGS.arcBudget
      ) {
        params.set("arcs", traffic.arcBudget);
      }
      if (traffic.seriesMode === "datapath") params.set("chart", "datapath");
    }
  }

  return params;
}

export function decodeObserveParams(
  params: URLSearchParams,
  section?: ObserveSection,
): ObserveURLState {
  const rawWin = params.get("w");
  const window: TimeWindowValue =
    rawWin && VALID_OBSERVE_WINDOWS.has(rawWin) ? (rawWin as TimeWindowValue) : DEFAULT_OBSERVE_WINDOW;

  const rawFilter: FlowFilter = {};
  const verdicts = parseEnumList<FlowVerdict>(params.getAll("v"), VALID_VERDICTS);
  if (verdicts) rawFilter.verdicts = verdicts;
  const datapaths = parseEnumList<FlowDatapath>(params.getAll("dp"), VALID_DATAPATHS);
  if (datapaths) rawFilter.datapaths = datapaths;
  const protocols = parseEnumList<FlowProtocol>(params.getAll("proto"), VALID_PROTOCOLS);
  if (protocols) rawFilter.protocols = protocols;
  const outbounds = dedupeStrings(params.getAll("out"));
  if (outbounds) rawFilter.outbounds = outbounds;
  const effectiveOutbounds = dedupeStrings(params.getAll("effective_out"));
  if (effectiveOutbounds) rawFilter.effective_outbounds = effectiveOutbounds;
  const nodes = dedupeStrings(params.getAll("node"));
  if (nodes) rawFilter.nodes = nodes;
  const deviceIDs = dedupeStrings(params.getAll("device"));
  if (deviceIDs) rawFilter.device_ids = deviceIDs;
  const macs = dedupeStrings(params.getAll("mac"));
  if (macs) rawFilter.macs = macs;
  const sourceIPs = dedupeStrings(params.getAll("src"));
  if (sourceIPs) rawFilter.source_ips = sourceIPs;
  const destIPs = dedupeStrings(params.getAll("dst"));
  if (destIPs) rawFilter.dest_ips = destIPs;
  const ports = parseStrictInts(params.getAll("port"), 1, 65535);
  if (ports) rawFilter.ports = ports;
  const destPorts = parseStrictInts(params.getAll("dport"), 1, 65535);
  if (destPorts) rawFilter.dest_ports = destPorts;
  const domains = normalizeDomainPatterns(params.getAll("dom"));
  if (domains) rawFilter.domains = domains;
  const processes = dedupeStrings(params.getAll("proc"));
  if (processes) rawFilter.processes = processes;
  const countries = dedupeStrings(params.getAll("cc"));
  if (countries) rawFilter.countries = countries;
  const asns = parseStrictInts(params.getAll("asn"), 0, Number.MAX_SAFE_INTEGER);
  if (asns) rawFilter.asns = asns;
  const l7Protocols = parseEnumList<FlowL7Protocol>(params.getAll("l7"), VALID_L7_PROTOCOLS);
  if (l7Protocols) rawFilter.l7_protocols = l7Protocols;
  const directions = parseEnumList<"outbound" | "inbound">(params.getAll("dir"), VALID_DIRECTIONS);
  if (directions) rawFilter.directions = directions;
  const ingressIfaces = dedupeStrings(params.getAll("in"));
  if (ingressIfaces) rawFilter.ingress_interfaces = ingressIfaces;
  const bridgePorts = dedupeStrings(params.getAll("bport"));
  if (bridgePorts) rawFilter.bridge_ports = bridgePorts;
  const egressIfaces = dedupeStrings(params.getAll("egress"));
  if (egressIfaces) rawFilter.egress_interfaces = egressIfaces;
  if (parseOptionalBool(params.get("active")) === true) rawFilter.active_only = true;
  if (parseOptionalBool(params.get("mitm")) === true) rawFilter.mitm_only = true;
  const hasDomain = parseOptionalBool(params.get("has_dom"));
  if (hasDomain !== undefined) rawFilter.has_domain = hasDomain;
  const hasMAC = parseOptionalBool(params.get("has_mac"));
  if (hasMAC !== undefined) rawFilter.has_mac = hasMAC;
  const hasError = parseOptionalBool(params.get("err"));
  if (hasError !== undefined) rawFilter.has_error = hasError;
  const hasKeylog = parseOptionalBool(params.get("kl"));
  if (hasKeylog !== undefined) rawFilter.has_keylog = hasKeylog;
  const [search, ...searchRest] = params.getAll("q").map(value => value.trim()).filter(Boolean);
  if (search) rawFilter.search = search;
  if (searchRest.length) rawFilter.search_terms = searchRest;
  const [expr, ...exprRest] = params.getAll("expr").map(value => value.trim()).filter(Boolean);
  if (expr) rawFilter.expr = expr;
  if (exprRest.length) rawFilter.expressions = exprRest;
  const rule = parseRuleSelector(params.get("rule"));
  if (rule) rawFilter.rule = rule;
  const since = parseOptionalTimestamp(params.get("since"));
  if (since) rawFilter.since = since;
  const until = parseOptionalTimestamp(params.get("until"));
  if (until) rawFilter.until = until;

  const rawExclude: FlowFilterExclude = {};
  const xVerdicts = parseEnumList<FlowVerdict>(params.getAll("x_v"), VALID_VERDICTS);
  if (xVerdicts) rawExclude.verdicts = xVerdicts;
  const xDatapaths = parseEnumList<FlowDatapath>(params.getAll("x_dp"), VALID_DATAPATHS);
  if (xDatapaths) rawExclude.datapaths = xDatapaths;
  const xProtocols = parseEnumList<FlowProtocol>(params.getAll("x_proto"), VALID_PROTOCOLS);
  if (xProtocols) rawExclude.protocols = xProtocols;
  const xOutbounds = dedupeStrings(params.getAll("x_out"));
  if (xOutbounds) rawExclude.outbounds = xOutbounds;
  const xEffectiveOutbounds = dedupeStrings(params.getAll("x_effective_out"));
  if (xEffectiveOutbounds) rawExclude.effective_outbounds = xEffectiveOutbounds;
  const xNodes = dedupeStrings(params.getAll("x_node"));
  if (xNodes) rawExclude.nodes = xNodes;
  const xDeviceIDs = dedupeStrings(params.getAll("x_device"));
  if (xDeviceIDs) rawExclude.device_ids = xDeviceIDs;
  const xMacs = dedupeStrings(params.getAll("x_mac"));
  if (xMacs) rawExclude.macs = xMacs;
  const xSourceIPs = dedupeStrings(params.getAll("x_src"));
  if (xSourceIPs) rawExclude.source_ips = xSourceIPs;
  const xDestIPs = dedupeStrings(params.getAll("x_dst"));
  if (xDestIPs) rawExclude.dest_ips = xDestIPs;
  const xPorts = parseStrictInts(params.getAll("x_port"), 1, 65535);
  if (xPorts) rawExclude.ports = xPorts;
  const xDestPorts = parseStrictInts(params.getAll("x_dport"), 1, 65535);
  if (xDestPorts) rawExclude.dest_ports = xDestPorts;
  const xDomains = normalizeDomainPatterns(params.getAll("x_dom"));
  if (xDomains) rawExclude.domains = xDomains;
  const xProcesses = dedupeStrings(params.getAll("x_proc"));
  if (xProcesses) rawExclude.processes = xProcesses;
  const xCountries = dedupeStrings(params.getAll("x_cc"));
  if (xCountries) rawExclude.countries = xCountries;
  const xAsns = parseStrictInts(params.getAll("x_asn"), 0, Number.MAX_SAFE_INTEGER);
  if (xAsns) rawExclude.asns = xAsns;
  const xL7Protocols = parseEnumList<FlowL7Protocol>(params.getAll("x_l7"), VALID_L7_PROTOCOLS);
  if (xL7Protocols) rawExclude.l7_protocols = xL7Protocols;
  const xDirections = parseEnumList<"outbound" | "inbound">(params.getAll("x_dir"), VALID_DIRECTIONS);
  if (xDirections) rawExclude.directions = xDirections;
  const xIngressIfaces = dedupeStrings(params.getAll("x_in"));
  if (xIngressIfaces) rawExclude.ingress_interfaces = xIngressIfaces;
  const xBridgePorts = dedupeStrings(params.getAll("x_bport"));
  if (xBridgePorts) rawExclude.bridge_ports = xBridgePorts;
  const xEgressIfaces = dedupeStrings(params.getAll("x_egress"));
  if (xEgressIfaces) rawExclude.egress_interfaces = xEgressIfaces;
  const xHasDomain = parseOptionalBool(params.get("x_has_dom"));
  if (xHasDomain !== undefined) rawExclude.has_domain = xHasDomain;
  const xHasMAC = parseOptionalBool(params.get("x_has_mac"));
  if (xHasMAC !== undefined) rawExclude.has_mac = xHasMAC;
  const xHasError = parseOptionalBool(params.get("x_err"));
  if (xHasError !== undefined) rawExclude.has_error = xHasError;
  const xHasKeylog = parseOptionalBool(params.get("x_kl"));
  if (xHasKeylog !== undefined) rawExclude.has_keylog = xHasKeylog;
  const [xSearch, ...xSearchRest] = params.getAll("x_q").map(value => value.trim()).filter(Boolean);
  if (xSearch) rawExclude.search = xSearch;
  if (xSearchRest.length) rawExclude.search_terms = xSearchRest;
  if (parseOptionalBool(params.get("x_mitm")) === true) rawExclude.mitm_only = true;
  const xRule = parseRuleSelector(params.get("x_rule"));
  if (xRule) rawExclude.rule = xRule;
  if (Object.keys(rawExclude).length > 0) rawFilter.exclude = rawExclude;
  const excludedPaths = params.getAll("x_path").flatMap(value => {
    try {
      const path = JSON.parse(value) as FlowFilterExclude | null;
      if (!path || typeof path !== "object" || Array.isArray(path)) return [];
      const domains = path.domains;
      if (domains !== undefined && (!Array.isArray(domains) || domains.some(domain => typeof domain !== "string"))) return [];
      return normalizeExcludeDims(path) ?? [];
    } catch {
      return [];
    }
  });
  if (excludedPaths.length) rawFilter.exclude_paths = excludedPaths;

  const filter = normalizeObserveFilter(rawFilter);

  const defaultMode = defaultObserveLogMode(section);
  const rawMode = params.get("mode")?.trim().toLowerCase();
  const logMode: ObserveLogMode =
    rawMode && VALID_LOG_MODES.has(rawMode) ? (rawMode as ObserveLogMode) : defaultMode;

  const rawSort = params.get("sort")?.trim().toLowerCase();
  const sortMode: ObserveSortMode =
    rawSort && VALID_SORT_MODES.has(rawSort) ? (rawSort as ObserveSortMode) : "timeline";

  const live: ObserveLiveSettings = {
    showPolicy: parseOptionalBool(params.get("rules")) === true,
    destGroupBy: params.get("group")?.trim().toLowerCase() === "geo" ? "geo" : "outbound",
    splitMode: params.get("split") === "stack" ? "stack" : "side",
    logCollapsed: parseOptionalBool(params.get("log")) === false,
    logMode,
    sortMode,
  };

  const rawArcs = params.get("arcs")?.trim().toLowerCase();
  const arcBudget: ObserveArcBudget =
    rawArcs && VALID_ARC_BUDGETS.has(rawArcs)
      ? (rawArcs as ObserveArcBudget)
      : DEFAULT_OBSERVE_TRAFFIC_SETTINGS.arcBudget;

  const traffic: ObserveTrafficSettings = {
    mapMode: params.get("map") === "2d" ? "2d" : "globe",
    arcBudget,
    seriesMode: params.get("chart") === "datapath" ? "datapath" : "direction",
  };

  const draft = params.get("draft");
  return { window, filter, ...(draft ? { draft } : {}), live, traffic };
}

export function observeLiveSettingsEqual(a: ObserveLiveSettings, b: ObserveLiveSettings): boolean {
  return (
    a.showPolicy === b.showPolicy &&
    a.destGroupBy === b.destGroupBy &&
    a.splitMode === b.splitMode &&
    a.logCollapsed === b.logCollapsed &&
    a.logMode === b.logMode &&
    a.sortMode === b.sortMode
  );
}

export function observeTrafficSettingsEqual(
  a: ObserveTrafficSettings,
  b: ObserveTrafficSettings,
): boolean {
  return (
    a.mapMode === b.mapMode &&
    a.arcBudget === b.arcBudget &&
    a.seriesMode === b.seriesMode
  );
}

export type OverviewInsightCardId = "globe" | "flows" | "top";
export type OverviewInsightCardSize = "compact" | "wide";

export interface OverviewInsightsLayout {
  order: OverviewInsightCardId[];
  hidden: OverviewInsightCardId[];
  sizes: Record<OverviewInsightCardId, OverviewInsightCardSize>;
}

export const OVERVIEW_INSIGHTS_STORAGE_KEY = "dae.overview.insights.layout.v1";

export const OVERVIEW_INSIGHT_CARD_IDS: readonly OverviewInsightCardId[] = [
  "globe",
  "flows",
  "top",
] as const;

const VALID_INSIGHT_CARD_SET = new Set<string>(OVERVIEW_INSIGHT_CARD_IDS);

export const DEFAULT_OVERVIEW_INSIGHTS_LAYOUT: Readonly<OverviewInsightsLayout> = {
  order: ["globe", "flows", "top"],
  hidden: [],
  sizes: {
    globe: "compact",
    flows: "compact",
    top: "compact",
  },
};

export function resetOverviewInsightsLayout(): OverviewInsightsLayout {
  return {
    order: [...DEFAULT_OVERVIEW_INSIGHTS_LAYOUT.order],
    hidden: [],
    sizes: { ...DEFAULT_OVERVIEW_INSIGHTS_LAYOUT.sizes },
  };
}

export function normalizeOverviewInsightsLayout(raw: unknown): OverviewInsightsLayout {
  const base = resetOverviewInsightsLayout();
  if (!raw || typeof raw !== "object") return base;
  const record = raw as Record<string, unknown>;

  const order: OverviewInsightCardId[] = [];
  const seenOrder = new Set<OverviewInsightCardId>();
  if (Array.isArray(record.order)) {
    for (const item of record.order) {
      if (typeof item === "string" && VALID_INSIGHT_CARD_SET.has(item)) {
        const id = item as OverviewInsightCardId;
        if (!seenOrder.has(id)) {
          seenOrder.add(id);
          order.push(id);
        }
      }
    }
  }
  for (const id of OVERVIEW_INSIGHT_CARD_IDS) {
    if (!seenOrder.has(id)) order.push(id);
  }

  const hidden: OverviewInsightCardId[] = [];
  const seenHidden = new Set<OverviewInsightCardId>();
  if (Array.isArray(record.hidden)) {
    for (const item of record.hidden) {
      if (typeof item === "string" && VALID_INSIGHT_CARD_SET.has(item)) {
        const id = item as OverviewInsightCardId;
        if (!seenHidden.has(id)) {
          seenHidden.add(id);
          hidden.push(id);
        }
      }
    }
  }

  const sizes: Record<OverviewInsightCardId, OverviewInsightCardSize> = { ...base.sizes };
  if (record.sizes && typeof record.sizes === "object") {
    const rawSizes = record.sizes as Record<string, unknown>;
    for (const id of OVERVIEW_INSIGHT_CARD_IDS) {
      if (rawSizes[id] === "wide" || rawSizes[id] === "compact") {
        sizes[id] = rawSizes[id];
      }
    }
  }

  return { order, hidden, sizes };
}

export function overviewInsightsLayoutsEqual(
  a: OverviewInsightsLayout,
  b: OverviewInsightsLayout,
): boolean {
  if (a.order.length !== b.order.length || a.hidden.length !== b.hidden.length) return false;
  for (let i = 0; i < a.order.length; i++) {
    if (a.order[i] !== b.order[i]) return false;
  }
  const hiddenSetA = new Set(a.hidden);
  for (const id of b.hidden) {
    if (!hiddenSetA.has(id)) return false;
  }
  for (const id of OVERVIEW_INSIGHT_CARD_IDS) {
    if (a.sizes[id] !== b.sizes[id]) return false;
  }
  return true;
}

export function loadOverviewInsightsLayout(
  storage?: Pick<Storage, "getItem"> | null,
): OverviewInsightsLayout {
  try {
    const store = storage === undefined ? globalThis.localStorage : storage;
    if (!store) return resetOverviewInsightsLayout();
    const raw = store.getItem(OVERVIEW_INSIGHTS_STORAGE_KEY);
    if (!raw) return resetOverviewInsightsLayout();
    return normalizeOverviewInsightsLayout(JSON.parse(raw));
  } catch {
    return resetOverviewInsightsLayout();
  }
}

export function saveOverviewInsightsLayout(
  layout: OverviewInsightsLayout,
  storage?: Pick<Storage, "setItem"> | null,
): boolean {
  try {
    const store = storage === undefined ? globalThis.localStorage : storage;
    if (!store) return false;
    const normalized = normalizeOverviewInsightsLayout(layout);
    store.setItem(OVERVIEW_INSIGHTS_STORAGE_KEY, JSON.stringify(normalized));
    return true;
  } catch {
    return false;
  }
}

export function toggleOverviewInsightCard(
  layout: OverviewInsightsLayout,
  cardId: OverviewInsightCardId,
): OverviewInsightsLayout {
  const normalized = normalizeOverviewInsightsLayout(layout);
  const isHidden = normalized.hidden.includes(cardId);
  return {
    ...normalized,
    hidden: isHidden
      ? normalized.hidden.filter(id => id !== cardId)
      : [...normalized.hidden, cardId],
  };
}

export function moveOverviewInsightCard(
  layout: OverviewInsightsLayout,
  cardId: OverviewInsightCardId,
  direction: -1 | 1,
): OverviewInsightsLayout {
  const normalized = normalizeOverviewInsightsLayout(layout);
  const idx = normalized.order.indexOf(cardId);
  if (idx < 0) return normalized;
  const target = idx + direction;
  if (target < 0 || target >= normalized.order.length) return normalized;
  const nextOrder = [...normalized.order];
  const [moved] = nextOrder.splice(idx, 1);
  nextOrder.splice(target, 0, moved!);
  return { ...normalized, order: nextOrder };
}

export function reorderOverviewInsightCards(
  layout: OverviewInsightsLayout,
  fromId: OverviewInsightCardId,
  toId: OverviewInsightCardId,
): OverviewInsightsLayout {
  const normalized = normalizeOverviewInsightsLayout(layout);
  if (fromId === toId) return normalized;
  const fromIdx = normalized.order.indexOf(fromId);
  const toIdx = normalized.order.indexOf(toId);
  if (fromIdx < 0 || toIdx < 0) return normalized;
  const nextOrder = [...normalized.order];
  const [moved] = nextOrder.splice(fromIdx, 1);
  nextOrder.splice(toIdx, 0, moved!);
  return { ...normalized, order: nextOrder };
}

export function setOverviewInsightCardSize(
  layout: OverviewInsightsLayout,
  cardId: OverviewInsightCardId,
  size: OverviewInsightCardSize,
): OverviewInsightsLayout {
  const normalized = normalizeOverviewInsightsLayout(layout);
  if (normalized.sizes[cardId] === size) return normalized;
  return {
    ...normalized,
    sizes: { ...normalized.sizes, [cardId]: size },
  };
}

const MD_SPAN_CLASS: Record<1 | 2, string> = {
  1: "md:col-span-1",
  2: "md:col-span-2",
};

const WIDE_SPAN_CLASS: Record<1 | 2, string> = {
  1: "min-[1680px]:!col-span-1",
  2: "min-[1680px]:!col-span-2",
};

const XL_SPAN_CLASS: Record<4 | 6 | 8 | 12, string> = {
  4: "xl:col-span-4",
  6: "xl:col-span-6",
  8: "xl:col-span-8",
  12: "xl:col-span-12",
};

/**
 * Computes balanced Tailwind responsive column span classes for visible Overview Insight cards
 * on a `grid-cols-1 md:grid-cols-2 xl:grid-cols-12` bento grid while strictly preserving card order.
 */
export function computeOverviewInsightGridSpans(
  layout: OverviewInsightsLayout,
): Record<OverviewInsightCardId, string> {
  const normalized = normalizeOverviewInsightsLayout(layout);
  const hiddenSet = new Set(normalized.hidden);
  const visible = normalized.order.filter(id => !hiddenSet.has(id));

  const mdSpans: Partial<Record<OverviewInsightCardId, 1 | 2>> = {};
  const xlSpans: Partial<Record<OverviewInsightCardId, 4 | 6 | 8 | 12>> = {};

  // Pack 2-column md rows so every row sums to 2.
  let mdRow: OverviewInsightCardId[] = [];
  let mdSum = 0;
  const flushMdRow = () => {
    if (mdRow.length === 1) {
      mdSpans[mdRow[0]!] = 2;
    } else if (mdRow.length === 2) {
      mdSpans[mdRow[0]!] = 1;
      mdSpans[mdRow[1]!] = 1;
    }
    mdRow = [];
    mdSum = 0;
  };
  for (const id of visible) {
    const w = normalized.sizes[id] === "wide" ? 2 : 1;
    if (mdRow.length > 0 && mdSum + w > 2) flushMdRow();
    mdRow.push(id);
    mdSum += w;
    if (mdSum === 2) flushMdRow();
  }
  flushMdRow();

  // Pack 12-column xl rows so every row sums to 12.
  let xlRow: { id: OverviewInsightCardId; w: 4 | 8 }[] = [];
  let xlSum = 0;
  const flushXlRow = () => {
    if (xlRow.length === 1) {
      xlSpans[xlRow[0]!.id] = 12;
    } else if (xlRow.length === 2) {
      if (xlSum === 8) {
        xlSpans[xlRow[0]!.id] = 6;
        xlSpans[xlRow[1]!.id] = 6;
      } else {
        xlSpans[xlRow[0]!.id] = xlRow[0]!.w;
        xlSpans[xlRow[1]!.id] = xlRow[1]!.w;
      }
    } else if (xlRow.length === 3) {
      for (const item of xlRow) xlSpans[item.id] = 4;
    }
    xlRow = [];
    xlSum = 0;
  };
  for (const id of visible) {
    const w: 4 | 8 = normalized.sizes[id] === "wide" ? 8 : 4;
    if (xlRow.length > 0 && xlSum + w > 12) flushXlRow();
    xlRow.push({ id, w });
    xlSum += w;
    if (xlSum === 12) flushXlRow();
  }
  flushXlRow();

  const out = {} as Record<OverviewInsightCardId, string>;
  for (const id of OVERVIEW_INSIGHT_CARD_IDS) {
    const md = MD_SPAN_CLASS[mdSpans[id] ?? 1];
    const xl = XL_SPAN_CLASS[xlSpans[id] ?? 4];
    const wide = WIDE_SPAN_CLASS[mdSpans[id] ?? 1];
    out[id] = `col-span-1 ${md} ${xl} ${wide}`;
  }
  return out;
}
