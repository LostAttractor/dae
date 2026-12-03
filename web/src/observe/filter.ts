import { flowDeviceIP, flowDeviceMAC, flowIngressInterface, isActiveFlow, isInboundFlow } from "./types.ts";
import { compareObserveTimes } from "./observe-time.ts";
import type {
  DNSFilter,
  DNSQueryRecord,
  FlowFilter,
  FlowFilterExclude,
  FlowRecord,
  L7Filter,
  ObserveTimeWindow,
  ObserveWindow,
} from "./types.ts";

export const LIVE_WINDOWS: readonly ObserveTimeWindow[] = ["1m", "15m", "1h", "24h", "all"];

export function windowDurationMs(win: ObserveTimeWindow): number | null {
  switch (win) {
    case "1m":
      return 60_000;
    case "15m":
      return 15 * 60_000;
    case "1h":
      return 60 * 60_000;
    case "24h":
      return 24 * 60 * 60_000;
    case "all":
      return null;
  }
}

export function computeWindowSinceISO(win: ObserveTimeWindow, nowMs = Date.now()): string | undefined {
  const ms = windowDurationMs(win);
  if (ms === null) return undefined;
  return new Date(nowMs - ms).toISOString();
}

export function topologyWindowFor(win: ObserveTimeWindow): ObserveWindow {
  return win === "all" ? "24h" : win;
}

export type ArrayFilterField =
  | "verdicts"
  | "datapaths"
  | "protocols"
  | "outbounds"
  | "effective_outbounds"
  | "nodes"
  | "device_ids"
  | "macs"
  | "source_ips"
  | "dest_ips"
  | "ports"
  | "dest_ports"
  | "domains"
  | "processes"
  | "countries"
  | "asns"
  | "l7_protocols"
  | "directions"
  | "ingress_interfaces"
  | "bridge_ports"
  | "egress_interfaces";

export type ExcludeFilterField = keyof FlowFilterExclude;

export interface FilterChip {
  id: string;
  field: keyof FlowFilter;
  value: string | number | boolean;
  label: string;
  negated?: boolean;
  invertible?: boolean;
}

const EXCLUDE_COMPATIBLE_FIELDS = new Set<string>([
  "verdicts",
  "datapaths",
  "protocols",
  "outbounds",
  "effective_outbounds",
  "nodes",
  "device_ids",
  "macs",
  "source_ips",
  "dest_ips",
  "ports",
  "dest_ports",
  "domains",
  "processes",
  "countries",
  "asns",
  "l7_protocols",
  "directions",
  "ingress_interfaces",
  "bridge_ports",
  "egress_interfaces",
  "has_domain",
  "has_mac",
  "has_error",
  "has_keylog",
  "search",
]);

const fieldLabels: Record<string, string> = {
  verdicts: "verdict",
  datapaths: "datapath",
  protocols: "proto",
  outbounds: "outbound",
  effective_outbounds: "effective outbound",
  nodes: "node",
  macs: "mac",
  source_ips: "src",
  dest_ips: "dst",
  ports: "port",
  dest_ports: "dport",
  domains: "domain",
  processes: "process",
  countries: "country",
  asns: "asn",
  l7_protocols: "l7",
  directions: "direction",
  ingress_interfaces: "in",
  bridge_ports: "bridge_port",
  egress_interfaces: "egress",
  active_only: "active",
  mitm_only: "mitm",
  has_domain: "domain",
  has_error: "error",
  has_keylog: "keylog",
  search: "search",
  expr: "expr",
};

function dedupeStrings(values?: string[]): string[] | undefined {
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

function dedupeNumbers(values?: number[]): number[] | undefined {
  if (!values?.length) return undefined;
  const seen = new Set<number>();
  const out: number[] = [];
  for (const v of values) {
    if (!Number.isInteger(v) || v < 0) continue;
    if (!seen.has(v)) {
      seen.add(v);
      out.push(v);
    }
  }
  return out.length ? out : undefined;
}

export function searchRules(filter: FlowFilterExclude): string[] {
  return dedupeStrings([filter.search ?? "", ...(filter.search_terms ?? [])]) ?? [];
}

export function predicateRules(filter: FlowFilter): string[] {
  return [...new Set([filter.expr ?? "", ...(filter.expressions ?? [])].map(value => value.trim()).filter(Boolean))];
}

export const deviceMAC = /^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;
const regexpDomain = /^(?:regexp|regex)\s*:/i;

function canonicalIPv6(host: string): string | null {
  if (!/^[a-f0-9:.]+$/i.test(host)) return null;
  try {
    return new URL(`http://[${host}]/`).hostname.slice(1, -1);
  } catch {
    return null;
  }
}

export function normalizeIPAddress(raw: string): string {
  const address = raw.trim().replace(/^\[(.*)\]$/, "$1");
  if (!address.includes(":")) return address;
  const zone = address.indexOf("%");
  const canonical = canonicalIPv6(zone < 0 ? address : address.slice(0, zone));
  if (!canonical) return address;
  // The API uses netip.Addr.Unmap for device identity and IP comparisons.
  const mapped = /^::ffff:([a-f0-9]+):([a-f0-9]+)$/.exec(canonical);
  if (mapped) {
    const high = parseInt(mapped[1]!, 16), low = parseInt(mapped[2]!, 16);
    return [high >> 8, high & 255, low >> 8, low & 255].join(".");
  }
  return canonical + (zone < 0 ? "" : address.slice(zone));
}

export function normalizeDeviceIdentity(value: string): string {
  const address = value.trim();
  return deviceMAC.test(address) ? address.toLowerCase().replaceAll("-", ":") : normalizeIPAddress(address);
}

export function deviceIdentityKey(value: string): string {
  const normalized = normalizeDeviceIdentity(value);
  return `${deviceMAC.test(normalized) ? "mac" : "ip"}:${normalized}`;
}

export function normalizeDomainFilter(value: string): string {
  const pattern = value.trim();
  return regexpDomain.test(pattern) ? pattern : pattern.toLowerCase();
}

export function normalizeDomainPatterns(values: unknown, normalize = normalizeDomainFilter): string[] | undefined {
  if (!Array.isArray(values)) return undefined;
  const patterns = [...new Set(values.filter((value): value is string => typeof value === "string").map(normalize).filter(Boolean))];
  return patterns.length ? patterns : undefined;
}

export function exactDomainFilter(host: string): string {
  return "full:" + host.trim().toLowerCase().replace(/\.$/, "");
}

export function normalizeExclude(raw?: FlowFilterExclude): FlowFilterExclude | undefined {
  if (!raw) return undefined;
  const out: FlowFilterExclude = {};
  const verdicts = dedupeStrings(raw.verdicts) as FlowFilterExclude["verdicts"];
  if (verdicts) out.verdicts = verdicts;
  const datapaths = dedupeStrings(raw.datapaths) as FlowFilterExclude["datapaths"];
  if (datapaths) out.datapaths = datapaths;
  const protocols = dedupeStrings(raw.protocols) as FlowFilterExclude["protocols"];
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
  const ports = dedupeNumbers(raw.ports)?.filter(p => p >= 1 && p <= 65535);
  if (ports?.length) out.ports = ports;
  const destPorts = dedupeNumbers(raw.dest_ports)?.filter(p => p >= 1 && p <= 65535);
  if (destPorts?.length) out.dest_ports = destPorts;
  const domains = normalizeDomainPatterns(raw.domains);
  if (domains) out.domains = domains;
  const processes = dedupeStrings(raw.processes);
  if (processes) out.processes = processes;
  const countries = dedupeStrings(raw.countries)?.map(v => v.toUpperCase());
  if (countries) out.countries = countries;
  const asns = dedupeNumbers(raw.asns);
  if (asns) out.asns = asns;
  const l7Protocols = dedupeStrings(raw.l7_protocols) as FlowFilterExclude["l7_protocols"];
  if (l7Protocols) out.l7_protocols = l7Protocols;
  const directions = dedupeStrings(raw.directions?.map(v => v.toLowerCase())) as FlowFilterExclude["directions"];
  if (directions) out.directions = directions;
  const ingressIfaces = dedupeStrings(raw.ingress_interfaces);
  if (ingressIfaces) out.ingress_interfaces = ingressIfaces;
  const bridgePorts = dedupeStrings(raw.bridge_ports);
  if (bridgePorts) out.bridge_ports = bridgePorts;
  const egressIfaces = dedupeStrings(raw.egress_interfaces);
  if (egressIfaces) out.egress_interfaces = egressIfaces;
  if (typeof raw.has_mac === "boolean") out.has_mac = raw.has_mac;
  if (typeof raw.has_domain === "boolean") out.has_domain = raw.has_domain;
  if (typeof raw.has_error === "boolean") out.has_error = raw.has_error;
  if (typeof raw.has_keylog === "boolean") out.has_keylog = raw.has_keylog;
  if (raw.mitm_only === true) out.mitm_only = true;
  const rule = normalizeRuleSelector(raw.rule);
  if (rule) out.rule = rule;
  const [search, ...searchTerms] = searchRules(raw);
  if (search) out.search = search;
  if (searchTerms.length) out.search_terms = searchTerms;
  return Object.keys(out).length ? out : undefined;
}

export function normalizeRuleSelector(raw: unknown): FlowFilter["rule"] {
  if (!raw || typeof raw !== "object") return undefined;
  const { generation, policy, id, expression } = raw as Partial<NonNullable<FlowFilter["rule"]>>;
  if (typeof generation !== "number" || !Number.isInteger(generation) ||
      generation < 0 || generation > 0xffffffff || typeof policy !== "string") return undefined;
  return {
    generation,
    policy,
    ...(typeof id === "string" && id ? { id } : {}),
    ...(typeof expression === "string" && expression ? { expression } : {}),
  };
}

export function normalizeFilter(filter: FlowFilter): FlowFilter {
  const out: FlowFilter = normalizeExclude(filter) ?? {};
  if (filter.active_only) out.active_only = true;
  const [expr, ...expressions] = predicateRules(filter);
  if (expr) out.expr = expr;
  if (expressions.length) out.expressions = expressions;
  const exclude = normalizeExclude(filter.exclude);
  if (exclude) out.exclude = exclude;
  if (filter.exclude_paths?.length) {
    const paths = new Map<string, FlowFilterExclude>();
    for (const raw of filter.exclude_paths) {
      const path = normalizeExclude(raw);
      if (path) paths.set(JSON.stringify(path), path);
    }
    if (paths.size) out.exclude_paths = [...paths.values()];
  }
  if (filter.since?.trim()) out.since = filter.since.trim();
  if (filter.until?.trim()) out.until = filter.until.trim();
  if (filter.window) out.window = filter.window;
  return out;
}

// The L7 host field also accepts the picker’s wildcard suffix shorthand.
export function normalizeL7HostPattern(value: string): string {
  const pattern = normalizeDomainFilter(value);
  return pattern.startsWith("*.") ? "suffix:" + pattern.slice(2) : pattern;
}

export function canMatchL7Locally(filter: L7Filter): boolean {
  return !filter.plugins?.length && !filter.hosts?.some(value => regexpDomain.test(value.trim()));
}

export function canMatchDNSLocally(filter: DNSFilter): boolean {
  return !regexpDomain.test(filter.qname?.trim() ?? "");
}

export function normalizeL7Filter(filter: L7Filter): L7Filter {
  const out: L7Filter = {};
  if (filter.flow_id && /^[1-9][0-9]*$/.test(filter.flow_id)) out.flow_id = filter.flow_id;
  const hosts = normalizeDomainPatterns(filter.hosts, normalizeL7HostPattern);
  if (hosts) out.hosts = hosts;
  const methods = dedupeStrings(filter.methods)?.map(v => v.toUpperCase());
  if (methods) out.methods = methods;
  const statuses = dedupeNumbers(filter.statuses);
  if (statuses) out.statuses = statuses;
  if (filter.status_min && filter.status_min > 0) out.status_min = filter.status_min;
  if (filter.status_max && filter.status_max > 0) out.status_max = filter.status_max;
  const protocols = dedupeStrings(filter.protocols) as L7Filter["protocols"];
  if (protocols) out.protocols = protocols;
  const outbounds = dedupeStrings(filter.outbounds);
  if (outbounds) out.outbounds = outbounds;
  const plugins = dedupeStrings(filter.plugins);
  if (plugins) out.plugins = plugins;
  if (filter.mutated_only) out.mutated_only = true;
  const search = filter.search?.trim();
  if (search) out.search = search;
  if (filter.since?.trim()) out.since = filter.since.trim();
  if (filter.until?.trim()) out.until = filter.until.trim();
  if (filter.window) out.window = filter.window;
  return out;
}

export function normalizeDNSFilter(filter: DNSFilter): DNSFilter {
  const out: DNSFilter = {};
  const qname = filter.qname && normalizeDomainFilter(filter.qname);
  if (qname) out.qname = qname;
  const ip = filter.ip?.trim();
  if (ip) out.ip = ip;
  const mac = filter.mac && normalizeDeviceIdentity(filter.mac);
  if (mac) out.mac = mac;
  const rcode = filter.rcode?.trim().toUpperCase();
  if (rcode) out.rcode = rcode;
  const qtype = filter.qtype?.trim().toUpperCase();
  if (qtype) out.qtype = qtype;
  const upstream = filter.upstream?.trim();
  if (upstream) out.upstream = upstream;
  if (filter.protocol) out.protocol = filter.protocol;
  const outbound = filter.outbound?.trim();
  if (outbound) out.outbound = outbound;
  const search = filter.search?.trim();
  if (search) out.search = search;
  if (filter.since?.trim()) out.since = filter.since.trim();
  if (filter.until?.trim()) out.until = filter.until.trim();
  if (filter.window) out.window = filter.window;
  return out;
}

export function isFilterEmpty(filter: FlowFilter): boolean {
  return Object.keys(normalizeFilter(filter)).length === 0;
}

export function filterKey(filter: FlowFilter): string {
  return JSON.stringify(normalizeFilter(filter));
}

/** Removing a chip for editing can move its equivalent clause from first to last. */
export function queryFilterKey(filter: FlowFilter): string {
  const query = normalizeFilter(filter);
  for (const dims of [query, query.exclude]) {
    if (!dims?.search) continue;
    const [first, ...rest] = searchRules(dims).map(term => term.toLowerCase()).sort();
    dims.search = first;
    if (rest.length) dims.search_terms = rest;
  }
  if (query.expressions?.length) {
    const [first, ...rest] = predicateRules(query).sort();
    query.expr = first;
    query.expressions = rest;
  }
  return JSON.stringify(query);
}

export function l7FilterKey(filter: L7Filter): string {
  return JSON.stringify(normalizeL7Filter(filter));
}

export function dnsFilterKey(filter: DNSFilter): string {
  return JSON.stringify(normalizeDNSFilter(filter));
}

export function matchesDNSQuery(query: DNSQueryRecord, rawFilter: DNSFilter, serverMatched = false, nowMs = Date.now()): boolean {
  const filter = normalizeDNSFilter(rawFilter);
  if (filter.qname && !(serverMatched && !canMatchDNSLocally(filter))) {
    const term = filter.qname.replace(/\.$/, "");
    const match = filter.qname.includes(":") ? compileDomainMatcher(filter.qname) : (name: string) => name.toLowerCase().replace(/\.$/, "").includes(term);
    if (!match(query.qname) && !query.cnames?.some(match)) return false;
  }
  if (filter.ip) {
    const match = compileIPMatcher([filter.ip])!;
    if (!match(query.client_ip) && !query.answer_ips?.some(match)) return false;
  }
  if (filter.mac && normalizeDeviceIdentity(query.client_mac ?? "") !== filter.mac) return false;
  if (filter.rcode && query.rcode.toUpperCase() !== filter.rcode) return false;
  if (filter.qtype && query.qtype.toUpperCase() !== filter.qtype) return false;
  if (filter.protocol && query.protocol !== filter.protocol) return false;
  if (filter.upstream && !(query.upstream ?? "").toLowerCase().includes(filter.upstream.toLowerCase())) {
    return false;
  }
  if (filter.outbound && query.outbound?.toLowerCase() !== filter.outbound.toLowerCase()) return false;
  if (filter.until && compareObserveTimes(query.timestamp, filter.until) > 0) return false;
  if (filter.since) {
    if (compareObserveTimes(query.timestamp, filter.since) < 0) return false;
  } else if (!filter.until && filter.window && filter.window !== "all") {
    const dur = windowDurationMs(filter.window);
    const ts = Date.parse(query.timestamp);
    if (dur !== null && Number.isFinite(ts) && ts < nowMs - dur) return false;
  }
  if (filter.search) {
    const needle = filter.search.toLowerCase();
    const hay = [
      query.id,
      query.qname,
      query.qtype,
      query.rcode,
      query.protocol,
      query.upstream,
      query.outbound,
      query.client_ip,
      query.client_mac,
      query.hostname,
      query.rule_summary,
      query.error,
      ...(query.cnames ?? []),
      ...(query.answer_ips ?? []),
      ...(query.answers?.map(a => a.value) ?? []),
    ];
    if (!hay.some(item => item && item.toLowerCase().includes(needle))) return false;
  }
  return true;
}

function toLowerSet(list: readonly string[] | undefined): ReadonlySet<string> | null {
  if (!list?.length) return null;
  const set = new Set<string>();
  for (const item of list) set.add(item.toLowerCase());
  return set;
}

function matchesSetCI(set: ReadonlySet<string> | null, value?: string): boolean {
  if (!set) return true;
  if (!value) return false;
  return set.has(value.toLowerCase());
}

type DomainMatcherFn = (host: string) => boolean;

/** Mirror control/observe_filter.go parseDomainMatcher (full:, suffix:, keyword:/contains:, regexp:/regex:). */
export function compileDomainMatcher(raw: string): DomainMatcherFn {
  let s = raw.trim();
  let kind: "suffix" | "full" | "keyword" | "regexp" = "suffix";
  const colonIdx = s.indexOf(":");
  if (colonIdx > 0) {
    const prefix = s.slice(0, colonIdx).trim().toLowerCase();
    const rest = s.slice(colonIdx + 1).trim();
    if (prefix === "full") {
      kind = "full";
      s = rest;
    } else if (prefix === "suffix") {
      kind = "suffix";
      s = rest;
    } else if (prefix === "keyword" || prefix === "contains") {
      kind = "keyword";
      s = rest;
    } else if (prefix === "regexp" || prefix === "regex") {
      kind = "regexp";
      s = rest;
    }
  }
  if (!s) return () => false;
  if (kind === "regexp") {
    try {
      const re = new RegExp(s, "i");
      return host => {
        if (!host) return false;
        const h = host.toLowerCase().replace(/\.$/, "");
        return re.test(h);
      };
    } catch {
      return () => false;
    }
  }
  const val = s.toLowerCase().replace(/\.$/, "").replace(/^\./, "");
  if (kind === "full") {
    return host => Boolean(host) && host.toLowerCase().replace(/\.$/, "") === val;
  }
  if (kind === "keyword") {
    return host => Boolean(host) && host.toLowerCase().replace(/\.$/, "").includes(val);
  }
  return host => {
    if (!host) return false;
    const h = host.toLowerCase().replace(/\.$/, "");
    return h === val || h.endsWith(`.${val}`);
  };
}

export const BARE_IP_ONLY_EXPR = "!domain(regexp:.)";

function needsServerMatch(dims?: FlowFilterExclude): boolean {
  return Boolean(dims?.domains?.some(value => regexpDomain.test(value)) || dims?.l7_protocols?.length);
}

export function canMatchFlowLocally(filter: FlowFilter): boolean {
  return predicateRules(filter).every(expr => expr === BARE_IP_ONLY_EXPR) &&
    !needsServerMatch(filter) && !needsServerMatch(filter.exclude) && !filter.exclude_paths?.some(needsServerMatch);
}

function parseIPAddress(raw: string, unmap: boolean): { value: bigint; width: number } | null {
  const address = raw.trim();
  if (!address.includes(":")) {
    const parts = address.split(".");
    if (parts.length !== 4 || parts.some(part => !/^(?:0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255)) {
      return null;
    }
    return { value: parts.reduce((value, part) => (value << 8n) | BigInt(part), 0n), width: 32 };
  }
  const canonical = canonicalIPv6(address);
  if (!canonical) return null;
  const [prefix, suffix] = canonical.split("::");
  const first = prefix ? prefix.split(":") : [];
  const last = suffix ? suffix.split(":") : [];
  const groups = suffix === undefined
    ? first
    : [...first, ...Array<string>(8 - first.length - last.length).fill("0"), ...last];
  const value = groups.reduce((value, part) => (value << 16n) | BigInt(`0x${part}`), 0n);
  return unmap && value >> 32n === 0xffffn
    ? { value: value & 0xffffffffn, width: 32 }
    : { value, width: 128 };
}

function parseIPNetwork(raw: string) {
  const [address, bits, ...extra] = raw.trim().split("/");
  if (!address || address !== address.trim() || extra.length || (bits !== undefined && !/^(?:0|[1-9]\d*)$/.test(bits))) return null;
  const zone = address.indexOf("%");
  if (zone >= 0 && (bits !== undefined || !address.includes(":") || zone === address.length - 1)) return null;
  const ip = parseIPAddress(zone < 0 ? address : address.slice(0, zone), bits === undefined);
  if (!ip) return null;
  const prefixLen = bits === undefined ? ip.width : Number(bits);
  if (prefixLen > ip.width) return null;
  const shift = BigInt(ip.width - prefixLen);
  return { prefix: ip.value >> shift, shift, width: ip.width };
}

export function compileIPMatcher(values?: readonly string[]): ((address?: string) => boolean) | null {
  if (!values?.length) return null;
  const networks = values.flatMap(raw => parseIPNetwork(raw) ?? []);
  return address => {
    const ip = address ? parseIPAddress(address, true) : null;
    return ip !== null &&
      networks.some(network => ip.width === network.width && ip.value >> network.shift === network.prefix);
  };
}

export function createDeviceAddressMatcher(filter: FlowFilter): (mac?: string, ip?: string) => boolean {
  const devices = compileDeviceMatcher(filter.device_ids);
  const excludedDevices = compileDeviceMatcher(filter.exclude?.device_ids);
  const macs = toLowerSet(filter.macs?.map(normalizeDeviceIdentity));
  const excludedMACs = toLowerSet(filter.exclude?.macs?.map(normalizeDeviceIdentity));
  const sourceIP = compileIPMatcher(filter.source_ips);
  const excludedIP = compileIPMatcher(filter.exclude?.source_ips);
  return (mac, ip) => {
    const normalizedMAC = mac && normalizeDeviceIdentity(mac);
    return (filter.has_mac === undefined || filter.has_mac === Boolean(mac)) &&
      (filter.exclude?.has_mac === undefined || filter.exclude.has_mac !== Boolean(mac)) &&
      (!devices || devices(mac, ip)) && !excludedDevices?.(mac, ip) &&
    matchesSetCI(macs, normalizedMAC) && (!sourceIP || sourceIP(ip)) &&
    !(excludedMACs && matchesSetCI(excludedMACs, normalizedMAC)) && !excludedIP?.(ip);
  };
}

function compileDeviceMatcher(values?: readonly string[]): ((mac?: string, ip?: string) => boolean) | null {
  if (!values?.length) return null;
  const ids = new Set(values.map(normalizeDeviceIdentity));
  return (mac, ip) => Boolean(mac && ids.has(normalizeDeviceIdentity(mac)) || ip && ids.has(normalizeIPAddress(ip)));
}

interface CompiledFlowDims {
  empty: boolean;
  verdicts: ReadonlySet<string> | null;
  datapaths: ReadonlySet<string> | null;
  protocols: ReadonlySet<string> | null;
  outbounds: ReadonlySet<string> | null;
  effectiveOutbounds: ReadonlySet<string> | null;
  mitmOnly: boolean;
  rule: FlowFilter["rule"];
  nodes: readonly string[] | null;
  devices: ReturnType<typeof compileDeviceMatcher>;
  macs: ReadonlySet<string> | null;
  sourceIPs: ReturnType<typeof compileIPMatcher>;
  destIPs: ReturnType<typeof compileIPMatcher>;
  ports: ReadonlySet<number> | null;
  destPorts: ReadonlySet<number> | null;
  domainMatchers: readonly DomainMatcherFn[] | null;
  processes: ReadonlySet<string> | null;
  countries: ReadonlySet<string> | null;
  asns: ReadonlySet<number> | null;
  l7Protocols: ReadonlySet<string> | null;
  directions: ReadonlySet<string> | null;
  ingressInterfaces: ReadonlySet<string> | null;
  bridgePorts: ReadonlySet<string> | null;
  egressInterfaces: ReadonlySet<string> | null;
  hasDomain: boolean | undefined;
  hasMAC: boolean | undefined;
  hasError: boolean | undefined;
  hasKeylog: boolean | undefined;
  searches: readonly string[];
}

function compileFlowDims(raw: FlowFilterExclude): CompiledFlowDims {
  const verdicts = toLowerSet(raw.verdicts);
  const datapaths = toLowerSet(raw.datapaths);
  const protocols = toLowerSet(raw.protocols);
  const outbounds = toLowerSet(raw.outbounds);
  const effectiveOutbounds = toLowerSet(raw.effective_outbounds);
  const mitmOnly = raw.mitm_only === true;
  const rule = raw.rule;
  const nodes = raw.nodes?.length ? raw.nodes.map(n => n.toLowerCase()) : null;
  const devices = compileDeviceMatcher(raw.device_ids);
  const macs = toLowerSet(raw.macs);
  const sourceIPs = compileIPMatcher(raw.source_ips);
  const destIPs = compileIPMatcher(raw.dest_ips);
  const ports = raw.ports?.length ? new Set(raw.ports) : null;
  const destPorts = raw.dest_ports?.length ? new Set(raw.dest_ports) : null;
  const domainMatchers = raw.domains?.length ? raw.domains.map(compileDomainMatcher) : null;
  const processes = toLowerSet(raw.processes);
  const countries = toLowerSet(raw.countries);
  const asns = raw.asns?.length ? new Set(raw.asns) : null;
  const l7Protocols = toLowerSet(raw.l7_protocols);
  const directions = toLowerSet(raw.directions);
  const ingressInterfaces = toLowerSet(raw.ingress_interfaces);
  const bridgePorts = toLowerSet(raw.bridge_ports);
  const egressInterfaces = toLowerSet(raw.egress_interfaces);
  const hasDomain = typeof raw.has_domain === "boolean" ? raw.has_domain : undefined;
  const hasError = typeof raw.has_error === "boolean" ? raw.has_error : undefined;
  const hasKeylog = typeof raw.has_keylog === "boolean" ? raw.has_keylog : undefined;
  const searches = searchRules(raw).map(value => value.toLowerCase());
  const empty =
    !verdicts &&
    !datapaths &&
    !protocols &&
    !outbounds &&
    !effectiveOutbounds &&
    !mitmOnly &&
    !rule &&
    !nodes &&
    !devices &&
    !macs &&
    !sourceIPs &&
    !destIPs &&
    !ports &&
    !destPorts &&
    !domainMatchers &&
    !processes &&
    !countries &&
    !asns &&
    !l7Protocols &&
    !directions &&
    !ingressInterfaces &&
    !bridgePorts &&
    !egressInterfaces &&
    raw.has_mac === undefined &&
    hasDomain === undefined &&
    hasError === undefined &&
    hasKeylog === undefined &&
    !searches.length;
  return {
    empty,
    verdicts,
    datapaths,
    protocols,
    outbounds,
    effectiveOutbounds,
    mitmOnly,
    rule,
    nodes,
    devices,
    macs,
    sourceIPs,
    destIPs,
    ports,
    destPorts,
    domainMatchers,
    processes,
    countries,
    asns,
    l7Protocols,
    directions,
    ingressInterfaces,
    bridgePorts,
    egressInterfaces,
    hasDomain,
    hasMAC: raw.has_mac,
    hasError,
    hasKeylog,
    searches,
  };
}

function matchesFlowSearch(flow: FlowRecord, search: string): boolean {
  const fields = [
    flow.id,
    flow.source_ip,
    String(flow.source_port),
    flow.dest_ip,
    String(flow.dest_port),
    flow.domain,
    flow.sni,
    flow.hostname,
    flow.mac,
    flow.process_name,
    flow.outbound,
    flow.node_name,
    isInboundFlow(flow) ? "inbound" : "outbound",
    flow.ingress_interface,
    flow.interface,
    flow.bridge_port,
    flow.egress_interface,
    flow.nat_dest_ip,
    flow.dest_geo?.country_code,
    flow.dest_geo?.country_name,
    flow.dest_geo?.city,
    flow.dest_geo?.as_org,
    flow.rule?.expression,
    flow.rule?.rule_id,
  ];
  for (const f of fields) {
    if (f && f.toLowerCase().includes(search)) return true;
  }
  return false;
}

/** Unified flow error predicate shared across include, exclude, and tab-local stats (#13). */
export function isErrorFlow(flow: Pick<FlowRecord, "error" | "close_reason">): boolean {
  return Boolean(flow.error?.trim()) || flow.close_reason?.trim().toLowerCase() === "error";
}

function matchAllDims(flow: FlowRecord, d: CompiledFlowDims): boolean {
  if (d.empty) return true;
  if (d.hasMAC !== undefined && d.hasMAC !== Boolean(flow.mac)) return false;
  if (d.hasDomain !== undefined) {
    const flowHasDom = Boolean(flow.domain?.trim() || flow.sni?.trim());
    if (flowHasDom !== d.hasDomain) return false;
  }
  if (d.hasError !== undefined && d.hasError !== isErrorFlow(flow)) return false;
  if (d.hasKeylog !== undefined && d.hasKeylog !== Boolean(flow.has_keylog)) return false;
  if (!matchesSetCI(d.verdicts, flow.verdict)) return false;
  if (!matchesSetCI(d.datapaths, flow.datapath)) return false;
  if (!matchesSetCI(d.protocols, flow.protocol)) return false;
  if (d.outbounds) {
    const ok1 = matchesSetCI(d.outbounds, flow.outbound);
    const ok2 = matchesSetCI(d.outbounds, flow.original_outbound);
    if (!ok1 && !ok2) return false;
  }
  if (!matchesSetCI(d.effectiveOutbounds, flow.outbound)) return false;
  if (d.mitmOnly && !isMITMFlow(flow)) return false;
  if (d.rule && !matchesRule(flow, d.rule)) return false;
  if (d.nodes) {
    const id = flow.node_id?.toLowerCase() ?? "";
    const name = flow.node_name?.toLowerCase() ?? "";
    if (!d.nodes.some(want => id === want || name === want || (name !== "" && name.includes(want)))) {
      return false;
    }
  }
  if (d.macs) {
    const normMac = flow.mac ? normalizeDeviceIdentity(flow.mac) : "";
    if (!normMac || !d.macs.has(normMac)) return false;
  }
  if (d.devices && !d.devices(flowDeviceMAC(flow), flowDeviceIP(flow))) return false;
  if (d.sourceIPs && !d.sourceIPs(flow.source_ip)) return false;
  if (d.destIPs && !d.destIPs(flow.dest_ip)) return false;
  if (d.ports && !d.ports.has(flow.dest_port) && !d.ports.has(flow.source_port)) return false;
  if (d.destPorts && !d.destPorts.has(flow.dest_port)) return false;
  if (d.domainMatchers) {
    const dom = flow.domain ?? "";
    const sni = flow.sni ?? "";
    if (!dom && !sni) return false;
    if (!d.domainMatchers.some(m => m(dom) || m(sni))) return false;
  }
  if (!matchesSetCI(d.processes, flow.process_name)) return false;
  if (!matchesSetCI(d.countries, flow.dest_geo?.country_code)) return false;
  if (d.asns && (!flow.dest_geo?.asn || !d.asns.has(flow.dest_geo.asn))) return false;
  if (!matchesSetCI(d.l7Protocols, flow.l7_protocol)) return false;
  if (d.directions && !d.directions.has(isInboundFlow(flow) ? "inbound" : "outbound")) return false;
  if (d.ingressInterfaces && !matchesSetCI(d.ingressInterfaces, flowIngressInterface(flow))) return false;
  if (d.bridgePorts && !matchesSetCI(d.bridgePorts, flow.bridge_port)) return false;
  if (d.egressInterfaces && !matchesSetCI(d.egressInterfaces, flow.egress_interface)) return false;
  return d.searches.every(term => matchesFlowSearch(flow, term));
}

/** Union-of-exclusions: returns true if flow matches ANY populated exclude dimension. */
function matchAnyDim(flow: FlowRecord, d: CompiledFlowDims): boolean {
  if (d.empty) return false;
  if (d.hasMAC !== undefined && d.hasMAC === Boolean(flow.mac)) return true;
  if (d.hasDomain !== undefined) {
    const flowHasDom = Boolean(flow.domain?.trim() || flow.sni?.trim());
    if (flowHasDom === d.hasDomain) return true;
  }
  if (d.hasError !== undefined && d.hasError === isErrorFlow(flow)) return true;
  if (d.hasKeylog !== undefined && d.hasKeylog === Boolean(flow.has_keylog)) return true;
  if (d.verdicts && matchesSetCI(d.verdicts, flow.verdict)) return true;
  if (d.datapaths && matchesSetCI(d.datapaths, flow.datapath)) return true;
  if (d.protocols && matchesSetCI(d.protocols, flow.protocol)) return true;
  if (d.outbounds && (matchesSetCI(d.outbounds, flow.outbound) || matchesSetCI(d.outbounds, flow.original_outbound))) {
    return true;
  }
  if (d.effectiveOutbounds && matchesSetCI(d.effectiveOutbounds, flow.outbound)) return true;
  if (d.mitmOnly && isMITMFlow(flow)) return true;
  if (d.rule && matchesRule(flow, d.rule)) return true;
  if (d.nodes) {
    const id = flow.node_id?.toLowerCase() ?? "";
    const name = flow.node_name?.toLowerCase() ?? "";
    if (d.nodes.some(want => id === want || name === want || (name !== "" && name.includes(want)))) {
      return true;
    }
  }
  if (d.macs) {
    const normMac = flow.mac ? normalizeDeviceIdentity(flow.mac) : "";
    if (normMac && d.macs.has(normMac)) return true;
  }
  if (d.devices?.(flowDeviceMAC(flow), flowDeviceIP(flow))) return true;
  if (d.sourceIPs?.(flow.source_ip)) return true;
  if (d.destIPs?.(flow.dest_ip)) return true;
  if (d.ports && (d.ports.has(flow.dest_port) || d.ports.has(flow.source_port))) return true;
  if (d.destPorts?.has(flow.dest_port)) return true;
  if (d.domainMatchers) {
    const dom = flow.domain ?? "";
    const sni = flow.sni ?? "";
    if ((dom || sni) && d.domainMatchers.some(m => m(dom) || m(sni))) return true;
  }
  if (d.processes && matchesSetCI(d.processes, flow.process_name)) return true;
  if (d.countries && matchesSetCI(d.countries, flow.dest_geo?.country_code)) return true;
  if (d.asns && flow.dest_geo?.asn && d.asns.has(flow.dest_geo.asn)) return true;
  if (d.l7Protocols && matchesSetCI(d.l7Protocols, flow.l7_protocol)) return true;
  if (d.directions?.has(isInboundFlow(flow) ? "inbound" : "outbound")) return true;
  if (d.ingressInterfaces && matchesSetCI(d.ingressInterfaces, flowIngressInterface(flow))) return true;
  if (d.bridgePorts && matchesSetCI(d.bridgePorts, flow.bridge_port)) return true;
  if (d.egressInterfaces && matchesSetCI(d.egressInterfaces, flow.egress_interface)) return true;
  return d.searches.some(term => matchesFlowSearch(flow, term));
}

export function isMITMFlow(flow: FlowRecord): boolean {
  return Boolean(flow.mitm || flow.verdict === "mitm" || flow.datapath === "mitm");
}

function matchesRule(flow: FlowRecord, selector: NonNullable<FlowFilter["rule"]>): boolean {
  const rule = flow.rule;
  if (!rule || rule.generation !== selector.generation || (rule.policy ?? "") !== selector.policy) return false;
  if (selector.id) {
    return rule.rule_id === selector.id && (!selector.expression || rule.expression === selector.expression);
  }
  return (rule.expression ?? "") === (selector.expression ?? "") && (!selector.expression || !rule.rule_id);
}

/** Compile structured filters once for local matching against captured records. */
export function createFlowMatcher(rawFilter: FlowFilter, now = Date.now): (flow: FlowRecord) => boolean {
  const filter = normalizeFilter(rawFilter);
  const activeOnly = Boolean(filter.active_only);
  const includeDims = compileFlowDims(filter);
  const excludeDims = filter.exclude ? compileFlowDims(filter.exclude) : null;
  const excludedPaths = filter.exclude_paths?.map(compileFlowDims);
  const bareIpOnly = predicateRules(filter).includes(BARE_IP_ONLY_EXPR);
  const since = filter.since && Number.isFinite(Date.parse(filter.since)) ? filter.since : undefined;
  const until = filter.until && Number.isFinite(Date.parse(filter.until)) ? filter.until : undefined;
  const rollingWindowMs = !since && !until && filter.window ? windowDurationMs(filter.window) : null;

  if (
    !activeOnly &&
    includeDims.empty &&
    (!excludeDims || excludeDims.empty) &&
    !excludedPaths?.length &&
    !bareIpOnly &&
    !since &&
    !until &&
    rollingWindowMs === null
  ) {
    return () => true;
  }

  return (flow: FlowRecord): boolean => {
    if (activeOnly && !isActiveFlow(flow)) return false;
    if (!includeDims.empty && !matchAllDims(flow, includeDims)) return false;
    if (excludeDims && !excludeDims.empty && matchAnyDim(flow, excludeDims)) return false;
    if (excludedPaths?.some(path => matchAllDims(flow, path))) return false;
    if (bareIpOnly && (flow.domain?.trim() || flow.sni?.trim())) return false;
    if (since) {
      if (compareObserveTimes(flow.updated_at || flow.started_at, since) < 0) return false;
    } else if (rollingWindowMs !== null && !isActiveFlow(flow)) {
      const ts = Date.parse(flow.updated_at || flow.started_at);
      if (Number.isFinite(ts) && ts < now() - rollingWindowMs) return false;
    }
    if (until && flow.started_at && compareObserveTimes(flow.started_at, until) > 0) return false;
    return true;
  };
}

export function matchesFlow(flow: FlowRecord, rawFilter: FlowFilter): boolean {
  return createFlowMatcher(rawFilter)(flow);
}

export function filterToChips(rawFilter: FlowFilter): FilterChip[] {
  const filter = normalizeFilter(rawFilter);
  const chips: FilterChip[] = [];
  const arrayFields: ArrayFilterField[] = [
    "verdicts",
    "datapaths",
    "protocols",
    "outbounds",
    "effective_outbounds",
    "nodes",
    "device_ids",
    "macs",
    "source_ips",
    "dest_ips",
    "ports",
    "dest_ports",
    "domains",
    "processes",
    "countries",
    "asns",
    "l7_protocols",
    "directions",
    "ingress_interfaces",
    "bridge_ports",
    "egress_interfaces",
  ];
  const pushArrayChips = (source: FlowFilter | FlowFilterExclude, negated: boolean) => {
    const prefix = negated ? "≠ " : "";
    const idPrefix = negated ? "exclude:" : "";
    if (typeof source.has_mac === "boolean") {
      chips.push({ id: `${idPrefix}has_mac:${source.has_mac}`, field: "has_mac", value: source.has_mac,
        label: `${prefix}mac:${source.has_mac ? "present" : "missing"}`, negated, invertible: true });
    }
    for (const field of arrayFields) {
      const list = source[field] as (string | number)[] | undefined;
      if (!list?.length) continue;
      for (const value of list) {
        chips.push({
          id: `${idPrefix}${field}:${value}`,
          field,
          value,
          label: field === "device_ids"
            ? `${prefix}${deviceMAC.test(String(value)) ? "mac" : "src"}:${value}`
            : `${prefix}${fieldLabels[field]}:${value}`,
          negated,
          invertible: true,
        });
      }
    }
  };

  pushArrayChips(filter, false);
  const pushRuleChip = (rule: FlowFilter["rule"], negated: boolean) => {
    if (!rule) return;
    const value = JSON.stringify(rule);
    const label = rule.expression ? formatRuleCompact(rule.expression) : rule.id || rule.policy;
    chips.push({
      id: `${negated ? "exclude:" : ""}rule:${value}`,
      field: "rule",
      value,
      label: `${negated ? "≠ " : ""}rule:${label} (generation ${rule.generation})`,
      negated,
    });
  };
  pushRuleChip(filter.rule, false);
  if (filter.active_only) {
    chips.push({
      id: "active_only:true",
      field: "active_only",
      value: true,
      label: "active:only",
      negated: false,
      invertible: false,
    });
  }
  if (filter.mitm_only) {
    chips.push({
      id: "mitm_only:true",
      field: "mitm_only",
      value: true,
      label: "mitm:only",
      negated: false,
      invertible: false,
    });
  }
  if (typeof filter.has_domain === "boolean") {
    chips.push({
      id: `has_domain:${filter.has_domain}`,
      field: "has_domain",
      value: filter.has_domain,
      label: filter.has_domain ? "domain:present" : "bare-ip:only",
      negated: false,
      invertible: true,
    });
  }
  if (typeof filter.has_error === "boolean") {
    chips.push({
      id: `has_error:${filter.has_error}`,
      field: "has_error",
      value: filter.has_error,
      label: filter.has_error ? "error:only" : "error:none",
      negated: false,
      invertible: true,
    });
  }
  if (typeof filter.has_keylog === "boolean") {
    chips.push({
      id: `has_keylog:${filter.has_keylog}`,
      field: "has_keylog",
      value: filter.has_keylog,
      label: filter.has_keylog ? "keylog:present" : "keylog:missing",
      negated: false,
      invertible: true,
    });
  }
  for (const search of searchRules(filter)) {
    chips.push({
      id: `search:${search}`,
      field: "search",
      value: search,
      label: `search:${search}`,
      negated: false,
      invertible: true,
    });
  }
  for (const expr of predicateRules(filter)) {
    chips.push({
      id: `expr:${expr}`,
      field: "expr",
      value: expr,
      label: expr === BARE_IP_ONLY_EXPR ? "bare-ip:only" : `expr:${expr}`,
      negated: false,
      invertible: false,
    });
  }

  if (filter.exclude) {
    pushArrayChips(filter.exclude, true);
    pushRuleChip(filter.exclude.rule, true);
    if (filter.exclude.mitm_only) {
      chips.push({
        id: "exclude:mitm_only:true",
        field: "mitm_only",
        value: true,
        label: "≠ mitm",
        negated: true,
      });
    }
    if (typeof filter.exclude.has_domain === "boolean") {
      chips.push({
        id: `exclude:has_domain:${filter.exclude.has_domain}`,
        field: "has_domain",
        value: filter.exclude.has_domain,
        label: filter.exclude.has_domain ? "≠ domain:present" : "≠ bare-ip:only",
        negated: true,
        invertible: true,
      });
    }
    if (typeof filter.exclude.has_error === "boolean") {
      chips.push({
        id: `exclude:has_error:${filter.exclude.has_error}`,
        field: "has_error",
        value: filter.exclude.has_error,
        label: filter.exclude.has_error ? "≠ error:only" : "≠ error:none",
        negated: true,
        invertible: true,
      });
    }
    if (typeof filter.exclude.has_keylog === "boolean") {
      chips.push({
        id: `exclude:has_keylog:${filter.exclude.has_keylog}`,
        field: "has_keylog",
        value: filter.exclude.has_keylog,
        label: filter.exclude.has_keylog ? "≠ keylog:present" : "≠ keylog:missing",
        negated: true,
        invertible: true,
      });
    }
    for (const search of searchRules(filter.exclude)) {
      chips.push({
        id: `exclude:search:${search}`,
        field: "search",
        value: search,
        label: `≠ search:${search}`,
        negated: true,
        invertible: true,
      });
    }
  }
  for (const path of filter.exclude_paths ?? []) {
    const value = JSON.stringify(path);
    chips.push({
      id: `exclude_paths:${value}`,
      field: "exclude_paths",
      value,
      label: `Exclude path (${filterToChips(path).map(chip => chip.label).join(" · ")})`,
      negated: true,
    });
  }
  return chips;
}

export function removeFilterChip(filter: FlowFilter, chip: FilterChip): FlowFilter {
  if (chip.field === "exclude_paths") {
    const normalized = normalizeFilter(filter);
    return normalizeFilter({
      ...normalized,
      exclude_paths: normalized.exclude_paths?.filter(path => JSON.stringify(path) !== chip.value),
    });
  }
  const next: FlowFilter = {
    ...filter,
    ...(filter.exclude ? { exclude: { ...filter.exclude } } : {}),
  };
  const container = (chip.negated ? next.exclude : next) as Record<string, unknown> | undefined;
  if (!container) return normalizeFilter(next);
  if (chip.field === "search" || chip.field === "expr") {
    const rules = chip.field === "search" ? searchRules(container) : predicateRules(container);
    const rest = chip.field === "search" ? "search_terms" : "expressions";
    delete container[chip.field];
    container[rest] = rules.filter(rule => rule !== chip.value);
    return normalizeFilter(next);
  }
  const current = container[chip.field];
  if (Array.isArray(current)) {
    const filtered = current.filter(item => item !== chip.value);
    if (filtered.length) container[chip.field] = filtered;
    else delete container[chip.field];
  } else {
    delete container[chip.field];
  }
  return normalizeFilter(next);
}

/** Flip an invertible filter chip cleanly between Include ⇄ Exclude in 1 click. */
export function toggleFilterChipNegation(filter: FlowFilter, chip: FilterChip): FlowFilter {
  if (!EXCLUDE_COMPATIBLE_FIELDS.has(chip.field)) return normalizeFilter(filter);
  const removed = removeFilterChip(filter, chip);
  const isArray =
    chip.field !== "has_mac" &&
    chip.field !== "has_domain" &&
    chip.field !== "has_error" &&
    chip.field !== "has_keylog" &&
    chip.field !== "search";
  const fieldPatch: Record<string, unknown> = {
    [chip.field]: isArray ? [chip.value] : chip.value,
  };
  if (chip.negated) {
    return appendFilterRule(removed, fieldPatch as Partial<FlowFilter>);
  }
  return appendFilterRule(removed, { exclude: fieldPatch as FlowFilterExclude });
}

function mergeDimsObject(
  base: Record<string, unknown>,
  patch: Record<string, unknown>,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...base };
  for (const [key, value] of Object.entries(patch)) {
    if (value === undefined) continue;
    const prev = merged[key];
    if (Array.isArray(value)) {
      const existing = Array.isArray(prev) ? prev : [];
      merged[key] = [...existing, ...value];
    } else {
      merged[key] = value;
    }
  }
  return merged;
}

export function mergeFilterPatch(base: FlowFilter, patch: Partial<FlowFilter>): FlowFilter {
  const merged: FlowFilter = { ...base };
  for (const [key, value] of Object.entries(patch)) {
    if (value === undefined) continue;
    if (key === "exclude" && value && typeof value === "object") {
      merged.exclude = mergeDimsObject(
        (merged.exclude ?? {}) as Record<string, unknown>,
        value as Record<string, unknown>,
      ) as FlowFilterExclude;
      continue;
    }
    const prev = (merged as Record<string, unknown>)[key];
    if (Array.isArray(value)) {
      const existing = Array.isArray(prev) ? prev : [];
      (merged as Record<string, unknown>)[key] = [...existing, ...value];
    } else {
      (merged as Record<string, unknown>)[key] = value;
    }
  }
  return normalizeFilter(merged);
}

/** Add a rule to the current set, preserving each previously entered search or expression. */
export function appendFilterRule(base: FlowFilter, patch: Partial<FlowFilter>): FlowFilter {
  const additions = { ...patch };
  if (patch.search !== undefined) {
    delete additions.search;
    additions.search_terms = searchRules(patch);
  }
  if (patch.expr !== undefined) {
    delete additions.expr;
    additions.expressions = predicateRules(patch);
  }
  if (patch.exclude?.search !== undefined) {
    additions.exclude = { ...patch.exclude, search: undefined, search_terms: searchRules(patch.exclude) };
  }
  return mergeFilterPatch(base, additions);
}

const VALID_VERDICTS = new Set(["direct", "proxy", "block", "mitm"]);
const VALID_DATAPATHS = new Set(["kernel", "userspace", "mitm"]);
const VALID_PROTOCOLS = new Set(["tcp", "udp"]);
const VALID_L7 = new Set(["http", "h2", "h3", "ws", "grpc"]);
const VALID_DIRECTIONS = new Set(["outbound", "inbound"]);

/** Detect Observe flow predicates such as `country(CN) && dport(443)`, including calls still being typed. */
export function isDaePredicateExpression(raw: string): boolean {
  const trimmed = raw.trim();
  return /^expr\s*:/i.test(trimmed) || trimmed.includes("&&") || trimmed.includes("||") ||
    /^!?\s*\(/.test(trimmed) || /(?:^|[\s!(])[a-z][a-z\d_]*\s*\(/i.test(trimmed);
}

function predicatePatch(expr: string): Partial<FlowFilter> {
  // Leave predicate semantics to the daemon, and keep unfinished edits out of live requests.
  let depth = 0;
  let quote = "";
  for (let i = 0; i < expr.length; i++) {
    const char = expr[i];
    if (quote) {
      if (char === "\\") i++;
      else if (char === quote) quote = "";
    } else if (char === '"' || char === "'") quote = char;
    else if (char === "(") depth++;
    else if (char === ")" && --depth < 0) throw new Error("Remove the extra closing parenthesis.");
  }
  if (quote) throw new Error("Close the quoted predicate argument.");
  if (depth || !expr.endsWith(")")) throw new Error("Complete the predicate expression.");
  return { expr };
}

/**
 * Parse a filter bar entry as a structured field (`outbound:proxy`), an exclusion (`-country:CN`),
 * an Observe predicate (`!domain(example.com) && dport(443)`), or a plain text search.
 */
export function parseQuickFilterToken(raw: string): Partial<FlowFilter> {
  const trimmed = raw.trim();
  if (!trimmed) return {};

  const isNegated = (trimmed.startsWith("-") || trimmed.startsWith("!")) && trimmed.length > 1;
  const body = isNegated ? trimmed.slice(1).trim() : trimmed;
  if (!body) return {};
  if (/^expr\s*:/i.test(body)) {
    if (isNegated) throw new Error("Negate the predicate, for example expr: !dport(443).");
    const exprBody = body.replace(/^expr\s*:/i, "").trim();
    if (!exprBody) throw new Error("Enter a dae predicate after expr:.");
    return predicatePatch(exprBody);
  }

  // Preserve the leading negation of a dae predicate such as !domain(...).
  if (!/^[-!]?(?:domain|host):\s*(?:regexp|regex)\s*:/i.test(trimmed) && isDaePredicateExpression(trimmed)) {
    return predicatePatch(trimmed);
  }

  const colon = body.indexOf(":");
  if (colon > 0) {
    const key = body.slice(0, colon).toLowerCase();
    const val = body.slice(colon + 1).trim();
    const wrap = (dims: Partial<FlowFilterExclude>): Partial<FlowFilter> => {
      if (!val) throw new Error(`Enter a value for ${key}.`);
      return isNegated ? { exclude: dims } : dims;
    };
    switch (key) {
      case "verdict":
      case "v": {
        const lower = val.toLowerCase() === "blocked" ? "block" : val.toLowerCase();
        if (VALID_VERDICTS.has(lower)) return wrap({ verdicts: [lower as "direct" | "proxy" | "block" | "mitm"] });
        throw new Error("Choose direct, proxy, block, or mitm.");
      }
      case "datapath":
      case "dp":
        if (VALID_DATAPATHS.has(val.toLowerCase())) return wrap({ datapaths: [val.toLowerCase() as "kernel" | "userspace" | "mitm"] });
        throw new Error("Choose kernel, userspace, or mitm.");
      case "proto":
      case "protocol":
        if (VALID_PROTOCOLS.has(val.toLowerCase())) return wrap({ protocols: [val.toLowerCase() as "tcp" | "udp"] });
        throw new Error("Choose tcp or udp.");
      case "l7":
        if (VALID_L7.has(val.toLowerCase())) return wrap({ l7_protocols: [val.toLowerCase() as "http" | "h2" | "h3" | "ws" | "grpc"] });
        throw new Error("Choose http, h2, h3, ws, or grpc.");
      case "direction":
      case "dir": {
        const lower = val.toLowerCase();
        if (VALID_DIRECTIONS.has(lower)) return wrap({ directions: [lower as "outbound" | "inbound"] });
        throw new Error("Choose inbound or outbound.");
      }
      case "ingress_interface":
      case "in":
      case "ingress":
      case "iface":
        return wrap({ ingress_interfaces: [val] });
      case "bridge_port":
      case "bport":
        return wrap({ bridge_ports: [val] });
      case "egress_interface":
      case "egress":
        return wrap({ egress_interfaces: [val] });
      case "outbound":
      case "out":
        return wrap({ outbounds: [val] });
      case "node":
        return wrap({ nodes: [val] });
      case "mac":
        if (!deviceMAC.test(val)) throw new Error("Enter a MAC address such as 02:00:00:00:00:10.");
        return wrap({ macs: [val.toLowerCase().replaceAll("-", ":")] });
      case "src":
      case "sip":
      case "source":
      case "dst":
      case "dip":
      case "dest": {
        if (!parseIPNetwork(val)) throw new Error(`Enter an IP address or CIDR prefix for ${key}.`);
        return wrap(["src", "sip", "source"].includes(key) ? { source_ips: [val] } : { dest_ips: [val] });
      }
      case "port":
      case "dport": {
        const port = Number(val);
        if (/^\d+$/.test(val) && port >= 1 && port <= 65535) {
          return wrap(key === "dport" ? { dest_ports: [port] } : { ports: [port] });
        }
        throw new Error("Enter a port from 1 to 65535.");
      }
      case "domain":
      case "host":
        if (/^(?:full|suffix|keyword|contains|regexp|regex)\s*:\s*$/i.test(val)) throw new Error("Enter a domain pattern after the match type.");
        return wrap({ domains: [normalizeDomainFilter(val)] });
      case "process":
      case "pname":
      case "proc":
        return wrap({ processes: [val] });
      case "country":
      case "geo":
        if (!/^[a-z]{2}$/i.test(val)) throw new Error("Enter a two-letter country code such as JP.");
        return wrap({ countries: [val.toUpperCase()] });
      case "asn": {
        const asn = Number(val.replace(/^as/i, ""));
        if (/^(?:as)?\d+$/i.test(val) && asn <= 0xffffffff) return wrap({ asns: [asn] });
        throw new Error("Enter an ASN from 0 to 4294967295.");
      }
      case "active":
      case "mitm": {
        if (!/^(?:true|false|0|1)$/i.test(val)) throw new Error(`Use true or false for ${key}.`);
        const enabled = val.toLowerCase() === "true" || val === "1";
        if (!isNegated) return key === "active" ? { active_only: enabled } : { mitm_only: enabled };
        if (key === "mitm" && enabled) return { exclude: { verdicts: ["mitm"], datapaths: ["mitm"] } };
        throw new Error(`Use ${key}:true or ${key}:false without a negation prefix.`);
      }
      case "error":
      case "has_error": {
        if (!/^(?:true|false|0|1)$/i.test(val)) throw new Error(`Use true or false for ${key}.`);
        const enabled = val.toLowerCase() === "true" || val === "1";
        return isNegated ? { exclude: { has_error: enabled } } : { has_error: enabled };
      }
      case "keylog":
      case "has_keylog": {
        if (!/^(?:true|false|0|1)$/i.test(val)) throw new Error(`Use true or false for ${key}.`);
        const enabled = val.toLowerCase() === "true" || val === "1";
        return isNegated ? { exclude: { has_keylog: enabled } } : { has_keylog: enabled };
      }
    }
  }

  if (isNegated) {
    const kw = body.toLowerCase();
    if (kw === "kernel" || kw === "userspace") return { exclude: { datapaths: [kw] } };
    if (kw === "blocked" || kw === "block") return { exclude: { verdicts: ["block"] } };
    if (kw === "direct" || kw === "proxy") return { exclude: { verdicts: [kw] } };
    if (kw === "mitm") return { exclude: { verdicts: ["mitm"], datapaths: ["mitm"] } };
    if (kw === "error" || kw === "errors") return { exclude: { has_error: true } };
    if (kw === "keylog") return { exclude: { has_keylog: true } };
    if (kw === "inbound" || kw === "outbound") return { exclude: { directions: [kw] } };
    if (kw === "tcp" || kw === "udp") return { exclude: { protocols: [kw] } };
    return { exclude: { search: body } };
  }

  return { search: trimmed };
}

export function formatEndpoint(ip: string, port: number, label?: string): string {
  const host = label || ip;
  if (port <= 0) return host;
  return host.includes(":") && !host.startsWith("[") ? `[${host}]:${port}` : `${host}:${port}`;
}

export function formatDnatTranslation(flow: FlowRecord): string {
  if (!flow.nat_dest_ip && !flow.nat_dest_port) return "";
  const original = formatEndpoint(flow.nat_dest_ip || "WAN", flow.nat_dest_port ?? 0);
  return `${original} → ${formatEndpoint(flow.dest_ip || "LAN", flow.dest_port)}`;
}

function splitTopLevelTokens(input: string, delimiter: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let quote: '"' | "'" | null = null;
  let start = 0;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (quote) {
      if (ch === "\\" && i + 1 < input.length) {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "(") {
      depth++;
      continue;
    }
    if (ch === ")") {
      if (depth > 0) depth--;
      continue;
    }
    if (depth === 0 && input.startsWith(delimiter, i)) {
      parts.push(input.slice(start, i));
      i += delimiter.length - 1;
      start = i + 1;
    }
  }
  parts.push(input.slice(start));
  return parts;
}

function stripOuterQuotes(raw: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function compactMacArg(raw: string): string {
  const clean = stripOuterQuotes(raw).toLowerCase().replaceAll("-", ":");
  const octets = clean.split(":");
  if (octets.length === 6 && octets.every(o => /^[0-9a-f]{2}$/.test(o))) {
    return `..${octets[4]}:${octets[5]}`;
  }
  return clean;
}

function compactDomainArg(raw: string): string {
  const unwrapped = stripOuterQuotes(raw);
  const colonIdx = unwrapped.indexOf(":");
  if (colonIdx > 0) {
    const kind = unwrapped.slice(0, colonIdx).trim().toLowerCase();
    const val = stripOuterQuotes(unwrapped.slice(colonIdx + 1));
    if (!val) return unwrapped;
    switch (kind) {
      case "geosite":
        return `geosite:${val}`;
      case "suffix":
        return `*.${val.replace(/^\./, "")}`;
      case "full":
        return val;
      case "keyword":
      case "contains":
        return `*${val}*`;
      case "regexp":
      case "regex":
        return `/${val}/`;
      default:
        return `${kind}:${val}`;
    }
  }
  return unwrapped;
}

function compactIpArg(raw: string): string {
  const unwrapped = stripOuterQuotes(raw);
  const geoMatch = unwrapped.match(/^geoip\s*:\s*(.+)$/i);
  if (geoMatch?.[1]) {
    return `geoip:${stripOuterQuotes(geoMatch[1])}`;
  }
  return unwrapped;
}

function compactSingleRuleClause(rawClause: string): string {
  let clause = rawClause.trim();
  if (!clause) return "";
  let negated = false;
  while (clause.startsWith("!")) {
    negated = !negated;
    clause = clause.slice(1).trim();
  }
  if (!clause) return "";
  if (clause.startsWith("(") && clause.endsWith(")")) {
    const inner = clause.slice(1, -1).trim();
    if (inner && splitTopLevelTokens(inner, "&&").length === 1 && splitTopLevelTokens(inner, "||").length === 1) {
      clause = inner;
    }
  }

  const fnMatch = clause.match(/^([a-z0-9_]+)\((.*)\)$/i);
  if (!fnMatch) {
    const plain = stripOuterQuotes(clause).replace(/\s+/g, " ");
    return negated ? `!${plain}` : plain;
  }

  const fn = fnMatch[1]!.toLowerCase();
  const rawArgs = splitTopLevelTokens(fnMatch[2] ?? "", ",")
    .map(a => a.trim())
    .filter(Boolean);
  if (rawArgs.length === 0) {
    return negated ? `!${fn}` : fn;
  }

  const extra = rawArgs.length > 1 ? `+${rawArgs.length - 1}` : "";
  let compacted: string;

  switch (fn) {
    case "dip": {
      const first = compactIpArg(rawArgs[0]!);
      compacted = first.toLowerCase().startsWith("geoip:") ? `${first}${extra}` : `dip:${first}${extra}`;
      break;
    }
    case "sip": {
      const first = compactIpArg(rawArgs[0]!);
      compacted = `sip:${first}${extra}`;
      break;
    }
    case "domain":
    case "qname": {
      const first = compactDomainArg(rawArgs[0]!);
      compacted = `${first}${extra}`;
      break;
    }
    case "pname": {
      const first = stripOuterQuotes(rawArgs[0]!);
      compacted = `pname:${first}${extra}`;
      break;
    }
    case "mac": {
      const first = compactMacArg(rawArgs[0]!);
      compacted = `mac:${first}${extra}`;
      break;
    }
    case "sport":
    case "dport": {
      const first = stripOuterQuotes(rawArgs[0]!);
      compacted = `${fn}:${first}${extra}`;
      break;
    }
    case "l4proto": {
      const first = stripOuterQuotes(rawArgs[0]!).toLowerCase();
      compacted = `${first}${extra}`;
      break;
    }
    case "ipversion": {
      const first = stripOuterQuotes(rawArgs[0]!);
      compacted = first === "4" || first === "6" ? `ipv${first}${extra}` : `ipversion:${first}${extra}`;
      break;
    }
    default: {
      const first = stripOuterQuotes(rawArgs[0]!);
      compacted = `${fn}:${first}${extra}`;
      break;
    }
  }

  return negated ? `!${compacted}` : compacted;
}

/**
 * Condense verbose dae routing rule expressions cleanly for compact edge pills,
 * cluster headers, card footers, and Traffic Log chips (keeping raw expression in tooltips/titles).
 */
export function formatRuleCompact(raw: string): string {
  let clean = raw.trim();
  if (!clean) return "";
  clean = clean.replace(/^(?:rule|policy):\s*/i, "").trim();
  // Strip redundant trailing `-> <outbound>` suffix outside quotes/parens.
  const arrowParts = splitTopLevelTokens(clean, "->");
  if (arrowParts.length > 1) {
    clean = arrowParts[0]!.trim();
  }
  if (!clean) return "";

  const orParts = splitTopLevelTokens(clean, "||")
    .map(p => p.trim())
    .filter(Boolean);
  if (orParts.length > 1) {
    return orParts
      .map(orPart => {
        const andParts = splitTopLevelTokens(orPart, "&&")
          .map(compactSingleRuleClause)
          .filter(Boolean);
        return andParts.join(" & ");
      })
      .filter(Boolean)
      .join(" | ");
  }

  const andParts = splitTopLevelTokens(clean, "&&")
    .map(compactSingleRuleClause)
    .filter(Boolean);
  return andParts.join(" & ");
}

function formatReadableSingleClause(rawClause: string): string {
  let clause = rawClause.trim();
  if (!clause) return "";
  let negated = false;
  while (clause.startsWith("!")) {
    negated = !negated;
    clause = clause.slice(1).trim();
  }
  if (!clause) return "";
  if (clause.startsWith("(") && clause.endsWith(")")) {
    const inner = clause.slice(1, -1).trim();
    if (inner && splitTopLevelTokens(inner, "&&").length === 1 && splitTopLevelTokens(inner, "||").length === 1) {
      clause = inner;
    }
  }

  const fnMatch = clause.match(/^([a-z0-9_]+)\((.*)\)$/i);
  if (!fnMatch) {
    const plain = stripOuterQuotes(clause).replace(/\s+/g, " ");
    return negated ? `!${plain}` : plain;
  }

  const fn = fnMatch[1]!.toLowerCase();
  const rawArgs = splitTopLevelTokens(fnMatch[2] ?? "", ",")
    .map(a => a.trim())
    .filter(Boolean);
  if (rawArgs.length === 0) {
    return negated ? `!${fn}()` : `${fn}()`;
  }

  const KNOWN_MATCHER_SUBPREFIXES = new Set([
    "geoip",
    "geosite",
    "suffix",
    "full",
    "keyword",
    "contains",
    "regexp",
    "regex",
    "ext",
  ]);
  const cleanArg = (rawArg: string): string => {
    const unwrapped = stripOuterQuotes(rawArg);
    const colonIdx = unwrapped.indexOf(":");
    if (colonIdx > 0) {
      const prefix = unwrapped.slice(0, colonIdx).trim();
      const rest = stripOuterQuotes(unwrapped.slice(colonIdx + 1));
      if (prefix && rest && KNOWN_MATCHER_SUBPREFIXES.has(prefix.toLowerCase())) {
        return `${prefix.toLowerCase()}: ${rest}`;
      }
    }
    return unwrapped;
  };

  const formattedArgs =
    rawArgs.length <= 2
      ? rawArgs.map(cleanArg).join(", ")
      : `${cleanArg(rawArgs[0]!)}, +${rawArgs.length - 1}`;
  const rendered = `${fn}(${formattedArgs})`;
  return negated ? `!${rendered}` : rendered;
}

/**
 * Format a dae routing rule cleanly while preserving full readable matcher syntax
 * (e.g. `dip(geoip: cn)`, `domain(suffix: bilibili.com)`, `l4proto(udp)`, `fallback`).
 * Strips only redundant `rule:` / `policy:` prefixes, redundant outer quotes, and trailing `-> outbound`.
 */
const RULE_READABLE_CACHE_MAX = 512;
const ruleReadableCache = new Map<string, string>();

export function formatRuleReadable(raw: string): string {
  const cached = ruleReadableCache.get(raw);
  if (cached !== undefined) {
    ruleReadableCache.delete(raw);
    ruleReadableCache.set(raw, cached);
    return cached;
  }
  let clean = raw.trim();
  let formatted = "";
  if (clean) {
    clean = clean.replace(/^(?:rule|policy):\s*/i, "").trim();
    const arrowParts = splitTopLevelTokens(clean, "->");
    if (arrowParts.length > 1) {
      clean = arrowParts[0]!.trim();
    }
    if (clean) {
      const orParts = splitTopLevelTokens(clean, "||")
        .map(p => p.trim())
        .filter(Boolean);
      if (orParts.length > 1) {
        formatted = orParts
          .map(orPart =>
            splitTopLevelTokens(orPart, "&&")
              .map(formatReadableSingleClause)
              .filter(Boolean)
              .join(" && "),
          )
          .filter(Boolean)
          .join(" || ");
      } else {
        formatted = splitTopLevelTokens(clean, "&&")
          .map(formatReadableSingleClause)
          .filter(Boolean)
          .join(" && ");
      }
    }
  }
  if (ruleReadableCache.size >= RULE_READABLE_CACHE_MAX) {
    const oldest = ruleReadableCache.keys().next().value;
    if (oldest !== undefined) ruleReadableCache.delete(oldest);
  }
  ruleReadableCache.set(raw, formatted);
  return formatted;
}

export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const totalSec = Math.floor(ms / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins < 60) return `${mins}m ${secs}s`;
  const hours = Math.floor(mins / 60);
  return `${hours}h ${mins % 60}m`;
}
