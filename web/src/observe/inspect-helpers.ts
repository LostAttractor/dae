import type { BadgeVariant } from "@cloudflare/kumo/components/badge";
import { compareObserveTimes } from "./observe-time.ts";
import type { components } from "../api.generated.ts";
type ExplainRequest = components["schemas"]["ExplainRequest"];
import { canMatchL7Locally, compileDomainMatcher, formatDuration, normalizeL7HostPattern, windowDurationMs } from "./filter.ts";
import type {
  FlowRecord,
  KeylogStatus,
  L7Exchange,
  L7Filter,
  L7Header,
  L7PluginStep,
  L7Timings,
} from "./types.ts";

export function observedExplainRequest(flow: FlowRecord | null, exchange?: L7Exchange | null, includePolicy = true): ExplainRequest | null {
  const origin = flow?.origin;
  if (origin === "wan" || flow?.direction === "inbound") return null;
  const http = exchange?.url && /^https?:\/\//i.test(exchange.url)
    ? { url: exchange.url, method: exchange.method, host: exchange.host }
    : undefined;
  return {
    kind: "flow", detail: "predicates",
    context: {
      origin, source_ip: flow?.source_ip, source_port: flow?.source_port || undefined,
      mac: flow?.mac, link_type: flow?.mac ? "ethernet" : undefined,
      ifindex: flow?.ifindex, physical_ifindex: flow?.physical_ifindex,
      interface: flow?.ifindex ? undefined : flow?.interface,
      process_name: flow?.origin === "lan" ? undefined : flow?.process_name,
      dscp: flow?.dscp, policy: includePolicy ? flow?.rule?.policy : undefined,
    },
    flow: {
      protocol: flow?.protocol === "udp" ? "udp" : "tcp",
      sni: flow?.sni || exchange?.sni, http,
      destination: { domain: flow?.domain || exchange?.host, ip: flow?.dest_ip, port: flow?.dest_port || undefined },
    },
  };
}

export type KeylogLeg = KeylogStatus["legs"][number];
export type L7StatusClass = "all" | "2xx" | "3xx" | "4xx" | "5xx";
export type L7ProtocolChoice = "all" | "http" | "h2" | "h3" | "websocket" | "grpc";

export const KEYLOG_LEGS: readonly { id: KeylogLeg; label: string }[] = [
  { id: "mitm_downstream", label: "MITM Downstream" },
  { id: "mitm_upstream", label: "MITM Upstream" },
  { id: "proxy_outbound", label: "Proxy Outbound" },
  { id: "dns_upstream", label: "DNS Upstream" },
];

export const MAX_BODY_BYTE_OPTIONS: Record<string, string> = {
  "65536": "64 KiB",
  "262144": "256 KiB",
  "524288": "512 KiB",
  "1048576": "1 MiB",
  "2097152": "2 MiB",
  "4194304": "4 MiB",
};

export const METHOD_ITEMS: Record<string, string> = {
  all: "All methods",
  GET: "GET",
  POST: "POST",
  PUT: "PUT",
  PATCH: "PATCH",
  DELETE: "DELETE",
  HEAD: "HEAD",
  OPTIONS: "OPTIONS",
  CONNECT: "CONNECT",
};

export const STATUS_CLASS_ITEMS: Record<L7StatusClass, string> = {
  all: "All statuses",
  "2xx": "2xx Success",
  "3xx": "3xx Redirect",
  "4xx": "4xx Client error",
  "5xx": "5xx Server error",
};

export const PROTOCOL_ITEMS: Record<L7ProtocolChoice, string> = {
  all: "All protocols",
  http: "HTTP/1.1",
  h2: "H2",
  h3: "H3",
  websocket: "WebSocket",
  grpc: "gRPC",
};

const SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "x-forwarded-authorization",
  "x-ms-authorization-auxiliary",
  "x-ms-copy-source-authorization",
  "x-ms-encryption-key",
  "cookie",
  "set-cookie",
  "api-key",
  "apikey",
  "x-api-key",
  "x-goog-api-key",
  "dpop",
  "x-amz-signature",
  "x-goog-signature",
  "x-hub-signature",
  "x-hub-signature-256",
  "sec-websocket-key",
]);

export interface StatusClassification {
  label: string;
  variant: BadgeVariant;
  warningText: boolean;
  statusClass: "1xx" | "2xx" | "3xx" | "4xx" | "5xx" | "other";
}

const HTTP_STATUS_CLASSES = ["other", "1xx", "2xx", "3xx", "4xx", "5xx"] as const;
const HTTP_STATUS_VARIANTS: Record<StatusClassification["statusClass"], BadgeVariant> = {
  "1xx": "teal-subtle",
  "2xx": "success",
  "3xx": "info",
  "4xx": "warning",
  "5xx": "error",
  other: "secondary",
};

export function classifyStatus(
  status: number,
  outcome?: L7Exchange["outcome"],
): StatusClassification {
  const statusClass = HTTP_STATUS_CLASSES[Math.floor(status / 100)] ?? "other";
  if (outcome === "error" || outcome === "aborted") {
    const failure = outcome === "aborted" ? "ABORT" : "ERR";
    return {
      label: statusClass === "other" ? failure : `${status} ${failure}`,
      variant: "error",
      warningText: false,
      statusClass,
    };
  }
  if (outcome === "upgraded" && statusClass === "other") {
    return { label: "101", variant: "teal-subtle", warningText: false, statusClass: "1xx" };
  }
  return {
    label: statusClass === "other" ? "—" : String(status),
    variant: HTTP_STATUS_VARIANTS[statusClass],
    warningText: statusClass === "4xx",
    statusClass,
  };
}

export function normalizeExchangeProtocol(
  exchange: Pick<L7Exchange, "protocol" | "kind" | "alpn">,
): "http" | "h2" | "h3" | "websocket" | "grpc" {
  if (exchange.kind === "websocket") return "websocket";
  if (exchange.kind === "grpc") return "grpc";
  const proto = (exchange.protocol || exchange.alpn || "").toLowerCase();
  if (proto.includes("grpc")) return "grpc";
  if (proto === "ws" || proto.includes("websocket")) return "websocket";
  if (proto === "h3" || proto.startsWith("h3-") || proto.includes("http/3")) return "h3";
  if (proto === "h2" || proto === "h2c" || proto.includes("http/2")) return "h2";
  return "http";
}

export function formatProtocolLabel(
  exchange: Pick<L7Exchange, "protocol" | "kind" | "alpn">,
): string {
  const norm = normalizeExchangeProtocol(exchange);
  switch (norm) {
    case "websocket":
      return "WS";
    case "grpc":
      return "gRPC";
    case "h3":
      return "H3";
    case "h2":
      return "H2";
    case "http":
      return exchange.protocol?.toUpperCase().startsWith("HTTP/")
        ? exchange.protocol.toUpperCase()
        : "HTTP/1.1";
  }
}

export function statusRangeForClass(
  statusClass: L7StatusClass,
): { status_min?: number; status_max?: number } {
  switch (statusClass) {
    case "2xx":
      return { status_min: 200, status_max: 299 };
    case "3xx":
      return { status_min: 300, status_max: 399 };
    case "4xx":
      return { status_min: 400, status_max: 499 };
    case "5xx":
      return { status_min: 500, status_max: 599 };
    default:
      return {};
  }
}

export function statusClassFromFilter(filter: L7Filter): L7StatusClass {
  if (filter.status_min === 200 && filter.status_max === 299) return "2xx";
  if (filter.status_min === 300 && filter.status_max === 399) return "3xx";
  if (filter.status_min === 400 && filter.status_max === 499) return "4xx";
  if (filter.status_min === 500 && filter.status_max === 599) return "5xx";
  return "all";
}

/** Client-side L7Exchange matcher mirroring L7Filter semantics. */
export function matchesL7Exchange(exchange: L7Exchange, filter: L7Filter, serverMatched = false, nowMs = Date.now()): boolean {
  if (filter.since && compareObserveTimes(exchange.started_at, filter.since) < 0 ||
      filter.until && compareObserveTimes(exchange.started_at, filter.until) > 0) return false;
  const duration = !filter.since && !filter.until && filter.window ? windowDurationMs(filter.window) : null;
  if (duration !== null && Date.parse(exchange.started_at) < nowMs - duration) return false;
  if (filter.flow_id && exchange.flow_id !== filter.flow_id) return false;
  if (filter.mutated_only && !exchange.plugin_mutated) return false;

  if (filter.methods?.length) {
    const method = exchange.method.toUpperCase();
    if (!filter.methods.some(m => m.toUpperCase() === method)) return false;
  }

  if (filter.statuses?.length && !filter.statuses.includes(exchange.status)) return false;
  if (filter.status_min !== undefined && exchange.status < filter.status_min) return false;
  if (filter.status_max !== undefined && exchange.status > filter.status_max) return false;

  if (filter.protocols?.length) {
    // An HTTP/2 gRPC exchange matches both its transport protocol and its kind.
    const aliases: Record<string, string> = {
      "http/1.0": "http", "http/1.1": "http", http1: "http", h1: "http",
      "http/2": "h2", "http/2.0": "h2", http2: "h2",
      "http/3": "h3", "http/3.0": "h3", http3: "h3", ws: "websocket", wss: "websocket",
    };
    if (![exchange.kind, exchange.protocol].some(value => {
      const key = value?.trim().toLowerCase() ?? "";
      return filter.protocols!.some(p => p === (aliases[key] ?? key));
    })) return false;
  }

  if (filter.hosts?.length && !(serverMatched && !canMatchL7Locally({ hosts: filter.hosts }))) {
    const candidates = [exchange.host, exchange.sni, exchange.request_authority].filter(
      (v): v is string => Boolean(v),
    );
    if (!filter.hosts.some(pattern => candidates.some(compileDomainMatcher(normalizeL7HostPattern(pattern))))) return false;
  }

  if (filter.outbounds?.length) {
    const targets = [exchange.upstream?.outbound?.toLowerCase(), exchange.upstream?.original_outbound?.toLowerCase()];
    if (!filter.outbounds.some(o => targets.includes(o.toLowerCase()))) return false;
  }

  if (filter.search?.trim()) {
    const needle = filter.search.trim().toLowerCase();
    const fields = [exchange.id, exchange.host, exchange.url, exchange.path, exchange.method, exchange.content_type, exchange.sni, exchange.error];
    if (!fields.some(value => value?.toLowerCase().includes(needle))) return false;
  }

  return true;
}

export interface HeaderSecurityInfo {
  redacted: boolean;
  sensitiveName: boolean;
  lengthHint: string | null;
}

/** Classify a header for lock-badge rendering and original byte-length display. */
export function describeHeaderSecurity(header: L7Header): HeaderSecurityInfo {
  const lower = header.name.trim().toLowerCase();
  const sensitiveName = SENSITIVE_HEADER_NAMES.has(lower) || /(?:^|-)(?:token|secret|credential)$/.test(lower);
  const redacted = Boolean(header.redacted);
  const lengthHint =
    typeof header.length === "number" && header.length >= 0
      ? header.length === 1
        ? "1 byte"
        : `${header.length.toLocaleString()} bytes`
      : null;
  return { redacted, sensitiveName, lengthHint };
}

/** Parse comma, newline, or whitespace separated host rules into a deduplicated list. */
export function parseHostsInput(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[\s,]+/)) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(trimmed);
    }
  }
  return out;
}

/** Parse comma or whitespace separated TCP/UDP ports (1..65535). */
export function parsePortsInput(raw: string): { ports: number[]; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ports: [] };
  const seen = new Set<number>();
  const ports: number[] = [];
  for (const part of trimmed.split(/[\s,]+/)) {
    const token = part.trim();
    if (!token) continue;
    if (!/^\d+$/.test(token)) {
      return { ports: [], error: `Invalid port "${token}". Use integers between 1 and 65535.` };
    }
    const port = Number(token);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { ports: [], error: `Port ${port} is out of range (1–65535).` };
    }
    if (!seen.has(port)) {
      seen.add(port);
      ports.push(port);
    }
  }
  return { ports };
}

export interface TimingSegment {
  key: keyof L7Timings;
  label: string;
  ms: number;
  offsetPct: number;
  widthPct: number;
  fillClass: string;
}

const TIMING_DEFS: readonly { key: keyof L7Timings; label: string; fillClass: string }[] = [
  { key: "tls_ms", label: "TLS handshake", fillClass: "fill-kumo-info" },
  { key: "plugin_req_ms", label: "Plugin (req)", fillClass: "fill-kumo-warning" },
  { key: "dial_ms", label: "Upstream dial", fillClass: "fill-kumo-brand" },
  { key: "ttfb_ms", label: "TTFB", fillClass: "fill-kumo-success" },
  { key: "plugin_resp_ms", label: "Plugin (resp)", fillClass: "fill-kumo-warning" },
  { key: "transfer_ms", label: "Transfer", fillClass: "fill-kumo-badge-neutral" },
];

/** Build normalized percentage segments for the SVG timing waterfall. */
export function computeTimingSegments(timings: L7Timings, totalMs: number): TimingSegment[] {
  const sum = TIMING_DEFS.reduce((acc, def) => {
    const v = timings[def.key];
    return acc + (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : 0);
  }, 0);
  const scale = Math.max(totalMs > 0 && Number.isFinite(totalMs) ? totalMs : 0, sum, 1);

  let cursor = 0;
  const segments: TimingSegment[] = [];
  for (const def of TIMING_DEFS) {
    const raw = timings[def.key];
    if (typeof raw !== "number" || !Number.isFinite(raw) || raw <= 0) continue;
    const offsetPct = Math.min(100, (cursor / scale) * 100);
    const widthPct = Math.max(1.5, Math.min(100 - offsetPct, (raw / scale) * 100));
    segments.push({
      key: def.key,
      label: def.label,
      ms: raw,
      offsetPct,
      widthPct,
      fillClass: def.fillClass,
    });
    cursor += raw;
  }
  return segments;
}

export function formatMs(ms?: number): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1) return `${ms.toFixed(2)} ms`;
  if (ms < 100) return `${ms.toFixed(1)} ms`;
  return formatDuration(ms);
}

export function pluginActionVariant(action: L7PluginStep["action"]): {
  variant: BadgeVariant;
  warningText: boolean;
} {
  switch (action) {
    case "rewrite":
      return { variant: "info", warningText: false };
    case "local_response":
      return { variant: "warning", warningText: true };
    case "abort":
    case "error":
      return { variant: "error", warningText: false };
    default:
      return { variant: "secondary", warningText: false };
  }
}
