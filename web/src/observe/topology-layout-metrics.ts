import { isIpLiteral } from "./local-suffix.ts";
import { flowDestinationId, flowSourceId, topologyInboundGatewayId } from "./topology-flow-identity.ts";
import {
  isInboundFlow,
  type FlowRecord,
  type TopologyEdge,
  type TopologyNode,
  type TopologyPort,
  type TopologyResponse,
} from "./types.ts";
import { formatDnatTranslation, formatRuleCompact, formatRuleReadable } from "./filter.ts";
import { SHRINK_COOLDOWN_TICKS, type TopologyPlacementCache } from "./topology-placement.ts";
import {
  type TopologyColumn,
  type EdgeSemantic,
  type EdgeVisualStyle,
  MIN_CARD_CLEARANCE,
  TOPOLOGY_GRACE_TTL_MS,
  type FoldedSubdomainEntry,
  type LayoutNode,
  type TopologyLayout,
} from "./topology-layout-model.ts";

export const DEFAULT_PADDING_X = 24;
export const DEFAULT_PADDING_Y = 24;
export const CARD_WIDTH_SOURCE = 200;
export const CARD_WIDTH_POLICY = 208;
export const CARD_WIDTH_MITM = 228;
export const CARD_WIDTH_OUTBOUND = 236;
export const CARD_WIDTH_DEST = 216;
export const CARD_HEIGHT_BASE = 62;
export const CARD_HEIGHT_WITH_FOOTER = 82;
export const CARD_HEIGHT_COLLAPSED = 48;
export const SUBGRID_GAP_X = 16;
export const SUBGRID_GAP_Y = 14;
export const INTER_CLUSTER_GAP = 36;
export const FRAME_MASONRY_GAP_X = 64;
export const ZONE_FRAME_PAD_X = 14;
export const ZONE_FRAME_PAD_TOP = 30;
export const ZONE_FRAME_PAD_BOTTOM = 14;
export const INTER_ZONE_FRAME_GAP = 34;
export const SUBFRAME_PAD_X = 8;
export const SUBFRAME_PAD_TOP = 20;
export const SITE_SUBFRAME_PAD_TOP = 30;
export const SUBFRAME_PAD_BOTTOM = 8;
export const SUBFRAME_GAP_X = 14;
export const SUBFRAME_GAP_Y = 14;

const COUNTRY_NAME_FALLBACK: Readonly<Record<string, string>> = {
  CN: "China",
  US: "United States",
  JP: "Japan",
  SG: "Singapore",
  HK: "Hong Kong",
  TW: "Taiwan",
  DE: "Germany",
  GB: "United Kingdom",
  FR: "France",
  NL: "Netherlands",
  KR: "South Korea",
  CA: "Canada",
  AU: "Australia",
  IE: "Ireland",
  SE: "Sweden",
  CH: "Switzerland",
  RU: "Russia",
  IN: "India",
  BR: "Brazil",
  FI: "Finland",
  IT: "Italy",
  ES: "Spain",
  PL: "Poland",
  VN: "Vietnam",
  TH: "Thailand",
  MY: "Malaysia",
  ID: "Indonesia",
  PH: "Philippines",
};

let regionDisplayNames: Intl.DisplayNames | null | undefined;

function resolveCountryDisplayName(cc: string, explicitName?: string): string {
  const code = cc.trim().toUpperCase();
  const explicit = explicitName?.trim();
  if (explicit && explicit.toUpperCase() !== code) return explicit;
  if (regionDisplayNames === undefined) {
    try {
      regionDisplayNames =
        typeof Intl !== "undefined" && typeof Intl.DisplayNames === "function"
          ? new Intl.DisplayNames(["en"], { type: "region" })
          : null;
    } catch {
      regionDisplayNames = null;
    }
  }
  if (regionDisplayNames) {
    try {
      const resolved = regionDisplayNames.of(code);
      if (resolved && resolved.toUpperCase() !== code) return resolved;
    } catch {
      // Fallback below.
    }
  }
  return COUNTRY_NAME_FALLBACK[code] ?? code;
}

/** Detect RFC1918, CGNAT (100.64/10), loopback, link-local, ULA (fc00::/7), or multicast IPs. */
export function isPrivateOrLanIp(raw: string): boolean {
  const trimmed = raw.trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!trimmed) return false;
  if (IPV4_PATTERN.test(trimmed)) {
    const parts = trimmed.split(".").map(Number);
    if (parts.length !== 4 || parts.some(p => !Number.isInteger(p) || p < 0 || p > 255)) return false;
    const [a, b] = parts as [number, number, number, number];
    if (a === 10) return true; // RFC1918 10.0.0.0/8
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918 172.16.0.0/12
    if (a === 192 && b === 168) return true; // RFC1918 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a === 127) return true; // Loopback 127.0.0.0/8
    if (a === 169 && b === 254) return true; // Link-local 169.254.0.0/16
    if (a === 0 || a >= 224) return true; // Unspecified / multicast / reserved
    return false;
  }
  if (trimmed.includes(":")) {
    if (trimmed === "::1" || trimmed === "::") return true;
    const v4Mapped = trimmed.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
    if (v4Mapped?.[1]) return isPrivateOrLanIp(v4Mapped[1]);
    if (/^f[cd][0-9a-f]{0,2}:/.test(trimmed)) return true; // IPv6 ULA fc00::/7
    if (/^fe[89ab][0-9a-f]?:/.test(trimmed)) return true; // IPv6 link-local fe80::/10
    if (/^ff[0-9a-f]{0,2}:/.test(trimmed)) return true; // IPv6 multicast ff00::/8
  }
  return false;
}

export interface DestGeoGroupInfo {
  key: string;
  label: string;
  isPrivate: boolean;
}

/** Classify a destination node into its Geo zone (`CN · China`, `US · United States`, `Private / LAN`, `Other`). */
export function classifyDestGeoGroup(node: TopologyNode): DestGeoGroupInfo {
  const cc = extractCountryCode(node);
  if (cc && cc !== "ZZ" && cc !== "XX") {
    const name = resolveCountryDisplayName(cc, node.geo?.country_name);
    return {
      key: cc,
      label: name && name.toUpperCase() !== cc ? `${cc} · ${name}` : cc,
      isPrivate: false,
    };
  }
  if (
    node.id.startsWith("dst:lan:") ||
    node.id.startsWith("dst:local:") ||
    node.origin === "lan" ||
    node.origin === "local"
  ) {
    return { key: "PRIVATE", label: "Private / LAN", isPrivate: true };
  }
  const ipCandidates: string[] = [];
  if (node.id.startsWith("dst:ip:")) ipCandidates.push(node.id.slice("dst:ip:".length));
  if (isIpLiteral(node.label)) ipCandidates.push(node.label);
  if (node.sublabel && isIpLiteral(node.sublabel)) ipCandidates.push(node.sublabel);
  if (ipCandidates.some(isPrivateOrLanIp)) {
    return { key: "PRIVATE", label: "Private / LAN", isPrivate: true };
  }
  if (KNOWN_LOCAL_SUFFIX_PATTERN.test(node.label.trim().replace(/\.$/, ""))) {
    return { key: "PRIVATE", label: "Private / LAN", isPrivate: true };
  }
  if (node.tags?.some(t => /geoip:\s*private/i.test(t))) {
    return { key: "PRIVATE", label: "Private / LAN", isPrivate: true };
  }
  return { key: "OTHER", label: "Other", isPrivate: false };
}

export interface TopologyGraceCache {
  nodes: Map<string, { node: TopologyNode; lastSeenAt: number }>;
  edges: Map<string, { edge: TopologyEdge; lastSeenAt: number }>;
  contractedEdges: TopologyGraceCache["edges"];
}

export function createTopologyGraceCache(): TopologyGraceCache {
  return { nodes: new Map(), edges: new Map(), contractedEdges: new Map() };
}

export function clearTopologyGraceCache(cache: TopologyGraceCache): void {
  cache.nodes.clear();
  cache.edges.clear();
  cache.contractedEdges.clear();
}

const RAW_ADDRESS_LABEL_RE =
  /^(?:[0-9a-f]{2}(?::[0-9a-f]{2}){5}|\d{1,3}(?:\.\d{1,3}){3}|\[?[0-9a-f:]{2,}(?:\.\d{1,3}){0,3}\]?)$/i;

export function isRawAddressLabel(label: string | undefined): boolean {
  const trimmed = label?.trim();
  if (!trimmed) return true;
  return RAW_ADDRESS_LABEL_RE.test(trimmed);
}

const MAX_GRACE_NODES = 256;
const MAX_GRACE_EDGES = 512;

function capGraceMapByRecency<T extends { lastSeenAt: number }>(map: Map<string, T>, maxEntries: number): void {
  if (map.size <= maxEntries) return;
  const entries = [...map.entries()].sort((a, b) => a[1].lastSeenAt - b[1].lastSeenAt || a[0].localeCompare(b[0]));
  const excess = map.size - maxEntries;
  for (let i = 0; i < excess; i++) {
    map.delete(entries[i]![0]);
  }
}

/**
 * Hysteresis anti-flicker grace retention: retains recently-displayed non-collapsed nodes/edges
 * for `ttlMs` (default 18s) with cooled-down live rates so cards near the Top-K boundary never
 * pop in and out every 2 seconds when short connections close.
 * Hard-capped (`<= 256` nodes, `<= 512` edges) with deterministic oldest eviction so P2P bursts never bloat heap.
 */
export function mergeTopologyWithGraceCache(
  cache: TopologyGraceCache,
  incoming: TopologyResponse | null | undefined,
  nowMs = Date.now(),
  ttlMs = TOPOLOGY_GRACE_TTL_MS,
  maxGracePerColumn = 10,
): {
  topology: TopologyResponse | null | undefined;
  graceCount: number;
  nextExpiryMs: number | null;
  coolingNodeIds: Set<string>;
} {
  if (!incoming || incoming.nodes.length === 0) {
    clearTopologyGraceCache(cache);
    return { topology: incoming, graceCount: 0, nextExpiryMs: null, coolingNodeIds: new Set<string>() };
  }

  const liveNodeIds = new Set<string>();
  const stabilizedIncomingNodes: TopologyNode[] = incoming.nodes.map(raw => {
    let n = raw;
    if (n.column === "source" && n.kind === "device" && isRawAddressLabel(n.label)) {
      const prev = cache.nodes.get(n.id)?.node;
      if (prev && !isRawAddressLabel(prev.label)) {
        n = { ...n, label: prev.label, sublabel: n.sublabel || prev.sublabel };
      }
    }
    liveNodeIds.add(n.id);
    if (n.kind !== "collapsed") {
      cache.nodes.set(n.id, { node: n, lastSeenAt: nowMs });
    }
    return n;
  });
  const refreshEdgeCache = (edgeCache: TopologyGraceCache["edges"], edges: TopologyEdge[]) => {
    for (const e of edges) {
      if (!e.source.startsWith("collapsed:") && !e.target.startsWith("collapsed:")) {
        edgeCache.set(e.id, { edge: e, lastSeenAt: nowMs });
      }
    }
    for (const [id, entry] of edgeCache) {
      if (nowMs - entry.lastSeenAt > ttlMs) edgeCache.delete(id);
    }
    capGraceMapByRecency(edgeCache, MAX_GRACE_EDGES);
  };
  refreshEdgeCache(cache.edges, incoming.edges);
  refreshEdgeCache(cache.contractedEdges, incoming.contracted_edges ?? []);

  // Prune expired cache entries and enforce hard cap.
  for (const [id, entry] of cache.nodes) {
    if (nowMs - entry.lastSeenAt > ttlMs) cache.nodes.delete(id);
  }
  capGraceMapByRecency(cache.nodes, MAX_GRACE_NODES);

  // Gather grace candidates grouped by column (newest / most active first, capped per column).
  const graceByCol = new Map<string, Array<{ node: TopologyNode; lastSeenAt: number }>>();
  for (const [id, entry] of cache.nodes) {
    if (liveNodeIds.has(id) || entry.node.kind === "collapsed") continue;
    const col = entry.node.column;
    let list = graceByCol.get(col);
    if (!list) {
      list = [];
      graceByCol.set(col, list);
    }
    list.push(entry);
  }

  const mergedNodes: TopologyNode[] = [...stabilizedIncomingNodes];
  const mergedNodeIds = new Set<string>(liveNodeIds);
  const coolingNodeIds = new Set<string>();
  let graceCount = 0;
  let earliestLastSeen = Number.POSITIVE_INFINITY;

  for (const list of graceByCol.values()) {
    list.sort((a, b) => b.lastSeenAt - a.lastSeenAt || compareNodesByActivity(a.node, b.node));
    for (const entry of list.slice(0, maxGracePerColumn)) {
      const cooled: TopologyNode = {
        ...entry.node,
        active_flows: 0,
        upload_rate_bps: 0,
        download_rate_bps: 0,
      };
      mergedNodes.push(cooled);
      mergedNodeIds.add(cooled.id);
      coolingNodeIds.add(cooled.id);
      graceCount++;
      if (entry.lastSeenAt < earliestLastSeen) earliestLastSeen = entry.lastSeenAt;
    }
  }

  if (graceCount === 0) {
    return {
      topology: { ...incoming, nodes: stabilizedIncomingNodes },
      graceCount: 0,
      nextExpiryMs: null,
      coolingNodeIds,
    };
  }

  const addGraceEdges = (edges: TopologyEdge[], edgeCache: TopologyGraceCache["edges"]) => {
    const merged = [...edges];
    const ids = new Set(edges.map(edge => edge.id));
    for (const [id, { edge }] of edgeCache) {
      if (ids.has(id) || !mergedNodeIds.has(edge.source) || !mergedNodeIds.has(edge.target)) continue;
      if (liveNodeIds.has(edge.source) && liveNodeIds.has(edge.target)) continue;
      merged.push({ ...edge, active_flows: 0, upload_rate_bps: 0, download_rate_bps: 0 });
    }
    return merged;
  };

  const nextExpiryMs = Number.isFinite(earliestLastSeen)
    ? Math.max(250, ttlMs - (nowMs - earliestLastSeen) + 50)
    : null;

  return {
    topology: {
      ...incoming,
      nodes: mergedNodes,
      edges: addGraceEdges(incoming.edges, cache.edges),
      contracted_edges: addGraceEdges(incoming.contracted_edges ?? [], cache.contractedEdges),
    },
    graceCount,
    nextExpiryMs,
    coolingNodeIds,
  };
}

export const MAC_PATTERN = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
export const IPV4_PATTERN = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const IPV6_PATTERN = /^[0-9a-f:]+$/i;
const COUNTRY_PREFIX_PATTERN = /^([A-Z]{2})(?:\b|\s|·|-)/;
const KNOWN_LOCAL_SUFFIX_PATTERN =
  /(\.(?:home\.arpa|local|lan|internal|home\.[a-z0-9-]+\.[a-z]{2,}))$/i;

export const MAX_TOPOLOGY_COLUMN_NODES = 200;

// A wide workspace can show cards at overview scale. A deliberate zoom-out
// followed by Auto-layout makes the larger world viewport available to the grid.
export function packingScale(viewportWidth: number, zoom: number): number {
  const overview = Math.max(0.78, Math.min(1, 1 - (viewportWidth - 960) / 3000));
  const target = zoom >= 1 ? zoom * overview : Math.min(overview, zoom || 1);
  return Math.min(2.2, Math.max(0.35, target));
}

// Leave space for a curve and its direction arrows, then give spare width to the two routing lanes.
export function threeColumnGap(viewportWidth: number): number {
  const cardsAndFrames = CARD_WIDTH_SOURCE + CARD_WIDTH_OUTBOUND + CARD_WIDTH_DEST + 4 * ZONE_FRAME_PAD_X;
  return Math.max(96, Math.min(158, (viewportWidth - cardsAndFrames - 2 * DEFAULT_PADDING_X) / 2));
}

export function computeViewportItemBudget(
  viewportWidth: number,
  viewportHeight: number,
  zoomScale = 1,
): Record<TopologyColumn, number> {
  const width = Math.max(480, viewportWidth || 920);
  const scale = packingScale(width, zoomScale);
  const w = width / scale;
  const h = (viewportHeight || 640) / scale;
  // Reserve the full overview when the canvas has room for six full rows.
  // A short tablet pane needs the overflow row more than a second destination column.
  const pitchY = CARD_HEIGHT_WITH_FOOTER + SUBGRID_GAP_Y;
  const compact = Math.max(viewportHeight || 640, h) < 6 * pitchY + ZONE_FRAME_PAD_TOP;
  const rows = compact
    ? Math.max(2, Math.floor((h - ZONE_FRAME_PAD_TOP) / pitchY))
    : Math.max(4, Math.floor((h - 150) / (CARD_HEIGHT_BASE + SUBGRID_GAP_Y)));
  const srcCols = Math.max(1, Math.min(3, Math.floor(w / 620)));
  const srcWidth = Math.min(srcCols, 2) * (CARD_WIDTH_SOURCE + SUBGRID_GAP_X);
  const leftWidth = srcWidth + CARD_WIDTH_OUTBOUND + 2 * threeColumnGap(width) + 2 * (ZONE_FRAME_PAD_X + DEFAULT_PADDING_X);
  const dstCols = Math.max(compact ? 1 : 2, Math.floor((w - leftWidth + SUBGRID_GAP_X) / (CARD_WIDTH_DEST + SUBGRID_GAP_X)));
  return {
    source: Math.min(72, Math.max(compact ? 2 : 10, srcCols * rows)),
    policy: Math.min(56, Math.max(compact ? 2 : 8, rows)),
    mitm: compact ? Math.min(8, rows) : 8,
    outbound: Math.min(32, Math.max(compact ? 2 : 8, rows)),
    destination: Math.min(MAX_TOPOLOGY_COLUMN_NODES, Math.max(compact ? 2 : 16, dstCols * rows)),
  };
}

const MULTI_LABEL_PUBLIC_SUFFIXES = new Set<string>([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk", "me.uk",
  "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
  "com.hk", "org.hk", "edu.hk", "gov.hk", "net.hk",
  "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp",
  "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw",
  "com.sg", "org.sg", "net.sg", "edu.sg", "gov.sg",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "com.br", "net.br", "org.br", "gov.br",
  "co.kr", "or.kr", "ne.kr", "go.kr", "re.kr",
  "co.in", "net.in", "org.in", "gov.in", "ac.in",
  "co.nz", "net.nz", "org.nz", "govt.nz",
  "co.za", "org.za", "gov.za",
  "com.mx", "org.mx", "gob.mx",
  "com.tr", "org.tr", "gov.tr",
  "com.my", "net.my", "org.my",
  "com.vn", "net.vn", "org.vn",
  "com.ph", "net.ph", "org.ph",
  "co.id", "or.id", "web.id",
  "com.ar", "com.ua", "com.ru", "org.ru",
  "eu.org",
  // PSL private / multi-tenant hosting suffixes: independent tenants (e.g. foo.github.io vs bar.github.io)
  // MUST stay separate cards and filter by tenant rather than folding into the shared platform suffix.
  "github.io", "gitlab.io", "github.dev", "githubusercontent.com",
  "pages.dev", "workers.dev", "r2.dev", "trycloudflare.com",
  "vercel.app", "netlify.app", "fly.dev", "herokuapp.com", "appspot.com",
  "cloudfront.net", "amazonaws.com", "azurewebsites.net", "azureedge.net", "azurestaticapps.net",
  "cloudapp.net", "trafficmanager.net", "ondigitalocean.app",
  "blogspot.com", "firebaseapp.com", "web.app", "run.app", "cloudfunctions.net",
  "readthedocs.io", "onrender.com", "railway.app", "deno.dev", "surge.sh", "neocities.org",
  "myshopify.com", "wordpress.com", "tumblr.com", "glitch.me", "replit.dev", "repl.co",
  "pythonanywhere.com", "koyeb.app", "edgeapp.net", "fastly.net", "akamaized.net", "b-cdn.net",
  "ngrok.io", "ngrok-free.app", "duckdns.org", "ddns.net", "hopto.org", "zapto.org",
  "no-ip.org", "myfritz.net", "synology.me", "quickconnect.to", "tailscale.net", "ts.net",
]);

const THREE_LABEL_PUBLIC_SUFFIXES = new Set<string>([
  "s3.amazonaws.com",
  "execute-api.amazonaws.com",
  "storage.googleapis.com",
  "blob.core.windows.net",
  "file.core.windows.net",
  "queue.core.windows.net",
  "table.core.windows.net",
  "web.core.windows.net",
  "up.railway.app",
  "r.appspot.com",
  "us-east-1.amazonaws.com",
  "us-east-2.amazonaws.com",
  "us-west-1.amazonaws.com",
  "us-west-2.amazonaws.com",
  "eu-west-1.amazonaws.com",
  "eu-central-1.amazonaws.com",
  "ap-northeast-1.amazonaws.com",
  "ap-southeast-1.amazonaws.com",
]);

/**
 * Extract the registrable tenant site (PSL-aware eTLD+1) from a domain label for same-site subdomain
 * clustering (`ab.chatgpt.com` & `ws.chatgpt.com` -> `chatgpt.com`, `a.foo.github.io` & `b.foo.github.io`
 * -> `foo.github.io`, while `foo.github.io` and `bar.github.io` stay separate tenants).
 * Returns `null` for bare IPs, single-label hosts, bare platform suffixes, or local LAN suffixes.
 */
export function extractRegistrableSite(raw: string, localSuffix?: string): string | null {
  const host = raw.trim().replace(/\.$/, "").toLowerCase();
  if (!host || isIpLiteral(host) || MAC_PATTERN.test(host)) return null;
  if (KNOWN_LOCAL_SUFFIX_PATTERN.test(host)) return null;
  if (localSuffix && host.endsWith(localSuffix.toLowerCase())) return null;
  const parts = host.split(".").filter(Boolean);
  if (parts.length < 2) return null;

  // Regional AWS multi-tenant suffixes: `<bucket>.s3.<region>.amazonaws.com` / `<api>.execute-api.<region>.amazonaws.com`.
  if (
    parts.length >= 4 &&
    parts[parts.length - 2] === "amazonaws" &&
    parts[parts.length - 1] === "com"
  ) {
    const svc = parts[parts.length - 4];
    if (svc === "s3" || svc === "execute-api") {
      if (parts.length < 5) return null;
      return `${parts[parts.length - 5]}.${parts.slice(-4).join(".")}`;
    }
  }

  if (parts.length >= 3) {
    const lastThree = `${parts[parts.length - 3]}.${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    if (THREE_LABEL_PUBLIC_SUFFIXES.has(lastThree)) {
      if (parts.length < 4) return null;
      return `${parts[parts.length - 4]}.${lastThree}`;
    }
  }

  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo)) {
    if (parts.length < 3) return null;
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

/**
 * Format a concise, self-explanatory subdomain prefix preview for a folded site card
 * (e.g. `ab.chatgpt.com`, `ws.chatgpt.com`, `nexus-websocket.chatgpt.com` -> `ab · ws +1`),
 * replacing cryptic `+N sub` labels so users immediately see what hosts live inside.
 */
export function formatFoldedSubdomainPreview(
  site: string,
  subdomains: readonly FoldedSubdomainEntry[],
  maxChars = 24,
): string {
  const siteLower = site.trim().toLowerCase();
  const suffix = `.${siteLower}`;
  const seen = new Set<string>();
  const prefixes: string[] = [];

  for (const entry of subdomains) {
    const host = entry.label.trim().replace(/\.$/, "").toLowerCase();
    let prefix: string;
    if (host === siteLower) {
      prefix = "@";
    } else if (host.endsWith(suffix)) {
      prefix = host.slice(0, host.length - suffix.length);
    } else {
      prefix = host.split(".")[0] || host;
    }
    if (!prefix || seen.has(prefix)) continue;
    seen.add(prefix);
    prefixes.push(prefix.length > 13 ? `${prefix.slice(0, 11)}…` : prefix);
  }

  if (prefixes.length === 0) return "";
  if (prefixes.length === 1) return prefixes[0]!;

  const shown: string[] = [];
  let usedLen = 0;
  for (let i = 0; i < prefixes.length && shown.length < 3; i++) {
    const p = prefixes[i]!;
    const sepLen = shown.length > 0 ? 3 : 0; // " · "
    const remainingAfter = prefixes.length - (i + 1);
    const tailReserve = remainingAfter > 0 ? ` +${remainingAfter}`.length : 0;
    if (shown.length >= 2 && usedLen + sepLen + p.length + tailReserve > maxChars) break;
    if (shown.length === 1 && usedLen + sepLen + p.length > maxChars + 4) {
      shown.push(p.length > 9 ? `${p.slice(0, 7)}…` : p);
      usedLen += sepLen + shown[shown.length - 1]!.length;
      break;
    }
    shown.push(p);
    usedLen += sepLen + p.length;
  }

  const hidden = prefixes.length - shown.length;
  return hidden > 0 ? `${shown.join(" · ")} +${hidden}` : shown.join(" · ");
}

export function extractCountryCode(node: TopologyNode): string | undefined {
  if (node.geo?.country_code && /^[A-Za-z]{2}$/.test(node.geo.country_code)) {
    return node.geo.country_code.toUpperCase();
  }
  if (node.sublabel) {
    const m = node.sublabel.trim().match(COUNTRY_PREFIX_PATTERN);
    if (m?.[1]) return m[1].toUpperCase();
  }
  return undefined;
}

export function isInboundCollapsedNode(node: TopologyNode): boolean {
  return (
    node.kind === "collapsed" &&
    (node.id === "collapsed:inbound" ||
      node.id.startsWith("collapsed:wan") ||
      node.origin === "wan" ||
      node.direction === "inbound")
  );
}

export function isInboundWanPeerNode(node: TopologyNode): boolean {
  return (
    node.id.startsWith("in:wan:") ||
    node.id.startsWith("in:ipgroup:") ||
    node.id.startsWith("src:wan:") ||
    node.id.startsWith("collapsed:wan") ||
    node.id === "collapsed:inbound" ||
    (node.column === "source" && (node.origin === "wan" || node.kind === "inbound"))
  );
}

const ACCENT_BUCKET_RULES = {
  lan: { maxSlots: 3, minShare: 0.18 },
  wan: { maxSlots: 2, minShare: 0.22 },
  local: { maxSlots: 1, minShare: 0.28 },
  destination: { maxSlots: 3, minShare: 0.16 },
  outbound: { maxSlots: 1, minShare: 0.35 },
} as const;

export function nodeTrafficWeight(node: TopologyNode): number {
  const rate = (node.upload_rate_bps || 0) + (node.download_rate_bps || 0);
  const bytes = (node.upload_bytes || 0) + (node.download_bytes || 0);
  const flows = (node.active_flows || 0) * 512 + (node.total_flows || 0) * 16;
  return rate * 4 + bytes / 32 + flows;
}

export interface ProtectedAccentOptions {
  pinnedNodeIds?: ReadonlySet<string>;
  focusNodeIds?: ReadonlySet<string>;
  dnatBadgesByNodeId?: ReadonlyMap<string, string>;
  previousAccentIds?: ReadonlySet<string>;
}

export function highWeightNodeIds(
  nodes: readonly TopologyNode[],
  previous?: ReadonlySet<string>,
  tracked?: ReadonlySet<string>,
): Set<string> {
  type Bucket = keyof typeof ACCENT_BUCKET_RULES;
  const buckets = new Map<Bucket, { id: string; weight: number }[]>();
  for (const node of nodes) {
    if (node.kind === "collapsed" || (node.column === "outbound" && node.kind === "block")) continue;
    const bucket = node.column === "source" ? classifySourceZone(node) : node.column;
    if (bucket === "policy" || bucket === "mitm") continue;
    let entries = buckets.get(bucket);
    if (!entries) {
      entries = [];
      buckets.set(bucket, entries);
    }
    entries.push({ id: node.id, weight: nodeTrafficWeight(node) });
  }
  const ids = new Set<string>();
  for (const [bucket, entries] of buckets) {
    const { maxSlots, minShare } = ACCENT_BUCKET_RULES[bucket];
    entries.sort((a, b) => b.weight - a.weight || a.id.localeCompare(b.id));
    const total = entries.reduce((sum, entry) => sum + entry.weight, 0);
    let count = 0;
    for (const { id, weight } of entries) {
      const threshold = previous?.has(id) ? minShare * 0.6 : minShare;
      if (!tracked?.has(id) && (entries.length < 2 || weight <= 0 || weight < total * threshold)) continue;
      ids.add(id);
      if (++count >= maxSlots) break;
    }
  }
  return ids;
}

/** Keep busy cards and explicit inspection targets visible before folding and truncation. */
export function identifyProtectedAccentNodes(
  nodes: readonly TopologyNode[],
  options?: ProtectedAccentOptions,
): Set<string> {
  const protectedIds = highWeightNodeIds(nodes, options?.previousAccentIds);
  for (const node of nodes) {
    if (
      options?.pinnedNodeIds?.has(node.id) ||
      options?.focusNodeIds?.has(node.id) ||
      options?.dnatBadgesByNodeId?.has(node.id) ||
      (node.mitm_flows ?? 0) > 0 ||
      (node.blocked_flows ?? 0) > 0 ||
      node.kind === "mitm" ||
      node.kind === "block" ||
      node.column === "mitm"
    ) protectedIds.add(node.id);
  }
  return protectedIds;
}

export interface LongTailGroupStats {
  totalRateBps: number;
  totalBytes: number;
}

export function ipFromTopologyNodeId(id: string): string | null {
  const prefix = ["dst:ip:", "in:wan:", "src:wan:"].find(prefix => id.startsWith(prefix));
  if (!prefix) return null;
  const rest = id.slice(prefix.length);
  const ip = rest.slice(rest.indexOf("/") + 1);
  return isIpLiteral(ip) ? ip : null;
}

/**
 * Strict predicate identifying genuine long-tail bare IPs (e.g. ephemeral BitTorrent/DHT/scanner peer floods).
 * NEVER classifies a peer as long-tail if it is:
 * - protected (accented high-weight, pinned, focused, MITM, Blocked, or DNAT),
 * - a Private / LAN IP,
 * - a head/body traffic contributor (>= 5% rate share OR >= 5% byte share of its group/zone),
 * - above meaningful absolute volume (>= 2 KiB/s OR >= 16 KiB lifetime bytes), or
 * - a sustained multi-flow peer (>= 3 active flows OR >= 6 total flows).
 */
export function isGenuineLongTailIp(
  node: TopologyNode,
  groupStats: LongTailGroupStats,
  protectedIds?: ReadonlySet<string>,
): boolean {
  if (node.kind === "collapsed") return false;
  if (node.id.startsWith("dst:ipgroup:") || node.id.startsWith("in:ipgroup:")) return false;
  if (
    protectedIds?.has(node.id) ||
    (node.mitm_flows ?? 0) > 0 ||
    (node.blocked_flows ?? 0) > 0 ||
    node.kind === "mitm" ||
    node.kind === "block"
  ) {
    return false;
  }
  const rawIp = ipFromTopologyNodeId(node.id);
  if (!rawIp || isPrivateOrLanIp(rawIp)) return false;
  if ((node.active_flows || 0) >= 3 || (node.total_flows || 0) >= 6) return false;
  const rateBps = (node.upload_rate_bps || 0) + (node.download_rate_bps || 0);
  const totalBytes = (node.upload_bytes || 0) + (node.download_bytes || 0);
  if (rateBps >= 2_048 || totalBytes >= 16_384) return false;
  const rateShare = groupStats.totalRateBps > 0 ? rateBps / groupStats.totalRateBps : 0;
  const bytesShare = groupStats.totalBytes > 0 ? totalBytes / groupStats.totalBytes : 0;
  if (rateShare >= 0.05 || bytesShare >= 0.05) return false;
  return true;
}

const HYSTERESIS_PRIORITY_MARGIN = 115;

/**
 * Shared Tier + Hysteresis Top-K incumbent selection used by BOTH Col 0 Inbound WAN and main columns:
 * - Protected nodes (pinned, focused, high-weight accented, MITM, Blocked, DNAT) are kept first.
 * - `Tier 1` (live/MITM/Blocked) challengers IMMEDIATELY displace `Tier 0` (`idle`) incumbents.
 * - Same-tier challengers displace the weakest incumbent when decisively stronger (`+115` score margin).
 */
export function selectWithTierHysteresis(
  candidates: readonly TopologyNode[],
  keepSlots: number,
  frozenRank: ReadonlyMap<string, number> | null,
  pinnedNodeIds: ReadonlySet<string>,
  protectedIds: ReadonlySet<string>,
  reservedIpBuckets?: readonly TopologyNode[],
  allowProtectedOverflow = false,
): TopologyNode[] {
  const reservedSet = new Set((reservedIpBuckets ?? []).map(n => n.id));
  const pinned: TopologyNode[] = [];
  const otherProtected: TopologyNode[] = [];
  const unpinned: TopologyNode[] = [];
  for (const node of candidates) {
    if (reservedSet.has(node.id)) continue;
    if (pinnedNodeIds.has(node.id)) pinned.push(node);
    else if (protectedIds.has(node.id)) otherProtected.push(node);
    else unpinned.push(node);
  }
  if (pinned.length > keepSlots) {
    const rank = new Map(Array.from(pinnedNodeIds, (id, index) => [id, index]));
    pinned.sort((a, b) => rank.get(a.id)! - rank.get(b.id)!);
  }
  const allProtected = [...pinned, ...otherProtected];
  const effectiveSlots = allowProtectedOverflow
    ? Math.max(keepSlots, allProtected.length)
    : keepSlots;
  const keptProtected = allProtected.slice(0, effectiveSlots);
  const keptReserved = (reservedIpBuckets ?? []).slice(0, Math.max(0, effectiveSlots - keptProtected.length));
  const remainingBudget = Math.max(0, effectiveSlots - keptProtected.length - keptReserved.length);

  let selectedUnpinned: TopologyNode[];
  if (frozenRank && unpinned.length > remainingBudget && remainingBudget > 0) {
    const incumbents = unpinned.filter(n => frozenRank.has(n.id));
    const challengers = unpinned.filter(n => !frozenRank.has(n.id));
    const keptPool = incumbents.slice(0, remainingBudget);
    let cIdx = 0;
    while (keptPool.length < remainingBudget && cIdx < challengers.length) {
      keptPool.push(challengers[cIdx++]!);
    }
    while (cIdx < challengers.length && keptPool.length > 0) {
      const challenger = challengers[cIdx]!;
      const cTier = computeNodePriorityTier(challenger);
      const cScore = computeNodePriorityScore(challenger);
      let weakestIdx = -1;
      let weakestTier = Infinity;
      let weakestScore = Infinity;
      for (let idx = 0; idx < keptPool.length; idx++) {
        const item = keptPool[idx]!;
        if (!frozenRank.has(item.id)) continue;
        const t = computeNodePriorityTier(item);
        const sc = computeNodePriorityScore(item);
        if (t < weakestTier || (t === weakestTier && sc < weakestScore)) {
          weakestTier = t;
          weakestScore = sc;
          weakestIdx = idx;
        }
      }
      if (weakestIdx < 0) break;
      if (cTier > weakestTier || (cTier === weakestTier && cScore >= weakestScore + HYSTERESIS_PRIORITY_MARGIN)) {
        keptPool[weakestIdx] = challenger;
        cIdx++;
      } else {
        break;
      }
    }
    selectedUnpinned = keptPool;
  } else {
    selectedUnpinned = unpinned.slice(0, remainingBudget);
  }
  return [...keptProtected, ...keptReserved, ...selectedUnpinned];
}

// Grow the WAN grid into available height, in small steps so live traffic stays readable.
export function computeHeightCoupledWanBudget(params: {
  availableWidth: number;
  targetHeight: number;
  wanIfaceCount: number;
  rowGap: number;
  placementCache?: TopologyPlacementCache;
}): number {
  const { availableWidth, targetHeight, wanIfaceCount, rowGap, placementCache } = params;
  const baseMinSlots = availableWidth >= 1800 ? 8 : 6;
  const ifaces = Math.max(1, wanIfaceCount);
  const rowPitch = CARD_HEIGHT_BASE + rowGap + 10;
  const frameOverhead = ZONE_FRAME_PAD_TOP + ZONE_FRAME_PAD_BOTTOM + 20;
  const heightPerInterface = (targetHeight - (ifaces - 1) * INTER_ZONE_FRAME_GAP) / ifaces;
  const rows = Math.floor((heightPerInterface - frameOverhead) / rowPitch);
  const cols = availableWidth >= 1800 && rows >= 7 ? 3 : availableWidth >= 1100 && rows >= 5 ? 2 : 1;
  const quantized = Math.max(baseMinSlots, Math.min(MAX_TOPOLOGY_COLUMN_NODES, Math.floor(rows * cols / 4) * 4));

  if (!placementCache) return quantized;
  const tick = placementCache.tick ?? 0;
  const prev = placementCache.wanBudget;
  const sameWidth = Boolean(prev && Math.abs(prev.availableWidth - availableWidth) <= 60);
  if (!sameWidth || !prev || quantized >= prev.slots) {
    placementCache.wanBudget = { availableWidth, slots: quantized };
    return quantized;
  }
  if (prev.shrinkSinceTick === undefined) {
    placementCache.wanBudget = { availableWidth, slots: prev.slots, shrinkSinceTick: tick };
    return prev.slots;
  }
  if (tick - prev.shrinkSinceTick >= SHRINK_COOLDOWN_TICKS) {
    placementCache.wanBudget = { availableWidth, slots: quantized };
    return quantized;
  }
  return prev.slots;
}

/**
 * Picks aspect-balanced column counts (`1 / 2 / 3`, or `4..6` when expanded > 24 cards) from
 * `(cardCount, targetRows, availableWidth)` so sparse graphs stay 1-col, mid-size grids keep
 * balanced 2–3 columns, and tall right-side expansions upgrade cleanly without towering vertically.
 */
export function chooseAspectBalancedSourceCols(
  cardCount: number,
  targetRows: number,
  availableWidth: number,
  wide3ColMinWidth: number,
  allowWideGrid = true,
): number {
  if (cardCount <= 4) return 1;
  if (cardCount > 24 && allowWideGrid) {
    return Math.min(6, Math.max(2, Math.ceil(Math.sqrt(cardCount * 0.65))));
  }
  const safeTargetRows = Math.max(3, targetRows);
  const neededToFitHeight = Math.ceil(cardCount / safeTargetRows);
  const aspectBaseline =
    cardCount > 16 || (availableWidth >= wide3ColMinWidth && cardCount >= 9)
      ? 3
      : availableWidth >= 900
        ? 2
        : 1;
  const maxAllowedCols = availableWidth >= 1200 ? 3 : availableWidth >= 900 ? 2 : 1;
  return Math.min(maxAllowedCols, Math.max(aspectBaseline, neededToFitHeight));
}

export function classifySourceZone(node: TopologyNode): "lan" | "local" | "wan" {
  if (isInboundWanPeerNode(node)) {
    return "wan";
  }
  if (
    node.origin === "local" ||
    node.origin === "daemon" ||
    node.kind === "process" ||
    node.kind === "local" ||
    node.id.startsWith("src:local:")
  ) {
    return "local";
  }
  return "lan";
}

/** Derive crisp `WAN:port -> LAN:port` DNAT badges keyed by canonical LAN & inbound WAN node IDs. */
export function collectDnatBadgesFromFlows(flows: readonly FlowRecord[]): Map<string, string> {
  const badges = new Map<string, string>();
  for (const flow of flows) {
    if (!isInboundFlow(flow)) continue;
    const label = formatDnatTranslation(flow);
    if (!label) continue;
    for (const id of [flowDestinationId(flow), flowSourceId(flow), topologyInboundGatewayId(flow)]) {
      const previous = badges.get(id);
      badges.set(id, previous && previous !== label ? "Multiple mappings" : label);
    }
  }
  return badges;
}

/** Mirror control/observe_topology.go topologyNodePriorityTier. */
export function computeNodePriorityTier(n: TopologyNode): number {
  if (n.active_flows > 0 || (n.mitm_flows ?? 0) > 0 || (n.blocked_flows ?? 0) > 0 || n.kind === "mitm") {
    return 1;
  }
  return 0;
}

/** Mirror control/observe_topology.go topologyNodePriorityScore (MITM/L7 > Blocked > domain > log-weighted rate/bytes/active). */
export function computeNodePriorityScore(n: TopologyNode): number {
  let score = 0;
  if ((n.mitm_flows ?? 0) > 0 || n.kind === "mitm") {
    score += 1000;
  }
  if ((n.blocked_flows ?? 0) > 0 || n.kind === "block") {
    score += 600;
  }
  if (n.kind === "domain") {
    score += 220;
  }
  const rateBps = (n.upload_rate_bps || 0) + (n.download_rate_bps || 0);
  const totalBytes = (n.upload_bytes || 0) + (n.download_bytes || 0);
  score += Math.log2(1 + rateBps) * 12;
  score += Math.log2(1 + totalBytes) * 5;
  if (n.active_flows > 0) {
    score += Math.log2(1 + n.active_flows) * 18;
  }
  score += Math.log2(1 + (n.total_flows || 0)) * 4;
  return score;
}

export function compareNodesByActivity(a: TopologyNode, b: TopologyNode): number {
  const aCollapsed = a.kind === "collapsed" ? 1 : 0;
  const bCollapsed = b.kind === "collapsed" ? 1 : 0;
  if (aCollapsed !== bCollapsed) return aCollapsed - bCollapsed;

  const tierDiff = computeNodePriorityTier(b) - computeNodePriorityTier(a);
  if (tierDiff !== 0) return tierDiff;

  const scoreDiff = computeNodePriorityScore(b) - computeNodePriorityScore(a);
  if (Math.abs(scoreDiff) > 1e-9) return scoreDiff > 0 ? 1 : -1;

  const aBytes = (a.upload_bytes || 0) + (a.download_bytes || 0);
  const bBytes = (b.upload_bytes || 0) + (b.download_bytes || 0);
  if (aBytes !== bBytes) return bBytes - aBytes;

  if (a.total_flows !== b.total_flows) return b.total_flows - a.total_flows;
  return a.id.localeCompare(b.id);
}

export function mergeTag(a?: string, b?: string): string | undefined {
  if (!a) return b;
  if (!b || a === b) return a;
  return "mixed";
}

export function mergeStringLists(a?: readonly string[], b?: readonly string[], cap = 6): string[] | undefined {
  if (!a?.length && !b?.length) return undefined;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const list of [a, b]) {
    if (!list) continue;
    for (const item of list) {
      const trimmed = item.trim();
      if (!trimmed || seen.has(trimmed)) continue;
      seen.add(trimmed);
      out.push(trimmed);
      if (out.length >= cap) return out;
    }
  }
  return out.length ? out : undefined;
}

export function mergePorts(a?: readonly TopologyPort[], b?: readonly TopologyPort[], cap = 4): TopologyPort[] | undefined {
  if (!a?.length && !b?.length) return undefined;
  const byKey = new Map<string, TopologyPort>();
  for (const list of [a, b]) {
    if (!list) continue;
    for (const p of list) {
      const key = `${p.protocol}:${p.port}:${p.l7 || ""}`;
      const existing = byKey.get(key);
      if (!existing) {
        byKey.set(key, { ...p });
      } else {
        existing.flows += p.flows || 0;
        existing.active_flows = (existing.active_flows || 0) + (p.active_flows || 0);
      }
    }
  }
  const sorted = [...byKey.values()].sort(
    (x, y) => (y.active_flows || 0) - (x.active_flows || 0) || y.flows - x.flows || x.port - y.port,
  );
  return sorted.slice(0, cap);
}

export function classifyEdgeSemantic(edge: TopologyEdge): EdgeSemantic {
  if (
    edge.verdict === "block" ||
    (edge.blocked_flows && edge.blocked_flows > 0 && edge.blocked_flows >= edge.total_flows)
  ) {
    return "block";
  }
  if (
    edge.verdict === "mitm" ||
    edge.datapath === "mitm" ||
    (edge.mitm_flows && edge.mitm_flows > 0 && edge.mitm_flows >= edge.total_flows)
  ) {
    return "mitm";
  }
  if (edge.verdict === "direct") return "direct";
  if (edge.verdict === "proxy") return "proxy";
  if (edge.mitm_flows && edge.mitm_flows > 0) return "mitm";
  if (edge.blocked_flows && edge.blocked_flows > 0) return "block";
  return "mixed";
}

/** Differentiate datapath & verdict visual style for TopologyCanvas rendering & animation. */
export function classifyEdgeVisualStyle(edge: TopologyEdge): EdgeVisualStyle {
  if (
    edge.verdict === "block" ||
    (edge.blocked_flows && edge.blocked_flows > 0 && edge.blocked_flows >= edge.total_flows)
  ) {
    return "block";
  }
  if (edge.verdict === "mitm" || edge.datapath === "mitm" || (edge.mitm_flows ?? 0) > 0) {
    return "mitm";
  }
  if (edge.verdict === "direct") {
    return edge.datapath === "userspace" ? "userspace_direct" : "kernel_direct";
  }
  if (edge.verdict === "proxy") return "proxy";
  return "mixed";
}

export function edgeWeight(edge: TopologyEdge): number {
  const rate = (edge.upload_rate_bps || 0) + (edge.download_rate_bps || 0);
  const bytes = (edge.upload_bytes || 0) + (edge.download_bytes || 0);
  return Math.max(1, (edge.active_flows || 0) * 1000 + rate + Math.log1p(bytes) * 10);
}

/**
 * Sankey-weighted log-scaled ribbon thickness in [1.5, 9.5]:
 * whisper-thin (1.5px) for quiet/idle flows up to bold translucent ribbons (9-9.5px) for heavy flows.
 */
export function computeEdgeThickness(rateBps: number, totalBytes: number, activeFlows: number, maxMetric: number): number {
  const signal = Math.max(0, rateBps) * 2 + Math.max(0, totalBytes) / 64 + Math.max(0, activeFlows) * 256;
  const metric = Math.log1p(signal);
  if (maxMetric <= 0 || metric <= 0) return 1.5;
  const relative = Math.min(1, metric / maxMetric);
  const intensity = Math.min(1, metric / Math.log1p(2_000_000));
  const weight = Math.pow(relative, 1.75) * (0.35 + 0.65 * intensity);
  return Number((1.5 + weight * 8.0).toFixed(2));
}

/**
 * Isolate only the upstream + downstream connected subgraph for the specified anchor nodes/edge.
 * Runs BEFORE policy contraction so 4-hop paths remain intact even in 3-tier mode.
 */
export function isolateTopologySubgraph(
  response: Pick<TopologyResponse, "nodes" | "edges">,
  anchor: { nodeIds?: ReadonlySet<string>; edgeId?: string | null },
): Pick<TopologyResponse, "nodes" | "edges"> {
  const nodeMap = new Map<string, TopologyNode>();
  for (const n of response.nodes) nodeMap.set(n.id, n);

  const outAdj = new Map<string, TopologyEdge[]>();
  const inAdj = new Map<string, TopologyEdge[]>();
  for (const e of response.edges) {
    let out = outAdj.get(e.source);
    if (!out) {
      out = [];
      outAdj.set(e.source, out);
    }
    out.push(e);
    let inc = inAdj.get(e.target);
    if (!inc) {
      inc = [];
      inAdj.set(e.target, inc);
    }
    inc.push(e);
  }

  const keepNodes = new Set<string>();
  const keepEdges = new Set<string>();
  const fwdQueue: string[] = [];
  const bwdQueue: string[] = [];

  if (anchor.edgeId) {
    const matched = response.edges.find(e => e.id === anchor.edgeId || `${e.source}->${e.target}` === anchor.edgeId);
    if (matched) {
      keepEdges.add(matched.id);
      keepNodes.add(matched.source);
      keepNodes.add(matched.target);
      bwdQueue.push(matched.source);
      fwdQueue.push(matched.target);
    }
  }
  if (anchor.nodeIds?.size) {
    for (const id of anchor.nodeIds) {
      if (!nodeMap.has(id)) continue;
      keepNodes.add(id);
      fwdQueue.push(id);
      bwdQueue.push(id);
    }
  }

  if (keepNodes.size === 0) return response;

  const seenFwd = new Set(fwdQueue);
  while (fwdQueue.length > 0) {
    const cur = fwdQueue.shift()!;
    for (const edge of outAdj.get(cur) ?? []) {
      keepEdges.add(edge.id);
      keepNodes.add(edge.target);
      if (!seenFwd.has(edge.target)) {
        seenFwd.add(edge.target);
        fwdQueue.push(edge.target);
      }
    }
  }

  const seenBwd = new Set(bwdQueue);
  while (bwdQueue.length > 0) {
    const cur = bwdQueue.shift()!;
    for (const edge of inAdj.get(cur) ?? []) {
      keepEdges.add(edge.id);
      keepNodes.add(edge.source);
      if (!seenBwd.has(edge.source)) {
        seenBwd.add(edge.source);
        bwdQueue.push(edge.source);
      }
    }
  }

  return {
    nodes: response.nodes.filter(n => keepNodes.has(n.id)),
    edges: response.edges.filter(e => keepEdges.has(e.id)),
  };
}

export interface ContractedGraph {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  edgePolicyLabels: Map<string, string[]>;
  nodePolicyLabels: Map<string, string[]>;
}

/**
 * Contract `source -> policy -> outbound` chains cleanly into direct `source -> outbound` edges
 * while retaining matched policy/rule labels and ports on both edges and connected outbound cards.
 */
export function contractPolicyColumn(
  response: Pick<TopologyResponse, "nodes" | "edges" | "contracted_edges">,
): ContractedGraph {
  const nodes = response.nodes.filter(node => node.column !== "policy");
  const nodeIds = new Set(nodes.map(node => node.id));
  const edges = response.edges.filter(edge => nodeIds.has(edge.source) && nodeIds.has(edge.target));
  const seenEdgeIds = new Set(edges.map(edge => edge.id));
  const edgePolicyLabels = new Map<string, string[]>();
  const nodePolicyLabels = new Map<string, string[]>();
  for (const edge of response.contracted_edges ?? []) {
    if (!nodeIds.has(edge.source) || !nodeIds.has(edge.target)) continue;
    // Direct edges (e.g. unified `in:wan:* -> src:dev:*`) are emitted in both `edges` and `contracted_edges`;
    // skip duplicates so their flow/byte/rate metrics are never double-counted!
    if (!seenEdgeIds.has(edge.id)) {
      edges.push(edge);
      seenEdgeIds.add(edge.id);
    }
    if (!edge.rules?.length) continue;
    edgePolicyLabels.set(edge.id, edge.rules);
    nodePolicyLabels.set(edge.target, mergeStringLists(nodePolicyLabels.get(edge.target), edge.rules) ?? []);
  }
  return { nodes, edges, edgePolicyLabels, nodePolicyLabels };
}

interface FooterTagEntry {
  display: string;
  raw: string;
  isRule: boolean;
}

function formatFooterTagDisplay(tag: string): FooterTagEntry {
  const clean = tag.trim();
  const isRule = /^(?:rule|policy):/i.test(clean) || clean.includes("->");
  if (isRule) {
    const readable = formatRuleReadable(clean);
    return {
      display: readable || clean,
      raw: clean.replace(/^(?:rule|policy):\s*/i, "").trim() || clean,
      isRule: true,
    };
  }
  return { display: clean, raw: clean, isRule: false };
}

export function buildCompactFooterTags(
  node: TopologyNode,
  contractedRules: readonly string[] | undefined,
): FooterTagEntry[] {
  if (node.kind === "collapsed") return [];
  const out: FooterTagEntry[] = [];
  const seen = new Set<string>();
  const push = (tag: string) => {
    const clean = tag.trim();
    if (!clean || out.length >= 2) return;
    const entry = formatFooterTagDisplay(clean);
    const dedupKey = entry.display.toLowerCase();
    if (!dedupKey || seen.has(dedupKey)) return;
    seen.add(dedupKey);
    out.push(entry);
  };
  if (node.tags?.length) {
    for (const t of node.tags) push(t);
  }
  if (contractedRules?.length && out.length === 0) {
    for (const r of contractedRules) {
      push(r.startsWith("rule:") ? r : `rule: ${r}`);
    }
  }
  if (node.column === "destination" && node.geo?.asn && out.length === 0) {
    const asnTag = node.geo.as_org ? `AS${node.geo.asn} ${node.geo.as_org}` : `AS${node.geo.asn}`;
    push(asnTag);
  }
  return out;
}

/**
 * Strict deterministic compact card sizing (breadth-first):
 * - Collapsed: 48px
 * - Standard 2-row card: 62px (Row 1: icon + name + live badge; Row 2: ports or sublabel + ↑/↓ + 2px bar)
 * - Compact 3-row card: 82px (adds 1 strict single truncated 20px tag/rule row when present)
 */
export function computeCompactCardSize(
  node: TopologyNode,
  colWidth: number,
  footerTags: readonly string[],
  explicitHeight?: number,
): { width: number; height: number; portOffsets: Array<{ port: TopologyPort; offsetY: number }> } {
  if (node.kind === "collapsed") {
    return { width: Math.min(colWidth, 204), height: CARD_HEIGHT_COLLAPSED, portOffsets: [] };
  }
  const height =
    explicitHeight !== undefined
      ? explicitHeight
      : footerTags.length > 0
        ? CARD_HEIGHT_WITH_FOOTER
        : CARD_HEIGHT_BASE;

  // Compute deterministic port anchor Y offsets on the left edge of destination cards for port-anchored wires.
  const ports = (node.ports ?? []).slice(0, 3);
  const portOffsets: Array<{ port: TopologyPort; offsetY: number }> = [];
  if (ports.length === 1) {
    portOffsets.push({ port: ports[0]!, offsetY: 38 });
  } else if (ports.length === 2) {
    portOffsets.push({ port: ports[0]!, offsetY: 28 });
    portOffsets.push({ port: ports[1]!, offsetY: 46 });
  } else if (ports.length >= 3) {
    portOffsets.push({ port: ports[0]!, offsetY: 22 });
    portOffsets.push({ port: ports[1]!, offsetY: 38 });
    portOffsets.push({ port: ports[2]!, offsetY: 54 });
  }

  return { width: colWidth, height, portOffsets };
}

/**
 * Pull items vertically toward their ideal Y positions while enforcing strict >= gap spacing
 * and monotonic ordering.
 */
export function relaxVerticalSlots(
  items: Array<{ height: number; idealY: number }>,
  minY: number,
  gap: number,
): number[] {
  let nextY = minY;
  return items.map(({ height, idealY }) => {
    const y = Math.max(nextY, idealY);
    nextY = y + height + gap;
    return Math.round(y);
  });
}

/**
 * Deterministic 2D AABB overlap-separation pass guaranteeing `>= minClearance` (14px)
 * vertical or horizontal separation between ANY two non-dragged cards.
 * Preserved existing cards stay anchored while newly arriving cards slot cleanly around them.
 */
export function enforceZeroCardOverlap(
  nodes: LayoutNode[],
  minY: number,
  minClearance = MIN_CARD_CLEARANCE,
  preservedIds?: ReadonlySet<string>,
): void {
  const autoNodes = nodes.filter(n => !n.isManuallyPositioned);
  if (autoNodes.length <= 1) return;

  for (let iter = 0; iter < 32; iter++) {
    autoNodes.sort((a, b) => a.x - b.x || a.y - b.y || a.node.id.localeCompare(b.node.id));
    let moved = false;

    for (let i = 0; i < autoNodes.length; i++) {
      const a = autoNodes[i]!;
      const aPreserved = Boolean(preservedIds?.has(a.node.id));
      for (let j = i + 1; j < autoNodes.length; j++) {
        const b = autoNodes[j]!;
        // The remaining cards are still sorted by x until a collision moves one.
        if (!moved && b.x >= a.x + a.width + minClearance) break;
        const overlapX = Math.min(a.x + a.width, b.x + b.width) + minClearance - Math.max(a.x, b.x);
        if (overlapX <= 0) continue;
        const overlapY = Math.min(a.y + a.height, b.y + b.height) + minClearance - Math.max(a.y, b.y);
        if (overlapY <= 0) continue;

        moved = true;
        const bPreserved = Boolean(preservedIds?.has(b.node.id));
        const sameColumnBand = Math.abs((a.x + a.width / 2) - (b.x + b.width / 2)) < Math.min(a.width, b.width) * 0.78;

        // If one card is a preserved existing card and the other is brand-new, ALWAYS move the new card!
        if (aPreserved && !bPreserved) {
          if (sameColumnBand || overlapY <= overlapX) {
            b.y = Math.ceil(a.y + a.height + minClearance);
          } else {
            b.x = Math.ceil(a.x + a.width + minClearance);
          }
          continue;
        }
        if (bPreserved && !aPreserved) {
          if (sameColumnBand || overlapY <= overlapX) {
            a.y = Math.ceil(b.y + b.height + minClearance);
          } else {
            a.x = Math.ceil(b.x + b.width + minClearance);
          }
          continue;
        }

        if (sameColumnBand || overlapY <= overlapX) {
          if (b.y >= a.y) {
            b.y = Math.ceil(a.y + a.height + minClearance);
          } else {
            a.y = Math.ceil(b.y + b.height + minClearance);
          }
        } else if (b.x >= a.x) {
          b.x = Math.ceil(a.x + a.width + minClearance);
        } else {
          a.x = Math.ceil(b.x + b.width + minClearance);
        }
      }
    }

    for (const n of autoNodes) {
      if (n.y < minY) n.y = minY;
    }
    if (!moved) break;
  }
}

/** Count pairs of non-dragged cards whose bounding boxes intersect (with optional minimum clearance). */
export function countCardOverlaps(layout: TopologyLayout, minClearance = 0): number {
  const cards = layout.nodes.filter(n => !n.isManuallyPositioned);
  let overlaps = 0;
  for (let i = 0; i < cards.length; i++) {
    const a = cards[i]!;
    for (let j = i + 1; j < cards.length; j++) {
      const b = cards[j]!;
      const overlapX = Math.min(a.x + a.width, b.x + b.width) + minClearance - Math.max(a.x, b.x);
      const overlapY = Math.min(a.y + a.height, b.y + b.height) + minClearance - Math.max(a.y, b.y);
      if (overlapX > 0 && overlapY > 0) overlaps++;
    }
  }
  return overlaps;
}

export function normalizeRuleKey(raw: string): string {
  return formatRuleCompact(raw).toLowerCase();
}

export function formatClusterDominantRule(raw: string, hubLabel?: string): string {
  const clean = raw.trim().replace(/^rule:\s*/i, "").trim();
  if (!clean) return "";
  const readableLhs = formatRuleReadable(clean);
  if (!readableLhs) return "";
  if (clean.includes("->")) {
    const arrowIdx = clean.lastIndexOf("->");
    const shortRhs = clean.slice(arrowIdx + 2).trim();
    return truncateText(shortRhs ? `${readableLhs} -> ${shortRhs}` : readableLhs, 56);
  }
  return hubLabel ? truncateText(`${readableLhs} -> ${hubLabel}`, 56) : truncateText(readableLhs, 56);
}

export function formatTrunkSummaryPill(
  ports: readonly TopologyPort[] | undefined,
  upRate: number,
  dnRate: number,
  totalBytes: number,
  memberCount: number,
  activeFlows: number,
): string {
  const topPort = ports?.[0];
  const portPart = topPort
    ? `:${topPort.port} ${topPort.l7 && topPort.l7.toLowerCase() === "quic" ? "QUIC" : topPort.protocol.toUpperCase()}`
    : "";
  const hasLiveRate = upRate > 0 || dnRate > 0;
  let trafficPart = "";
  if (hasLiveRate) {
    if (upRate > 0 && dnRate > 0) {
      trafficPart = `↑${compactRateLabel(upRate, 0)} ↓${compactRateLabel(dnRate, 0)}`;
    } else if (dnRate > 0) {
      trafficPart = `↓${compactRateLabel(dnRate, 0)}`;
    } else {
      trafficPart = `↑${compactRateLabel(upRate, 0)}`;
    }
  } else if (activeFlows > 0) {
    trafficPart = `${activeFlows} live`;
  } else if (memberCount > 1) {
    trafficPart = `${memberCount} hosts`;
  } else if (totalBytes > 0) {
    trafficPart = compactRateLabel(0, totalBytes);
  }

  if (portPart && trafficPart) return truncateText(`${portPart} · ${trafficPart}`, 28);
  if (portPart) return truncateText(portPart, 24);
  if (trafficPart) return truncateText(trafficPart, 24);
  return `${memberCount} hosts`;
}

/** Concisely summarize a routing rule expression cleanly while preserving readable matcher syntax. */
export function summarizeRuleLabel(rawRule: string): string {
  return formatRuleReadable(rawRule);
}

export function truncateText(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  return `${text.slice(0, Math.max(1, maxChars - 1))}…`;
}

export function compactRateLabel(bps: number, fallbackBytes: number): string {
  const val = bps > 0 ? bps : fallbackBytes;
  if (val >= 1_000_000) return `${(val / 1_000_000).toFixed(1)}M`;
  if (val >= 1_000) return `${Math.round(val / 1_000)}K`;
  return `${Math.round(val)}B`;
}
