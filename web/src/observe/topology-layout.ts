import { detectCommonLocalSuffix, isIpLiteral, stripLocalDnsSuffix } from "./local-suffix.ts";
import { flowDestinationId, flowDomainLabel, flowSourceId, topologyIdentityKey, topologyInboundGatewayId } from "./topology-flow-identity.ts";
import { flowIngressInterface, hasInboundDnat, isActiveFlow, isForwardedInbound, isInboundFlow } from "./types.ts";
import { formatDnatTranslation, formatRuleCompact, formatRuleReadable, isMITMFlow, normalizeExclude, normalizeFilter } from "./filter.ts";
import {
  SHRINK_COOLDOWN_TICKS,
  allocateStableSlots,
  latchGridCols,
  prunePlacementCache,
  rememberKnownLabel,
  stabilizeTopologyPlacement,
  type BandHeightRatchet,
  type GeoShelfPlanState,
  type GeoShelfSlotState,
  type TopologyPlacementCache,
} from "./topology-placement.ts";
import type {
  FlowFilter,
  FlowRecord,
  ObserveTimeWindow,
  TopologyEdge,
  TopologyNode,
  TopologyPort,
  TopologyResponse,
} from "./types.ts";

export { detectCommonLocalSuffix, formatRuleCompact, formatRuleReadable, isIpLiteral, stripLocalDnsSuffix };

export const TOPOLOGY_COLUMNS = ["source", "policy", "mitm", "outbound", "destination"] as const;
export const DEFAULT_TOPOLOGY_COLUMNS = ["source", "outbound", "destination"] as const;
export type TopologyColumn = (typeof TOPOLOGY_COLUMNS)[number];
export type TopologyDestGroupBy = "outbound" | "geo";
export type EdgeSemantic = "proxy" | "direct" | "block" | "mitm" | "mixed";
export type EdgeVisualStyle =
  | "proxy"
  | "kernel_direct"
  | "userspace_direct"
  | "mitm"
  | "block"
  | "mixed";

export const MIN_CARD_CLEARANCE = 14;
export const TOPOLOGY_GRACE_TTL_MS = 15_000;

export const COLUMN_TITLES: Record<TopologyColumn, string> = {
  source: "Sources",
  policy: "Policy & Rules",
  mitm: "MITM Gateway",
  outbound: "Outbounds & Nodes",
  destination: "Destinations",
};

export interface Point2D {
  x: number;
  y: number;
}

export interface TopologyLayoutOptions {
  showPolicy?: boolean;
  /** Group destinations either by owning outbound hub (`outbound`) or by GeoIP country / Private LAN (`geo`). */
  destGroupBy?: TopologyDestGroupBy;
  availableWidth?: number;
  availableHeight?: number;
  zoomScale?: number;
  nodeWidth?: number;
  nodeHeight?: number;
  columnGap?: number;
  rowGap?: number;
  paddingX?: number;
  paddingY?: number;
  maxPerColumn?: number;
  maxPerTier?: Partial<Record<TopologyColumn, number>>;
  expandedColumns?: ReadonlySet<TopologyColumn>;
  pinnedNodeIds?: ReadonlySet<string>;
  focusNodeIds?: ReadonlySet<string>;
  focusEdgeId?: string | null;
  /** Freeze visual slot order per column while pointer hovers over canvas (updates metrics in place). */
  frozenColumnOrder?: Readonly<Partial<Record<TopologyColumn, readonly string[]>>>;
  /** Fold sibling subdomains sharing the same registrable site (eTLD+1) under the same route parent into one site card. */
  foldSubdomains?: boolean;
  /** Registrable sites explicitly expanded by the user into individual subdomain cards. */
  expandedSites?: ReadonlySet<string>;
  /** Linux bridge interface names explicitly expanded into nested per-port subframes (e.g. `br-lan`). */
  expandedBridges?: ReadonlySet<string>;
  /** Optional `WAN:port -> LAN:port` DNAT translation badges keyed by topology node ID. */
  dnatBadgesByNodeId?: ReadonlyMap<string, string>;
  /** Hide inbound-only traffic nodes/edges when toggled off in topology view controls. */
  hideInbound?: boolean;
  /** Preserve existing node world coordinates across live SSE updates (does not mark cards as manually dragged). */
  preservePositions?: ReadonlyMap<string, Point2D>;
  /** User-dragged custom world coordinates per node ID. */
  manualPositions?: ReadonlyMap<string, Point2D>;
  /** Node IDs currently in their visible post-traffic cooling grace period (rendered dark charcoal before animated exit). */
  coolingNodeIds?: ReadonlySet<string>;
  placementCache?: TopologyPlacementCache;
  anchorNodeIds?: ReadonlySet<string>;
  geometryCache?: TopologyGeometryCache;
}

export interface TopologyGeometryCache {
  obstacles?: string;
  paths?: Map<string, { geometry: HubbleEdgeGeometry; slots: number }>;
  arrowsKey?: string;
  arrows?: Map<string, Pick<LayoutEdge, "mainSegmentIndex" | "arrowT" | "midpoint">>;
}

export interface LayoutPortAnchor {
  key: string;
  port: number;
  protocol: "tcp" | "udp";
  l7?: string;
  flows: number;
  active_flows?: number;
  y: number;
}

export interface LayoutGroupFrame {
  id: string;
  label: string;
  kind:
    | "lan"
    | "local"
    | "wan"
    | "policy"
    | "dest_cluster"
    | "dest_geo"
    | "geo_subframe"
    | "site_subframe"
    | "bridge_port_subframe";
  x: number;
  y: number;
  width: number;
  height: number;
  nodeIds: string[];
  /** Outbound hub ID owning this destination cluster frame. */
  hubId?: string;
  /** Enclosing parent frame ID for nested `geo_subframe`, `site_subframe`, or `bridge_port_subframe` boxes. */
  parentGroupId?: string;
  /** Country code (`CN`, `US`, `JP`, `PRIVATE`, `OTHER`) when grouped by Geo. */
  geoCode?: string;
  /** Registrable eTLD+1 site name when `kind === "site_subframe"`. */
  siteName?: string;
  /** Concrete Linux interface name (e.g. `br-lan`, `eth1`, `pppoe-wan`) owning this zone frame. */
  interfaceName?: string;
  /** Linux interface kind (`bridge`, `ethernet`, `wifi`, `wireguard`, `ppp`, etc.). */
  interfaceKind?: string;
  /** Concrete Linux bridge member port name when `kind === "bridge_port_subframe"` (e.g. `lan1`, `wlan0`). */
  bridgePortName?: string;
  /** True when this LAN zone frame represents a Linux bridge interface. */
  isBridge?: boolean;
  /** Number of bridge member ports available inside this Linux bridge interface. */
  bridgePortCount?: number;
  /** Expansion state when at least one visible client has a known bridge member port. */
  bridgeExpanded?: boolean;
  /** Concrete egress interface name attributed to a destination cluster / outbound band. */
  egressInterface?: string;
  /** Dominant rule expression shared by cluster members (shown once in frame header). */
  dominantRule?: string;
  /** Number of additional collapsed/hidden members represented by this cluster. */
  hiddenCount?: number;
  /** Left & right trunk anchor ports on the frame border. */
  inPort: Point2D;
  outPort: Point2D;
  /** Semantic verdict tint for destination cluster frames. */
  semantic?: EdgeSemantic;
}

export interface LayoutTrunk {
  id: string;
  kind: "zone_to_hub" | "hub_to_cluster" | "zone_to_zone";
  sourceId: string;
  targetId: string;
  sourceLabel: string;
  targetLabel: string;
  hubNodeId: string;
  memberNodeIds: string[];
  memberEdgeIds: string[];
  x1: number;
  y1: number;
  cx1: number;
  cy1: number;
  cx2: number;
  cy2: number;
  x2: number;
  y2: number;
  segments: CubicBezierSegment[];
  centerPath: string;
  /** Resting branch-only SVG path (omitting shared bundled stem so sharedStems draws the stem ONCE without alpha stacking). */
  branchPath?: string;
  midpoint: EdgeMidpoint;
  mainSegmentIndex: number;
  arrowT?: number;
  laneX?: number;
  thickness: number;
  totalRateBps: number;
  totalBytes: number;
  uploadRateBps: number;
  downloadRateBps: number;
  uploadBytes: number;
  downloadBytes: number;
  activeFlows: number;
  totalFlows: number;
  blockedFlows: number;
  mitmFlows: number;
  hasUpload: boolean;
  hasDownload: boolean;
  verdict?: TopologyEdge["verdict"];
  datapath?: TopologyEdge["datapath"];
  semantic: EdgeSemantic;
  visualStyle: EdgeVisualStyle;
  ports?: TopologyPort[];
  rules?: string[];
  summaryPill: string;
}

export interface FoldedSubdomainEntry {
  id: string;
  label: string;
  activeFlows: number;
  totalFlows: number;
  rateBps: number;
  bytes: number;
}

export interface LayoutNode {
  node: TopologyNode;
  colIndex: number;
  rowIndex: number;
  gridRow?: number;
  gridCol?: number;
  x: number;
  y: number;
  width: number;
  height: number;
  inPort: Point2D;
  outPort: Point2D;
  displayLabel: string;
  displaySublabel?: string;
  fullLabel: string;
  sharedSourceCount?: number;
  collapsedIds?: string[];
  bucketCount?: number;
  /** Registrable eTLD+1 site key when this card folds multiple sibling subdomains. */
  foldedSite?: string;
  /** Top subdomains folded into this site card (sorted by live activity). */
  foldedSubdomains?: FoldedSubdomainEntry[];
  /** Concise human-readable subdomain prefix preview (e.g. `ab · ws +1`) shown on collapsed site cards. */
  foldedSubdomainPreview?: string;
  portAnchors?: LayoutPortAnchor[];
  footerTag?: string;
  footerTagTitle?: string;
  footerTags?: string[];
  policyLabels?: string[];
  /** Crisp DNAT translation badge (`WAN:port -> LAN:port`) for inbound DNAT nodes. */
  dnatBadge?: string;
  /** Crisp bridge member port badge (e.g. `wlan0` or `lan1.20`) for bridged LAN devices. */
  bridgePortBadge?: string;
  /** Concrete egress interface name (e.g. `pppoe-wan`, `wg0`) for outbound hubs. */
  egressInterfaceBadge?: string;
  isManuallyPositioned?: boolean;
  /** True while this card is cooling down in dark charcoal state during its visible grace period before animated exit. */
  cooling?: boolean;
}

export interface CubicBezierSegment {
  x1: number;
  y1: number;
  cx1: number;
  cy1: number;
  cx2: number;
  cy2: number;
  x2: number;
  y2: number;
}

export interface EdgeMidpoint {
  x: number;
  y: number;
  angleRad: number;
}

export interface HubbleEdgeGeometry {
  centerPath: string;
  segments: CubicBezierSegment[];
  midpoint: EdgeMidpoint;
  mainSegmentIndex: number;
  laneX?: number;
  bundleMode?: "single" | "fan_in" | "fan_out";
  bundleJoinX?: number;
  cx1: number;
  cy1: number;
  cx2: number;
  cy2: number;
}

export interface LayoutSharedStem {
  id: string;
  kind: "fan_in" | "fan_out";
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  thickness: number;
  semantic: EdgeSemantic;
  visualStyle: EdgeVisualStyle;
  memberEdgeIds: string[];
  memberTrunkIds: string[];
}

export interface LayoutEdge {
  edge: TopologyEdge;
  sourceNode: LayoutNode;
  targetNode: LayoutNode;
  x1: number;
  y1: number;
  cx1: number;
  cy1: number;
  cx2: number;
  cy2: number;
  x2: number;
  y2: number;
  segments: CubicBezierSegment[];
  centerPath: string;
  /** Resting branch-only SVG path (omitting shared bundled stem so sharedStems draws the stem ONCE without alpha stacking). */
  branchPath?: string;
  midpoint: EdgeMidpoint;
  mainSegmentIndex: number;
  arrowT?: number;
  laneX?: number;
  thickness: number;
  totalRateBps: number;
  totalBytes: number;
  hasUpload: boolean;
  hasDownload: boolean;
  semantic: EdgeSemantic;
  anchoredPort?: TopologyPort;
  ports?: TopologyPort[];
  policyLabels?: string[];
  rules?: string[];
}

export interface EdgePillPlacement {
  edge: LayoutEdge;
  label: string;
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface LayoutColumnHeader {
  column: TopologyColumn;
  colIndex: number;
  title: string;
  x: number;
  y: number;
  width: number;
  height: number;
  visibleCount: number;
  totalCount: number;
  hiddenCount: number;
}

export interface TopologyLayout {
  showPolicy: boolean;
  destGroupBy: TopologyDestGroupBy;
  rowGap: number;
  activeColumns: TopologyColumn[];
  columnWidths: Partial<Record<TopologyColumn, number>>;
  localDomainSuffix?: string;
  groups: LayoutGroupFrame[];
  nodes: LayoutNode[];
  /** Directly rendered 1-to-1 Hubble connectors (outside trunked clusters). */
  edges: LayoutEdge[];
  /** Aggregate Hubble trunk connectors (zone -> hub and hub -> dest_cluster / dest_geo). */
  trunks: LayoutTrunk[];
  /** Shared Sankey confluence / fork trunk stems where multiple curved streams bundle together. */
  sharedStems: LayoutSharedStem[];
  /** Complete logical node-to-node edges (including edges bundled into trunks, for hover spotlight arcs). */
  logicalEdges: LayoutEdge[];
  nodeById: Map<string, LayoutNode>;
  edgeById: Map<string, LayoutEdge>;
  trunkById: Map<string, LayoutTrunk>;
  logicalEdgeById: Map<string, LayoutEdge>;
  columns: LayoutColumnHeader[];
  gridCols: number;
  occupied: Point2D & { width: number; height: number };
  bounds: { width: number; height: number };
}

export interface HighlightedSubgraph {
  active: boolean;
  nodeIds: Set<string>;
  edgeIds: Set<string>;
  trunkIds: Set<string>;
}

export interface CanvasTransform2D {
  x: number;
  y: number;
  scale: number;
}

/**
 * Clamp pan/zoom transform so the scaled topology bounding box can NEVER disappear off-screen.
 * Guarantees at least `min(scaledDim, max(80, viewDim * 0.25))` remains visible along both axes.
 */
export function clampTopologyTransform(
  transform: CanvasTransform2D,
  bounds: { width: number; height: number },
  viewW: number,
  viewH: number,
): CanvasTransform2D {
  if (viewW <= 0 || viewH <= 0 || bounds.width <= 0 || bounds.height <= 0) {
    return transform;
  }
  const scale = transform.scale;
  const scaledW = bounds.width * scale;
  const scaledH = bounds.height * scale;
  const minVisibleX = Math.min(scaledW, Math.max(80, viewW * 0.25));
  const minVisibleY = Math.min(scaledH, Math.max(64, viewH * 0.25));
  const minX = minVisibleX - scaledW;
  const maxX = viewW - minVisibleX;
  const minY = minVisibleY - scaledH;
  const maxY = viewH - minVisibleY;
  const x = Math.max(minX, Math.min(maxX, transform.x));
  const y = Math.max(minY, Math.min(maxY, transform.y));
  return { x, y, scale };
}

const DEFAULT_PADDING_X = 24;
const DEFAULT_PADDING_Y = 24;
const CARD_WIDTH_SOURCE = 200;
const CARD_WIDTH_POLICY = 208;
const CARD_WIDTH_MITM = 228;
const CARD_WIDTH_OUTBOUND = 236;
const CARD_WIDTH_DEST = 216;
const CARD_HEIGHT_BASE = 62;
const CARD_HEIGHT_WITH_FOOTER = 82;
const CARD_HEIGHT_COLLAPSED = 48;
const SUBGRID_GAP_X = 16;
const SUBGRID_GAP_Y = 14;
const INTER_CLUSTER_GAP = 36;
const FRAME_MASONRY_GAP_X = 64;
const ZONE_FRAME_PAD_X = 14;
const ZONE_FRAME_PAD_TOP = 30;
const ZONE_FRAME_PAD_BOTTOM = 14;
const INTER_ZONE_FRAME_GAP = 34;
const SUBFRAME_PAD_X = 8;
const SUBFRAME_PAD_TOP = 20;
const SITE_SUBFRAME_PAD_TOP = 30;
const SUBFRAME_PAD_BOTTOM = 8;
const SUBFRAME_GAP_X = 14;
const SUBFRAME_GAP_Y = 14;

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

function isRawAddressLabel(label: string | undefined): boolean {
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

const MAC_PATTERN = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
const IPV4_PATTERN = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const IPV6_PATTERN = /^[0-9a-f:]+$/i;
const COUNTRY_PREFIX_PATTERN = /^([A-Z]{2})(?:\b|\s|·|-)/;
const KNOWN_LOCAL_SUFFIX_PATTERN =
  /(\.(?:home\.arpa|local|lan|internal|home\.[a-z0-9-]+\.[a-z]{2,}))$/i;

export const MAX_TOPOLOGY_COLUMN_NODES = 200;

// A wide workspace can show cards at overview scale. A deliberate zoom-out
// followed by Auto-layout makes the larger world viewport available to the grid.
function packingScale(viewportWidth: number, zoom: number): number {
  const overview = Math.max(0.78, Math.min(1, 1 - (viewportWidth - 960) / 3000));
  const target = zoom >= 1 ? zoom * overview : Math.min(overview, zoom || 1);
  return Math.min(2.2, Math.max(0.35, target));
}

// Leave space for a curve and its direction arrows, then give spare width to the two routing lanes.
function threeColumnGap(viewportWidth: number): number {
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

function extractCountryCode(node: TopologyNode): string | undefined {
  if (node.geo?.country_code && /^[A-Za-z]{2}$/.test(node.geo.country_code)) {
    return node.geo.country_code.toUpperCase();
  }
  if (node.sublabel) {
    const m = node.sublabel.trim().match(COUNTRY_PREFIX_PATTERN);
    if (m?.[1]) return m[1].toUpperCase();
  }
  return undefined;
}

function isInboundCollapsedNode(node: TopologyNode): boolean {
  return (
    node.kind === "collapsed" &&
    (node.id === "collapsed:inbound" ||
      node.id.startsWith("collapsed:wan") ||
      node.origin === "wan" ||
      node.direction === "inbound")
  );
}

function isInboundWanPeerNode(node: TopologyNode): boolean {
  return (
    node.id.startsWith("in:wan:") ||
    node.id.startsWith("in:ipgroup:") ||
    node.id.startsWith("src:wan:") ||
    node.id.startsWith("collapsed:wan") ||
    node.id === "collapsed:inbound" ||
    (node.column === "source" && (node.origin === "wan" || node.kind === "inbound"))
  );
}

export const HIGH_WEIGHT_ACCENT_SLOT_COUNT = 12;

/** Single source of truth for per-bucket high-weight accent promotion thresholds (shared with resolveCardThemeColors). */
export const ACCENT_BUCKET_RULES = {
  lan: { maxSlots: 3, minShare: 0.18, basePriority: 1 },
  wan: { maxSlots: 2, minShare: 0.22, basePriority: 2 },
  local: { maxSlots: 1, minShare: 0.28, basePriority: 3 },
  destination: { maxSlots: 3, minShare: 0.16, basePriority: 1 },
  outbound: { maxSlots: 1, minShare: 0.35, basePriority: 3 },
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

/**
 * Pre-identifies protected accent & semantic nodes BEFORE any folding, bare-IP bucketing, or Top-K truncation.
 * Mirrors `resolveCardThemeColors`'s `promoteBucket` rules (`lan`, `wan`, `local`, `destination`, `outbound`)
 * and always includes pinned, focused, DNAT-badged, MITM, and Blocked nodes so they are NEVER folded or hidden.
 */
export function identifyProtectedAccentNodes(
  nodes: readonly TopologyNode[],
  options?: ProtectedAccentOptions,
): Set<string> {
  const protectedIds = new Set<string>();
  const pinnedIds = options?.pinnedNodeIds;
  const focusIds = options?.focusNodeIds;
  const dnatBadges = options?.dnatBadgesByNodeId;
  const previousAccentIds = options?.previousAccentIds;

  const regularByBucket: Record<
    "wan" | "lan" | "local" | "outbound" | "destination",
    Array<{ id: string; weight: number }>
  > = {
    wan: [],
    lan: [],
    local: [],
    outbound: [],
    destination: [],
  };

  for (const node of nodes) {
    if (
      pinnedIds?.has(node.id) ||
      focusIds?.has(node.id) ||
      dnatBadges?.has(node.id) ||
      (node.mitm_flows ?? 0) > 0 ||
      (node.blocked_flows ?? 0) > 0 ||
      node.kind === "mitm" ||
      node.kind === "block" ||
      node.column === "mitm"
    ) {
      protectedIds.add(node.id);
    }
    if (node.kind === "collapsed") continue;

    if (node.column === "source") {
      const zone = classifySourceZone(node);
      regularByBucket[zone].push({ id: node.id, weight: nodeTrafficWeight(node) });
    } else if (node.column === "outbound") {
      if (node.kind !== "block") {
        regularByBucket.outbound.push({ id: node.id, weight: nodeTrafficWeight(node) });
      }
    } else if (node.column === "destination") {
      regularByBucket.destination.push({ id: node.id, weight: nodeTrafficWeight(node) });
    }
  }

  const promoted: Array<{ id: string; priority: number; weight: number }> = [];
  const promoteBucket = (
    entries: Array<{ id: string; weight: number }>,
    rule: { maxSlots: number; minShare: number; basePriority: number },
  ) => {
    if (entries.length === 0) return;
    entries.sort((a, b) => b.weight - a.weight || a.id.localeCompare(b.id));
    const totalW = entries.reduce((sum, e) => sum + e.weight, 0);
    let picked = 0;
    for (const entry of entries) {
      if (picked >= rule.maxSlots) break;
      const isIncumbent = Boolean(previousAccentIds?.has(entry.id));
      const share = totalW > 0 ? entry.weight / totalW : 0;
      const qualifies =
        entries.length >= 2 &&
        entry.weight > 0 &&
        (share >= rule.minShare || (isIncumbent && share >= rule.minShare * 0.6));
      if (!qualifies) continue;
      promoted.push({
        id: entry.id,
        priority: isIncumbent ? rule.basePriority : rule.basePriority + 1,
        weight: entry.weight,
      });
      picked++;
    }
  };

  promoteBucket(regularByBucket.lan, ACCENT_BUCKET_RULES.lan);
  promoteBucket(regularByBucket.wan, ACCENT_BUCKET_RULES.wan);
  promoteBucket(regularByBucket.local, ACCENT_BUCKET_RULES.local);
  promoteBucket(regularByBucket.destination, ACCENT_BUCKET_RULES.destination);
  promoteBucket(regularByBucket.outbound, ACCENT_BUCKET_RULES.outbound);

  promoted.sort((a, b) => a.priority - b.priority || b.weight - a.weight || a.id.localeCompare(b.id));
  for (const winner of promoted.slice(0, HIGH_WEIGHT_ACCENT_SLOT_COUNT)) {
    protectedIds.add(winner.id);
  }
  return protectedIds;
}

export interface LongTailGroupStats {
  totalRateBps: number;
  totalBytes: number;
}

function ipFromTopologyNodeId(id: string): string | null {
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
function selectWithTierHysteresis(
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

const WAN_BUDGET_TIERS = [6, 8, 12, 16, 20, 24] as const;

/**
 * Computes calm, quantized Col 0 Inbound WAN per-interface card budget coupled to the right-side
 * (Outbound + Destination) vertical span so tall destination bands grant free vertical headroom
 * to WAN peers WITHOUT shrinking global `fitScale` or oscillating across minor 1-row ticks.
 */
function computeHeightCoupledWanBudget(params: {
  availableWidth: number;
  worldHeight: number;
  estimatedRightHeight: number;
  wanIfaceCount: number;
  rowGap: number;
  placementCache?: TopologyPlacementCache;
}): number {
  const { availableWidth, worldHeight, estimatedRightHeight, wanIfaceCount, rowGap, placementCache } = params;
  const baseMinSlots = availableWidth >= 1800 ? 8 : 6;
  const ifaces = Math.max(1, wanIfaceCount);
  const rowPitch = CARD_HEIGHT_BASE + rowGap + 10;
  const frameOverhead = ZONE_FRAME_PAD_TOP + ZONE_FRAME_PAD_BOTTOM + 20;
  // Only expand beyond baseMinSlots when the right side genuinely creates vertical headroom!
  const rightHeadroom = Math.max(0, estimatedRightHeight);
  const perIfaceBudgetHeight = Math.max(
    0,
    (rightHeadroom - (ifaces - 1) * INTER_ZONE_FRAME_GAP) / ifaces - frameOverhead,
  );
  const availRows = Math.floor(perIfaceBudgetHeight / rowPitch);
  // Target column density that fits cleanly in Col 0 without bloating total width or shrinking fitScale.
  const targetCols = availableWidth >= 1800 && availRows >= 7 ? 3 : availableWidth >= 1100 && availRows >= 5 ? 2 : 1;
  // Reserve 1 row if a bottom `+N more` strip may appear, while keeping total WAN height <= rightHeadroom.
  const rawSlots = availRows >= 5 ? availRows * targetCols : baseMinSlots;
  const clamped = Math.max(baseMinSlots, Math.min(24, rawSlots));
  // Quantize to calm discrete tiers (`6/8/12/16/20/24`) so small 1-row fluctuations never churn slots.
  let quantized = baseMinSlots;
  for (const tier of WAN_BUDGET_TIERS) {
    if (tier >= baseMinSlots && tier <= clamped) quantized = tier;
  }
  // Never let WAN budget exceed what fits cleanly inside `max(worldHeight * 0.9, rightHeadroom)`!
  const maxSafeHeight = Math.max(worldHeight * 0.9, rightHeadroom);
  const maxSafeRows = Math.max(3, Math.floor(((maxSafeHeight - (ifaces - 1) * INTER_ZONE_FRAME_GAP) / ifaces - frameOverhead) / rowPitch));
  const maxSafeSlots = Math.max(baseMinSlots, maxSafeRows * Math.max(1, targetCols));
  while (quantized > baseMinSlots && quantized > maxSafeSlots) {
    const prevTier = WAN_BUDGET_TIERS.filter(t => t < quantized && t >= baseMinSlots).at(-1);
    quantized = prevTier ?? baseMinSlots;
  }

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
function chooseAspectBalancedSourceCols(
  cardCount: number,
  targetRows: number,
  availableWidth: number,
  wide3ColMinWidth: number,
): number {
  if (cardCount <= 4) return 1;
  if (cardCount > 24) {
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

function classifySourceZone(node: TopologyNode): "lan" | "local" | "wan" {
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

function mergeTag(a?: string, b?: string): string | undefined {
  if (!a) return b;
  if (!b || a === b) return a;
  return "mixed";
}

function mergeStringLists(a?: readonly string[], b?: readonly string[], cap = 6): string[] | undefined {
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

function mergePorts(a?: readonly TopologyPort[], b?: readonly TopologyPort[], cap = 4): TopologyPort[] | undefined {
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

function edgeWeight(edge: TopologyEdge): number {
  const rate = (edge.upload_rate_bps || 0) + (edge.download_rate_bps || 0);
  const bytes = (edge.upload_bytes || 0) + (edge.download_bytes || 0);
  return Math.max(1, (edge.active_flows || 0) * 1000 + rate + Math.log1p(bytes) * 10);
}

/**
 * Sankey-weighted log-scaled ribbon thickness in [1.5, 9.5]:
 * whisper-thin (1.5px) for quiet/idle flows up to bold translucent ribbons (9-9.5px) for heavy flows.
 */
function computeEdgeThickness(rateBps: number, totalBytes: number, activeFlows: number, maxMetric: number): number {
  const signal = Math.max(0, rateBps) * 2 + Math.max(0, totalBytes) / 64 + Math.max(0, activeFlows) * 256;
  const metric = Math.log1p(signal);
  if (maxMetric <= 0 || metric <= 0) return 1.5;
  const relative = Math.min(1, metric / maxMetric);
  const intensity = Math.min(1, metric / Math.log1p(2_000_000));
  const weight = Math.pow(relative, 1.75) * (0.35 + 0.65 * intensity);
  return Number((1.5 + weight * 8.0).toFixed(2));
}

function fmtNum(n: number): string {
  return Number(n.toFixed(1)).toString();
}

function segmentsToSvgPath(segments: readonly CubicBezierSegment[]): string {
  if (!segments.length) return "";
  const first = segments[0]!;
  let d = `M ${fmtNum(first.x1)} ${fmtNum(first.y1)}`;
  for (const s of segments) {
    const isLine =
      Math.abs(s.cx1 - s.x1) < 0.05 &&
      Math.abs(s.cy1 - s.y1) < 0.05 &&
      Math.abs(s.cx2 - s.x2) < 0.05 &&
      Math.abs(s.cy2 - s.y2) < 0.05;
    if (isLine) {
      d += ` L ${fmtNum(s.x2)} ${fmtNum(s.y2)}`;
    } else {
      d += ` C ${fmtNum(s.cx1)} ${fmtNum(s.cy1)}, ${fmtNum(s.cx2)} ${fmtNum(s.cy2)}, ${fmtNum(s.x2)} ${fmtNum(s.y2)}`;
    }
  }
  return d;
}

function approxSegmentLength(s: CubicBezierSegment): number {
  const chord = Math.hypot(s.x2 - s.x1, s.y2 - s.y1);
  const ctrl =
    Math.hypot(s.cx1 - s.x1, s.cy1 - s.y1) +
    Math.hypot(s.cx2 - s.cx1, s.cy2 - s.cy1) +
    Math.hypot(s.x2 - s.cx2, s.y2 - s.cy2);
  return Math.max(1e-3, (chord + ctrl) * 0.5);
}

// Motion-path distances are measured along the whole link. Preserve the main
// segment and Bézier parameter chosen by arrow collision avoidance.
export function edgeArrowFraction(edge: Pick<LayoutEdge, "segments" | "mainSegmentIndex" | "arrowT">): number {
  let total = 0;
  let anchor = 0;
  for (const [index, seg] of edge.segments.entries()) {
    let previous: Point2D = { x: seg.x1, y: seg.y1 };
    const t = edge.arrowT ?? 0.5;
    for (let step = 1; step <= 12; step++) {
      const point = cubicBezierPoint(seg.x1, seg.y1, seg.cx1, seg.cy1, seg.cx2, seg.cy2, seg.x2, seg.y2, step / 12);
      const length = Math.hypot(point.x - previous.x, point.y - previous.y);
      if (index < edge.mainSegmentIndex) anchor += length;
      else if (index === edge.mainSegmentIndex) anchor += length * Math.max(0, Math.min(1, t * 12 - step + 1));
      total += length;
      previous = point;
    }
  }
  return total ? anchor / total : 0.5;
}

/** Evaluate point & tangent along a multi-segment cubic Bezier chain using arc-length-weighted parameterization. */
export function evaluateSegmentsPoint(
  segments: readonly CubicBezierSegment[],
  t: number,
): { x: number; y: number; dx: number; dy: number } {
  if (segments.length === 1) {
    const s = segments[0]!;
    return cubicBezierPoint(s.x1, s.y1, s.cx1, s.cy1, s.cx2, s.cy2, s.x2, s.y2, Math.max(0, Math.min(1, t)));
  }
  const clamped = Math.max(0, Math.min(1, t));
  let totalLen = 0;
  const lengths = segments.map(s => {
    const l = approxSegmentLength(s);
    totalLen += l;
    return l;
  });
  let target = clamped * totalLen;
  for (let i = 0; i < segments.length; i++) {
    const len = lengths[i]!;
    const seg = segments[i]!;
    if (target <= len || i === segments.length - 1) {
      const localT = len > 0 ? Math.max(0, Math.min(1, target / len)) : 0;
      const pt = cubicBezierPoint(seg.x1, seg.y1, seg.cx1, seg.cy1, seg.cx2, seg.cy2, seg.x2, seg.y2, localT);
      if (Math.hypot(pt.dx, pt.dy) < 1e-4) {
        return { x: pt.x, y: pt.y, dx: seg.x2 - seg.x1, dy: seg.y2 - seg.y1 };
      }
      return pt;
    }
    target -= len;
  }
  const last = segments[segments.length - 1]!;
  return cubicBezierPoint(last.x1, last.y1, last.cx1, last.cy1, last.cx2, last.cy2, last.x2, last.y2, 1);
}

function makeLinearSegment(x1: number, y1: number, x2: number, y2: number): CubicBezierSegment {
  return { x1, y1, cx1: x1, cy1: y1, cx2: x2, cy2: y2, x2, y2 };
}

function computeSegmentMidpoint(seg: CubicBezierSegment, t = 0.5): EdgeMidpoint {
  const pt = cubicBezierPoint(seg.x1, seg.y1, seg.cx1, seg.cy1, seg.cx2, seg.cy2, seg.x2, seg.y2, t);
  const dx = Math.hypot(pt.dx, pt.dy) < 1e-4 ? seg.x2 - seg.x1 : pt.dx;
  const dy = Math.hypot(pt.dx, pt.dy) < 1e-4 ? seg.y2 - seg.y1 : pt.dy;
  return { x: pt.x, y: pt.y, angleRad: Math.atan2(dy, dx) };
}

/**
 * Evaluate a point & tangent offset by `deltaPx` along the main curve segment around `t = 0.5`
 * so paired bidirectional arrowheads sit dead-center on curved Hubble connectors.
 */
export function evaluateEdgeArrowPoint(
  edge: Pick<LayoutEdge, "segments" | "mainSegmentIndex" | "midpoint" | "arrowT">,
  offsetPx: number,
): EdgeMidpoint {
  const seg = edge.segments[edge.mainSegmentIndex] ?? edge.segments[0];
  if (!seg) return edge.midpoint;
  const baseT = edge.arrowT ?? 0.5;
  const center = cubicBezierPoint(seg.x1, seg.y1, seg.cx1, seg.cy1, seg.cx2, seg.cy2, seg.x2, seg.y2, baseT);
  const speed = Math.hypot(center.dx, center.dy);
  const denom = speed > 1 ? speed : approxSegmentLength(seg);
  const dt = denom > 1 ? Math.max(-0.34, Math.min(0.34, offsetPx / denom)) : 0;
  return computeSegmentMidpoint(seg, Math.max(0.06, Math.min(0.94, baseT + dt)));
}

const QUARTER_CIRCLE_KAPPA = 0.55228475;

/**
 * Build an orthogonal rounded Manhattan bus path (`M -> L -> rounded 90° corner -> L -> rounded 90° corner -> L`)
 * through a deterministic vertical bus lane `laneX` (zero steep diagonal bezier X crossings).
 */
export function buildOrthogonalBusPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  laneX?: number,
  cornerRadius = 12,
): HubbleEdgeGeometry {
  const dxRaw = x2 - x1;
  const dyRaw = y2 - y1;
  const absDx = Math.abs(dxRaw);
  const absDy = Math.abs(dyRaw);

  if (absDy < 2 || absDx < 6) {
    const seg = makeLinearSegment(x1, y1, x2, y2);
    const segments = [seg];
    return {
      centerPath: segmentsToSvgPath(segments),
      segments,
      midpoint: computeSegmentMidpoint(seg, 0.5),
      mainSegmentIndex: 0,
      laneX: (x1 + x2) / 2,
      cx1: x1,
      cy1: y1,
      cx2: x2,
      cy2: y2,
    };
  }

  const dirX = dxRaw >= 0 ? 1 : -1;
  const dirY = dyRaw >= 0 ? 1 : -1;
  const minStub = Math.min(18, absDx * 0.22);
  const defaultLane = (x1 + x2) / 2;
  const rawLane = laneX !== undefined && Number.isFinite(laneX) ? laneX : defaultLane;
  const loX = Math.min(x1, x2) + minStub;
  const hiX = Math.max(x1, x2) - minStub;
  const lx = hiX >= loX ? Math.max(loX, Math.min(hiX, rawLane)) : defaultLane;

  const arm1Len = Math.abs(lx - x1);
  const arm2Len = Math.abs(x2 - lx);
  const r = Math.max(
    1.5,
    Math.min(cornerRadius, absDy / 2, Math.max(1.5, arm1Len - 1), Math.max(1.5, arm2Len - 1)),
  );
  const kr = r * QUARTER_CIRCLE_KAPPA;

  const c1StartX = lx - dirX * r;
  const c1EndY = y1 + dirY * r;
  const c2StartY = y2 - dirY * r;
  const c2EndX = lx + dirX * r;

  const segs: CubicBezierSegment[] = [];
  // 1. Horizontal stub-out
  if (Math.abs(c1StartX - x1) > 0.2) {
    segs.push(makeLinearSegment(x1, y1, c1StartX, y1));
  }
  const arm1Idx = segs.length > 0 ? 0 : -1;

  // 2. Corner 1: horizontal -> vertical
  segs.push({
    x1: c1StartX,
    y1,
    cx1: c1StartX + dirX * kr,
    cy1: y1,
    cx2: lx,
    cy2: c1EndY - dirY * kr,
    x2: lx,
    y2: c1EndY,
  });

  // 3. Vertical bus spine
  if (Math.abs(c2StartY - c1EndY) > 0.2) {
    segs.push(makeLinearSegment(lx, c1EndY, lx, c2StartY));
  }

  // 4. Corner 2: vertical -> horizontal
  segs.push({
    x1: lx,
    y1: c2StartY,
    cx1: lx,
    cy1: c2StartY + dirY * kr,
    cx2: c2EndX - dirX * kr,
    cy2: y2,
    x2: c2EndX,
    y2,
  });

  // 5. Horizontal stub-in
  let arm2Idx = -1;
  if (Math.abs(x2 - c2EndX) > 0.2) {
    arm2Idx = segs.length;
    segs.push(makeLinearSegment(c2EndX, y2, x2, y2));
  }

  // Place midpoint & arrowheads on the longer horizontal arm so arrows sit horizontally & clear of vertical bus lanes.
  let mainSegmentIndex: number;
  if (arm1Idx >= 0 && arm2Idx >= 0) {
    mainSegmentIndex = arm2Len >= arm1Len ? arm2Idx : arm1Idx;
  } else if (arm2Idx >= 0) {
    mainSegmentIndex = arm2Idx;
  } else if (arm1Idx >= 0) {
    mainSegmentIndex = arm1Idx;
  } else {
    mainSegmentIndex = Math.floor(segs.length / 2);
  }

  const mainSeg = segs[mainSegmentIndex]!;
  return {
    centerPath: segmentsToSvgPath(segs),
    segments: segs,
    midpoint: computeSegmentMidpoint(mainSeg, 0.5),
    mainSegmentIndex,
    laneX: lx,
    cx1: lx,
    cy1: y1,
    cx2: lx,
    cy2: y2,
  };
}

/**
 * Build a multi-column orthogonal rounded corridor path:
 * `(x1, y1) -> lane1X -> corridorY -> lane2X -> (x2, y2)` with smooth rounded corners (`r = 12px`).
 */
function buildOrthogonalCorridorPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  lane1X: number,
  lane2X: number,
  corridorY: number,
  cornerRadius = 12,
): HubbleEdgeGeometry {
  const pts: Point2D[] = [
    { x: x1, y: y1 },
    { x: lane1X, y: y1 },
    { x: lane1X, y: corridorY },
    { x: lane2X, y: corridorY },
    { x: lane2X, y: y2 },
    { x: x2, y: y2 },
  ];
  // Remove consecutive duplicate points.
  const clean: Point2D[] = [];
  for (const p of pts) {
    const prev = clean[clean.length - 1];
    if (!prev || Math.hypot(p.x - prev.x, p.y - prev.y) > 0.5) {
      clean.push(p);
    }
  }
  if (clean.length <= 2) {
    return buildOrthogonalBusPath(x1, y1, x2, y2, (lane1X + lane2X) / 2, cornerRadius);
  }

  const segs: CubicBezierSegment[] = [];
  let cursor = clean[0]!;
  let corridorSegIndex = -1;
  let longestHorizIdx = 0;
  let longestHorizLen = -1;

  for (let i = 1; i < clean.length - 1; i++) {
    const prev = clean[i - 1]!;
    const curr = clean[i]!;
    const next = clean[i + 1]!;
    const v1x = curr.x - prev.x;
    const v1y = curr.y - prev.y;
    const v2x = next.x - curr.x;
    const v2y = next.y - curr.y;
    const len1 = Math.hypot(v1x, v1y);
    const len2 = Math.hypot(v2x, v2y);
    if (len1 < 0.5 || len2 < 0.5) continue;

    const u1x = v1x / len1;
    const u1y = v1y / len1;
    const u2x = v2x / len2;
    const u2y = v2y / len2;

    // Collinear check
    if (Math.abs(u1x * u2y - u1y * u2x) < 1e-3) {
      continue;
    }

    const r = Math.min(cornerRadius, len1 * 0.45, len2 * 0.45);
    const turnStart: Point2D = { x: curr.x - u1x * r, y: curr.y - u1y * r };
    const turnEnd: Point2D = { x: curr.x + u2x * r, y: curr.y + u2y * r };

    if (Math.hypot(turnStart.x - cursor.x, turnStart.y - cursor.y) > 0.2) {
      const seg = makeLinearSegment(cursor.x, cursor.y, turnStart.x, turnStart.y);
      const idx = segs.length;
      segs.push(seg);
      if (Math.abs(seg.y2 - seg.y1) < 0.5) {
        const hLen = Math.abs(seg.x2 - seg.x1);
        if (Math.abs(seg.y1 - corridorY) < 1 && hLen > 12) corridorSegIndex = idx;
        if (hLen > longestHorizLen) {
          longestHorizLen = hLen;
          longestHorizIdx = idx;
        }
      }
    }

    const kr = r * QUARTER_CIRCLE_KAPPA;
    segs.push({
      x1: turnStart.x,
      y1: turnStart.y,
      cx1: turnStart.x + u1x * kr,
      cy1: turnStart.y + u1y * kr,
      cx2: turnEnd.x - u2x * kr,
      cy2: turnEnd.y - u2y * kr,
      x2: turnEnd.x,
      y2: turnEnd.y,
    });
    cursor = turnEnd;
  }

  const last = clean[clean.length - 1]!;
  if (Math.hypot(last.x - cursor.x, last.y - cursor.y) > 0.2) {
    const seg = makeLinearSegment(cursor.x, cursor.y, last.x, last.y);
    const idx = segs.length;
    segs.push(seg);
    if (Math.abs(seg.y2 - seg.y1) < 0.5) {
      const hLen = Math.abs(seg.x2 - seg.x1);
      if (hLen > longestHorizLen) {
        longestHorizLen = hLen;
        longestHorizIdx = idx;
      }
    }
  }

  const mainSegmentIndex = corridorSegIndex >= 0 ? corridorSegIndex : longestHorizIdx;
  const mainSeg = segs[mainSegmentIndex] ?? segs[0]!;
  return {
    centerPath: segmentsToSvgPath(segs),
    segments: segs,
    midpoint: computeSegmentMidpoint(mainSeg, 0.5),
    mainSegmentIndex,
    laneX: lane1X,
    cx1: lane1X,
    cy1: corridorY,
    cx2: lane2X,
    cy2: corridorY,
  };
}

/**
 * Build a silky horizontal-tangent cubic S-curve (`C`) between two endpoints.
 * Exits and enters with zero vertical slope (C1-smooth join with horizontal stems).
 */
function makeSmoothSCurveSegment(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  tension = 0.48,
  allowVerticalEase = false,
): CubicBezierSegment {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const absDx = Math.abs(dx);
  const absDy = Math.abs(dy);
  if (allowVerticalEase && absDx > 1 && absDy > 1.8 * absDx) {
    const ratio = absDy / absDx;
    const pull = dx * Math.max(tension, 0.56);
    const verticalEase = Math.min(0.18, (ratio - 1.8) * 0.06);
    return {
      x1,
      y1,
      cx1: x1 + pull,
      cy1: y1 + dy * verticalEase,
      cx2: x2 - pull,
      cy2: y2 - dy * verticalEase,
      x2,
      y2,
    };
  }
  const pull = dx * tension;
  return {
    x1,
    y1,
    cx1: x1 + pull,
    cy1: y1,
    cx2: x2 - pull,
    cy2: y2,
    x2,
    y2,
  };
}

/**
 * Build an organic "Merge → Shared Trunk → Fork" bundled S-curve stream:
 * - `fan_in`: silky horizontal-tangent cubic S-curve merging into a shared horizontal confluence spine `(mergeX, y2) -> (x2, y2)`.
 * - `fan_out`: shared horizontal trunk stem `(x1, y1) -> (forkX, y1)` smoothly forking via cubic S-curve into `(x2, y2)`.
 * - `single`: continuous silky horizontal-tangent cubic S-curve (`M x1 y1 C ...`).
 */
export function buildBundledStreamPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  options: {
    mode?: "single" | "fan_in" | "fan_out";
    joinX?: number;
    tension?: number;
  } = {},
): HubbleEdgeGeometry {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const absDx = Math.abs(dx);
  const absDy = Math.abs(dy);
  const tension = options.tension ?? 0.48;

  const mode = options.mode ?? "single";
  const loX = Math.min(x1, x2);
  const hiX = Math.max(x1, x2);

  if (absDy < 1.5 || absDx < 12) {
    if (absDx >= 54 && (mode === "fan_in" || mode === "fan_out")) {
      const dir = dx >= 0 ? 1 : -1;
      const defaultJoin = mode === "fan_in" ? x1 + dx * 0.32 : x1 + dx * 0.68;
      const rawJoin = options.joinX !== undefined && Number.isFinite(options.joinX) ? options.joinX : defaultJoin;
      const minFirst = mode === "fan_in" ? Math.min(40, absDx * 0.28) : Math.min(24, absDx * 0.25);
      const minSecond = mode === "fan_in" ? Math.min(24, absDx * 0.25) : Math.min(40, absDx * 0.28);
      const joinX =
        dir > 0
          ? Math.max(x1 + minFirst, Math.min(x2 - minSecond, rawJoin))
          : Math.min(x1 - minFirst, Math.max(x2 + minSecond, rawJoin));
      const seg1 = makeLinearSegment(x1, y1, joinX, y1);
      const seg2 = makeLinearSegment(joinX, y1, x2, y2);
      const segs = [seg1, seg2];
      const mainSegmentIndex = mode === "fan_in" ? 0 : 1;
      return {
        centerPath: segmentsToSvgPath(segs),
        segments: segs,
        midpoint: computeSegmentMidpoint(segs[mainSegmentIndex]!, 0.5),
        mainSegmentIndex,
        laneX: joinX,
        bundleMode: mode,
        bundleJoinX: joinX,
        cx1: x1,
        cy1: y1,
        cx2: x2,
        cy2: y2,
      };
    }
    const seg = makeLinearSegment(x1, y1, x2, y2);
    return {
      centerPath: segmentsToSvgPath([seg]),
      segments: [seg],
      midpoint: computeSegmentMidpoint(seg, 0.5),
      mainSegmentIndex: 0,
      laneX: (x1 + x2) / 2,
      bundleMode: "single",
      cx1: x1,
      cy1: y1,
      cx2: x2,
      cy2: y2,
    };
  }

  if (mode === "fan_in" && absDx >= 54) {
    const defaultMerge = x1 + dx * 0.32;
    const rawMerge = options.joinX !== undefined && Number.isFinite(options.joinX) ? options.joinX : defaultMerge;
    const minCurveSpan = Math.min(40, absDx * 0.28);
    const minStemSpan = Math.min(24, absDx * 0.25);
    const mergeX =
      dx >= 0
        ? Math.max(x1 + minCurveSpan, Math.min(x2 - minStemSpan, rawMerge))
        : Math.min(x1 - minCurveSpan, Math.max(x2 + minStemSpan, rawMerge));
    const curveSeg = makeSmoothSCurveSegment(x1, y1, mergeX, y2, Math.max(0.48, tension));
    const stemSeg = makeLinearSegment(mergeX, y2, x2, y2);
    const segs = [curveSeg, stemSeg];
    return {
      centerPath: segmentsToSvgPath(segs),
      segments: segs,
      midpoint: computeSegmentMidpoint(curveSeg, 0.5),
      mainSegmentIndex: 0,
      laneX: mergeX,
      bundleMode: "fan_in",
      bundleJoinX: mergeX,
      cx1: curveSeg.cx1,
      cy1: curveSeg.cy1,
      cx2: curveSeg.cx2,
      cy2: curveSeg.cy2,
    };
  }

  if (mode === "fan_out" && absDx >= 54) {
    const defaultFork = x1 + dx * 0.68;
    const rawFork = options.joinX !== undefined && Number.isFinite(options.joinX) ? options.joinX : defaultFork;
    const minStemSpan = Math.min(24, absDx * 0.25);
    const minCurveSpan = Math.min(40, absDx * 0.28);
    const forkX =
      dx >= 0
        ? Math.max(x1 + minStemSpan, Math.min(x2 - minCurveSpan, rawFork))
        : Math.min(x1 - minStemSpan, Math.max(x2 + minCurveSpan, rawFork));
    const stemSeg = makeLinearSegment(x1, y1, forkX, y1);
    const curveSeg = makeSmoothSCurveSegment(forkX, y1, x2, y2, Math.max(0.48, tension));
    const segs = [stemSeg, curveSeg];
    return {
      centerPath: segmentsToSvgPath(segs),
      segments: segs,
      midpoint: computeSegmentMidpoint(curveSeg, 0.5),
      mainSegmentIndex: 1,
      laneX: forkX,
      bundleMode: "fan_out",
      bundleJoinX: forkX,
      cx1: curveSeg.cx1,
      cy1: curveSeg.cy1,
      cx2: curveSeg.cx2,
      cy2: curveSeg.cy2,
    };
  }

  const curveSeg = makeSmoothSCurveSegment(x1, y1, x2, y2, tension, true);
  return {
    centerPath: segmentsToSvgPath([curveSeg]),
    segments: [curveSeg],
    midpoint: computeSegmentMidpoint(curveSeg, 0.5),
    mainSegmentIndex: 0,
    laneX: (loX + hiX) / 2,
    bundleMode: "single",
    cx1: curveSeg.cx1,
    cy1: curveSeg.cy1,
    cx2: curveSeg.cx2,
    cy2: curveSeg.cy2,
  };
}

/**
 * Build a silky C1-smooth obstacle-avoiding S-corridor path:
 * `(x1, y1) --[S-curve]--> (lane1X, corridorY) --[glide]--> (lane2X, corridorY) --[S-curve]--> (x2, y2)`
 * Zero sharp 90-degree PCB elbows!
 */
function buildSmoothCorridorPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  lane1X: number,
  lane2X: number,
  corridorY: number,
): HubbleEdgeGeometry {
  const dirX = x2 >= x1 ? 1 : -1;
  const span = Math.abs(x2 - x1);
  if (span < 40) {
    return buildBundledStreamPath(x1, y1, x2, y2, { mode: "single" });
  }

  // Reserve generous horizontal entry/exit ramp spans (>= 48px when space permits, scaled by vertical step)
  // so steep corridor transitions maintain smooth curvature (R_min >= 24px) without pinched elbows.
  const entryMinStep = Math.min(Math.max(48, Math.abs(corridorY - y1) * 0.7), span * 0.42);
  const exitMinStep = Math.min(Math.max(48, Math.abs(y2 - corridorY) * 0.7), span * 0.42);
  let l1 =
    dirX > 0
      ? Math.max(x1 + entryMinStep, Math.min(x2 - exitMinStep, lane1X))
      : Math.min(x1 - entryMinStep, Math.max(x2 + exitMinStep, lane1X));
  let l2 =
    dirX > 0
      ? Math.max(l1, Math.min(x2 - exitMinStep, lane2X))
      : Math.min(l1, Math.max(x2 + exitMinStep, lane2X));
  if (dirX > 0 && l2 < l1) {
    const mid = (l1 + l2) / 2;
    l1 = mid;
    l2 = mid;
  } else if (dirX < 0 && l2 > l1) {
    const mid = (l1 + l2) / 2;
    l1 = mid;
    l2 = mid;
  }

  const segs: CubicBezierSegment[] = [];
  if (Math.abs(corridorY - y1) < 1) {
    segs.push(makeLinearSegment(x1, y1, l1, corridorY));
  } else {
    segs.push(makeSmoothSCurveSegment(x1, y1, l1, corridorY, 0.56));
  }

  let corridorSegIndex = -1;
  if (Math.abs(l2 - l1) > 1) {
    corridorSegIndex = segs.length;
    segs.push(makeLinearSegment(l1, corridorY, l2, corridorY));
  }

  if (Math.abs(y2 - corridorY) < 1) {
    segs.push(makeLinearSegment(l2, corridorY, x2, y2));
  } else {
    segs.push(makeSmoothSCurveSegment(l2, corridorY, x2, y2, 0.56));
  }

  const mainSegmentIndex =
    corridorSegIndex >= 0 && Math.abs(l2 - l1) >= 24
      ? corridorSegIndex
      : segs.reduce((bestIdx, seg, idx) => (approxSegmentLength(seg) > approxSegmentLength(segs[bestIdx]!) ? idx : bestIdx), 0);
  const mainSeg = segs[mainSegmentIndex] ?? segs[0]!;
  return {
    centerPath: segmentsToSvgPath(segs),
    segments: segs,
    midpoint: computeSegmentMidpoint(mainSeg, 0.5),
    mainSegmentIndex,
    laneX: l1,
    cx1: l1,
    cy1: corridorY,
    cx2: l2,
    cy2: corridorY,
  };
}

/**
 * Build a silky horizontal-tangent bundled S-curve connector (organic river stream).
 */
export function buildHubbleEdgePath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  laneX?: number,
  mode: "single" | "fan_in" | "fan_out" = "single",
): HubbleEdgeGeometry {
  return buildBundledStreamPath(x1, y1, x2, y2, { mode, joinX: laneX });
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

interface ContractedGraph {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  edgePolicyLabels: Map<string, string[]>;
  nodePolicyLabels: Map<string, string[]>;
}

/**
 * Contract `source -> policy -> outbound` chains cleanly into direct `source -> outbound` edges
 * while retaining matched policy/rule labels and ports on both edges and connected outbound cards.
 */
function contractPolicyColumn(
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

function buildCompactFooterTags(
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
function computeCompactCardSize(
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
function relaxVerticalSlots(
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
function enforceZeroCardOverlap(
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

function normalizeRuleKey(raw: string): string {
  return formatRuleCompact(raw).toLowerCase();
}

function formatClusterDominantRule(raw: string, hubLabel?: string): string {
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

function formatTrunkSummaryPill(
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

/**
 * Deterministic Hubble Compound Cluster Topology Layout:
 * - Zero wires slicing through card grids!
 * - High fan-out Outbound hubs (> 4 exclusive destinations) pack their destinations inside a sleek
 *   dashed Destination Cluster Frame (`via <hub>`) with a 100% wire-free 2/3/4-col grid and ONE bold
 *   horizontal Hubble Trunk Connector.
 * - Balanced Source Zone: `LAN` (> 6 -> 2-col + trunk, <= 6 -> 1-col direct) & `Local` (> 4 -> 2-col + trunk, <= 4 -> 1-col direct).
 * - Self-contained Outbound Hub Cards (236px wide, NO stretched dashed Outbounds box) aligned squarely
 *   to the vertical center of their own Destination Cluster Frame.
 * - Dominant rule deduplication: omits redundant cluster-dominant rule footers from member cards.
 * - Mathematical 2D AABB overlap-separation pass guaranteeing >= 14px clearance between ALL non-dragged cards.
 */
export function computeTopologyLayout(
  response: Pick<TopologyResponse, "nodes" | "edges" | "contracted_edges" | "interfaces" | "inbound_probes"> | null | undefined,
  options: TopologyLayoutOptions = {},
): TopologyLayout {
  const showPolicy = options.showPolicy ?? false;
  const destGroupBy: TopologyDestGroupBy = options.destGroupBy ?? "outbound";

  const availableWidth = options.availableWidth ?? 960;
  const availableHeight = options.availableHeight ?? 680;
  const zoomScale = options.zoomScale ?? 1;
  const rowGap = Math.max(MIN_CARD_CLEARANCE, options.rowGap ?? SUBGRID_GAP_Y);
  const paddingX = options.paddingX ?? DEFAULT_PADDING_X;
  const paddingY = options.paddingY ?? DEFAULT_PADDING_Y;
  const expandedColumns = options.expandedColumns ?? new Set<TopologyColumn>();
  const pinnedNodeIds = new Set([...(options.pinnedNodeIds ?? []), ...(options.anchorNodeIds ?? [])]);

  const colWidths: Record<TopologyColumn, number> = {
    source: options.nodeWidth ?? CARD_WIDTH_SOURCE,
    policy: options.nodeWidth ?? CARD_WIDTH_POLICY,
    mitm: options.nodeWidth ?? CARD_WIDTH_MITM,
    outbound: options.nodeWidth ?? CARD_WIDTH_OUTBOUND,
    destination: options.nodeWidth ?? CARD_WIDTH_DEST,
  };
  const defaultBudget = computeViewportItemBudget(availableWidth, availableHeight, zoomScale);

  const limitForColumn = (column: TopologyColumn): number => {
    if (options.maxPerTier?.[column] !== undefined) {
      return Math.max(2, options.maxPerTier[column]!);
    }
    if (options.maxPerColumn !== undefined) {
      return Math.max(2, options.maxPerColumn);
    }
    return defaultBudget[column];
  };

  if (!response?.nodes?.length) {
    const emptyActiveColumns: TopologyColumn[] = showPolicy
      ? ["source", "policy", "outbound", "destination"]
      : [...DEFAULT_TOPOLOGY_COLUMNS];
    const emptyChannelGap = options.columnGap ?? (showPolicy ? 124 : threeColumnGap(availableWidth));
    let cursorX = paddingX;
    const emptyColumns: LayoutColumnHeader[] = emptyActiveColumns.map((column, colIndex) => {
      const w = colWidths[column];
      const header: LayoutColumnHeader = {
        column,
        colIndex,
        title: COLUMN_TITLES[column],
        x: cursorX,
        y: paddingY,
        width: w,
        height: 160,
        visibleCount: 0,
        totalCount: 0,
        hiddenCount: 0,
      };
      cursorX += w + emptyChannelGap;
      return header;
    });
    const totalW =
      paddingX * 2 +
      emptyActiveColumns.reduce((sum, col) => sum + colWidths[col], 0) +
      Math.max(0, emptyActiveColumns.length - 1) * emptyChannelGap;

    return {
      showPolicy,
      destGroupBy,
      rowGap,
      activeColumns: emptyActiveColumns,
      columnWidths: colWidths,
      groups: [],
      nodes: [],
      edges: [],
      trunks: [],
      sharedStems: [],
      logicalEdges: [],
      nodeById: new Map(),
      edgeById: new Map(),
      trunkById: new Map(),
      logicalEdgeById: new Map(),
      columns: emptyColumns,
      gridCols: emptyActiveColumns.length,
      occupied: { x: 0, y: 0, width: 0, height: 0 },
      bounds: { width: totalW, height: paddingY * 2 + 180 },
    };
  }

  const filteredResponse = options.hideInbound
    ? (() => {
        const keepNodes = response.nodes.filter(
          n =>
            n.direction !== "inbound" &&
            n.kind !== "inbound" &&
            n.origin !== "wan" &&
            !isInboundWanPeerNode(n) &&
            !isInboundCollapsedNode(n),
        );
        const keepIds = new Set(keepNodes.map(n => n.id));
        const filterEdges = (edges?: TopologyEdge[]) =>
          (edges ?? []).filter(e => e.direction !== "inbound" && keepIds.has(e.source) && keepIds.has(e.target));
        const edges = filterEdges(response.edges);
        const contractedEdges = response.contracted_edges && filterEdges(response.contracted_edges);
        const connectedIds = new Set<string>();
        for (const list of [edges, contractedEdges ?? []]) {
          for (const edge of list) {
            connectedIds.add(edge.source);
            connectedIds.add(edge.target);
          }
        }
        return {
          ...response,
          nodes: keepNodes.filter(n => n.kind !== "collapsed" || connectedIds.has(n.id)),
          edges,
          contracted_edges: contractedEdges,
        };
      })()
    : response;

  const graph: ContractedGraph = showPolicy
    ? {
        nodes: filteredResponse.nodes,
        edges: filteredResponse.edges,
        edgePolicyLabels: new Map(),
        nodePolicyLabels: new Map(),
      }
    : contractPolicyColumn(filteredResponse);
  const { nodes: workingNodes, edges: workingEdges } =
    options.focusNodeIds?.size || options.focusEdgeId
      ? isolateTopologySubgraph(graph, { nodeIds: options.focusNodeIds, edgeId: options.focusEdgeId })
      : graph;
  const { edgePolicyLabels, nodePolicyLabels } = graph;

  // Include `"mitm"` column strictly on demand — zero wasted space when no MITM flows exist!
  // Also omit empty `"outbound"` column when ONLY local MITM (`mitm:gateway -> Destination`) flows exist.
  const hasMitmColumn = workingNodes.some(n => n.column === "mitm");
  const hasOutboundColumn = workingNodes.some(n => n.column === "outbound") || !hasMitmColumn;
  const activeColumns: TopologyColumn[] = [
    "source",
    ...(showPolicy ? (["policy"] as const) : []),
    ...(hasMitmColumn ? (["mitm"] as const) : []),
    ...(hasOutboundColumn ? (["outbound"] as const) : []),
    "destination",
  ];
  const channelGap =
    options.columnGap ?? (showPolicy && hasMitmColumn ? 108 : showPolicy || hasMitmColumn ? 124 : threeColumnGap(availableWidth));

  const colIndexMap = new Map<TopologyColumn, number>();
  activeColumns.forEach((col, idx) => colIndexMap.set(col, idx));

  // 1. Partition nodes into active tiers & detect common local DNS suffix for sources.
  const rawByCol: TopologyNode[][] = activeColumns.map(() => []);
  const coolingByCol: TopologyNode[][] = activeColumns.map(() => []);
  const coolingNodeIds = options.coolingNodeIds;
  for (const node of workingNodes) {
    const colIdx = colIndexMap.get(node.column as TopologyColumn);
    if (colIdx === undefined) continue;
    const columns = coolingNodeIds?.has(node.id) ? coolingByCol : rawByCol;
    columns[colIdx]!.push(node);
  }

  const sourceColIdx = colIndexMap.get("source") ?? 0;
  const localDomainSuffix = detectCommonLocalSuffix(
    (rawByCol[sourceColIdx] ?? []).filter(n => n.kind === "device").map(n => n.label),
  );

  const remap = new Map<string, string>();
  const collapsedMembers = new Map<string, string[]>();
  const bucketCounts = new Map<string, number>();
  const foldedSitesMeta = new Map<string, { site: string; subdomains: FoldedSubdomainEntry[] }>();
  const keptByCol: TopologyNode[][] = activeColumns.map(() => []);
  const colTotals: { total: number; hidden: number }[] = activeColumns.map(() => ({ total: 0, hidden: 0 }));

  // Pre-identify protected accent & semantic nodes BEFORE folding, bare-IP bucketing, or Top-K truncation
  // so high-weight accented, MITM, Blocked, DNAT, pinned, and focused cards are NEVER folded or evicted.
  const protectedAccentIds = identifyProtectedAccentNodes(rawByCol.flat(), {
    pinnedNodeIds,
    focusNodeIds: options.focusNodeIds,
    dnatBadgesByNodeId: options.dnatBadgesByNodeId,
  });

  const preWorldWidth = availableWidth / packingScale(availableWidth, zoomScale);
  const preWorldHeight = availableHeight / packingScale(availableWidth, zoomScale);
  let estimatedRightHeight = 0;

  if (options.placementCache) {
    options.placementCache.tick = (options.placementCache.tick ?? 0) + 1;
    const expandedKey = [
      options.expandedSites?.size ? [...options.expandedSites].sort().join(",") : "",
      options.expandedBridges?.size ? `bridges:${[...options.expandedBridges].sort().join(",")}` : "",
    ].join("|");
    if (
      options.placementCache.expandedSitesKey !== undefined &&
      options.placementCache.expandedSitesKey !== expandedKey
    ) {
      // Explicit site expand/collapse action: smoothly reflow neighboring cards & shelves to make clean room
      // for the nested dashed site subframe (or reclaim space cleanly on collapse).
      options.placementCache.geoShelfPlans?.clear();
      options.placementCache.bandHeights?.clear();
      options.placementCache.slotTables?.clear();
    }
    options.placementCache.expandedSitesKey = expandedKey;
  }

  // Precompute incoming parent signature per destination node so subdomain & P2P folding
  // NEVER merges hosts routed through different outbound hubs (e.g. direct vs proxy).
  const rawDstParents = new Map<string, Set<string>>();
  for (const edge of workingEdges) {
    if (coolingNodeIds?.has(edge.source) || coolingNodeIds?.has(edge.target)) continue;
    let set = rawDstParents.get(edge.target);
    if (!set) {
      set = new Set();
      rawDstParents.set(edge.target, set);
    }
    set.add(edge.source);
  }
  const parentSignature = (nodeId: string): string => {
    const parents = rawDstParents.get(nodeId);
    if (!parents || parents.size === 0) return "";
    return [...parents].sort().join(",");
  };

  // Process right-side columns (destination / outbound / mitm / policy) BEFORE `"source"` so Col 0 Inbound WAN
  // gets an accurate height-coupled vertical budget from the post-folding destination & outbound bands!
  const budgetColOrder = activeColumns
    .map((col, idx) => ({ col, idx }))
    .sort((a, b) => (a.col === "source" ? 1 : 0) - (b.col === "source" ? 1 : 0))
    .map(entry => entry.idx);

  for (const colIdx of budgetColOrder) {
    const column = activeColumns[colIdx]!;
    const maxItems = limitForColumn(column);
    const rawList = rawByCol[colIdx]!;
    const coolingNodes = coolingByCol[colIdx]!;

    let candidateList = rawList;

    // 1a. Same-Site Subdomain Folding (eTLD+1): group sibling subdomains routed through the
    // same outbound hub(s) into ONE rich site card (`chatgpt.com` with `+2 sub` badge).
    // Strictly skips folding any explicitly protected (pinned/focused/MITM/Blocked) subdomain OR
    // genuinely standout high-weight accented outlier (`>= 2.5x` average destination weight)!
    if (column === "destination" && options.foldSubdomains && !expandedColumns.has("destination")) {
      const expandedSites = options.expandedSites;
      const groupsByParentAndSite = new Map<string, { site: string; parentSig: string; members: TopologyNode[] }>();
      const parentSigsBySite = new Map<string, Set<string>>();
      const passthrough: TopologyNode[] = [];
      let totalDstWeight = 0;
      let regularDstCount = 0;
      for (const n of candidateList) {
        if (n.kind === "collapsed") continue;
        totalDstWeight += nodeTrafficWeight(n);
        regularDstCount++;
      }
      const avgDstWeight = regularDstCount > 0 ? totalDstWeight / regularDstCount : 0;

      for (const node of candidateList) {
        const isExplicitlyProtected =
          pinnedNodeIds.has(node.id) ||
          Boolean(options.focusNodeIds?.has(node.id)) ||
          Boolean(options.dnatBadgesByNodeId?.has(node.id)) ||
          (node.mitm_flows ?? 0) > 0 ||
          (node.blocked_flows ?? 0) > 0;
        const isStandoutAccented =
          protectedAccentIds.has(node.id) &&
          avgDstWeight > 0 &&
          nodeTrafficWeight(node) >= avgDstWeight * 2.5;
        if (
          node.kind !== "domain" ||
          isExplicitlyProtected ||
          isStandoutAccented
        ) {
          passthrough.push(node);
          continue;
        }
        const site = extractRegistrableSite(node.label, localDomainSuffix);
        if (!site || expandedSites?.has(site)) {
          passthrough.push(node);
          continue;
        }
        const pSig = parentSignature(node.id);
        const key = `${pSig}|${site}`;
        let group = groupsByParentAndSite.get(key);
        if (!group) {
          group = { site, parentSig: pSig, members: [] };
          groupsByParentAndSite.set(key, group);
        }
        group.members.push(node);
        let sigs = parentSigsBySite.get(site);
        if (!sigs) {
          sigs = new Set();
          parentSigsBySite.set(site, sigs);
        }
        sigs.add(pSig);
      }

      let foldedAny = false;
      const foldedList: TopologyNode[] = [...passthrough];
      for (const { site, parentSig, members } of groupsByParentAndSite.values()) {
        if (members.length < 2) {
          foldedList.push(members[0]!);
          continue;
        }
        foldedAny = true;
        const sortedMembers = [...members].sort(compareNodesByActivity);
        const multiParentSite = (parentSigsBySite.get(site)?.size ?? 1) > 1;
        const hubTag = multiParentSite && parentSig
          ? `@${encodeURIComponent(parentSig)}`
          : "";
        const siteId = `dst:site:${site}${hubTag}`;
        const geoLead = sortedMembers.find(m => m.geo?.country_code)?.geo;
        const leadCC = extractCountryCode(sortedMembers[0]!) ?? (geoLead?.country_code?.toUpperCase());

        const siteNode: TopologyNode = {
          id: siteId,
          column: "destination",
          kind: "domain",
          label: site,
          sublabel: leadCC ? `${leadCC} · ${sortedMembers.length} hosts` : `${sortedMembers.length} hosts`,
          ...(geoLead ? { geo: { ...geoLead } } : {}),
          active_flows: 0,
          total_flows: 0,
          blocked_flows: 0,
          mitm_flows: 0,
          upload_bytes: 0,
          download_bytes: 0,
          upload_rate_bps: 0,
          download_rate_bps: 0,
          collapsed_count: sortedMembers.length,
        };

        const memberIds: string[] = [];
        const subdomains: FoldedSubdomainEntry[] = [];
        const ruleTagCounts = new Map<string, number>();

        for (const m of sortedMembers) {
          remap.set(m.id, siteId);
          memberIds.push(m.id);
          const rateBps = (m.upload_rate_bps || 0) + (m.download_rate_bps || 0);
          const totalBytes = (m.upload_bytes || 0) + (m.download_bytes || 0);
          subdomains.push({
            id: m.id,
            label: m.label,
            activeFlows: m.active_flows || 0,
            totalFlows: m.total_flows || 0,
            rateBps,
            bytes: totalBytes,
          });
          siteNode.active_flows += m.active_flows || 0;
          siteNode.total_flows += m.total_flows || 0;
          siteNode.blocked_flows = (siteNode.blocked_flows || 0) + (m.blocked_flows || 0);
          siteNode.mitm_flows = (siteNode.mitm_flows || 0) + (m.mitm_flows || 0);
          siteNode.upload_bytes += m.upload_bytes || 0;
          siteNode.download_bytes += m.download_bytes || 0;
          siteNode.upload_rate_bps += m.upload_rate_bps || 0;
          siteNode.download_rate_bps += m.download_rate_bps || 0;
          siteNode.ports = mergePorts(siteNode.ports, m.ports);
          if (m.tags?.length) {
            for (const rawTag of m.tags) {
              const trimmed = rawTag.trim();
              if (/^(?:rule|policy):/i.test(trimmed) || trimmed.includes("->")) {
                ruleTagCounts.set(trimmed, (ruleTagCounts.get(trimmed) ?? 0) + 1);
              }
            }
          }
        }
        if (ruleTagCounts.size > 0) {
          siteNode.tags = [...ruleTagCounts.entries()]
            .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
            .slice(0, 2)
            .map(([tag]) => tag);
        }
        collapsedMembers.set(siteId, memberIds);
        bucketCounts.set(siteId, sortedMembers.length);
        foldedSitesMeta.set(siteId, { site, subdomains });
        foldedList.push(siteNode);
      }
      if (foldedAny) candidateList = foldedList;
    }

    // 1b. Genuine Long-Tail Bare-IP Aggregation (Col 3 Destinations):
    // - Never folds protected accent/MITM/Blocked/pinned/focused cards, private/LAN IPs, head/body peers
    //   (>= 5% rate/byte share), meaningful volume (>= 2 KiB/s or >= 16 KiB), or multi-flow peers (>= 3 active / >= 6 total).
    // - Only aggregates when there is an actual long-tail crowd (>= 3 genuine long-tail IPs, or >= 2 when overflowing).
    if (column === "destination" && !expandedColumns.has("destination")) {
      const bareIps: TopologyNode[] = [];
      const nonBareIps: TopologyNode[] = [];
      let dstTotalRateBps = 0;
      let dstTotalBytes = 0;
      for (const node of candidateList) {
        dstTotalRateBps += (node.upload_rate_bps || 0) + (node.download_rate_bps || 0);
        dstTotalBytes += (node.upload_bytes || 0) + (node.download_bytes || 0);
        if (node.kind !== "collapsed" && (node.kind === "ip" || isIpLiteral(node.label))) {
          bareIps.push(node);
        } else {
          nonBareIps.push(node);
        }
      }

      const overflowBare = candidateList.length > maxItems && bareIps.length >= 4;
      if (overflowBare || options.foldSubdomains) {
        const stats = { totalRateBps: dstTotalRateBps, totalBytes: dstTotalBytes };
        const foldableBare = bareIps.filter(node => isGenuineLongTailIp(node, stats, protectedAccentIds));
        if (foldableBare.length >= (overflowBare ? 2 : 3)) {
          foldableBare.sort(compareNodesByActivity);
          const foldingIds = new Set(foldableBare.map(node => node.id));
          const keptIndividualBare = bareIps.filter(node => !foldingIds.has(node.id));
          const byGroup = new Map<string, { cc?: string; parentSig: string; members: TopologyNode[] }>();
          for (const ipNode of foldableBare) {
            const cc = extractCountryCode(ipNode);
            const geoKey = cc ?? "other";
            const pSig = options.foldSubdomains ? parentSignature(ipNode.id) : "";
            const groupKey = pSig ? `${pSig}|${geoKey}` : geoKey;
            let entry = byGroup.get(groupKey);
            if (!entry) {
              entry = { cc, parentSig: pSig, members: [] };
              byGroup.set(groupKey, entry);
            }
            entry.members.push(ipNode);
          }

          const bucketed: TopologyNode[] = [...nonBareIps, ...keptIndividualBare];
          const promotedIpBuckets = options.placementCache
            ? (options.placementCache.promotedIpBuckets ??= new Set<string>())
            : null;
          const activePromotedKeys = new Set<string>();

          // Roll up ephemeral 1-2 IP low-activity public countries into ONE calm `Other · Direct IPs (N)`
          // card per route parent so long-tail BitTorrent/P2P countries never flicker 70+ times/18s.
          const mergedGroups: Array<{
            cc?: string;
            isOtherPublic?: boolean;
            countryCount?: number;
            parentSig: string;
            members: TopologyNode[];
          }> = [];
          const tinyPublicByParent = new Map<
            string,
            Array<{ cc: string; parentSig: string; members: TopologyNode[] }>
          >();

          for (const entry of byGroup.values()) {
            const { cc, parentSig, members } = entry;
            if (cc) {
              const promoteKey = `${parentSig}|${cc}`;
              const groupRate = members.reduce(
                (sum, m) => sum + (m.upload_rate_bps || 0) + (m.download_rate_bps || 0),
                0,
              );
              const isMajor =
                members.length >= 3 ||
                groupRate >= 50_000 ||
                (members.length >= 2 && Boolean(promotedIpBuckets?.has(promoteKey)));
              if (isMajor) {
                activePromotedKeys.add(promoteKey);
                promotedIpBuckets?.add(promoteKey);
                mergedGroups.push(entry);
              } else {
                let list = tinyPublicByParent.get(parentSig);
                if (!list) {
                  list = [];
                  tinyPublicByParent.set(parentSig, list);
                }
                list.push({ cc, parentSig, members });
              }
            } else if (!overflowBare && members.length < 3) {
              for (const m of members) bucketed.push(m);
            } else {
              mergedGroups.push(entry);
            }
          }

          if (promotedIpBuckets) {
            for (const key of [...promotedIpBuckets]) {
              if (!key.startsWith("in:") && !activePromotedKeys.has(key)) promotedIpBuckets.delete(key);
            }
          }

          for (const [parentSig, tinyList] of tinyPublicByParent) {
            const totalTinyMembers = tinyList.reduce((sum, t) => sum + t.members.length, 0);
            if (tinyList.length >= 2 && (overflowBare || totalTinyMembers >= 3)) {
              const allMembers = tinyList.flatMap(t => t.members);
              mergedGroups.push({
                cc: undefined,
                isOtherPublic: true,
                countryCount: tinyList.length,
                parentSig,
                members: allMembers,
              });
            } else if (!overflowBare) {
              for (const t of tinyList) {
                for (const m of t.members) bucketed.push(m);
              }
            } else {
              for (const t of tinyList) {
                mergedGroups.push(t);
              }
            }
          }

          const mergedParentSigsByGeo = new Map<string, Set<string>>();
          for (const g of mergedGroups) {
            const gk = g.cc ?? (g.isOtherPublic ? "OTHER_PUBLIC" : "other");
            let sigs = mergedParentSigsByGeo.get(gk);
            if (!sigs) {
              sigs = new Set();
              mergedParentSigsByGeo.set(gk, sigs);
            }
            sigs.add(g.parentSig);
          }

          for (const { cc, isOtherPublic, countryCount, parentSig, members } of mergedGroups) {
            const geoKey = cc ?? (isOtherPublic ? "OTHER_PUBLIC" : "other");
            const splitSuffix =
              parentSig && (mergedParentSigsByGeo.get(geoKey)?.size ?? 1) > 1
                ? `@${encodeURIComponent(parentSig)}`
                : "";
            const bucketId = `dst:ipgroup:${geoKey}${splitSuffix}`;
            const bucketLabel = `${cc ?? "Other"} · Direct IPs (${members.length})`;
            const bucketNode: TopologyNode = {
              id: bucketId,
              column: "destination",
              kind: "country",
              label: bucketLabel,
              sublabel: isOtherPublic
                ? `${countryCount ?? 2} countries · ${members.length} bare IPs`
                : `${members.length} bare IP${members.length === 1 ? "" : "s"}`,
              ...(cc ? { geo: { country_code: cc } } : {}),
              active_flows: 0,
              total_flows: 0,
              blocked_flows: 0,
              mitm_flows: 0,
              upload_bytes: 0,
              download_bytes: 0,
              upload_rate_bps: 0,
              download_rate_bps: 0,
              collapsed_count: members.length,
            };
            const memberIds: string[] = [];
            const ruleTagCounts = new Map<string, number>();
            for (const m of members) {
              remap.set(m.id, bucketId);
              memberIds.push(m.id);
              bucketNode.active_flows += m.active_flows || 0;
              bucketNode.total_flows += m.total_flows || 0;
              bucketNode.blocked_flows = (bucketNode.blocked_flows || 0) + (m.blocked_flows || 0);
              bucketNode.mitm_flows = (bucketNode.mitm_flows || 0) + (m.mitm_flows || 0);
              bucketNode.upload_bytes += m.upload_bytes || 0;
              bucketNode.download_bytes += m.download_bytes || 0;
              bucketNode.upload_rate_bps += m.upload_rate_bps || 0;
              bucketNode.download_rate_bps += m.download_rate_bps || 0;
              bucketNode.ports = mergePorts(bucketNode.ports, m.ports);
              if (m.tags?.length) {
                for (const rawTag of m.tags) {
                  const trimmed = rawTag.trim();
                  if (/^(?:rule|policy):/i.test(trimmed) || trimmed.includes("->")) {
                    ruleTagCounts.set(trimmed, (ruleTagCounts.get(trimmed) ?? 0) + 1);
                  }
                }
              }
              if (!bucketNode.geo?.country_name && m.geo?.country_name && bucketNode.geo) {
                bucketNode.geo = { ...bucketNode.geo, country_name: m.geo.country_name };
              }
            }
            if (ruleTagCounts.size > 0) {
              const topRuleTags = [...ruleTagCounts.entries()]
                .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
                .slice(0, 2)
                .map(([tag]) => tag);
              bucketNode.tags = topRuleTags;
            }
            collapsedMembers.set(bucketId, memberIds);
            bucketCounts.set(bucketId, members.length);
            bucketed.push(bucketNode);
          }
          candidateList = bucketed;
        }
      }
    }

    const frozenIds = options.frozenColumnOrder?.[column];
    const frozenRank = frozenIds?.length
      ? new Map<string, number>(frozenIds.map((id, idx) => [id, idx]))
      : null;

    const sortByStickyOrder = (a: TopologyNode, b: TopologyNode): number => {
      const aCollapsed = a.kind === "collapsed" ? 1 : 0;
      const bCollapsed = b.kind === "collapsed" ? 1 : 0;
      if (aCollapsed !== bCollapsed) return aCollapsed - bCollapsed;
      if (frozenRank) {
        const ra = frozenRank.get(a.id);
        const rb = frozenRank.get(b.id);
        if (ra !== undefined && rb !== undefined) return ra - rb;
        if (ra !== undefined) return -1;
        if (rb !== undefined) return 1;
      }
      return compareNodesByActivity(a, b);
    };

    // 1c. Independent Col 0 (Inbound WAN) vs Col 1 (LAN/Local) budgeting:
    // - Height-coupled dynamic WAN budget (`6/8/12/16/20/24` quantized & ratchet-cooled) mirrors
    //   the natural vertical span of right-side Destinations without shrinking global `fitScale`.
    // - Genuine long-tail inbound bare IPs aggregate calmly into `in:ipgroup:<iface>:<cc>` / `OTHER_PUBLIC`
    //   while strictly protecting accented/high-weight/MITM/Blocked/DNAT/pinned/head peers.
    // - Uses Tier + Hysteresis incumbency selection so live Tier-1 WAN peers IMMEDIATELY displace dead idle incumbents!
    const keptWanNodes: TopologyNode[] = [];
    let wanTotalCount = 0;
    let wanHiddenCount = 0;
    if (column === "source") {
      // Estimate right-side (Outbound + Destination) vertical span from already-budgeted columns!
      const dstIdx = colIndexMap.get("destination");
      const outIdx = colIndexMap.get("outbound");
      const keptDst = dstIdx !== undefined ? (keptByCol[dstIdx] ?? []) : [];
      const keptOut = outIdx !== undefined ? (keptByCol[outIdx] ?? []) : [];
      const dstRegularPre = keptDst.filter(n => n.kind !== "collapsed" && !coolingNodeIds?.has(n.id));
      const outRegularPre = keptOut.filter(n => n.kind !== "collapsed" && !coolingNodeIds?.has(n.id));
      const estDstCols = Math.max(
        2,
        Math.min(6, Math.floor((preWorldWidth - 680) / (CARD_WIDTH_DEST + SUBGRID_GAP_X))),
      );
      const bandMemberCounts = new Map<string, number>();
      for (const d of dstRegularPre) {
        const origIds = collapsedMembers.get(d.id);
        const sampleId = origIds?.[0] ?? d.id;
        const pSig = parentSignature(sampleId) || "shared";
        bandMemberCounts.set(pSig, (bandMemberCounts.get(pSig) ?? 0) + 1);
      }
      let estDstHeight = 0;
      let bandIdx = 0;
      const dstRowPitch = CARD_HEIGHT_BASE + rowGap + 12;
      for (const count of bandMemberCounts.values()) {
        if (bandIdx > 0) estDstHeight += INTER_ZONE_FRAME_GAP;
        const colsInBand = Math.min(estDstCols, Math.max(1, count));
        const rowsInBand = Math.ceil(count / colsInBand);
        estDstHeight +=
          ZONE_FRAME_PAD_TOP +
          ZONE_FRAME_PAD_BOTTOM +
          rowsInBand * dstRowPitch;
        bandIdx++;
      }
      if (keptDst.some(n => n.kind === "collapsed")) {
        estDstHeight += CARD_HEIGHT_BASE + rowGap;
      }
      const estOutHeight =
        outRegularPre.length * (CARD_HEIGHT_BASE + rowGap) +
        Math.max(0, outRegularPre.length - 1) * 20;
      estimatedRightHeight = Math.max(estDstHeight, estOutHeight);

      const wanByIface = new Map<string, TopologyNode[]>();
      const wanPreCollapsedByIface = new Map<string, TopologyNode[]>();
      const internalCandidates: TopologyNode[] = [];
      for (const node of candidateList) {
        if (isInboundCollapsedNode(node)) {
          const iface = node.interface?.trim() || "";
          let arr = wanPreCollapsedByIface.get(iface);
          if (!arr) {
            arr = [];
            wanPreCollapsedByIface.set(iface, arr);
          }
          arr.push(node);
          wanTotalCount += node.collapsed_count || 1;
        } else if (isInboundWanPeerNode(node)) {
          const iface = node.interface?.trim() || "";
          let list = wanByIface.get(iface);
          if (!list) {
            list = [];
            wanByIface.set(iface, list);
          }
          list.push(node);
          wanTotalCount += 1;
        } else {
          internalCandidates.push(node);
        }
      }
      // When there is a single concrete WAN interface (e.g. `pppoe-wan`), absorb any un-interfaced
      // `collapsed:inbound` tail directly into that WAN zone instead of spawning a second `0 shown` box!
      if (wanPreCollapsedByIface.has("") && !wanByIface.has("") && wanByIface.size === 1) {
        const onlyWanIface = wanByIface.keys().next().value!;
        const targetArr = wanPreCollapsedByIface.get(onlyWanIface) ?? [];
        for (const orphan of wanPreCollapsedByIface.get("")!) {
          targetArr.push(orphan.interface ? orphan : { ...orphan, interface: onlyWanIface });
        }
        wanPreCollapsedByIface.set(onlyWanIface, targetArr);
        wanPreCollapsedByIface.delete("");
      }
      const allWanIfaces = new Set([...wanByIface.keys(), ...wanPreCollapsedByIface.keys()]);
      const maxWanPerIface = computeHeightCoupledWanBudget({
        availableWidth,
        worldHeight: preWorldHeight,
        estimatedRightHeight,
        wanIfaceCount: allWanIfaces.size,
        rowGap,
        placementCache: options.placementCache,
      });

      const promotedWanIpBuckets = options.placementCache
        ? (options.placementCache.promotedIpBuckets ??= new Set<string>())
        : null;
      const activePromotedWanKeys = new Set<string>();

      for (const iface of allWanIfaces) {
        let members = wanByIface.get(iface) ?? [];
        const preCollapsed = wanPreCollapsedByIface.get(iface) ?? [];

        // 1c-i. Genuine Long-Tail Inbound Bare-IP Aggregation (`in:ipgroup:<iface>:<cc>` / `OTHER_PUBLIC`):
        if (!expandedColumns.has("source") && members.length >= 3) {
          let wanRateSum = 0;
          let wanBytesSum = 0;
          for (const m of members) {
            wanRateSum += (m.upload_rate_bps || 0) + (m.download_rate_bps || 0);
            wanBytesSum += (m.upload_bytes || 0) + (m.download_bytes || 0);
          }
          for (const pc of preCollapsed) {
            wanRateSum += (pc.upload_rate_bps || 0) + (pc.download_rate_bps || 0);
            wanBytesSum += (pc.upload_bytes || 0) + (pc.download_bytes || 0);
          }
          const wanGroupStats: LongTailGroupStats = { totalRateBps: wanRateSum, totalBytes: wanBytesSum };
          const longTailWan: TopologyNode[] = [];
          const keptDirectWan: TopologyNode[] = [];
          for (const m of members) {
            if (isGenuineLongTailIp(m, wanGroupStats, protectedAccentIds)) {
              longTailWan.push(m);
            } else {
              keptDirectWan.push(m);
            }
          }
          const overflowWan = members.length > maxWanPerIface || preCollapsed.length > 0;
          if (longTailWan.length >= 3 || (overflowWan && longTailWan.length >= 2)) {
            const byCountry = new Map<string, { cc?: string; members: TopologyNode[] }>();
            for (const m of longTailWan) {
              const cc = extractCountryCode(m);
              const key = cc ?? "OTHER_PUBLIC";
              let entry = byCountry.get(key);
              if (!entry) {
                entry = { cc, members: [] };
                byCountry.set(key, entry);
              }
              entry.members.push(m);
            }
            const mergedWanGroups: Array<{
              cc?: string;
              isOtherPublic?: boolean;
              countryCount?: number;
              members: TopologyNode[];
            }> = [];
            const tinyCountries: Array<{ cc: string; members: TopologyNode[] }> = [];
            let unknownCountryMembers: TopologyNode[] = [];

            for (const entry of byCountry.values()) {
              if (entry.cc) {
                const promoteKey = `in:${iface}|${entry.cc}`;
                const isMajor =
                  entry.members.length >= 3 ||
                  (entry.members.length >= 2 && Boolean(promotedWanIpBuckets?.has(promoteKey)));
                if (isMajor) {
                  activePromotedWanKeys.add(promoteKey);
                  promotedWanIpBuckets?.add(promoteKey);
                  mergedWanGroups.push(entry);
                } else {
                  tinyCountries.push({ cc: entry.cc, members: entry.members });
                }
              } else {
                unknownCountryMembers = entry.members;
              }
            }

            const combinedOtherMembers = [
              ...tinyCountries.flatMap(t => t.members),
              ...unknownCountryMembers,
            ];
            if (combinedOtherMembers.length >= 3 || (overflowWan && combinedOtherMembers.length >= 2)) {
              mergedWanGroups.push({
                cc: undefined,
                isOtherPublic: true,
                countryCount: tinyCountries.length + (unknownCountryMembers.length > 0 ? 1 : 0),
                members: combinedOtherMembers,
              });
            } else {
              keptDirectWan.push(...combinedOtherMembers);
            }

            if (mergedWanGroups.length > 0) {
              const nextMembers: TopologyNode[] = [...keptDirectWan];
              for (const g of mergedWanGroups) {
                const bucketId = `in:ipgroup:${iface}:${g.cc ?? "OTHER_PUBLIC"}`;
                const bucketLabel = g.cc
                  ? `${g.cc} · Inbound IPs (${g.members.length})`
                  : `Other · Inbound IPs (${g.members.length})`;
                const bucketSublabel = g.cc
                  ? `${g.members.length} long-tail IP${g.members.length === 1 ? "" : "s"}`
                  : `${Math.max(1, g.countryCount ?? 1)} ${
                      (g.countryCount ?? 1) === 1 ? "region" : "regions"
                    } · ${g.members.length} IPs`;
                const bucketNode: TopologyNode = {
                  id: bucketId,
                  column: "source",
                  kind: "inbound",
                  origin: "wan",
                  direction: "inbound",
                  ...(iface ? { interface: iface } : {}),
                  label: bucketLabel,
                  sublabel: bucketSublabel,
                  ...(g.cc ? { geo: { country_code: g.cc } } : {}),
                  active_flows: 0,
                  total_flows: 0,
                  blocked_flows: 0,
                  mitm_flows: 0,
                  upload_bytes: 0,
                  download_bytes: 0,
                  upload_rate_bps: 0,
                  download_rate_bps: 0,
                  collapsed_count: g.members.length,
                };
                const memberIds: string[] = [];
                for (const m of g.members) {
                  remap.set(m.id, bucketId);
                  memberIds.push(m.id);
                  bucketNode.active_flows += m.active_flows || 0;
                  bucketNode.total_flows += m.total_flows || 0;
                  bucketNode.blocked_flows = (bucketNode.blocked_flows || 0) + (m.blocked_flows || 0);
                  bucketNode.mitm_flows = (bucketNode.mitm_flows || 0) + (m.mitm_flows || 0);
                  bucketNode.upload_bytes += m.upload_bytes || 0;
                  bucketNode.download_bytes += m.download_bytes || 0;
                  bucketNode.upload_rate_bps += m.upload_rate_bps || 0;
                  bucketNode.download_rate_bps += m.download_rate_bps || 0;
                  bucketNode.ports = mergePorts(bucketNode.ports, m.ports);
                  if (!bucketNode.geo?.country_name && m.geo?.country_name && bucketNode.geo) {
                    bucketNode.geo = { ...bucketNode.geo, country_name: m.geo.country_name };
                  }
                }
                collapsedMembers.set(bucketId, memberIds);
                bucketCounts.set(bucketId, g.members.length);
                nextMembers.push(bucketNode);
              }
              members = nextMembers;
            }
          }
        }

        if (expandedColumns.has("source") || (members.length <= maxWanPerIface && preCollapsed.length === 0)) {
          keptWanNodes.push(...[...members].sort(sortByStickyOrder), ...preCollapsed);
          for (const pc of preCollapsed) wanHiddenCount += pc.collapsed_count || 1;
          continue;
        }

        // 1c-ii. Tier + Hysteresis WAN selection (zero idle-lock: Tier-1 live peers IMMEDIATELY replace idle incumbents!):
        const sortedByActivity = [...members].sort(compareNodesByActivity);
        const keepCount = Math.max(1, maxWanPerIface - 1);
        const pinCount = members.filter(n => pinnedNodeIds.has(n.id)).length;
        const wanIpBuckets = sortedByActivity.filter(
          n => n.id.startsWith("in:ipgroup:") && (n.collapsed_count ?? 0) >= 3 && !protectedAccentIds.has(n.id),
        );
        const reservedWanBuckets = keepCount >= 6 ? wanIpBuckets.slice(0, 2) : [];
        const keptWan = selectWithTierHysteresis(
          sortedByActivity,
          Math.max(keepCount, pinCount),
          frozenRank,
          pinnedNodeIds,
          protectedAccentIds,
          reservedWanBuckets,
        ).sort(sortByStickyOrder);
        const keptWanSet = new Set(keptWan.map(n => n.id));
        const tailWan = sortedByActivity.filter(n => !keptWanSet.has(n.id));
        keptWanNodes.push(...keptWan);
        const allTail = [...tailWan, ...preCollapsed];
        if (allTail.length === 0) continue;
        if (tailWan.length === 0 && preCollapsed.length === 1) {
          keptWanNodes.push(preCollapsed[0]!);
          wanHiddenCount += preCollapsed[0]!.collapsed_count || 1;
          continue;
        }
        const collapsedWanId = iface ? `collapsed:wan:${iface}` : "collapsed:wan";
        const hiddenCount = allTail.reduce(
          (sum, m) => sum + (bucketCounts.get(m.id) ?? (m.kind === "collapsed" ? m.collapsed_count || 1 : 1)),
          0,
        );
        const collapsedWan: TopologyNode = {
          id: collapsedWanId,
          column: "source",
          kind: "collapsed",
          origin: "wan",
          direction: "inbound",
          ...(iface ? { interface: iface } : {}),
          label: `+${hiddenCount} more`,
          collapsed_count: hiddenCount,
          active_flows: 0,
          total_flows: 0,
          blocked_flows: 0,
          mitm_flows: 0,
          upload_bytes: 0,
          download_bytes: 0,
          upload_rate_bps: 0,
          download_rate_bps: 0,
        };
        const tailIds: string[] = [];
        for (const m of allTail) {
          remap.set(m.id, collapsedWanId);
          const nested = collapsedMembers.get(m.id);
          if (nested) {
            for (const origId of nested) {
              remap.set(origId, collapsedWanId);
              tailIds.push(origId);
            }
          } else {
            tailIds.push(m.id);
          }
          collapsedWan.active_flows += m.active_flows || 0;
          collapsedWan.total_flows += m.total_flows || 0;
          collapsedWan.blocked_flows = (collapsedWan.blocked_flows || 0) + (m.blocked_flows || 0);
          collapsedWan.mitm_flows = (collapsedWan.mitm_flows || 0) + (m.mitm_flows || 0);
          collapsedWan.upload_bytes += m.upload_bytes || 0;
          collapsedWan.download_bytes += m.download_bytes || 0;
          collapsedWan.upload_rate_bps += m.upload_rate_bps || 0;
          collapsedWan.download_rate_bps += m.download_rate_bps || 0;
        }
        collapsedMembers.set(collapsedWanId, tailIds);
        keptWanNodes.push(collapsedWan);
        wanHiddenCount += hiddenCount;
      }

      if (promotedWanIpBuckets) {
        for (const key of [...promotedWanIpBuckets]) {
          if (key.startsWith("in:") && !activePromotedWanKeys.has(key)) promotedWanIpBuckets.delete(key);
        }
      }
      for (const node of coolingNodes) {
        if (!isInboundWanPeerNode(node)) continue;
        const iface = node.interface?.trim() || "";
        const shown = keptWanNodes.filter(n => (n.interface?.trim() || "") === iface).length;
        if (expandedColumns.has("source") || pinnedNodeIds.has(node.id) || shown < maxWanPerIface) {
          keptWanNodes.push(node);
        }
      }
      candidateList = internalCandidates;
    }

    // Use spare display slots for cooling cards without folding them into current traffic.
    const expanded = expandedColumns.has(column) && options.maxPerTier?.[column] === undefined;
    const coolingRegular = coolingNodes.filter(node => !isInboundWanPeerNode(node));
    const withCooling = (nodes: TopologyNode[]): TopologyNode[] => {
      const shown = [...nodes];
      for (const node of coolingRegular) {
        if (expanded || pinnedNodeIds.has(node.id) || shown.length < maxItems) shown.push(node);
      }
      return [...shown, ...keptWanNodes];
    };

    const byActivity = [...candidateList].sort(compareNodesByActivity);
    const preCollapsed = byActivity.filter(n => n.kind === "collapsed");
    const regular = byActivity.filter(n => n.kind !== "collapsed");
    const preHidden = preCollapsed.reduce((sum, n) => sum + (n.collapsed_count || 1), 0);
    const regularEntityCount = regular.reduce((sum, n) => sum + (bucketCounts.get(n.id) ?? 1), 0);
    const totalCount = regularEntityCount + preHidden + wanTotalCount;

    if (expanded || regular.length + preCollapsed.length <= maxItems) {
      keptByCol[colIdx] = withCooling([...regular.sort(sortByStickyOrder), ...preCollapsed]);
      colTotals[colIdx] = { total: totalCount, hidden: preHidden + wanHiddenCount };
      continue;
    }

    const keepSlots = Math.max(1, maxItems - 1);
    const ipBuckets = regular.filter(
      node =>
        !protectedAccentIds.has(node.id) &&
        column === "destination" &&
        node.id.startsWith("dst:ipgroup:") &&
        (node.collapsed_count ?? 0) >= 3,
    );
    // Reserve up to 2 slots for already-aggregated multi-IP country buckets (e.g. `CN · Direct IPs (40)`)
    // when budget allows so direct bare-IP traffic stays visible instead of getting double-collapsed.
    const reservedBuckets = keepSlots >= 6 ? ipBuckets.slice(0, 2) : [];
    const allowProtectedOverflow =
      options.maxPerColumn === undefined && options.maxPerTier?.[column] === undefined;
    const kept = selectWithTierHysteresis(
      regular,
      keepSlots,
      frozenRank,
      pinnedNodeIds,
      protectedAccentIds,
      reservedBuckets,
      allowProtectedOverflow,
    ).sort(sortByStickyOrder);
    const keptSet = new Set(kept.map(n => n.id));
    const tail = regular.filter(n => !keptSet.has(n.id));
    const allCollapsedSource = [...tail, ...preCollapsed];

    if (!allCollapsedSource.length) {
      keptByCol[colIdx] = withCooling(kept);
      colTotals[colIdx] = { total: totalCount, hidden: wanHiddenCount };
      continue;
    }

    const collapsedId = `collapsed:${column}`;
    const hiddenCount = allCollapsedSource.reduce(
      (sum, n) => sum + (bucketCounts.get(n.id) ?? (n.kind === "collapsed" ? n.collapsed_count || 1 : 1)),
      0,
    );
    const aggregated: TopologyNode = {
      id: collapsedId,
      column,
      kind: "collapsed",
      label: `+${hiddenCount} more`,
      sublabel: "Click to expand",
      active_flows: 0,
      total_flows: 0,
      blocked_flows: 0,
      mitm_flows: 0,
      upload_bytes: 0,
      download_bytes: 0,
      upload_rate_bps: 0,
      download_rate_bps: 0,
      collapsed_count: hiddenCount,
    };

    const memberIds: string[] = [];
    for (const node of allCollapsedSource) {
      remap.set(node.id, collapsedId);
      const nested = collapsedMembers.get(node.id);
      if (nested) {
        for (const origId of nested) {
          remap.set(origId, collapsedId);
          memberIds.push(origId);
        }
      } else {
        memberIds.push(node.id);
      }
      aggregated.active_flows += node.active_flows || 0;
      aggregated.total_flows += node.total_flows || 0;
      aggregated.blocked_flows = (aggregated.blocked_flows || 0) + (node.blocked_flows || 0);
      aggregated.mitm_flows = (aggregated.mitm_flows || 0) + (node.mitm_flows || 0);
      aggregated.upload_bytes += node.upload_bytes || 0;
      aggregated.download_bytes += node.download_bytes || 0;
      aggregated.upload_rate_bps += node.upload_rate_bps || 0;
      aggregated.download_rate_bps += node.download_rate_bps || 0;
    }

    collapsedMembers.set(collapsedId, memberIds);
    keptByCol[colIdx] = withCooling([...kept, aggregated]);
    colTotals[colIdx] = { total: totalCount, hidden: hiddenCount + wanHiddenCount };
  }

  // 2. Remap & merge edges cleanly per (src, dst) pair, preserving both rules AND ports!
  const keptNodeSet = new Set<string>();
  for (const list of keptByCol) {
    for (const n of list) keptNodeSet.add(n.id);
  }

  const mergedEdgesMap = new Map<string, TopologyEdge>();
  const mergedPolicyLabels = new Map<string, string[]>();

  for (const rawEdge of workingEdges) {
    if (coolingNodeIds?.has(rawEdge.source) || coolingNodeIds?.has(rawEdge.target)) continue;
    const src = remap.get(rawEdge.source) ?? rawEdge.source;
    const dst = remap.get(rawEdge.target) ?? rawEdge.target;
    if (src === dst || !keptNodeSet.has(src) || !keptNodeSet.has(dst)) continue;
    const id = `${src}->${dst}`;
    const rawPolicies = edgePolicyLabels.get(`${rawEdge.source}->${rawEdge.target}`);
    if (rawPolicies?.length) {
      let destLabels = mergedPolicyLabels.get(id);
      if (!destLabels) {
        destLabels = [];
        mergedPolicyLabels.set(id, destLabels);
      }
      for (const lbl of rawPolicies) {
        if (!destLabels.includes(lbl)) destLabels.push(lbl);
      }
    }

    const existing = mergedEdgesMap.get(id);
    if (!existing) {
      mergedEdgesMap.set(id, {
        ...rawEdge,
        id,
        source: src,
        target: dst,
        rules: mergeStringLists(rawEdge.rules, undefined),
        ports: mergePorts(rawEdge.ports, undefined),
      });
      continue;
    }
    existing.active_flows += rawEdge.active_flows || 0;
    existing.total_flows += rawEdge.total_flows || 0;
    existing.blocked_flows = (existing.blocked_flows || 0) + (rawEdge.blocked_flows || 0);
    existing.mitm_flows = (existing.mitm_flows || 0) + (rawEdge.mitm_flows || 0);
    existing.upload_bytes += rawEdge.upload_bytes || 0;
    existing.download_bytes += rawEdge.download_bytes || 0;
    existing.upload_rate_bps += rawEdge.upload_rate_bps || 0;
    existing.download_rate_bps += rawEdge.download_rate_bps || 0;
    existing.verdict = mergeTag(existing.verdict, rawEdge.verdict) as TopologyEdge["verdict"];
    existing.datapath = mergeTag(existing.datapath, rawEdge.datapath) as TopologyEdge["datapath"];
    existing.rules = mergeStringLists(existing.rules, rawEdge.rules);
    existing.ports = mergePorts(existing.ports, rawEdge.ports);
    if (rawEdge.latency_ms !== undefined) {
      existing.latency_ms =
        existing.latency_ms !== undefined ? (existing.latency_ms + rawEdge.latency_ms) / 2 : rawEdge.latency_ms;
    }
  }

  const activeEdges = [...mergedEdgesMap.values()];
  if (coolingNodeIds?.size) {
    for (const edge of workingEdges) {
      if (!coolingNodeIds.has(edge.source) && !coolingNodeIds.has(edge.target)) continue;
      if (!keptNodeSet.has(edge.source) || !keptNodeSet.has(edge.target)) continue;
      activeEdges.push({
        ...edge,
        total_flows: 0,
        blocked_flows: 0,
        mitm_flows: 0,
        upload_bytes: 0,
        download_bytes: 0,
        ports: undefined,
      });
    }
  }

  // 3. Weighted barycenter crossing minimization (2 forward-backward sweeps), preserving LAN / Local source contiguity.
  const outgoing = new Map<string, { neighbor: string; weight: number }[]>();
  const incoming = new Map<string, { neighbor: string; weight: number }[]>();
  for (const edge of activeEdges) {
    const w = edgeWeight(edge);
    let out = outgoing.get(edge.source);
    if (!out) {
      out = [];
      outgoing.set(edge.source, out);
    }
    out.push({ neighbor: edge.target, weight: w });

    let inc = incoming.get(edge.target);
    if (!inc) {
      inc = [];
      incoming.set(edge.target, inc);
    }
    inc.push({ neighbor: edge.source, weight: w });
  }

  const initialRank = new Map<string, number>();
  for (const list of keptByCol) {
    list.forEach((node, idx) => initialRank.set(node.id, idx));
  }

  const orderByCol: TopologyNode[][] = keptByCol.map((list, cIdx) => {
    const column = activeColumns[cIdx]!;
    if (column === "source" && !options.frozenColumnOrder?.source?.length) {
      const lan = list.filter(n => n.kind !== "collapsed" && classifySourceZone(n) === "lan");
      const local = list.filter(n => n.kind !== "collapsed" && classifySourceZone(n) === "local");
      const wan = list.filter(n => n.kind !== "collapsed" && classifySourceZone(n) === "wan");
      const collapsed = list.filter(n => n.kind === "collapsed");
      return [...lan, ...local, ...wan, ...collapsed];
    }
    return [...list];
  });

  function positionMap(colIdx: number): Map<string, number> {
    const map = new Map<string, number>();
    orderByCol[colIdx]!.forEach((node, idx) => map.set(node.id, idx));
    return map;
  }

  function reorderColumn(colIdx: number, neighborColIdx: number, direction: "incoming" | "outgoing") {
    const column = activeColumns[colIdx]!;
    if (options.frozenColumnOrder?.[column]?.length) return;
    const list = orderByCol[colIdx]!;
    if (list.length <= 1) return;
    const neighborPos = positionMap(neighborColIdx);
    const adj = direction === "incoming" ? incoming : outgoing;

    const scores = new Map<string, number>();
    list.forEach((node, currentIndex) => {
      if (node.kind === "collapsed") {
        scores.set(node.id, Number.POSITIVE_INFINITY);
        return;
      }
      const links = adj.get(node.id);
      if (!links?.length) {
        scores.set(node.id, currentIndex);
        return;
      }
      let weightedSum = 0;
      let totalWeight = 0;
      for (const link of links) {
        const pos = neighborPos.get(link.neighbor);
        if (pos === undefined) continue;
        weightedSum += pos * link.weight;
        totalWeight += link.weight;
      }
      scores.set(node.id, totalWeight > 0 ? weightedSum / totalWeight : currentIndex);
    });

    list.sort((a, b) => {
      if (column === "source") {
        const zoneRank = (n: TopologyNode) => {
          if (n.kind === "collapsed") return 3;
          const z = classifySourceZone(n);
          return z === "lan" ? 0 : z === "local" ? 1 : 2;
        };
        const aZone = zoneRank(a);
        const bZone = zoneRank(b);
        if (aZone !== bZone) return aZone - bZone;
      }
      const sa = scores.get(a.id) ?? 0;
      const sb = scores.get(b.id) ?? 0;
      if (Math.abs(sa - sb) > 1e-6) return sa - sb;
      return (initialRank.get(a.id) ?? 0) - (initialRank.get(b.id) ?? 0);
    });
  }

  for (let pass = 0; pass < 2; pass++) {
    for (let colIdx = 1; colIdx < activeColumns.length; colIdx++) {
      reorderColumn(colIdx, colIdx - 1, "incoming");
    }
    for (let colIdx = activeColumns.length - 2; colIdx >= 0; colIdx--) {
      reorderColumn(colIdx, colIdx + 1, "outgoing");
    }
  }

  // Format clean display labels (strip repetitive local DNS suffix on source devices; compact rule cards).
  const knownLabels = options.placementCache
    ? (options.placementCache.knownLabels ??= new Map<string, string>())
    : null;
  const formatDisplay = (node: TopologyNode): { displayLabel: string; displaySublabel?: string } => {
    if (node.column === "source" && node.kind === "device") {
      let rawLabel = node.label;
      if (options.placementCache) {
        if (!isRawAddressLabel(rawLabel)) {
          rememberKnownLabel(options.placementCache, node.id, rawLabel);
        } else {
          const cachedLabel = knownLabels?.get(node.id);
          if (cachedLabel) rawLabel = cachedLabel;
        }
      }
      const { compact, strippedSuffix } = stripLocalDnsSuffix(rawLabel, localDomainSuffix);
      if (strippedSuffix) {
        return {
          displayLabel: compact,
          displaySublabel: node.sublabel || strippedSuffix.replace(/^\./, ""),
        };
      }
      if (rawLabel !== node.label) {
        return { displayLabel: rawLabel, displaySublabel: node.sublabel || node.label };
      }
    }
    if (node.id === "mitm:gateway" || node.column === "mitm") {
      return {
        displayLabel:
          node.label && node.label.toLowerCase() !== "mitm" ? node.label : "MITM · L7 & Plugins",
        displaySublabel: node.sublabel || "TLS decrypt & inspect",
      };
    }
    if (node.column === "policy" && node.kind === "rule") {
      const readable = formatRuleReadable(node.label);
      if (readable) return { displayLabel: readable, displaySublabel: node.sublabel };
    }
    return { displayLabel: node.label, displaySublabel: node.sublabel };
  };

  // Detect non-adjacent skip edges that actually skip over Policy (MITM-skip edges route organically around mitm:gateway).
  const hasInboundWanNodes = (orderByCol[sourceColIdx] ?? []).some(
    n => isInboundWanPeerNode(n) || isInboundCollapsedNode(n),
  );
  const nodeColLookup = new Map<string, number>();
  orderByCol.forEach((list, cIdx) => {
    for (const n of list) {
      const shiftedCol = hasInboundWanNodes
        ? isInboundWanPeerNode(n) || isInboundCollapsedNode(n)
          ? 0
          : cIdx + 1
        : cIdx;
      nodeColLookup.set(n.id, shiftedCol);
    }
  });
  const policyIdxForSkip = colIndexMap.get("policy") !== undefined
    ? colIndexMap.get("policy")! + (hasInboundWanNodes ? 1 : 0)
    : undefined;
  let skipEdgeCount = 0;
  for (const edge of activeEdges) {
    const sc = nodeColLookup.get(edge.source);
    const tc = nodeColLookup.get(edge.target);
    if (sc === undefined || tc === undefined || Math.abs(tc - sc) <= 1) continue;
    if (policyIdxForSkip !== undefined && sc < policyIdxForSkip && tc > policyIdxForSkip) {
      skipEdgeCount++;
    }
  }
  const bypassHeadroom = skipEdgeCount > 0 ? Math.min(54, 22 + skipEdgeCount * 8) : 0;

  // Index Linux interface hierarchy metadata (`topology.interfaces`) for interface zoning & Linux bridge expansion.
  type TopologyIface = NonNullable<TopologyResponse["interfaces"]>[number];
  const ifaceByName = new Map<string, TopologyIface>();
  const ifaceByIndex = new Map<number, TopologyIface>();
  for (const iface of filteredResponse.interfaces ?? []) {
    if (iface.name) ifaceByName.set(iface.name, iface);
    if (iface.ifindex > 0) ifaceByIndex.set(iface.ifindex, iface);
  }
  const resolveBridgeMetadata = (ifaceName: string, members: readonly TopologyNode[]) => {
    const info = ifaceByName.get(ifaceName);
    const portNames = new Set<string>();
    for (const m of members) {
      const bp = m.bridge_port?.trim();
      if (bp) portNames.add(bp);
    }
    if (info?.bridge_ports?.length) {
      for (const idx of info.bridge_ports) {
        const portIface = ifaceByIndex.get(idx);
        if (portIface?.name) portNames.add(portIface.name);
      }
    }
    for (const candidate of filteredResponse.interfaces ?? []) {
      if (
        (candidate.master_name && candidate.master_name === ifaceName) ||
        (info && info.ifindex > 0 && candidate.master_ifindex === info.ifindex)
      ) {
        if (candidate.name) portNames.add(candidate.name);
      }
    }
    const isBridge = info?.kind === "bridge" || (info?.bridge_ports?.length ?? 0) > 0 || portNames.size > 0;
    return {
      isBridge,
      portCount: portNames.size,
      kind: info?.kind,
    };
  };

  // Reserve source width before choosing the destination grid. Once card heights are
  // known, stacked source groups may use fewer columns within this budget.
  const srcList = orderByCol[sourceColIdx] ?? [];
  const lanNodes = srcList.filter(n => n.kind !== "collapsed" && classifySourceZone(n) === "lan");
  const localNodes = srcList.filter(n => n.kind !== "collapsed" && classifySourceZone(n) === "local");
  const wanNodes = srcList.filter(n => n.kind !== "collapsed" && classifySourceZone(n) === "wan");
  const srcCollapsed = srcList.filter(n => n.kind === "collapsed");

  const worldWidth = availableWidth / packingScale(availableWidth, zoomScale);
  const worldHeight = availableHeight / packingScale(availableWidth, zoomScale);
  const targetRightHeight = Math.max(worldHeight * 0.85, estimatedRightHeight);
  const sourceRowPitch = CARD_HEIGHT_BASE + rowGap + 10;
  const targetWanRows = Math.max(4, Math.floor((targetRightHeight - 80) / sourceRowPitch));
  const estLocalRows = localNodes.length > 0 ? Math.min(4, Math.ceil(localNodes.length / 2)) + 1 : 0;
  const targetLanRows = Math.max(4, targetWanRows - estLocalRows);

  const rawMaxLanCols = chooseAspectBalancedSourceCols(lanNodes.length, targetLanRows, availableWidth, 1400);
  const rawMaxLocalCols = chooseAspectBalancedSourceCols(localNodes.length, Math.max(4, Math.floor(targetWanRows * 0.45)), availableWidth, 1600);
  const rawMaxWanCols = chooseAspectBalancedSourceCols(wanNodes.length, targetWanRows, availableWidth, 1600);
  let maxLanCols = rawMaxLanCols;
  let maxLocalCols = rawMaxLocalCols;
  let maxWanCols = rawMaxWanCols;
  if (options.placementCache) {
    const tick = options.placementCache.tick ?? 0;
    const prevSrc = options.placementCache.sourceGridCols;
    const sameWidth = Boolean(prevSrc && Math.abs(prevSrc.availableWidth - availableWidth) <= 60);
    const nextLan = latchGridCols(sameWidth ? prevSrc?.lan : undefined, rawMaxLanCols, tick);
    const nextLocal = latchGridCols(sameWidth ? prevSrc?.local : undefined, rawMaxLocalCols, tick);
    const nextWan = latchGridCols(sameWidth ? prevSrc?.wan : undefined, rawMaxWanCols, tick);
    options.placementCache.sourceGridCols = {
      availableWidth,
      lan: nextLan,
      local: nextLocal,
      wan: nextWan,
    };
    maxLanCols = nextLan.cols;
    maxLocalCols = nextLocal.cols;
    maxWanCols = nextWan.cols;
  }

  // Identify Destination Compound Clusters BEFORE sizing cards so dominant-rule footer deduplication
  // shrinks redundant 82px cards cleanly to sleek 62px cards!
  const outboundColIdx = colIndexMap.get("outbound");
  const dstColIdx = colIndexMap.get("destination");
  const outOrder = outboundColIdx !== undefined ? orderByCol[outboundColIdx] ?? [] : [];
  const outRegular = outOrder.filter(n => n.kind !== "collapsed");
  const outCollapsed = outOrder.filter(n => n.kind === "collapsed");
  const mitmColIdx = colIndexMap.get("mitm");
  const gateways = mitmColIdx === undefined ? [] : orderByCol[mitmColIdx]!.filter(n => n.kind !== "collapsed");
  const routeParents = [...outRegular, ...gateways];
  const parentIds = new Set(routeParents.map(n => n.id));

  const dstList = dstColIdx !== undefined ? orderByCol[dstColIdx] ?? [] : [];
  const dstRegular = dstList.filter(n => n.kind !== "collapsed");
  const dstCollapsed = dstList.filter(n => n.kind === "collapsed");

  const parentsByDest = new Map(dstList.map(n => [
    n.id, new Set((incoming.get(n.id) ?? []).map(link => link.neighbor)),
  ]));
  const exclusiveByHub = new Map<string, TopologyNode[]>();
  const sharedDsts: TopologyNode[] = [];
  for (const dst of dstRegular) {
    const parents = parentsByDest.get(dst.id)!;
    const hubId = parents.values().next().value;
    if (parents.size === 1 && hubId !== undefined && parentIds.has(hubId)) {
      let list = exclusiveByHub.get(hubId);
      if (!list) {
        list = [];
        exclusiveByHub.set(hubId, list);
      }
      list.push(dst);
    } else {
      sharedDsts.push(dst);
    }
  }

  const isSmallFocus = Boolean(options.focusNodeIds?.size && dstRegular.length <= 8);

  interface DestClusterPlan {
    hubId?: string;
    frameId: string;
    label: string;
    clustered: boolean;
    framed: boolean;
    members: TopologyNode[];
    collapsedNodes: TopologyNode[];
    hiddenCount: number;
    dominantRule?: string;
    dominantRuleKey?: string;
    egressInterface?: string;
    semantic: EdgeSemantic;
    subCols: number;
  }

  interface DestGeoPlan {
    id: string;
    geoCode: string;
    label: string;
    members: TopologyNode[];
    semantic: EdgeSemantic;
    subCols: number;
    trunked: boolean;
    masonryCol: 0 | 1;
  }

  const destClusterPlans: DestClusterPlan[] = [];
  const geoClusterPlans: DestGeoPlan[] = [];
  const clusteredHubIds = new Set<string>();
  const destToClusterId = new Map<string, string>();
  const destToGeoFrameId = new Map<string, string>();
  const dominantRuleKeyByNode = new Map<string, string>();
  const attachedCollapsedIds = new Set<string>();

  // A gateway whose traffic terminates at its destinations is a peer of the
  // outbounds. Only a gateway forwarding to an outbound needs a separate lane.
  const parallelGateways = gateways.length > 0 && hasOutboundColumn &&
    destGroupBy === "outbound" && gateways.every(g => (outgoing.get(g.id) ?? []).every(l => parentsByDest.has(l.neighbor)));
  const dstCardW = colWidths.destination;
  if (destGroupBy === "geo") {
    const byGeo = new Map<string, { label: string; isPrivate: boolean; members: TopologyNode[] }>();
    for (const dst of dstRegular) {
      const info = classifyDestGeoGroup(dst);
      let entry = byGeo.get(info.key);
      if (!entry) {
        entry = { label: info.label, isPrivate: info.isPrivate, members: [] };
        byGeo.set(info.key, entry);
      }
      entry.members.push(dst);
    }

    const geoEntries = [...byGeo.entries()].map(([geoCode, info]) => {
      let totalRate = 0;
      let totalActive = 0;
      let totalBytes = 0;
      let totalFlows = 0;
      let hasMitm = false;
      let hasBlock = false;
      let hasDirect = false;
      let hasProxy = false;

      for (const m of info.members) {
        totalRate += (m.upload_rate_bps || 0) + (m.download_rate_bps || 0);
        totalActive += m.active_flows || 0;
        totalBytes += (m.upload_bytes || 0) + (m.download_bytes || 0);
        totalFlows += m.total_flows || 0;
        for (const link of incoming.get(m.id) ?? []) {
          const edge = mergedEdgesMap.get(`${link.neighbor}->${m.id}`);
          if (!edge) continue;
          const sem = classifyEdgeSemantic(edge);
          if (sem === "mitm") hasMitm = true;
          else if (sem === "block") hasBlock = true;
          else if (sem === "direct") hasDirect = true;
          else if (sem === "proxy") hasProxy = true;
        }
      }

      let semantic: EdgeSemantic = "mixed";
      if (hasBlock && !hasProxy && !hasDirect && !hasMitm) semantic = "block";
      else if (hasDirect && !hasProxy && !hasMitm) semantic = "direct";
      else if (hasMitm && !hasProxy && !hasDirect) semantic = "mitm";
      else if (hasProxy && !hasDirect && !hasBlock) semantic = "proxy";
      else if (info.isPrivate && !hasProxy && !hasMitm && !hasBlock) semantic = "direct";
      else if (hasProxy || hasMitm) semantic = "proxy";

      return {
        id: `geo:${geoCode}`,
        geoCode,
        label: info.label,
        isPrivate: info.isPrivate,
        members: info.members,
        semantic,
        totalRate,
        totalActive,
        totalBytes,
        totalFlows,
      };
    });

    const frozenDstIds = options.frozenColumnOrder?.destination;
    const frozenDstRank = frozenDstIds?.length
      ? new Map<string, number>(frozenDstIds.map((id, idx) => [id, idx]))
      : null;
    const minGeoFrozenRank = (members: readonly TopologyNode[]): number => {
      if (!frozenDstRank) return Number.POSITIVE_INFINITY;
      let best = Number.POSITIVE_INFINITY;
      for (const m of members) {
        const r = frozenDstRank.get(m.id);
        if (r !== undefined && r < best) best = r;
      }
      return best;
    };

    geoEntries.sort((a, b) => {
      const order = options.placementCache?.frameOrder;
      const previous = (order?.get(a.id) ?? Infinity) - (order?.get(b.id) ?? Infinity);
      if (previous) return previous;
      if (frozenDstRank) {
        const ra = minGeoFrozenRank(a.members);
        const rb = minGeoFrozenRank(b.members);
        if (ra !== rb) return ra - rb;
      }
      const aOther = a.geoCode === "OTHER" && a.totalActive === 0 && a.totalRate === 0 ? 1 : 0;
      const bOther = b.geoCode === "OTHER" && b.totalActive === 0 && b.totalRate === 0 ? 1 : 0;
      if (aOther !== bOther) return aOther - bOther;
      if (b.totalRate !== a.totalRate) return b.totalRate - a.totalRate;
      if (b.totalActive !== a.totalActive) return b.totalActive - a.totalActive;
      if (b.totalBytes !== a.totalBytes) return b.totalBytes - a.totalBytes;
      if (b.totalFlows !== a.totalFlows) return b.totalFlows - a.totalFlows;
      if (b.members.length !== a.members.length) return b.members.length - a.members.length;
      return a.geoCode.localeCompare(b.geoCode);
    });

    if (!frozenDstRank && dstColIdx !== undefined) {
      orderByCol[dstColIdx] = [...geoEntries.flatMap(e => e.members), ...dstCollapsed];
    }

    for (const entry of geoEntries) {
      geoClusterPlans.push({
        id: entry.id,
        geoCode: entry.geoCode,
        label: entry.label,
        members: entry.members,
        semantic: entry.semantic,
        subCols: 1,
        trunked: entry.members.length >= 2,
        masonryCol: 0,
      });
    }
  } else {
    // A "via" frame requires one immediate route parent for every destination it contains.
    let hasBigHubCluster = false;
    for (const hub of routeParents) {
      const members = exclusiveByHub.get(hub.id) ?? [];
      if (members.length > 4 && !isSmallFocus) {
        hasBigHubCluster = true;
        break;
      }
    }
    for (const hub of routeParents) {
      const members = exclusiveByHub.get(hub.id) ?? [];
      if (!members.length) continue;
      const clustered =
        !isSmallFocus && (members.length > 4 || (hasBigHubCluster && members.length >= 2));
      if (clustered) clusteredHubIds.add(hub.id);
    }

    // Attach any collapsed destination node exclusively fed by a clustered hub inside its cluster!
    const collapsedByHub = new Map<string, TopologyNode[]>();
    for (const cNode of dstCollapsed) {
      const parents = parentsByDest.get(cNode.id)!;
      const primaryHub = parents.values().next().value;
      if (parents.size === 1 && primaryHub && clusteredHubIds.has(primaryHub)) {
        let arr = collapsedByHub.get(primaryHub);
        if (!arr) {
          arr = [];
          collapsedByHub.set(primaryHub, arr);
        }
        arr.push(cNode);
        attachedCollapsedIds.add(cNode.id);
      }
    }

    for (const hub of routeParents) {
      const members = exclusiveByHub.get(hub.id) ?? [];
      if (!members.length) continue;
      const clustered = clusteredHubIds.has(hub.id);
      const frameId = `cluster:${hub.id}`;
      const attachedCollapsed = clustered ? collapsedByHub.get(hub.id) ?? [] : [];
      const hiddenCount = attachedCollapsed.reduce((sum, n) => sum + (n.collapsed_count || 1), 0);

      let dominantRule: string | undefined;
      let dominantRuleKey: string | undefined;
      let semantic: EdgeSemantic =
        hub.kind === "block" ? "block" : hub.kind === "direct" ? "direct" : hub.column === "mitm" || hub.mitm_flows ? "mitm" : "proxy";

      if (clustered) {
        const ruleCounts = new Map<string, { count: number; sample: string }>();
        let hasMitm = false;
        let hasBlock = false;
        let hasDirect = false;
        let hasProxy = false;

        for (const m of members) {
          const edge = mergedEdgesMap.get(`${hub.id}->${m.id}`);
          if (edge) {
            const sem = classifyEdgeSemantic(edge);
            if (sem === "mitm") hasMitm = true;
            else if (sem === "block") hasBlock = true;
            else if (sem === "direct") hasDirect = true;
            else if (sem === "proxy") hasProxy = true;
          }
          const candidateRules: string[] = [];
          if (edge?.rules?.length) candidateRules.push(edge.rules[0]!);
          else {
            const ruleTag = m.tags?.find(t => /^rule:/i.test(t.trim()));
            if (ruleTag) candidateRules.push(ruleTag);
          }
          for (const r of candidateRules) {
            const key = normalizeRuleKey(r);
            if (!key) continue;
            const prev = ruleCounts.get(key);
            if (prev) prev.count += 1;
            else ruleCounts.set(key, { count: 1, sample: r });
          }
        }

        if (hasBlock && !hasProxy && !hasDirect && !hasMitm) semantic = "block";
        else if (hasDirect && !hasProxy && !hasMitm) semantic = "direct";
        else if (hasMitm && !hasProxy && !hasDirect) semantic = "mitm";
        else if (hasProxy || hasMitm) semantic = "proxy";

        let topEntry: { key: string; count: number; sample: string } | null = null;
        for (const [key, info] of ruleCounts) {
          if (!topEntry || info.count > topEntry.count) {
            topEntry = { key, count: info.count, sample: info.sample };
          }
        }
        if (topEntry && topEntry.count >= 2 && topEntry.count >= members.length * 0.5) {
          dominantRuleKey = topEntry.key;
          dominantRule = formatClusterDominantRule(topEntry.sample, hub.label);
          for (const m of members) {
            dominantRuleKeyByNode.set(m.id, dominantRuleKey);
          }
        }

        for (const m of members) destToClusterId.set(m.id, frameId);
        for (const c of attachedCollapsed) destToClusterId.set(c.id, frameId);
      }

      destClusterPlans.push({
        hubId: hub.id,
        frameId,
        label: hub.kind === "inbound" ? hub.label : `via ${hub.label}`,
        clustered,
        framed: true,
        members,
        collapsedNodes: attachedCollapsed,
        hiddenCount,
        dominantRule,
        dominantRuleKey,
        ...(hub.egress_interface?.trim() ? { egressInterface: hub.egress_interface.trim() } : {}),
        semantic,
        subCols: 1,
      });
    }

    // A gateway can terminate a route before the outbound tier. Keep its branch beside
    // the outbounds that reach the same destinations, preserving their relative order.
    for (const gateway of gateways) {
      const idx = destClusterPlans.findIndex(plan => plan.hubId === gateway.id);
      if (idx < 0 || !outRegular.length) continue;
      const [plan] = destClusterPlans.splice(idx, 1);
      const peers = new Set<string>();
      for (const dst of sharedDsts) {
        const parents = parentsByDest.get(dst.id)!;
        if (parents.has(gateway.id)) for (const parent of parents) peers.add(parent);
      }
      const ranks = destClusterPlans.flatMap((p, i) => p.hubId && peers.has(p.hubId) ? [i] : []);
      const middle = destClusterPlans.length / 2;
      const peer = ranks[Math.floor(ranks.length / 2)];
      const slot = peer === undefined ? Math.floor(middle) : peer < middle ? peer + 1 : peer;
      destClusterPlans.splice(slot, 0, plan!);
    }

    if (sharedDsts.length) {
      const allMultiParent = sharedDsts.every(n => parentsByDest.get(n.id)!.size > 1);
      const clustered = !isSmallFocus && allMultiParent &&
        (sharedDsts.length > 4 || (sharedDsts.length >= 3 && clusteredHubIds.size > 0));
      const framedHubCount = destClusterPlans.filter(p => p.framed && p.hubId).length;
      const framed = clustered || (!isSmallFocus && !gateways.length && framedHubCount >= 2 && allMultiParent);
      const contributors = new Set(sharedDsts.flatMap(n => [...parentsByDest.get(n.id)!]));
      const frameId = "cluster:shared";
      if (framed) for (const n of sharedDsts) destToClusterId.set(n.id, frameId);
      let slot = destClusterPlans.length;
      // Keep `Multi-path` (`cluster:shared`) anchored cleanly at the bottom of `destClusterPlans` in standard
      // outbound layouts so instantaneous contributor changes never re-splice it between primary hub bands;
      // only position beside a terminal MITM gateway when one is active.
      if (gateways.length > 0) {
        const ranks = destClusterPlans.flatMap((plan, i) => plan.hubId && contributors.has(plan.hubId) ? [i] : []);
        const peer = ranks[0];
        if (ranks.length > 1) slot = ranks[Math.floor(ranks.length / 2)]!;
        else if (peer !== undefined && gateways.some(n => contributors.has(n.id))) {
          slot = peer < destClusterPlans.length / 2 ? peer + 1 : peer;
        }
      }
      destClusterPlans.splice(slot, 0, {
        frameId, label: "Multi-path", clustered, framed, members: sharedDsts, collapsedNodes: [],
        hiddenCount: 0, semantic: "mixed", subCols: 1,
      });
    }

    // Latch `By Outbound` destination band vertical order across live ticks so neither `cluster:shared`
    // (`Multi-path`) nor sibling `via <hub>` bands can swap positions on instantaneous contributor/rate churn.
    if (options.placementCache && destClusterPlans.length > 1) {
      const bandOrder = (options.placementCache.destBandOrder ??= new Map<string, number>());
      if (bandOrder.size > 0) {
        const indexed = destClusterPlans.map((plan, naturalIdx) => ({
          plan,
          naturalIdx,
          stickyRank: bandOrder.get(plan.frameId),
        }));
        indexed.sort((a, b) => {
          if (a.stickyRank !== undefined && b.stickyRank !== undefined) {
            return a.stickyRank - b.stickyRank || a.naturalIdx - b.naturalIdx;
          }
          if (a.stickyRank !== undefined) return -1;
          if (b.stickyRank !== undefined) return 1;
          return a.naturalIdx - b.naturalIdx;
        });
        for (let i = 0; i < indexed.length; i++) {
          destClusterPlans[i] = indexed[i]!.plan;
        }
      }
      for (let i = 0; i < destClusterPlans.length; i++) {
        const fid = destClusterPlans[i]!.frameId;
        if (!bandOrder.has(fid)) {
          bandOrder.set(fid, bandOrder.size);
        }
      }
      while (bandOrder.size > 64) {
        const oldestKey = bandOrder.keys().next().value;
        if (oldestKey === undefined) break;
        bandOrder.delete(oldestKey);
      }
    }
  }

  const unattachedDstCollapsed = dstCollapsed.filter(n => !attachedCollapsedIds.has(n.id));

  // Precompute deterministic compact card sizes for every visible node (deduplicating dominant cluster rules!).
  const cardMeta = new Map<
    string,
    {
      width: number;
      height: number;
      footerTags: string[];
      footerTagTitle?: string;
      policyLabels?: string[];
      dnatBadge?: string;
      bridgePortBadge?: string;
      egressInterfaceBadge?: string;
      portOffsets: Array<{ port: TopologyPort; offsetY: number }>;
    }
  >();

  for (let colIdx = 0; colIdx < activeColumns.length; colIdx++) {
    const column = activeColumns[colIdx]!;
    const colW = colWidths[column];
    for (const node of orderByCol[colIdx]!) {
      const pLabels = nodePolicyLabels.get(node.id);
      let footerEntries = buildCompactFooterTags(node, pLabels);
      const domRuleKey = dominantRuleKeyByNode.get(node.id);
      if (domRuleKey && footerEntries.length > 0) {
        footerEntries = footerEntries.filter(entry => {
          if (!entry.isRule) return true;
          return normalizeRuleKey(entry.raw) !== domRuleKey;
        });
      }
      const dnatBadge = options.dnatBadgesByNodeId?.get(node.id);
      const bridgePortBadge = node.bridge_port?.trim()
        ? node.bridge_vlan && node.bridge_vlan > 0
          ? `${node.bridge_port.trim()}.${node.bridge_vlan}`
          : node.bridge_port.trim()
        : undefined;
      const egressInterfaceBadge =
        node.column === "outbound" && node.egress_interface?.trim() ? node.egress_interface.trim() : undefined;
      if (dnatBadge) {
        // Show DNAT translation cleanly as the primary footer row when present.
        footerEntries = [{ display: `DNAT ${dnatBadge}`, raw: `DNAT ${dnatBadge}`, isRule: false }, ...footerEntries].slice(0, 2);
      } else if (bridgePortBadge && footerEntries.length === 0 && (node.column === "source" || node.id.startsWith("dst:lan:"))) {
        footerEntries = [{ display: `port: ${bridgePortBadge}`, raw: `bridge_port: ${bridgePortBadge}`, isRule: false }];
      } else if (egressInterfaceBadge && footerEntries.length === 0) {
        footerEntries = [{ display: `↗ ${egressInterfaceBadge}`, raw: `egress: ${egressInterfaceBadge}`, isRule: false }];
      }
      const footerTags = footerEntries.map(e => e.display);
      const footerTagTitle = footerEntries[0]?.raw;
      const effectiveFooterTags =
        footerTags.length > 0
          ? footerTags
          : foldedSitesMeta.has(node.id)
            ? [foldedSitesMeta.get(node.id)!.site]
            : footerTags;
      const sized = computeCompactCardSize(node, colW, effectiveFooterTags, options.nodeHeight);
      cardMeta.set(node.id, {
        width: sized.width,
        height: sized.height,
        footerTags,
        ...(footerTagTitle && footerTagTitle !== footerTags[0] ? { footerTagTitle } : {}),
        policyLabels: pLabels,
        ...(dnatBadge ? { dnatBadge } : {}),
        ...(bridgePortBadge ? { bridgePortBadge } : {}),
        ...(egressInterfaceBadge ? { egressInterfaceBadge } : {}),
        portOffsets: sized.portOffsets,
      });
    }
  }

  // 4. Compound Hub-Clustered 2D Placement!
  const cardsTopY = paddingY + bypassHeadroom + ZONE_FRAME_PAD_TOP;
  const targetH = Math.max(420, availableHeight - cardsTopY - 40);
  const maxSingleColRows = Math.max(5, Math.floor(targetH / (CARD_HEIGHT_WITH_FOOTER + rowGap)));

  const placedCoords = new Map<string, { x: number; y: number; gridRow: number; gridCol: number }>();

  function packSubGrid(
    nodes: readonly TopologyNode[],
    startX: number,
    startY: number,
    subCols: number,
    cardW: number,
    gapX: number,
    gapY: number,
    tableKey?: string,
  ): { width: number; height: number; bottomY: number } {
    if (!nodes.length) return { width: 0, height: 0, bottomY: startY };
    const cols = options.placementCache ? Math.max(1, subCols) : Math.max(1, Math.min(subCols, nodes.length));

    // Deterministic 2D In-Place Slot Table: pins incumbents to exact `(row, col)` cells,
    // reuses freed cells in-place for newly arriving cards, and guarantees ZERO column-0 pileups.
    const assignment = allocateStableSlots(
      tableKey ?? `grid:${nodes[0]!.column}:${cols}`,
      nodes.map(n => n.id),
      cols,
      options.placementCache,
    );
    const actualCols = Math.max(1, assignment.usedCols);
    const totalGridW = actualCols * cardW + (actualCols - 1) * gapX;

    const rows: Array<Array<TopologyNode | undefined>> = Array.from(
      { length: assignment.rowCount },
      () => new Array<TopologyNode | undefined>(actualCols),
    );
    for (const node of nodes) {
      const pos = assignment.coords.get(node.id);
      if (!pos) continue;
      rows[pos.row]![pos.col] = node;
    }

    let cy = startY;
    for (let r = 0; r < rows.length; r++) {
      const rowSlice = rows[r]!;
      let maxRowH = 0;
      for (let c = 0; c < actualCols; c++) {
        const node = rowSlice[c];
        if (!node) continue;
        const h = cardMeta.get(node.id)!.height;
        if (h > maxRowH) maxRowH = h;
      }
      if (maxRowH <= 0) continue;
      for (let c = 0; c < actualCols; c++) {
        const node = rowSlice[c];
        if (!node) continue;
        const x = startX + c * (cardW + gapX);
        placedCoords.set(node.id, { x, y: cy, gridRow: r, gridCol: c });
      }
      cy += maxRowH + (r < rows.length - 1 ? gapY : 0);
    }
    return { width: totalGridW, height: cy - startY, bottomY: cy };
  }

  // 4a. Source Zone (`LAN` interface-partitioned frames w/ expandable Linux bridge ports, `Local`, and `WAN` inbound frames)
  interface SourceZonePlan {
    id: string;
    kind: "lan" | "local" | "wan";
    label: string;
    interfaceName?: string;
    interfaceKind?: string;
    isBridge?: boolean;
    bridgePortCount?: number;
    bridgeExpanded?: boolean;
    nodes: TopologyNode[];
    collapsedNode?: TopologyNode;
    hiddenCount?: number;
    cols: number;
    trunked: boolean;
    boxWidth: number;
  }
  interface PlannedBridgePortSubFrame {
    id: string;
    parentGroupId: string;
    interfaceName: string;
    bridgePortName: string;
    interfaceKind?: string;
    members: TopologyNode[];
  }

  let lanCols = maxLanCols;
  let localCols = maxLocalCols;
  if (availableWidth >= 900 && maxLanCols >= 2 && maxLocalCols <= 2 && localNodes.length >= 3) {
    localCols = 2;
    if (maxLanCols > 2 && lanNodes.length <= 24) {
      const previousHeight = estimateGridBlockHeight(lanNodes, maxLanCols, false) + estimateGridBlockHeight(localNodes, maxLocalCols, false);
      const pairedHeight = estimateGridBlockHeight(lanNodes, 2, false) + estimateGridBlockHeight(localNodes, 2, false);
      const overflowHeight = srcCollapsed.length ? estimateGridBlockHeight(srcCollapsed, 1, true) + rowGap * 2 : 0;
      // Leave both frames, the space between them, and the canvas fit margins clear.
      const room = worldHeight - cardsTopY - INTER_ZONE_FRAME_GAP - ZONE_FRAME_PAD_TOP
        - ZONE_FRAME_PAD_BOTTOM - paddingY - 12 - 32 - overflowHeight;
      if (pairedHeight <= Math.max(previousHeight, room)) lanCols = 2;
      else if (localNodes.length >= 3) localCols = 3;
    }
  }

  const lanZonePlans: SourceZonePlan[] = [];
  if (lanNodes.length > 0) {
    const byLanIface = new Map<string, TopologyNode[]>();
    for (const n of lanNodes) {
      const iface = n.interface?.trim() || "";
      let list = byLanIface.get(iface);
      if (!list) {
        list = [];
        byLanIface.set(iface, list);
      }
      list.push(n);
    }
    const concreteLanIfaces = [...byLanIface.keys()].filter(Boolean);
    if (concreteLanIfaces.length === 0) {
      // Legacy / interface-less topology: preserve exact single `zone:lan` frame.
      lanZonePlans.push({
        id: "zone:lan",
        kind: "lan",
        label: "LAN",
        nodes: lanNodes,
        cols: lanCols,
        trunked: lanCols > 1,
        boxWidth: 0,
      });
    } else {
      const orderedKeys = [...byLanIface.keys()].sort((a, b) => {
        if (!a) return 1;
        if (!b) return -1;
        return a.localeCompare(b);
      });
      const singleLanZone = orderedKeys.length === 1;
      for (const ifaceName of orderedKeys) {
        const members = byLanIface.get(ifaceName)!;
        const bridgeMeta = ifaceName ? resolveBridgeMetadata(ifaceName, members) : { isBridge: false, portCount: 0, kind: undefined };
        const canExpand = bridgeMeta.isBridge && members.some(m => Boolean(m.bridge_port?.trim()));
        const bridgeExpanded = canExpand ? options.expandedBridges?.has(ifaceName) ?? false : undefined;
        const zoneCols = singleLanZone
          ? lanCols
          : members.length > 24
            ? Math.min(lanCols, Math.ceil(Math.sqrt(members.length * 0.65)))
            : members.length >= 5
              ? Math.min(lanCols, 2)
              : 1;
        lanZonePlans.push({
          id: singleLanZone || !ifaceName ? "zone:lan" : `zone:lan:${ifaceName}`,
          kind: "lan",
          label: ifaceName ? `LAN · ${ifaceName}` : "LAN",
          ...(ifaceName ? { interfaceName: ifaceName } : {}),
          ...(bridgeMeta.kind ? { interfaceKind: bridgeMeta.kind } : {}),
          ...(bridgeMeta.isBridge
            ? {
                isBridge: true,
                bridgePortCount: bridgeMeta.portCount,
                bridgeExpanded,
              }
            : {}),
          nodes: members,
          cols: zoneCols,
          trunked: zoneCols > 1 || bridgeExpanded === true,
          boxWidth: 0,
        });
      }
    }
  }

  const wanCollapsedByIface = new Map<string, TopologyNode>();
  const genericSrcCollapsed: TopologyNode[] = [];
  for (const cNode of srcCollapsed) {
    if (isInboundCollapsedNode(cNode)) {
      const iface = cNode.interface?.trim() || "";
      wanCollapsedByIface.set(iface, cNode);
    } else {
      genericSrcCollapsed.push(cNode);
    }
  }

  const wanZonePlans: SourceZonePlan[] = [];
  if (wanNodes.length > 0 || wanCollapsedByIface.size > 0) {
    const byWanIface = new Map<string, TopologyNode[]>();
    for (const n of wanNodes) {
      const iface = n.interface?.trim() || "";
      let list = byWanIface.get(iface);
      if (!list) {
        list = [];
        byWanIface.set(iface, list);
      }
      list.push(n);
    }
    for (const iface of wanCollapsedByIface.keys()) {
      if (!byWanIface.has(iface)) byWanIface.set(iface, []);
    }
    const orderedWanKeys = [...byWanIface.keys()].sort((a, b) => {
      if (!a) return 1;
      if (!b) return -1;
      return a.localeCompare(b);
    });
    const singleWanZone = orderedWanKeys.length === 1;
    for (const ifaceName of orderedWanKeys) {
      const members = byWanIface.get(ifaceName)!;
      const collapsedNode = wanCollapsedByIface.get(ifaceName);
      const info = ifaceName ? ifaceByName.get(ifaceName) : undefined;
      const zoneCols = singleWanZone
        ? maxWanCols
        : members.length > 24
          ? Math.min(maxWanCols, Math.ceil(Math.sqrt(members.length * 0.65)))
          : members.length >= 5
            ? Math.min(maxWanCols, 2)
            : 1;
      wanZonePlans.push({
        id: ifaceName ? `zone:wan:${ifaceName}` : "zone:wan",
        kind: "wan",
        label: ifaceName ? `WAN · ${ifaceName}` : "WAN",
        ...(ifaceName ? { interfaceName: ifaceName } : {}),
        ...(info?.kind ? { interfaceKind: info.kind } : {}),
        nodes: members,
        ...(collapsedNode
          ? { collapsedNode, hiddenCount: collapsedNode.collapsed_count || 1 }
          : {}),
        cols: zoneCols,
        trunked: zoneCols > 1,
        boxWidth: 0,
      });
    }
  }

  const hasInboundColumn = wanZonePlans.length > 0;
  const lanTrunked = lanZonePlans.some(p => p.trunked);
  const localTrunked = localCols > 1;
  const srcCols = Math.max(lanCols, localCols, maxWanCols);
  const srcCardW = colWidths.source;
  const placedWanIds: string[] = [];
  const placedSourceIds: string[] = [];
  const plannedBridgePortSubFrames: PlannedBridgePortSubFrame[] = [];
  const sourceNodeToZoneId = new Map<string, string>();
  const trunkedSourceZoneIds = new Set<string>();

  // 4a-0. On-Demand Col 0: Inbound WAN Peers placed cleanly to the LEFT of Col 1 (Unified LAN / Local)!
  // Collapses to 0px width whenever no inbound peers exist (standard 3-col layout 100% untouched).
  const wanStartX = paddingX + ZONE_FRAME_PAD_X;
  let wanCursorY = cardsTopY;
  let wanZoneMaxRight = wanStartX + srcCardW;
  let wanTotalHeight = 0;

  if (hasInboundColumn) {
    let placedAnyWanZone = false;
    for (const plan of wanZonePlans) {
      if (placedAnyWanZone) wanCursorY += INTER_ZONE_FRAME_GAP + ZONE_FRAME_PAD_TOP;
      const box = packSubGrid(plan.nodes, wanStartX, wanCursorY, plan.cols, srcCardW, SUBGRID_GAP_X, rowGap, plan.id);
      plan.boxWidth = box.width;
      wanZoneMaxRight = Math.max(wanZoneMaxRight, wanStartX + box.width);
      wanCursorY = box.bottomY;
      if (plan.collapsedNode) {
        const cMeta = cardMeta.get(plan.collapsedNode.id)!;
        if (plan.nodes.length > 0) wanCursorY += rowGap;
        const cX = wanStartX + Math.max(0, Math.round((plan.boxWidth - cMeta.width) / 2));
        placedCoords.set(plan.collapsedNode.id, { x: cX, y: wanCursorY, gridRow: 0, gridCol: 0 });
        plan.boxWidth = Math.max(plan.boxWidth, cMeta.width);
        wanZoneMaxRight = Math.max(wanZoneMaxRight, wanStartX + plan.boxWidth);
        wanCursorY += cMeta.height;
        placedWanIds.push(plan.collapsedNode.id);
        sourceNodeToZoneId.set(plan.collapsedNode.id, plan.id);
      }
      for (const n of plan.nodes) {
        placedWanIds.push(n.id);
        sourceNodeToZoneId.set(n.id, plan.id);
      }
      if (plan.trunked) trunkedSourceZoneIds.add(plan.id);
      placedAnyWanZone = true;
    }
    // Right-align narrower WAN zones to Col 0's exit spine so inbound links exit cleanly into the Col 0 -> Col 1 gutter!
    for (const plan of wanZonePlans) {
      if ((plan.nodes.length > 0 || plan.collapsedNode) && wanStartX + plan.boxWidth < wanZoneMaxRight) {
        const dx = wanZoneMaxRight - (wanStartX + plan.boxWidth);
        for (const n of plan.nodes) {
          const pos = placedCoords.get(n.id);
          if (pos) pos.x += dx;
        }
        if (plan.collapsedNode) {
          const cPos = placedCoords.get(plan.collapsedNode.id);
          if (cPos) cPos.x += dx;
        }
      }
    }
    wanTotalHeight = Math.max(0, wanCursorY - cardsTopY);
  }

  const inboundGap = Math.max(88, Math.round(channelGap * 0.82));
  const hasInternalSourceCards = lanZonePlans.length > 0 || localNodes.length > 0 || genericSrcCollapsed.length > 0;
  const srcStartX = hasInboundColumn
    ? wanZoneMaxRight + ZONE_FRAME_PAD_X + inboundGap + ZONE_FRAME_PAD_X
    : paddingX + ZONE_FRAME_PAD_X;
  let srcCursorY = cardsTopY;
  let srcZoneMaxRight = hasInternalSourceCards ? srcStartX + srcCardW : wanZoneMaxRight;

  const packSourceZonePlan = (plan: SourceZonePlan, addLeadingGap: boolean) => {
    if (addLeadingGap) srcCursorY += INTER_ZONE_FRAME_GAP + ZONE_FRAME_PAD_TOP;
    if (plan.bridgeExpanded && plan.interfaceName) {
      const byPort = new Map<string, TopologyNode[]>();
      for (const n of plan.nodes) {
        const port = n.bridge_port?.trim() || "";
        let arr = byPort.get(port);
        if (!arr) {
          arr = [];
          byPort.set(port, arr);
        }
        arr.push(n);
      }
      const orderedPorts = [...byPort.keys()].sort((a, b) => {
        if (!a) return 1;
        if (!b) return -1;
        return a.localeCompare(b);
      });
      let innerY = srcCursorY + SUBFRAME_PAD_TOP;
      let maxSubW = 0;
      for (let pi = 0; pi < orderedPorts.length; pi++) {
        const portName = orderedPorts[pi]!;
        const members = byPort.get(portName)!;
        if (pi > 0) innerY += SUBFRAME_GAP_Y + SUBFRAME_PAD_TOP;
        const portCols = Math.min(plan.cols, Math.max(1, members.length));
        const portBox = packSubGrid(
          members,
          srcStartX + SUBFRAME_PAD_X,
          innerY,
          portCols,
          srcCardW,
          SUBGRID_GAP_X,
          rowGap,
          `zone:bridge:${plan.interfaceName}:${portName}`,
        );
        maxSubW = Math.max(maxSubW, portBox.width + SUBFRAME_PAD_X * 2);
        innerY = portBox.bottomY + SUBFRAME_PAD_BOTTOM;
        plannedBridgePortSubFrames.push({
          id: `bridge_port:${plan.interfaceName}:${portName}`,
          parentGroupId: plan.id,
          interfaceName: plan.interfaceName,
          bridgePortName: portName,
          interfaceKind: ifaceByName.get(portName)?.kind,
          members,
        });
      }
      plan.boxWidth = maxSubW;
      srcZoneMaxRight = Math.max(srcZoneMaxRight, srcStartX + maxSubW);
      srcCursorY = innerY;
    } else {
      const box = packSubGrid(plan.nodes, srcStartX, srcCursorY, plan.cols, srcCardW, SUBGRID_GAP_X, rowGap, plan.id);
      plan.boxWidth = box.width;
      srcZoneMaxRight = Math.max(srcZoneMaxRight, srcStartX + box.width);
      srcCursorY = box.bottomY;
    }
    if (plan.collapsedNode) {
      const cMeta = cardMeta.get(plan.collapsedNode.id)!;
      if (plan.nodes.length > 0) srcCursorY += rowGap;
      const cX = srcStartX + Math.max(0, Math.round((plan.boxWidth - cMeta.width) / 2));
      placedCoords.set(plan.collapsedNode.id, { x: cX, y: srcCursorY, gridRow: 0, gridCol: 0 });
      plan.boxWidth = Math.max(plan.boxWidth, cMeta.width);
      srcZoneMaxRight = Math.max(srcZoneMaxRight, srcStartX + plan.boxWidth);
      srcCursorY += cMeta.height;
      placedSourceIds.push(plan.collapsedNode.id);
      sourceNodeToZoneId.set(plan.collapsedNode.id, plan.id);
    }
    for (const n of plan.nodes) {
      placedSourceIds.push(n.id);
      sourceNodeToZoneId.set(n.id, plan.id);
    }
    if (plan.trunked) trunkedSourceZoneIds.add(plan.id);
  };

  let placedAnySourceZone = false;
  for (const plan of lanZonePlans) {
    packSourceZonePlan(plan, placedAnySourceZone);
    placedAnySourceZone = true;
  }

  let localBoxWidth = 0;
  let localBoxHeight = 0;
  if (localNodes.length > 0) {
    if (placedAnySourceZone) srcCursorY += INTER_ZONE_FRAME_GAP + ZONE_FRAME_PAD_TOP;
    const localBox = packSubGrid(localNodes, srcStartX, srcCursorY, localCols, srcCardW, SUBGRID_GAP_X, rowGap, "zone:local");
    localBoxWidth = localBox.width;
    localBoxHeight = localBox.height;
    srcZoneMaxRight = Math.max(srcZoneMaxRight, srcStartX + localBox.width);
    srcCursorY = localBox.bottomY;
    for (const n of localNodes) {
      placedSourceIds.push(n.id);
      sourceNodeToZoneId.set(n.id, "zone:local");
    }
    if (localTrunked) trunkedSourceZoneIds.add("zone:local");
    placedAnySourceZone = true;
  }

  // Right-align every Col 1 internal Source Zone frame (`LAN`, `Local`) to the Source column's RIGHT exit spine
  // so narrower 1-col zones flush-exit cleanly into the source->outbound gutter without scraping sibling corners!
  for (const plan of lanZonePlans) {
    if ((plan.nodes.length > 0 || plan.collapsedNode) && srcStartX + plan.boxWidth < srcZoneMaxRight) {
      const dx = srcZoneMaxRight - (srcStartX + plan.boxWidth);
      for (const n of plan.nodes) {
        const pos = placedCoords.get(n.id);
        if (pos) pos.x += dx;
      }
      if (plan.collapsedNode) {
        const cPos = placedCoords.get(plan.collapsedNode.id);
        if (cPos) cPos.x += dx;
      }
    }
  }
  if (localNodes.length > 0 && srcStartX + localBoxWidth < srcZoneMaxRight) {
    const dx = srcZoneMaxRight - (srcStartX + localBoxWidth);
    for (const n of localNodes) {
      const pos = placedCoords.get(n.id);
      if (pos) pos.x += dx;
    }
  }

  if (genericSrcCollapsed.length > 0) {
    srcCursorY += rowGap + ZONE_FRAME_PAD_BOTTOM + 6;
    const collapsedStartX = srcZoneMaxRight - srcCardW;
    for (const cNode of genericSrcCollapsed) {
      placedCoords.set(cNode.id, { x: collapsedStartX, y: srcCursorY, gridRow: 0, gridCol: 0 });
      srcCursorY += cardMeta.get(cNode.id)!.height + rowGap;
      placedSourceIds.push(cNode.id);
    }
  }
  const srcTotalHeight = Math.max(0, srcCursorY - cardsTopY);

  let prevZoneRight = srcZoneMaxRight + ZONE_FRAME_PAD_X;

  // 4b. Reserve X positions for optional Policy tier, on-demand MITM Gateway tier, Outbound Hubs, and Destination tier.
  const policyColIdx = colIndexMap.get("policy");
  let polStartX = prevZoneRight + channelGap;
  let polMaxRight = polStartX + colWidths.policy;
  if (policyColIdx !== undefined) {
    const polRegular = (orderByCol[policyColIdx] ?? []).filter(n => n.kind !== "collapsed");
    const polCols = polRegular.length > maxSingleColRows ? 2 : 1;
    polMaxRight = polStartX + polCols * colWidths.policy + (polCols - 1) * SUBGRID_GAP_X;
    prevZoneRight = polMaxRight + ZONE_FRAME_PAD_X;
  }

  let mitmStartX = prevZoneRight + channelGap;
  if (mitmColIdx !== undefined && !parallelGateways) {
    prevZoneRight = mitmStartX + colWidths.mitm;
  }

  const outboundStartX = prevZoneRight + channelGap;
  const outCardW = colWidths.outbound;
  const outboundRight = hasOutboundColumn ? outboundStartX + outCardW : prevZoneRight;

  // 4c. Destination Tier — pack clustered frames (`via <hub>` or Geo country zones) with widescreen 4-5 cols & 2-col masonry!
  const dstStartX = outboundRight + channelGap + ZONE_FRAME_PAD_X;
  const pitch = dstCardW + SUBGRID_GAP_X;
  const effectiveDstBudgetW = Math.max(2 * pitch, worldWidth - dstStartX - paddingX);
  const destRows = destGroupBy === "geo"
    ? geoClusterPlans.map(p => ({ cards: p.members, framed: true, geoShelves: 0 }))
    : destClusterPlans.map(p => {
        let geoShelves = 0;
        if (p.clustered && p.members.length >= 2) {
          const geoSet = new Set<string>();
          for (const m of p.members) geoSet.add(classifyDestGeoGroup(m).key);
          if (geoSet.size >= 2) geoShelves = geoSet.size;
        }
        return { cards: [...p.members, ...p.collapsedNodes], framed: p.framed, geoShelves };
      });
  // A tall branch can consume the entire viewport height while leaving
  // horizontal space at the resulting fit scale. Widen its grid until the
  // next limiting dimension is the width rather than the height.
  const widthBudget = Math.max(2, Math.floor((effectiveDstBudgetW - ZONE_FRAME_PAD_X * 2 + SUBGRID_GAP_X) / pitch));
  const framedBranches = destRows.filter(p => p.framed);
  const largestBranch = Math.max(1, ...destRows.map(p => (p.framed ? p.cards.length : 1)));
  // Multi-band busy routers stack multiple destination frames vertically; factor total stacked cards
  // into balanced widescreen aspect ratio (targeting ~16:10) while keeping single-branch graphs compact!
  const totalFramedCards = framedBranches.reduce((sum, p) => sum + p.cards.length, 0);
  const effectiveAspectCards =
    framedBranches.length >= 2
      ? Math.max(largestBranch, Math.round(totalFramedCards * 0.72))
      : largestBranch;
  // Start small. A few destinations on a wide screen should still form a
  // readable block; widen only when an extra column genuinely improves fit scale.
  const frameAspect = Math.min(2, availableWidth / Math.max(1, availableHeight));
  const balancedCols = Math.ceil(Math.sqrt(effectiveAspectCards * frameAspect * (CARD_HEIGHT_BASE + rowGap) / pitch));
  const initialCols = Math.min(widthBudget, Math.max(2, balancedCols));
  const estimateFitScaleForCols = (cols: number): number => {
    const branchHeight = destRows.reduce((sum, p, idx) => {
      const shelvesPerRow = Math.max(2, Math.floor(cols * 0.75));
      const extraGeoShelves =
        p.geoShelves >= 2 ? Math.max(1, Math.ceil(p.geoShelves / shelvesPerRow)) : 0;
      const geoOverhead = extraGeoShelves * (SUBFRAME_PAD_TOP + SUBFRAME_PAD_BOTTOM + SUBFRAME_GAP_Y);
      const gap = idx > 0 ? INTER_CLUSTER_GAP : 0;
      return sum + gap + estimateGridBlockHeight(p.cards, p.framed ? cols : 1, p.framed) + geoOverhead;
    }, 0);
    const estimatedHeight =
      Math.max(srcTotalHeight, branchHeight + unattachedDstCollapsed.length * (CARD_HEIGHT_COLLAPSED + INTER_CLUSTER_GAP)) +
      cardsTopY +
      paddingY;
    const estimatedWidth = dstStartX + cols * pitch + ZONE_FRAME_PAD_X + paddingX;
    return Math.min(1, availableWidth / Math.max(1, estimatedWidth), availableHeight / Math.max(1, estimatedHeight));
  };
  let maxColsByWidth = initialCols;
  let bestFitScale = estimateFitScaleForCols(initialCols);
  const maxSearchCols = Math.min(largestBranch, 12);
  for (let cols = initialCols + 1; cols <= maxSearchCols; cols++) {
    const nextScale = estimateFitScaleForCols(cols);
    if (nextScale > bestFitScale + 0.003) {
      bestFitScale = nextScale;
      maxColsByWidth = cols;
    } else if (nextScale < bestFitScale - 0.01) {
      break;
    }
  }
  // Latch `maxColsByWidth` across live ticks at the same viewport width & mode so minor card count
  // fluctuations never oscillate column counts (e.g. 5 <-> 6) and wipe pinned 2D slot tables.
  if (options.placementCache) {
    const tick = options.placementCache.tick ?? 0;
    const prev = options.placementCache.bandMaxCols;
    let nextShrinkSinceTick: number | undefined;
    if (
      prev &&
      prev.destGroupBy === destGroupBy &&
      Math.abs(prev.availableWidth - availableWidth) <= 60
    ) {
      const latchedScale = estimateFitScaleForCols(prev.cols);
      if (maxColsByWidth > prev.cols) {
        // Grow immediately only if the wider grid improves fit meaningfully (> +0.08).
        if (bestFitScale <= latchedScale + 0.08) {
          maxColsByWidth = prev.cols;
        }
      } else if (maxColsByWidth < prev.cols) {
        // Hold latched column count across transient dips until SHRINK_COOLDOWN_TICKS elapse,
        // unless a massive structural collapse drops branch count sharply.
        const massiveDrop = largestBranch <= Math.max(4, prev.cols) && bestFitScale > latchedScale + 0.20;
        if (!massiveDrop) {
          const shrinkStart = prev.shrinkSinceTick ?? tick;
          if (tick - shrinkStart < SHRINK_COOLDOWN_TICKS) {
            maxColsByWidth = prev.cols;
            nextShrinkSinceTick = shrinkStart;
          }
        }
      }
    }
    options.placementCache.bandMaxCols = {
      cols: maxColsByWidth,
      availableWidth,
      destGroupBy,
      ...(nextShrinkSinceTick !== undefined ? { shrinkSinceTick: nextShrinkSinceTick } : {}),
    };
  }
  for (const p of geoClusterPlans) {
    const prevCols = options.placementCache?.slotTables?.get(p.id)?.cols ?? 0;
    p.subCols = Math.min(maxColsByWidth, Math.max(p.members.length, prevCols));
  }
  for (const p of destClusterPlans) {
    if (p.clustered) {
      const prevCols = options.placementCache?.slotTables?.get(p.frameId)?.cols ?? 0;
      p.subCols = Math.min(maxColsByWidth, Math.max(p.members.length + p.collapsedNodes.length, prevCols));
    }
  }
  let maxDstSubCols = 1;
  let dstCursorY = cardsTopY;
  const placedDestIds: string[] = [];
  const hubBlockBounds = new Map<string, { top: number; bottom: number; clustered: boolean }>();

  function estimateGridBlockHeight(nodes: readonly TopologyNode[], subCols: number, framed: boolean): number {
    if (!nodes.length) return 0;
    const cols = Math.max(1, Math.min(subCols, nodes.length));
    const rows = Math.ceil(nodes.length / cols);
    let h = 0;
    for (let r = 0; r < rows; r++) {
      const slice = nodes.slice(r * cols, (r + 1) * cols);
      h += Math.max(...slice.map(n => cardMeta.get(n.id)!.height));
      if (r < rows - 1) h += rowGap;
    }
    return h + (framed ? ZONE_FRAME_PAD_TOP + ZONE_FRAME_PAD_BOTTOM : 0);
  }

  interface NestedGeoSubGroup {
    id: string;
    geoCode: string;
    label: string;
    members: TopologyNode[];
  }

  const frozenDstOrderIds = options.frozenColumnOrder?.destination;
  const frozenDstOrderRank = frozenDstOrderIds?.length
    ? new Map<string, number>(frozenDstOrderIds.map((id, idx) => [id, idx]))
    : null;

  const planNestedGeoSubGroups = (
    parentFrameId: string,
    members: readonly TopologyNode[],
  ): NestedGeoSubGroup[] | null => {
    if (members.length < 2) return null;
    const byGeo = new Map<string, { label: string; members: TopologyNode[]; rate: number; bytes: number }>();
    for (const node of members) {
      const info = classifyDestGeoGroup(node);
      let entry = byGeo.get(info.key);
      if (!entry) {
        entry = { label: info.label, members: [], rate: 0, bytes: 0 };
        byGeo.set(info.key, entry);
      }
      entry.members.push(node);
      entry.rate += (node.upload_rate_bps || 0) + (node.download_rate_bps || 0);
      entry.bytes += (node.upload_bytes || 0) + (node.download_bytes || 0);
    }
    if (byGeo.size < 2) return null;

    const minRank = (list: readonly TopologyNode[]): number => {
      if (!frozenDstOrderRank) return Number.POSITIVE_INFINITY;
      let best = Number.POSITIVE_INFINITY;
      for (const m of list) {
        const r = frozenDstOrderRank.get(m.id);
        if (r !== undefined && r < best) best = r;
      }
      return best;
    };

    const entries = [...byGeo.entries()].map(([geoCode, data]) => ({
      geoCode,
      label: data.label,
      members: data.members,
      rate: data.rate,
      bytes: data.bytes,
    }));
    entries.sort((a, b) => {
      const order = options.placementCache?.frameOrder;
      const previous = (order?.get(`subgeo:${parentFrameId}:${a.geoCode}`) ?? Infinity) -
        (order?.get(`subgeo:${parentFrameId}:${b.geoCode}`) ?? Infinity);
      if (previous) return previous;
      if (frozenDstOrderRank) {
        const ra = minRank(a.members);
        const rb = minRank(b.members);
        if (ra !== rb) return ra - rb;
      }
      const aOther = a.geoCode === "OTHER" ? 1 : 0;
      const bOther = b.geoCode === "OTHER" ? 1 : 0;
      if (aOther !== bOther) return aOther - bOther;
      if (b.members.length !== a.members.length) return b.members.length - a.members.length;
      if (b.rate !== a.rate) return b.rate - a.rate;
      if (b.bytes !== a.bytes) return b.bytes - a.bytes;
      return a.geoCode.localeCompare(b.geoCode);
    });

    // Anti-fragmentation & band Geo-subframe mode latching:
    // 1. Never flip a large band (e.g. 16 US cards in `via lightsail`) between flat grid and Geo subframes
    //    when 1 stray singleton card of another country arrives/leaves.
    // 2. Once a band picks flat vs Geo-subframe mode, latch it in `placementCache.bandGeoMode` with strong
    //    hysteresis so live traffic never teleports cards across table keys.
    const multiGeoCount = entries.filter(e => e.members.length >= 2).length;
    const modeMap = options.placementCache
      ? (options.placementCache.bandGeoMode ??= new Map<string, boolean>())
      : null;
    const prevBandGeoMode = modeMap?.get(parentFrameId);

    let useGeoSubFrames: boolean;
    if (members.length <= 7 && multiGeoCount === 0) {
      // Never fragment a small all-singleton band (e.g. 6 single-country Direct-IP cards)
      // into scattered tiny 1-card geo islands — pack all 6 cards cleanly into a dense 3x2 grid!
      useGeoSubFrames = false;
    } else if (prevBandGeoMode === true) {
      useGeoSubFrames = entries.length >= 2;
    } else if (prevBandGeoMode === false) {
      // Strictly keep a non-trivial band latched in flat-grid mode until an explicit layout reset
      // (`placementCache` reset on Relayout / filter / window / mode switch) — zero mid-session teleports!
      useGeoSubFrames = false;
    } else {
      useGeoSubFrames =
        members.length < 8
          ? entries.length >= 2
          : multiGeoCount >= 2;
    }
    if (prevBandGeoMode !== undefined || members.length >= 4 || useGeoSubFrames) {
      modeMap?.set(parentFrameId, useGeoSubFrames);
    }
    if (!useGeoSubFrames) return null;

    // Anti-fragmentation with strong promotion hysteresis: if <= 3 Geo groups show all; if > 3, keep groups
    // previously promoted (while >= 1 member remains), promote brand-new countries out of `Other regions`
    // only at >= 4 cards once established (preventing 895px mid-session teleports on 2-3 card countries),
    // and always group `OTHER` into `Other regions` when present.
    const standaloneGeoMap = options.placementCache
      ? (options.placementCache.standaloneGeo ??= new Map<string, Set<string>>())
      : null;
    const prevStandalone = standaloneGeoMap?.get(parentFrameId);
    const promoteMin = prevStandalone && prevStandalone.size >= 2 ? 4 : 2;
    let finalGroups: Array<{ geoCode: string; label: string; members: TopologyNode[] }> = entries;
    if (entries.length > 3) {
      const multi = entries.filter(
        e =>
          e.geoCode !== "OTHER" &&
          (e.members.length >= promoteMin || Boolean(prevStandalone?.has(e.geoCode))),
      );
      const singletons = entries.filter(
        e =>
          e.geoCode === "OTHER" ||
          (e.members.length < promoteMin && !prevStandalone?.has(e.geoCode)),
      );
      if (singletons.length >= 2 || (singletons.length === 1 && singletons[0]!.geoCode === "OTHER")) {
        finalGroups = [
          ...multi,
          {
            geoCode: "OTHER_REGIONS",
            label: "Other regions",
            members: singletons.flatMap(s => s.members),
          },
        ];
      }
    }
    if (standaloneGeoMap) {
      const nextStandalone = new Set<string>();
      for (const g of finalGroups) {
        if (g.geoCode !== "OTHER_REGIONS" && g.geoCode !== "OTHER") {
          nextStandalone.add(g.geoCode);
        }
      }
      standaloneGeoMap.set(parentFrameId, nextStandalone);
    }

    if (finalGroups.length < 2) {
      modeMap?.set(parentFrameId, false);
      return null;
    }
    return finalGroups.map(g => ({
      id: `subgeo:${parentFrameId}:${g.geoCode}`,
      geoCode: g.geoCode,
      label: g.label,
      members: g.members,
    }));
  };

  interface PlannedGeoSubFrame {
    id: string;
    parentGroupId: string;
    geoCode: string;
    label: string;
    members: TopologyNode[];
  }
  const plannedGeoSubFrames: PlannedGeoSubFrame[] = [];

  interface PlannedSiteSubFrame {
    id: string;
    parentGroupId: string;
    siteName: string;
    members: TopologyNode[];
  }
  const plannedSiteSubFrames: PlannedSiteSubFrame[] = [];

  /**
   * Pack destination cards while grouping any explicitly expanded eTLD+1 site's sibling subdomains
   * contiguously inside a dedicated nested dashed `site_subframe` (NEVER scattered across empty grid holes!).
   */
  const packNodesWithExpandedSites = (
    parentFrameId: string,
    nodes: readonly TopologyNode[],
    startX: number,
    startY: number,
    subCols: number,
    cardW: number,
    gapX: number,
    gapY: number,
    tableKey: string,
  ): { width: number; height: number; bottomY: number } => {
    const expanded = options.expandedSites;
    if (!expanded?.size || nodes.length < 2) {
      return packSubGrid(nodes, startX, startY, subCols, cardW, gapX, gapY, tableKey);
    }

    const bySite = new Map<string, TopologyNode[]>();
    for (const n of nodes) {
      if (n.kind !== "domain") continue;
      const site = extractRegistrableSite(n.label, localDomainSuffix);
      if (!site || !expanded.has(site)) continue;
      let list = bySite.get(site);
      if (!list) {
        list = [];
        bySite.set(site, list);
      }
      list.push(n);
    }

    const expandedGroups: Array<{ site: string; members: TopologyNode[] }> = [];
    const groupedIds = new Set<string>();
    for (const [site, members] of bySite) {
      if (members.length < 2) continue;
      expandedGroups.push({ site, members: [...members].sort(compareNodesByActivity) });
      for (const m of members) groupedIds.add(m.id);
    }

    if (expandedGroups.length === 0) {
      return packSubGrid(nodes, startX, startY, subCols, cardW, gapX, gapY, tableKey);
    }

    const regularNodes = nodes.filter(n => !groupedIds.has(n.id));
    let curY = startY;
    let maxW = 0;

    if (regularNodes.length > 0) {
      const regBox = packSubGrid(regularNodes, startX, curY, subCols, cardW, gapX, gapY, tableKey);
      maxW = Math.max(maxW, regBox.width);
      curY = regBox.bottomY + SUBFRAME_GAP_Y;
    }

    expandedGroups.sort((a, b) => a.site.localeCompare(b.site));
    for (let i = 0; i < expandedGroups.length; i++) {
      const eg = expandedGroups[i]!;
      const siteFrameId = `subsite:${parentFrameId}:${eg.site}`;
      const siteCols = Math.max(1, Math.min(subCols, eg.members.length));
      const cardsY = curY + SITE_SUBFRAME_PAD_TOP;
      const siteBox = packSubGrid(
        eg.members,
        startX + SUBFRAME_PAD_X,
        cardsY,
        siteCols,
        cardW,
        gapX,
        gapY,
        siteFrameId,
      );
      plannedSiteSubFrames.push({
        id: siteFrameId,
        parentGroupId: parentFrameId,
        siteName: eg.site,
        members: eg.members,
      });
      maxW = Math.max(maxW, siteBox.width + SUBFRAME_PAD_X * 2);
      curY = siteBox.bottomY + SUBFRAME_PAD_BOTTOM + (i < expandedGroups.length - 1 ? SUBFRAME_GAP_Y : 0);
    }

    return { width: maxW, height: Math.max(0, curY - startY), bottomY: curY };
  };

  const packNestedGeoSubFrames = (
    parentFrameId: string,
    subGroups: readonly NestedGeoSubGroup[],
    collapsedNodes: readonly TopologyNode[],
    startX: number,
    startY: number,
    clusterMaxCols: number,
  ): { bottomY: number; usedCols: number } => {
    // Zero-Void Dense Top-Left Shelf Packer:
    // - Departed cards remain VISIBLY mounted as cooling charcoal cards during their grace window;
    //   once they fade out and exit, shelves always pack densely from top-left with ZERO hollow
    //   vacated column spacers and ZERO empty vertical shelf voids!
    const totalMembers = subGroups.reduce((sum, sg) => sum + sg.members.length, 0);
    const effectiveClusterCols = Math.max(1, Math.min(clusterMaxCols, totalMembers));

    const solveDenseShelves = (): GeoShelfSlotState[][] => {
      const shelfPlans: Array<{ cost: number; height: number; cols: number[] }> = [];
      shelfPlans[subGroups.length] = { cost: 0, height: 0, cols: [] };
      for (let first = subGroups.length - 1; first >= 0; first--) {
        let best = { cost: Infinity, height: Infinity, cols: [] as number[] };
        const counts: number[] = [];
        for (let end = first; end < subGroups.length && counts.length < effectiveClusterCols; end++) {
          counts.push(subGroups[end]!.members.length);
          const groupCount = counts.length;
          let cols: number[];
          let shelfRows: number;
          if (groupCount === 1) {
            const n = counts[0]!;
            const c = Math.max(1, Math.min(effectiveClusterCols, n));
            cols = [c];
            shelfRows = Math.ceil(n / c);
          } else {
            let low = 1;
            let high = Math.max(...counts);
            while (low < high) {
              const rows = Math.floor((low + high) / 2);
              if (counts.reduce((sum, n) => sum + Math.ceil(n / rows), 0) > effectiveClusterCols) low = rows + 1;
              else high = rows;
            }
            cols = counts.map(n => Math.ceil(n / low));
            const usedColsSum = cols.reduce((sum, c) => sum + c, 0);
            if (usedColsSum > effectiveClusterCols) continue;
            // Reject 1-column tall sticks (>= 3 rows), multi-row vertical cliffs (> 1 row difference),
            // oversized multi-country shelves (> 3 rows), or sparse (< 70% filled) combinations so
            // multi-country shelves stay dense rectangles with zero empty voids!
            if (low >= 3 && cols.some((c, i) => c < 2 && counts[i]! >= 3)) continue;
            if (low >= 3 && usedColsSum < effectiveClusterCols - 1) continue;
            const rowCounts = counts.map((n, i) => Math.ceil(n / cols[i]!));
            const minR = Math.min(...rowCounts);
            const maxR = Math.max(...rowCounts);
            const totalCards = counts.reduce((sum, n) => sum + n, 0);
            if (maxR > 3 || maxR - minR > 1) continue;
            if (totalCards / Math.max(1, usedColsSum * maxR) < 0.7) continue;
            shelfRows = maxR;
          }
          const content = Math.max(
            ...cols.map((c, i) => estimateGridBlockHeight(subGroups[first + i]!.members, c, false)),
          );
          const shelfH = SUBFRAME_PAD_TOP + content + SUBFRAME_PAD_BOTTOM + SUBFRAME_GAP_Y;
          const usedColsSum = cols.reduce((sum, c) => sum + c, 0);
          const trailingEmpty = Math.max(0, effectiveClusterCols - usedColsSum);
          const voidPenalty = groupCount > 1 && shelfRows > 1 ? trailingEmpty * 18 : 0;
          const nextPlan = shelfPlans[end + 1]!;
          const totalHeight = shelfH + nextPlan.height;
          const totalCost = shelfH + voidPenalty + nextPlan.cost;
          if (totalCost < best.cost - 0.5 || (Math.abs(totalCost - best.cost) <= 0.5 && totalHeight < best.height)) {
            best = { cost: totalCost, height: totalHeight, cols };
          }
        }
        shelfPlans[first] = best;
      }
      const shelves: GeoShelfSlotState[][] = [];
      for (let first = 0; first < subGroups.length;) {
        const row = shelfPlans[first]!.cols;
        const shelfSlots: GeoShelfSlotState[] = [];
        for (const cols of row) {
          const sg = subGroups[first++]!;
          shelfSlots.push({ geoCode: sg.geoCode, cols });
        }
        shelves.push(shelfSlots);
      }
      return shelves;
    };

    const cache = options.placementCache;
    const tick = cache?.tick ?? 0;
    const activeByGeo = new Map(subGroups.map(sg => [sg.geoCode, sg]));
    const ONE_ROW_TOLERANCE = CARD_HEIGHT_WITH_FOOTER + rowGap + 12;
    const GENTLE_ROW_COOLDOWN = 4;
    const ratchetOneRow = (
      current: BandHeightRatchet | undefined,
      naturalH: number,
    ): BandHeightRatchet => {
      if (!current || naturalH >= current.height) return { height: naturalH };
      if (current.height - naturalH > ONE_ROW_TOLERANCE) return { height: naturalH };
      if (current.shrinkSinceTick === undefined) return { height: current.height, shrinkSinceTick: tick };
      if (tick - current.shrinkSinceTick >= GENTLE_ROW_COOLDOWN) return { height: naturalH };
      return current;
    };

    let plan: GeoShelfPlanState;
    if (!cache) {
      plan = { clusterMaxCols: effectiveClusterCols, shelves: solveDenseShelves(), shelfHeights: [] };
    } else {
      const plansMap = (cache.geoShelfPlans ??= new Map<string, GeoShelfPlanState>());
      const existing = plansMap.get(parentFrameId);
      // Reuse existing dense shelf slots ONLY when every country on those shelves is still active
      // (ZERO vacated horizontal spacers and ZERO empty shelves!). Whenever a country actually exits
      // after its visible cooling period or a 1-col tall stick (>=3 rows) forms, re-solve densely from top-left!
      const canReuseExisting =
        Boolean(existing) &&
        existing!.clusterMaxCols === effectiveClusterCols &&
        existing!.shelves.every(shelf =>
          shelf.length > 0 &&
          shelf.every(slot => {
            const sg = activeByGeo.get(slot.geoCode);
            if (!sg) return false;
            if (slot.cols === 1 && sg.members.length >= 3 && effectiveClusterCols >= 2) return false;
            return true;
          }),
        );
      if (!canReuseExisting) {
        plan = { clusterMaxCols: effectiveClusterCols, shelves: solveDenseShelves(), shelfHeights: [] };
        plansMap.set(parentFrameId, plan);
      } else {
        plan = existing!;
        const assignedGeos = new Set<string>();
        for (const shelf of plan.shelves) {
          for (const slot of shelf) assignedGeos.add(slot.geoCode);
        }
        const newSubGroups = subGroups.filter(sg => !assignedGeos.has(sg.geoCode));
        for (const sg of newSubGroups) {
          let placed = false;
          for (const shelf of plan.shelves) {
            const usedCols = shelf.reduce((sum, s) => sum + s.cols, 0);
            const freeCols = effectiveClusterCols - usedCols;
            if (freeCols >= 1) {
              shelf.push({ geoCode: sg.geoCode, cols: Math.min(freeCols, sg.members.length) });
              placed = true;
              break;
            }
          }
          if (!placed) {
            plan.shelves.push([{ geoCode: sg.geoCode, cols: Math.max(1, Math.min(effectiveClusterCols, sg.members.length)) }]);
          }
        }
      }
    }

    let bottomY = startY;
    let maxUsedCols = 1;
    let renderedShelfCount = 0;
    for (let s = 0; s < plan.shelves.length; s++) {
      const shelf = plan.shelves[s]!;
      const cardsY = bottomY + SUBFRAME_PAD_TOP + (renderedShelfCount > 0 ? SUBFRAME_GAP_Y : 0);
      let x = startX + SUBFRAME_PAD_X;
      let naturalShelfBottom = cardsY;
      let shelfColsSum = 0;
      for (const slot of shelf) {
        const sg = activeByGeo.get(slot.geoCode);
        if (!sg) continue;
        const box = packNodesWithExpandedSites(sg.id, sg.members, x, cardsY, slot.cols, dstCardW, SUBGRID_GAP_X, rowGap, sg.id);
        plannedGeoSubFrames.push({ ...sg, parentGroupId: parentFrameId });
        naturalShelfBottom = Math.max(naturalShelfBottom, box.bottomY + SUBFRAME_PAD_BOTTOM);
        const reservedInnerW = slot.cols * dstCardW + Math.max(0, slot.cols - 1) * SUBGRID_GAP_X;
        x += (cache ? Math.max(box.width, reservedInnerW) : box.width) + SUBFRAME_PAD_X * 2 + SUBFRAME_GAP_X;
        shelfColsSum += slot.cols;
      }
      const naturalShelfH = Math.max(0, naturalShelfBottom - cardsY);
      if (cache) {
        const nextRatchet = ratchetOneRow(plan.shelfHeights[s], naturalShelfH);
        plan.shelfHeights[s] = nextRatchet;
        bottomY = Math.max(bottomY, cardsY + Math.max(naturalShelfH, nextRatchet.height));
      } else {
        bottomY = Math.max(bottomY, naturalShelfBottom);
      }
      maxUsedCols = Math.max(maxUsedCols, shelfColsSum);
      renderedShelfCount++;
    }
    if (collapsedNodes.length > 0) {
      const cBox = packSubGrid(
        collapsedNodes,
        startX + SUBFRAME_PAD_X,
        bottomY + rowGap,
        Math.min(effectiveClusterCols, collapsedNodes.length),
        dstCardW,
        SUBGRID_GAP_X,
        rowGap,
        `${parentFrameId}:collapsed`,
      );
      bottomY = cBox.bottomY;
    }
    return { bottomY, usedCols: maxUsedCols };
  };

  if (destGroupBy === "geo") {
    // Unified Zero-Void Sticky Shelf Packer for `By Geo` mode:
    // Preserves exact sticky `frameOrder` (no 2<->3 card teleporting between top/bottom sections!).
    // Consecutive compact (1-3 card) Geo frames sit neatly side-by-side on shared rows on wide screens.
    const canPairCompact = availableWidth >= 1200 && !isSmallFocus;
    const maxRowW = Math.max(
      effectiveDstBudgetW,
      maxColsByWidth * dstCardW + Math.max(0, maxColsByWidth - 1) * SUBGRID_GAP_X + ZONE_FRAME_PAD_X * 2,
    );

    let idx = 0;
    let rowCount = 0;
    while (idx < geoClusterPlans.length) {
      const plan = geoClusterPlans[idx]!;
      if (rowCount > 0) {
        dstCursorY += INTER_CLUSTER_GAP + ZONE_FRAME_PAD_BOTTOM + ZONE_FRAME_PAD_TOP;
      }
      const planHasExpandedSite = (members: readonly TopologyNode[]): boolean => {
        if (!options.expandedSites?.size || members.length < 2) return false;
        const counts = new Map<string, number>();
        for (const m of members) {
          if (m.kind !== "domain") continue;
          const site = extractRegistrableSite(m.label, localDomainSuffix);
          if (!site || !options.expandedSites.has(site)) continue;
          const next = (counts.get(site) ?? 0) + 1;
          if (next >= 2) return true;
          counts.set(site, next);
        }
        return false;
      };
      const isCompact = canPairCompact && plan.members.length <= 3 && !planHasExpandedSite(plan.members);
      if (isCompact) {
        let rowX = dstStartX;
        let rowMaxBottom = dstCursorY;
        let inRow = 0;
        let rowColsUsed = 0;
        const geoRowColCap = Math.max(maxColsByWidth, widthBudget);
        while (
          idx < geoClusterPlans.length &&
          geoClusterPlans[idx]!.members.length <= 3 &&
          !planHasExpandedSite(geoClusterPlans[idx]!.members)
        ) {
          const cur = geoClusterPlans[idx]!;
          const cols = Math.max(1, Math.min(cur.subCols, cur.members.length));
          const frameW = cols * dstCardW + (cols - 1) * SUBGRID_GAP_X + ZONE_FRAME_PAD_X * 2;
          if (inRow > 0 && (rowX - dstStartX + frameW > maxRowW + 24 || rowColsUsed + cols > geoRowColCap)) break;
          if (inRow > 0) {
            cur.masonryCol = 1;
            cur.trunked = true;
          }
          const box = packSubGrid(cur.members, rowX, dstCursorY, cols, dstCardW, SUBGRID_GAP_X, rowGap, cur.id);
          maxDstSubCols = Math.max(maxDstSubCols, rowColsUsed + cols);
          for (const n of cur.members) {
            placedDestIds.push(n.id);
            if (cur.trunked) destToGeoFrameId.set(n.id, cur.id);
          }
          rowMaxBottom = Math.max(rowMaxBottom, box.bottomY);
          rowX += box.width + ZONE_FRAME_PAD_X * 2 + FRAME_MASONRY_GAP_X;
          rowColsUsed += cols;
          inRow++;
          idx++;
        }
        dstCursorY = rowMaxBottom;
      } else {
        maxDstSubCols = Math.max(maxDstSubCols, Math.min(plan.subCols, plan.members.length));
        const box = packNodesWithExpandedSites(
          plan.id,
          plan.members,
          dstStartX,
          dstCursorY,
          plan.subCols,
          dstCardW,
          SUBGRID_GAP_X,
          rowGap,
          plan.id,
        );
        for (const n of plan.members) {
          placedDestIds.push(n.id);
          if (plan.trunked) destToGeoFrameId.set(n.id, plan.id);
        }
        dstCursorY = box.bottomY;
        idx++;
      }
      rowCount++;
    }

    // Overflow (`+N more`) ALWAYS anchored cleanly at the very bottom!
    if (unattachedDstCollapsed.length > 0) {
      if (placedDestIds.length > 0) {
        dstCursorY += INTER_CLUSTER_GAP + ZONE_FRAME_PAD_BOTTOM;
      }
      const bandInnerW =
        maxDstSubCols * dstCardW + Math.max(0, maxDstSubCols - 1) * SUBGRID_GAP_X;
      const footerW =
        maxDstSubCols >= 2 ? Math.min(bandInnerW, Math.max(dstCardW, 340)) : Math.min(dstCardW, 204);
      for (const cNode of unattachedDstCollapsed) {
        const cMeta = cardMeta.get(cNode.id);
        if (cMeta) cMeta.width = footerW;
        placedCoords.set(cNode.id, { x: dstStartX, y: dstCursorY, gridRow: 0, gridCol: 0 });
        placedDestIds.push(cNode.id);
        dstCursorY += (cMeta?.height ?? CARD_HEIGHT_COLLAPSED) + rowGap;
      }
    }
  } else {
    // Outbound mode: full-width horizontal stacking per hub cluster in the EXACT same top-to-bottom order
    // as Outbound hubs — with zero-void horizontal Geo shelves inside clustered frames and
    // `+N more` ALWAYS anchored cleanly at the very bottom (never floating between hubs)!
    for (let i = 0; i < destClusterPlans.length; i++) {
      const plan = destClusterPlans[i]!;
      const clusterId = plan.frameId;
      const nestedGeo = plan.clustered ? planNestedGeoSubGroups(clusterId, plan.members) : null;
      if (i > 0) {
        const prevPlan = destClusterPlans[i - 1]!;
        const gap = !prevPlan.hubId || !plan.hubId ? rowGap : INTER_CLUSTER_GAP;
        dstCursorY += gap + (prevPlan.framed ? ZONE_FRAME_PAD_BOTTOM : 0);
        if (plan.framed) dstCursorY += ZONE_FRAME_PAD_TOP;
      }
      const gridNodes = [...plan.members, ...plan.collapsedNodes];
      const blockTop = plan.clustered ? dstCursorY - ZONE_FRAME_PAD_TOP : dstCursorY;
      let bottomY: number;
      if (nestedGeo) {
        const packed = packNestedGeoSubFrames(
          clusterId,
          nestedGeo,
          plan.collapsedNodes,
          dstStartX,
          dstCursorY,
          maxColsByWidth,
        );
        maxDstSubCols = Math.max(maxDstSubCols, packed.usedCols);
        bottomY = packed.bottomY;
      } else {
        maxDstSubCols = Math.max(
          maxDstSubCols,
          Math.min(plan.subCols, plan.members.length + plan.collapsedNodes.length),
        );
        const box = packNodesWithExpandedSites(
          clusterId,
          gridNodes,
          dstStartX,
          dstCursorY,
          plan.subCols,
          dstCardW,
          SUBGRID_GAP_X,
          rowGap,
          clusterId,
        );
        bottomY = box.bottomY;
      }
      for (const n of gridNodes) placedDestIds.push(n.id);
      // Damp ONLY tiny 1-row boundary flutters briefly (4 ticks, <= 1 row) so downstream bands
      // don't bounce on 1-card boundary flips, while immediately snapping any >= 2-row drop to ZERO void!
      let ratchetedBottomY = bottomY;
      if (options.placementCache) {
        const bandHeights = (options.placementCache.bandHeights ??= new Map<string, BandHeightRatchet>());
        const tick = options.placementCache.tick ?? 0;
        const naturalBandH = Math.max(0, bottomY - dstCursorY);
        const prevRatchet = bandHeights.get(clusterId);
        const ONE_ROW_TOLERANCE = CARD_HEIGHT_WITH_FOOTER + rowGap + 12;
        let nextRatchet: BandHeightRatchet;
        if (!prevRatchet || naturalBandH >= prevRatchet.height || prevRatchet.height - naturalBandH > ONE_ROW_TOLERANCE) {
          nextRatchet = { height: naturalBandH };
        } else if (prevRatchet.shrinkSinceTick === undefined) {
          nextRatchet = { height: prevRatchet.height, shrinkSinceTick: tick };
        } else if (tick - prevRatchet.shrinkSinceTick >= 4) {
          nextRatchet = { height: naturalBandH };
        } else {
          nextRatchet = prevRatchet;
        }
        bandHeights.set(clusterId, nextRatchet);
        ratchetedBottomY = dstCursorY + Math.max(naturalBandH, nextRatchet.height);
        dstCursorY = ratchetedBottomY;
      } else {
        dstCursorY = bottomY;
      }
      const blockBottom = plan.clustered ? ratchetedBottomY + ZONE_FRAME_PAD_BOTTOM : ratchetedBottomY;
      if (plan.hubId) hubBlockBounds.set(plan.hubId, { top: blockTop, bottom: blockBottom, clustered: plan.clustered });
    }

    // Shared & trailing `+N more` overflow cards ALWAYS anchor cleanly at the bottom below all bands!
    if (unattachedDstCollapsed.length > 0) {
      if (placedDestIds.length > 0) {
        const lastFramed = destClusterPlans.at(-1)?.framed;
        dstCursorY += INTER_CLUSTER_GAP + (lastFramed ? ZONE_FRAME_PAD_BOTTOM : 0);
      }
      const bandInnerW =
        maxDstSubCols * dstCardW + Math.max(0, maxDstSubCols - 1) * SUBGRID_GAP_X;
      const footerW =
        maxDstSubCols >= 2 ? Math.min(bandInnerW, Math.max(dstCardW, 340)) : Math.min(dstCardW, 204);
      for (const cNode of unattachedDstCollapsed) {
        const cMeta = cardMeta.get(cNode.id);
        if (cMeta) cMeta.width = footerW;
        placedCoords.set(cNode.id, { x: dstStartX, y: dstCursorY, gridRow: 0, gridCol: 0 });
        placedDestIds.push(cNode.id);
        dstCursorY += (cMeta?.height ?? CARD_HEIGHT_COLLAPSED) + rowGap;
      }
    }
  }
  const dstTotalHeight = Math.max(0, dstCursorY - cardsTopY);

  // 4d. 4-Column Crossing-Minimizing Source Zone order (`LAN` vs `Local` with traffic-weighted barycenter & sticky hysteresis) + balanced vertical anchoring.
  if (lanZonePlans.length === 1 && !lanZonePlans[0]!.bridgeExpanded && lanNodes.length > 0 && localNodes.length > 0 && hubBlockBounds.size >= 2) {
    const zoneOutboundBarycenter = (members: readonly TopologyNode[]): number | null => {
      let sumY = 0;
      let totalW = 0;
      for (const node of members) {
        const directLinks = outgoing.get(node.id) ?? [];
        for (const { neighbor, weight } of directLinks) {
          const w = 1 + Math.log10(1 + Math.max(0, weight) / 4096);
          const b = hubBlockBounds.get(neighbor);
          if (b) {
            sumY += ((b.top + b.bottom) / 2) * w;
            totalW += w;
          } else {
            // Walk 1 hop when policy/MITM sits between Source and Outbound.
            for (const hop of outgoing.get(neighbor) ?? []) {
              const hb = hubBlockBounds.get(hop.neighbor);
              if (hb) {
                const hw = 1 + Math.log10(1 + Math.max(0, hop.weight) / 4096);
                sumY += ((hb.top + hb.bottom) / 2) * hw;
                totalW += hw;
              }
            }
          }
        }
      }
      return totalW > 0 ? sumY / totalW : null;
    };
    const lanTargetY = zoneOutboundBarycenter(lanNodes);
    const localTargetY = zoneOutboundBarycenter(localNodes);
    let chosenOrder: "lan-first" | "local-first" = options.placementCache?.sourceZoneOrder ?? "lan-first";
    if (lanTargetY !== null && localTargetY !== null) {
      if (!options.placementCache?.sourceZoneOrder) {
        chosenOrder = localTargetY + 40 < lanTargetY ? "local-first" : "lan-first";
      } else if (chosenOrder === "lan-first" && lanTargetY - localTargetY >= 240) {
        chosenOrder = "local-first";
      } else if (chosenOrder === "local-first" && localTargetY - lanTargetY >= 240) {
        chosenOrder = "lan-first";
      }
    }
    if (options.placementCache) {
      options.placementCache.sourceZoneOrder = chosenOrder;
    }
    if (chosenOrder === "local-first") {
      // Swap vertical stack positions cleanly while keeping every card's right-aligned X and internal (row, col) intact.
      const localMinY = Math.min(...localNodes.map(n => placedCoords.get(n.id)!.y));
      const lanMinY = Math.min(...lanNodes.map(n => placedCoords.get(n.id)!.y));
      const localShiftY = cardsTopY - localMinY;
      const newLanTopY = cardsTopY + localBoxHeight + INTER_ZONE_FRAME_GAP + ZONE_FRAME_PAD_TOP;
      const lanShiftY = newLanTopY - lanMinY;
      for (const n of localNodes) {
        const pos = placedCoords.get(n.id);
        if (pos) pos.y += localShiftY;
      }
      for (const n of lanNodes) {
        const pos = placedCoords.get(n.id);
        if (pos) pos.y += lanShiftY;
      }
    }
  }

  // A frame accepts a trunk anywhere along its border. A single card has one fixed center.
  const attachmentRange = (top: number, bottom: number, framed: boolean) => {
    const center = (top + bottom) / 2;
    return framed
      ? { top: Math.min(center, top + ZONE_FRAME_PAD_TOP + 22), bottom: Math.max(center, bottom - ZONE_FRAME_PAD_BOTTOM - 22) }
      : { top: center, bottom: center };
  };
  // The midpoint of two disjoint feasible ranges minimizes the longest vertical detour.
  const nearestSlot = (ideal: number, low: number, high: number) =>
    low <= high ? Math.min(high, Math.max(low, ideal)) : (low + high) / 2;
  const sourceRangeByHub = new Map<string, { top: number; bottom: number }>();
  const terminalGateways = new Set(gateways.filter(n => hubBlockBounds.has(n.id)).map(n => n.id));
  if (terminalGateways.size) {
    for (const [members, trunked] of [[lanNodes, lanTrunked], [localNodes, localTrunked]] as const) {
      if (!members.length) continue;
      const first = Math.min(...members.map(n => placedCoords.get(n.id)!.y));
      const last = Math.max(...members.map(n => placedCoords.get(n.id)!.y + cardMeta.get(n.id)!.height));
      for (const node of members) {
        const center = placedCoords.get(node.id)!.y + cardMeta.get(node.id)!.height / 2;
        for (const { neighbor } of outgoing.get(node.id) ?? []) {
          if (!terminalGateways.has(neighbor)) continue;
          const span = sourceRangeByHub.get(neighbor);
          sourceRangeByHub.set(neighbor, {
            top: Math.max(span?.top ?? -Infinity, trunked ? first + 24 : center),
            bottom: Math.min(span?.bottom ?? Infinity, trunked ? last - 24 : center),
          });
        }
      }
    }
  }
  let sourceOffset = 0;
  if (placedSourceIds.length > 0 && placedDestIds.length > 0) {
    if (srcTotalHeight + 24 < dstTotalHeight) {
      let low = -Infinity;
      let high = Infinity;
      for (const [id, src] of sourceRangeByHub) {
        const block = hubBlockBounds.get(id)!;
        const dst = attachmentRange(block.top, block.bottom, block.clustered);
        low = Math.max(low, dst.top - src.bottom);
        high = Math.min(high, dst.bottom - src.top);
      }
      // Balance Sources against the connected Outbound bands' barycenter (not dragged down by small tail hubs)
      // so LAN/Local stay naturally centered opposite their primary hubs with short, calm curves!
      let targetCenterY = cardsTopY + dstTotalHeight / 2;
      if (hubBlockBounds.size > 0) {
        let minTop = Infinity;
        let maxBot = -Infinity;
        for (const b of hubBlockBounds.values()) {
          if (b.top < minTop) minTop = b.top;
          if (b.bottom > maxBot) maxBot = b.bottom;
        }
        const activeMidY =
          Number.isFinite(minTop) && Number.isFinite(maxBot) ? (minTop + maxBot) / 2 : targetCenterY;
        let connSumY = 0;
        let connWeight = 0;
        for (const srcNode of [...lanNodes, ...localNodes]) {
          for (const { neighbor, weight } of outgoing.get(srcNode.id) ?? []) {
            const b = hubBlockBounds.get(neighbor);
            if (b) {
              const w = 1 + Math.log10(1 + Math.max(0, weight) / 4096);
              connSumY += ((b.top + b.bottom) / 2) * w;
              connWeight += w;
            }
          }
        }
        targetCenterY = connWeight > 0 ? (connSumY / connWeight) * 0.70 + activeMidY * 0.30 : activeMidY;
      }
      const idealOffset = targetCenterY - (cardsTopY + srcTotalHeight / 2);
      const spare = dstTotalHeight - srcTotalHeight;
      let rawOffset = Math.round(Math.min(spare, Math.max(0, nearestSlot(idealOffset, low, high))));
      if (options.placementCache?.sourceOffset !== undefined && Math.abs(rawOffset - options.placementCache.sourceOffset) < 36) {
        rawOffset = Math.min(spare, Math.max(0, options.placementCache.sourceOffset));
      }
      if (options.placementCache) options.placementCache.sourceOffset = rawOffset;
      sourceOffset = rawOffset;
      for (const id of placedSourceIds) {
        const pos = placedCoords.get(id);
        if (pos) pos.y += sourceOffset;
      }
    } else if (dstTotalHeight + 24 < srcTotalHeight) {
      const deltaY = Math.round((srcTotalHeight - dstTotalHeight) / 2);
      for (const id of placedDestIds) {
        const pos = placedCoords.get(id);
        if (pos) pos.y += deltaY;
      }
      for (const bounds of hubBlockBounds.values()) {
        bounds.top += deltaY;
        bounds.bottom += deltaY;
      }
    }
  }

  // Center Col 0 (Inbound WAN) vertically opposite the traffic-weighted center of its connected
  // Col 1 (LAN / Local) targets with deadband damping so WAN->LAN wires stay horizontal & calm!
  if (hasInboundColumn && placedWanIds.length > 0 && placedSourceIds.length > 0) {
    let targetSumY = 0;
    let targetWeight = 0;
    for (const id of placedWanIds) {
      for (const { neighbor, weight } of outgoing.get(id) ?? []) {
        const pos = placedCoords.get(neighbor);
        const nMeta = cardMeta.get(neighbor);
        if (!pos || !nMeta) continue;
        const w = 1 + Math.log10(1 + Math.max(0, weight) / 4096);
        targetSumY += (pos.y + nMeta.height / 2) * w;
        targetWeight += w;
      }
    }
    const desiredCenterY =
      targetWeight > 0
        ? targetSumY / targetWeight
        : cardsTopY + sourceOffset + srcTotalHeight / 2;
    const wanCenterY = cardsTopY + wanTotalHeight / 2;
    let wanOffset = Math.max(0, Math.round(desiredCenterY - wanCenterY));
    if (options.placementCache?.wanOffset !== undefined && Math.abs(wanOffset - options.placementCache.wanOffset) < 36) {
      wanOffset = Math.max(0, options.placementCache.wanOffset);
    }
    if (options.placementCache) options.placementCache.wanOffset = wanOffset;
    if (wanOffset > 0) {
      for (const id of placedWanIds) {
        const pos = placedCoords.get(id);
        if (pos) pos.y += wanOffset;
      }
    }
  }

  const neighborIdealY = (nodeId: string, direction: "incoming" | "outgoing" | "both"): number | null => {
    const links =
      direction === "incoming"
        ? incoming.get(nodeId) ?? []
        : direction === "outgoing"
          ? outgoing.get(nodeId) ?? []
          : [...(incoming.get(nodeId) ?? []), ...(outgoing.get(nodeId) ?? [])];
    let weightedCenterSum = 0;
    let totalWeight = 0;
    for (const link of links) {
      const pos = placedCoords.get(link.neighbor);
      const nMeta = cardMeta.get(link.neighbor);
      if (!pos || !nMeta) continue;
      weightedCenterSum += (pos.y + nMeta.height / 2) * link.weight;
      totalWeight += link.weight;
    }
    if (totalWeight <= 0) return null;
    const myH = cardMeta.get(nodeId)!.height;
    return weightedCenterSum / totalWeight - myH / 2;
  };

  // 4e. Outbound Hub Cards — align each hub's vertical center DIRECTLY to its own Destination Band!
  if (outboundColIdx !== undefined) {
    const regularOutgoingIdealY = (nodeId: string): number | null => {
      const links = (outgoing.get(nodeId) ?? []).filter(l => {
        const target = orderByCol[dstColIdx ?? -1]?.find(n => n.id === l.neighbor);
        return target && target.kind !== "collapsed";
      });
      if (!links.length) return null;
      let weightedCenterSum = 0;
      let totalWeight = 0;
      for (const link of links) {
        const pos = placedCoords.get(link.neighbor);
        const nMeta = cardMeta.get(link.neighbor);
        if (!pos || !nMeta) continue;
        weightedCenterSum += (pos.y + nMeta.height / 2) * link.weight;
        totalWeight += link.weight;
      }
      if (totalWeight <= 0) return null;
      const myH = cardMeta.get(nodeId)!.height;
      return weightedCenterSum / totalWeight - myH / 2;
    };

    // Match outbound vertical order cleanly to their destination clusters so hub->cluster trunks stay horizontal!
    if (!options.frozenColumnOrder?.outbound?.length && outRegular.length > 1) {
      const hubSortKey = (n: TopologyNode): number => {
        const cb = hubBlockBounds.get(n.id);
        if (cb) return (cb.top + cb.bottom) / 2;
        const regY = regularOutgoingIdealY(n.id);
        if (regY !== null) return regY;
        const outY = neighborIdealY(n.id, "outgoing");
        return outY !== null ? outY + 5000 : Number.POSITIVE_INFINITY;
      };
      outRegular.sort((a, b) => hubSortKey(a) - hubSortKey(b));
      orderByCol[outboundColIdx] = [...outRegular, ...outCollapsed];
    }

    // Equal-weight incoming source barycenter (immune to live byte-rate spikes) for calm, min-edge-length hub Y.
    const unweightedIncomingCenterY = (nodeId: string): number | null => {
      const links = incoming.get(nodeId) ?? [];
      let sum = 0;
      let count = 0;
      for (const link of links) {
        const pos = placedCoords.get(link.neighbor);
        const nMeta = cardMeta.get(link.neighbor);
        if (!pos || !nMeta) continue;
        sum += pos.y + nMeta.height / 2;
        count += 1;
      }
      return count > 0 ? sum / count : null;
    };

    let fallbackCursor = cardsTopY;
    const hubGap = Math.max(rowGap, 24);
    const relaxInputs = outRegular.map(n => {
      const meta = cardMeta.get(n.id)!;
      const clusterBounds = hubBlockBounds.get(n.id);
      let idealY: number | null = null;
      if (clusterBounds) {
        // Blend Destination Band center (55%) with connected Sources' barycenter (45%), clamped cleanly
        // inside the band's attachment span so `hub -> band` stays horizontal while `source -> hub` curves shrink!
        const bandCenterY = (clusterBounds.top + clusterBounds.bottom) / 2;
        const srcCenterY = unweightedIncomingCenterY(n.id);
        let targetCenterY = bandCenterY;
        if (srcCenterY !== null) {
          const blended = bandCenterY * 0.55 + srcCenterY * 0.45;
          const minHubCenter = clusterBounds.top + ZONE_FRAME_PAD_TOP + meta.height / 2;
          const maxHubCenter = clusterBounds.bottom - ZONE_FRAME_PAD_BOTTOM - meta.height / 2;
          targetCenterY =
            minHubCenter <= maxHubCenter
              ? Math.max(minHubCenter, Math.min(maxHubCenter, blended))
              : bandCenterY;
        }
        idealY = targetCenterY - meta.height / 2;
      } else {
        // Never let tail `+N more` collapsed nodes drag unbanded hubs all the way to the bottom!
        const regOut = regularOutgoingIdealY(n.id);
        const srcCenter = unweightedIncomingCenterY(n.id);
        const srcY = srcCenter !== null ? srcCenter - meta.height / 2 : null;
        if (regOut !== null && srcY !== null) {
          idealY = regOut * 0.45 + srcY * 0.55;
        } else {
          idealY = regOut ?? srcY ?? neighborIdealY(n.id, "incoming");
        }
      }
      const resolvedIdeal = idealY !== null ? Math.max(cardsTopY, idealY) : fallbackCursor;
      fallbackCursor = Math.max(fallbackCursor, resolvedIdeal) + meta.height + hubGap;
      return { height: meta.height, idealY: resolvedIdeal };
    });
    const relaxed = relaxVerticalSlots(relaxInputs, cardsTopY, hubGap);
    // Cohesive Hub Stack: pull separated hubs together up to each banded hub's safe band-center
    // slack (staying squarely aligned with its own destination band!) while pulling unbanded hubs
    // freely so Column 2 stays cohesive with ZERO vertical canyons and 100% horizontal band trunks!
    const MAX_HUB_GAP = 128;
    if (outRegular.length >= 2) {
      const heights = outRegular.map(n => cardMeta.get(n.id)!.height);
      const minAllow = outRegular.map((n, idx) => {
        const cb = hubBlockBounds.get(n.id);
        if (!cb) return cardsTopY;
        const h = heights[idx]!;
        const bandCenter = (cb.top + cb.bottom) / 2;
        const bandLo = cb.top + ZONE_FRAME_PAD_TOP;
        const centerLo = bandCenter - h * 1.4;
        const bandHi = cb.bottom - ZONE_FRAME_PAD_BOTTOM - h;
        const lo = Math.max(cardsTopY, bandLo, centerLo);
        return lo <= bandHi ? lo : cardsTopY;
      });
      const maxAllow = outRegular.map((n, idx) => {
        const cb = hubBlockBounds.get(n.id);
        if (!cb) return Number.POSITIVE_INFINITY;
        const h = heights[idx]!;
        const bandCenter = (cb.top + cb.bottom) / 2;
        const bandLo = cb.top + ZONE_FRAME_PAD_TOP;
        const bandHi = cb.bottom - ZONE_FRAME_PAD_BOTTOM - h;
        const centerHi = bandCenter + h * 0.4;
        const hi = Math.min(bandHi, centerHi);
        return bandLo <= hi ? hi : Number.POSITIVE_INFINITY;
      });
      for (let pass = 0; pass < 4; pass++) {
        let changed = false;
        for (let i = 0; i < outRegular.length - 1; i++) {
          const gap = relaxed[i + 1]! - (relaxed[i]! + heights[i]!);
          if (gap <= MAX_HUB_GAP) continue;
          const excess = gap - MAX_HUB_GAP;
          const upperSlack = Math.max(0, maxAllow[i]! - relaxed[i]!);
          const lowerSlack = Math.max(0, relaxed[i + 1]! - minAllow[i + 1]!);
          let downMove = Math.min(excess * 0.5, upperSlack);
          const upMove = Math.min(excess - downMove, lowerSlack);
          downMove = Math.min(excess - upMove, upperSlack);
          if (downMove < 0.5 && upMove < 0.5) continue;
          if (downMove >= 0.5) {
            for (let k = i; k >= 0; k--) {
              relaxed[k] = Math.min(maxAllow[k]!, relaxed[k]! + downMove);
              if (k > 0 && relaxed[k]! - (relaxed[k - 1]! + heights[k - 1]!) >= hubGap) break;
            }
          }
          if (upMove >= 0.5) {
            for (let k = i + 1; k < outRegular.length; k++) {
              relaxed[k] = Math.max(minAllow[k]!, relaxed[k]! - upMove);
              if (k < outRegular.length - 1 && relaxed[k + 1]! - (relaxed[k]! + heights[k]!) >= hubGap) break;
            }
          }
          changed = true;
        }
        for (let i = 0; i < outRegular.length; i++) {
          const floor = i === 0 ? cardsTopY : relaxed[i - 1]! + heights[i - 1]! + hubGap;
          if (relaxed[i]! < floor) relaxed[i] = floor;
        }
        if (!changed) break;
      }
    }
    // Calm outbound hub vertical deadband (>= 44px) so minor destination band fluctuations
    // never jolt Column 2 hubs up and down on live SSE ticks (while strictly preserving non-overlap).
    if (options.placementCache) {
      const HUB_Y_DEADBAND = 44;
      const prevHubYs = options.placementCache.hubYPositions;
      if (prevHubYs && prevHubYs.size > 0) {
        const damped = relaxed.slice();
        for (let i = 0; i < outRegular.length; i++) {
          const n = outRegular[i]!;
          const prevY = prevHubYs.get(n.id);
          if (prevY === undefined || Math.abs(damped[i]! - prevY) >= HUB_Y_DEADBAND) continue;
          const h = cardMeta.get(n.id)!.height;
          const floor = i === 0 ? cardsTopY : damped[i - 1]! + cardMeta.get(outRegular[i - 1]!.id)!.height + hubGap;
          const nextCeil = i < outRegular.length - 1 ? damped[i + 1]! - hubGap - h : Number.POSITIVE_INFINITY;
          if (prevY < floor || prevY > nextCeil) continue;
          const cb = hubBlockBounds.get(n.id);
          if (cb && cb.clustered && (prevY + h * 0.5 < cb.top || prevY + h * 0.5 > cb.bottom)) continue;
          damped[i] = prevY;
        }
        for (let i = 0; i < outRegular.length; i++) {
          const floor = i === 0 ? cardsTopY : damped[i - 1]! + cardMeta.get(outRegular[i - 1]!.id)!.height + hubGap;
          relaxed[i] = Math.max(floor, damped[i]!);
        }
      }
      const nextHubYs = new Map<string, number>();
      outRegular.forEach((n, idx) => {
        nextHubYs.set(n.id, relaxed[idx]!);
      });
      options.placementCache.hubYPositions = nextHubYs;
    }
    let outBottomY = cardsTopY;
    outRegular.forEach((n, idx) => {
      const y = relaxed[idx]!;
      placedCoords.set(n.id, { x: outboundStartX, y, gridRow: idx, gridCol: 0 });
      outBottomY = Math.max(outBottomY, y + cardMeta.get(n.id)!.height);
    });
    if (outCollapsed.length > 0) {
      let cy = outRegular.length > 0 ? outBottomY + hubGap : cardsTopY;
      for (const cNode of outCollapsed) {
        placedCoords.set(cNode.id, { x: outboundStartX, y: cy, gridRow: 0, gridCol: 0 });
        cy += cardMeta.get(cNode.id)!.height + rowGap;
      }
    }
  }

  // 4f. Optional Policy / Rules Cluster (`showPolicy = true`) & On-Demand MITM Gateway tier!
  if (mitmColIdx !== undefined) {
    const mitmList = orderByCol[mitmColIdx] ?? [];
    const mitmRegular = mitmList.filter(n => n.kind !== "collapsed");
    const mitmCollapsed = mitmList.filter(n => n.kind === "collapsed");
    let fallbackCursor = cardsTopY;
    const relaxInputs = mitmRegular.map(n => {
      const meta = cardMeta.get(n.id)!;
      let ideal = neighborIdealY(n.id, "both");
      const block = hubBlockBounds.get(n.id);
      if (block) {
        // One frame is one visible wire regardless of its member count or byte rate.
        // Balance its usable port range against shared targets and the upstream sources.
        const range = attachmentRange(block.top, block.bottom, block.clustered);
        const src = sourceRangeByHub.get(n.id);
        let low = Math.max(range.top, src ? src.top + sourceOffset : -Infinity);
        let high = Math.min(range.bottom, src ? src.bottom + sourceOffset : Infinity);
        for (const { neighbor } of outgoing.get(n.id) ?? []) {
          if (parentsByDest.get(neighbor)?.size === 1 && block.clustered) continue;
          const pos = placedCoords.get(neighbor);
          const target = cardMeta.get(neighbor);
          if (!pos || !target) continue;
          const center = pos.y + target.height / 2;
          low = Math.max(low, center);
          high = Math.min(high, center);
        }
        const next = nearestSlot((block.top + block.bottom) / 2, low, high);
        ideal = Math.min(range.bottom, Math.max(range.top, next)) - meta.height / 2;
      }
      const idealY = ideal !== null ? Math.max(cardsTopY, ideal) : fallbackCursor;
      fallbackCursor = Math.max(fallbackCursor, idealY) + meta.height + rowGap;
      return { height: meta.height, idealY };
    });
    const relaxed = relaxVerticalSlots(relaxInputs, cardsTopY, rowGap);
    let mitmBottomY = cardsTopY;
    mitmRegular.forEach((n, idx) => {
      const y = relaxed[idx]!;
      placedCoords.set(n.id, { x: mitmStartX, y, gridRow: idx, gridCol: 0 });
      mitmBottomY = Math.max(mitmBottomY, y + cardMeta.get(n.id)!.height);
    });
    if (mitmCollapsed.length > 0) {
      let cy = mitmRegular.length > 0 ? mitmBottomY + rowGap : cardsTopY;
      for (const cNode of mitmCollapsed) {
        placedCoords.set(cNode.id, { x: mitmStartX, y: cy, gridRow: 0, gridCol: 0 });
        cy += cardMeta.get(cNode.id)!.height + rowGap;
      }
    }
  }

  if (policyColIdx !== undefined) {
    const polList = orderByCol[policyColIdx] ?? [];
    const polRegular = polList.filter(n => n.kind !== "collapsed");
    const polCollapsed = polList.filter(n => n.kind === "collapsed");
    const polCardW = colWidths.policy;
    const polCols = polRegular.length > maxSingleColRows ? 2 : 1;

    let polBottomY = cardsTopY;
    if (polCols === 1) {
      let fallbackCursor = cardsTopY;
      const relaxInputs = polRegular.map(n => {
        const meta = cardMeta.get(n.id)!;
        const ideal = neighborIdealY(n.id, "both");
        const idealY = ideal !== null ? Math.max(cardsTopY, ideal) : fallbackCursor;
        fallbackCursor = Math.max(fallbackCursor, idealY) + meta.height + rowGap;
        return { height: meta.height, idealY };
      });
      const relaxed = relaxVerticalSlots(relaxInputs, cardsTopY, rowGap);
      polRegular.forEach((n, idx) => {
        const y = relaxed[idx]!;
        placedCoords.set(n.id, { x: polStartX, y, gridRow: idx, gridCol: 0 });
        polBottomY = Math.max(polBottomY, y + cardMeta.get(n.id)!.height);
      });
    } else {
      const box = packSubGrid(polRegular, polStartX, cardsTopY, polCols, polCardW, SUBGRID_GAP_X, rowGap, "zone:policy");
      polBottomY = box.bottomY;
    }
    if (polCollapsed.length > 0) {
      let cy = polRegular.length > 0 ? polBottomY + rowGap + ZONE_FRAME_PAD_BOTTOM : cardsTopY;
      for (const cNode of polCollapsed) {
        placedCoords.set(cNode.id, { x: polStartX, y: cy, gridRow: 0, gridCol: 0 });
        cy += cardMeta.get(cNode.id)!.height + rowGap;
      }
    }
  }

  // 4g. Materialize LayoutNode list with preserved SSE positions + manual drag overrides, then run 2D AABB overlap-separation!
  const layoutNodes: LayoutNode[] = [];
  const nodeById = new Map<string, LayoutNode>();

  for (let colIdx = 0; colIdx < activeColumns.length; colIdx++) {
    const list = orderByCol[colIdx]!;
    list.forEach((node, rowIndex) => {
      const meta = cardMeta.get(node.id)!;
      const autoPos = placedCoords.get(node.id) ?? { x: paddingX, y: cardsTopY, gridRow: rowIndex, gridCol: 0 };
      const manual = options.manualPositions?.get(node.id);
      const preserved = !manual && node.kind !== "collapsed" ? options.preservePositions?.get(node.id) : undefined;
      const finalX = Math.round((preserved ?? autoPos).x);
      const finalY = Math.round((preserved ?? autoPos).y);
      const { displayLabel, displaySublabel } = formatDisplay(node);
      const sourceCount = node.column === "destination" && node.kind === "collapsed"
        ? new Set(incoming.get(node.id)?.map(link => link.neighbor)).size
        : 0;

      const foldedMeta = foldedSitesMeta.get(node.id);
      const effectiveColIndex = hasInboundColumn
        ? isInboundWanPeerNode(node) || isInboundCollapsedNode(node)
          ? 0
          : colIdx + 1
        : colIdx;
      const ln: LayoutNode = {
        node,
        colIndex: effectiveColIndex,
        rowIndex,
        gridRow: autoPos.gridRow,
        gridCol: autoPos.gridCol,
        x: finalX,
        y: finalY,
        width: meta.width,
        height: meta.height,
        inPort: { x: finalX, y: finalY + meta.height / 2 },
        outPort: { x: finalX + meta.width, y: finalY + meta.height / 2 },
        displayLabel,
        displaySublabel,
        fullLabel: node.label,
        ...(sourceCount > 1 ? { sharedSourceCount: sourceCount } : {}),
        ...(collapsedMembers.has(node.id) ? { collapsedIds: collapsedMembers.get(node.id) } : {}),
        ...(bucketCounts.has(node.id) ? { bucketCount: bucketCounts.get(node.id) } : {}),
        ...(foldedMeta
          ? {
              foldedSite: foldedMeta.site,
              foldedSubdomains: foldedMeta.subdomains,
              foldedSubdomainPreview: formatFoldedSubdomainPreview(foldedMeta.site, foldedMeta.subdomains),
            }
          : {}),
        ...(meta.footerTags.length ? { footerTag: meta.footerTags[0], footerTags: meta.footerTags } : {}),
        ...(meta.footerTagTitle ? { footerTagTitle: meta.footerTagTitle } : {}),
        ...(meta.policyLabels?.length ? { policyLabels: meta.policyLabels } : {}),
        ...(meta.dnatBadge ? { dnatBadge: meta.dnatBadge } : {}),
        ...(meta.bridgePortBadge ? { bridgePortBadge: meta.bridgePortBadge } : {}),
        ...(meta.egressInterfaceBadge ? { egressInterfaceBadge: meta.egressInterfaceBadge } : {}),
        ...(manual ? { isManuallyPositioned: true } : {}),
        ...(coolingNodeIds?.has(node.id) ? { cooling: true } : {}),
      };
      layoutNodes.push(ln);
      nodeById.set(node.id, ln);
    });
  }

  // Mathematical Zero-Overlap Guarantee: >= 14px vertical/horizontal clearance between ANY two non-dragged cards!
  // Anchor preserved existing nodes so newly arriving SSE nodes slot cleanly around them without shifting existing cards.
  const preservedIdSet = options.preservePositions?.size
    ? new Set<string>(options.preservePositions.keys())
    : undefined;
  enforceZeroCardOverlap(layoutNodes, cardsTopY, MIN_CARD_CLEARANCE, preservedIdSet);

  // 4h. Compute dashed Zone & Destination Cluster Frames ONLY where they genuinely group homogeneous cards:
  // `LAN · N`, `Local · N`, optional `Rules · N`, and `via <hub>` Destination Cluster Frames (NO Outbounds box!).
  const groups: LayoutGroupFrame[] = [];
  const groupById = new Map<string, LayoutGroupFrame>();

  const buildFrame = (
    id: string,
    label: string,
    kind: LayoutGroupFrame["kind"],
    cards: LayoutNode[],
    extra?: Partial<
      Pick<
        LayoutGroupFrame,
        | "hubId"
        | "parentGroupId"
        | "geoCode"
        | "interfaceName"
        | "interfaceKind"
        | "bridgePortName"
        | "isBridge"
        | "bridgePortCount"
        | "bridgeExpanded"
        | "egressInterface"
        | "dominantRule"
        | "hiddenCount"
        | "semantic"
      >
    >,
    childBoxes?: readonly LayoutGroupFrame[],
  ): LayoutGroupFrame | null => {
    if (!cards.length && !childBoxes?.length) return null;
    let minX = Number.POSITIVE_INFINITY;
    let minY = Number.POSITIVE_INFINITY;
    let maxX = Number.NEGATIVE_INFINITY;
    let maxY = Number.NEGATIVE_INFINITY;
    for (const c of cards) {
      if (c.x < minX) minX = c.x;
      if (c.y < minY) minY = c.y;
      if (c.x + c.width > maxX) maxX = c.x + c.width;
      if (c.y + c.height > maxY) maxY = c.y + c.height;
    }
    if (childBoxes?.length) {
      for (const b of childBoxes) {
        if (b.x < minX) minX = b.x;
        if (b.y < minY) minY = b.y;
        if (b.x + b.width > maxX) maxX = b.x + b.width;
        if (b.y + b.height > maxY) maxY = b.y + b.height;
      }
    }
    const isSubFrame = kind === "geo_subframe" || kind === "bridge_port_subframe";
    const padX = isSubFrame ? SUBFRAME_PAD_X : ZONE_FRAME_PAD_X;
    const padTop = isSubFrame ? SUBFRAME_PAD_TOP : ZONE_FRAME_PAD_TOP;
    const padBottom = isSubFrame ? SUBFRAME_PAD_BOTTOM : ZONE_FRAME_PAD_BOTTOM;
    const x = Math.round(minX - padX);
    const y = Math.round(minY - padTop);
    const width = Math.round(maxX - minX + padX * 2);
    const height = Math.round(maxY - minY + padTop + padBottom);
    const midY = Math.round(y + padTop + (height - padTop - padBottom) / 2);
    const frame: LayoutGroupFrame = {
      id,
      label,
      kind,
      x,
      y,
      width,
      height,
      nodeIds: cards.map(c => c.node.id),
      inPort: { x, y: midY },
      outPort: { x: x + width, y: midY },
      ...extra,
    };
    groups.push(frame);
    groupById.set(id, frame);
    return frame;
  };

  const measureGroups = () => {
    groups.length = 0;
    groupById.clear();

    // Pre-compute nested Linux bridge port subframes so parent bridge `lan` frames wrap them cleanly.
    const bridgeSubFramesByParent = new Map<string, LayoutGroupFrame[]>();
    for (const bsf of plannedBridgePortSubFrames) {
      const cards = bsf.members.map(n => nodeById.get(n.id)).filter((c): c is LayoutNode => Boolean(c));
      if (!cards.length) continue;
      let minX = Number.POSITIVE_INFINITY;
      let minY = Number.POSITIVE_INFINITY;
      let maxX = Number.NEGATIVE_INFINITY;
      let maxY = Number.NEGATIVE_INFINITY;
      for (const c of cards) {
        if (c.x < minX) minX = c.x;
        if (c.y < minY) minY = c.y;
        if (c.x + c.width > maxX) maxX = c.x + c.width;
        if (c.y + c.height > maxY) maxY = c.y + c.height;
      }
      const x = Math.round(minX - SUBFRAME_PAD_X);
      const y = Math.round(minY - SUBFRAME_PAD_TOP);
      const width = Math.round(maxX - minX + SUBFRAME_PAD_X * 2);
      const height = Math.round(maxY - minY + SUBFRAME_PAD_TOP + SUBFRAME_PAD_BOTTOM);
      const midY = Math.round(y + SUBFRAME_PAD_TOP + (height - SUBFRAME_PAD_TOP - SUBFRAME_PAD_BOTTOM) / 2);
      const subFrame: LayoutGroupFrame = {
        id: bsf.id,
        label: bsf.bridgePortName || "Other ports",
        kind: "bridge_port_subframe",
        parentGroupId: bsf.parentGroupId,
        interfaceName: bsf.interfaceName,
        bridgePortName: bsf.bridgePortName,
        ...(bsf.interfaceKind ? { interfaceKind: bsf.interfaceKind } : {}),
        x,
        y,
        width,
        height,
        nodeIds: cards.map(c => c.node.id),
        inPort: { x, y: midY },
        outPort: { x: x + width, y: midY },
      };
      let list = bridgeSubFramesByParent.get(bsf.parentGroupId);
      if (!list) {
        list = [];
        bridgeSubFramesByParent.set(bsf.parentGroupId, list);
      }
      list.push(subFrame);
    }

    for (const plan of lanZonePlans) {
      const cards = plan.nodes.map(n => nodeById.get(n.id)).filter((c): c is LayoutNode => Boolean(c));
      const childPortFrames = bridgeSubFramesByParent.get(plan.id);
      buildFrame(
        plan.id,
        plan.label,
        "lan",
        cards,
        {
          ...(plan.interfaceName ? { interfaceName: plan.interfaceName } : {}),
          ...(plan.interfaceKind ? { interfaceKind: plan.interfaceKind } : {}),
          ...(plan.isBridge ? { isBridge: true } : {}),
          ...(plan.bridgePortCount !== undefined ? { bridgePortCount: plan.bridgePortCount } : {}),
          ...(plan.bridgeExpanded !== undefined ? { bridgeExpanded: plan.bridgeExpanded } : {}),
        },
        childPortFrames,
      );
      if (childPortFrames?.length) {
        for (const bsf of childPortFrames) {
          groups.push(bsf);
          groupById.set(bsf.id, bsf);
        }
      }
    }

    buildFrame(
      "zone:local",
      "Local",
      "local",
      layoutNodes.filter(
        ln => ln.node.column === "source" && ln.node.kind !== "collapsed" && classifySourceZone(ln.node) === "local",
      ),
    );

    for (const plan of wanZonePlans) {
      const wanMemberNodes = plan.collapsedNode ? [...plan.nodes, plan.collapsedNode] : plan.nodes;
      const cards = wanMemberNodes.map(n => nodeById.get(n.id)).filter((c): c is LayoutNode => Boolean(c));
      buildFrame(plan.id, plan.label, "wan", cards, {
        ...(plan.interfaceName ? { interfaceName: plan.interfaceName } : {}),
        ...(plan.interfaceKind ? { interfaceKind: plan.interfaceKind } : {}),
        ...(plan.hiddenCount ? { hiddenCount: plan.hiddenCount } : {}),
      });
    }
    if (showPolicy) {
      buildFrame(
        "zone:policy",
        "Rules",
        "policy",
        layoutNodes.filter(ln => ln.node.column === "policy" && ln.node.kind !== "collapsed"),
      );
    }
    // Pre-compute nested dashed `site_subframe` boxes for explicitly expanded sites so parent frames
    // wrap them cleanly and SVG layering draws parent -> geo_subframe -> site_subframe in exact order!
    const siteSubFramesByParent = new Map<string, LayoutGroupFrame[]>();
    for (const ssf of plannedSiteSubFrames) {
      const cards = ssf.members.map(n => nodeById.get(n.id)).filter((c): c is LayoutNode => Boolean(c));
      if (!cards.length) continue;
      let minX = Number.POSITIVE_INFINITY;
      let minY = Number.POSITIVE_INFINITY;
      let maxX = Number.NEGATIVE_INFINITY;
      let maxY = Number.NEGATIVE_INFINITY;
      for (const c of cards) {
        if (c.x < minX) minX = c.x;
        if (c.y < minY) minY = c.y;
        if (c.x + c.width > maxX) maxX = c.x + c.width;
        if (c.y + c.height > maxY) maxY = c.y + c.height;
      }
      const x = Math.round(minX - SUBFRAME_PAD_X);
      const y = Math.round(minY - SITE_SUBFRAME_PAD_TOP);
      const width = Math.round(maxX - minX + SUBFRAME_PAD_X * 2);
      const height = Math.round(maxY - minY + SITE_SUBFRAME_PAD_TOP + SUBFRAME_PAD_BOTTOM);
      const midY = Math.round(y + SITE_SUBFRAME_PAD_TOP + (height - SITE_SUBFRAME_PAD_TOP - SUBFRAME_PAD_BOTTOM) / 2);
      const siteFrame: LayoutGroupFrame = {
        id: ssf.id,
        label: ssf.siteName,
        kind: "site_subframe",
        parentGroupId: ssf.parentGroupId,
        siteName: ssf.siteName,
        x,
        y,
        width,
        height,
        nodeIds: cards.map(c => c.node.id),
        inPort: { x, y: midY },
        outPort: { x: x + width, y: midY },
      };
      let list = siteSubFramesByParent.get(ssf.parentGroupId);
      if (!list) {
        list = [];
        siteSubFramesByParent.set(ssf.parentGroupId, list);
      }
      list.push(siteFrame);
    }

    if (destGroupBy === "geo") {
      for (const plan of geoClusterPlans) {
        const cards = plan.members.map(n => nodeById.get(n.id)).filter((c): c is LayoutNode => Boolean(c));
        const childSiteFrames = siteSubFramesByParent.get(plan.id);
        buildFrame(
          plan.id,
          plan.label,
          "dest_geo",
          cards,
          {
            geoCode: plan.geoCode,
            semantic: plan.semantic,
          },
          childSiteFrames,
        );
        if (childSiteFrames?.length) {
          for (const ssf of childSiteFrames) {
            groups.push(ssf);
            groupById.set(ssf.id, ssf);
          }
        }
      }
    } else {
      // Pre-compute Level-2 Geo sub-frame bounds so Level-1 `dest_cluster` frames cleanly wrap their child sub-frames
      // while keeping Level-1 frames ordered BEFORE Level-2/3 sub-frames in `groups` for crisp SVG layering!
      const subFramesByParent = new Map<string, LayoutGroupFrame[]>();
      for (const sf of plannedGeoSubFrames) {
        const cards = sf.members.map(n => nodeById.get(n.id)).filter((c): c is LayoutNode => Boolean(c));
        const childSiteFrames = siteSubFramesByParent.get(sf.id);
        if (!cards.length && !childSiteFrames?.length) continue;
        let minX = Number.POSITIVE_INFINITY;
        let minY = Number.POSITIVE_INFINITY;
        let maxX = Number.NEGATIVE_INFINITY;
        let maxY = Number.NEGATIVE_INFINITY;
        for (const c of cards) {
          if (c.x < minX) minX = c.x;
          if (c.y < minY) minY = c.y;
          if (c.x + c.width > maxX) maxX = c.x + c.width;
          if (c.y + c.height > maxY) maxY = c.y + c.height;
        }
        if (childSiteFrames?.length) {
          for (const b of childSiteFrames) {
            if (b.x < minX) minX = b.x;
            if (b.y < minY) minY = b.y;
            if (b.x + b.width > maxX) maxX = b.x + b.width;
            if (b.y + b.height > maxY) maxY = b.y + b.height;
          }
        }
        const x = Math.round(minX - SUBFRAME_PAD_X);
        const y = Math.round(minY - SUBFRAME_PAD_TOP);
        const width = Math.round(maxX - minX + SUBFRAME_PAD_X * 2);
        const height = Math.round(maxY - minY + SUBFRAME_PAD_TOP + SUBFRAME_PAD_BOTTOM);
        const midY = Math.round(y + SUBFRAME_PAD_TOP + (height - SUBFRAME_PAD_TOP - SUBFRAME_PAD_BOTTOM) / 2);
        const subFrame: LayoutGroupFrame = {
          id: sf.id,
          label: sf.label,
          kind: "geo_subframe",
          parentGroupId: sf.parentGroupId,
          geoCode: sf.geoCode,
          x,
          y,
          width,
          height,
          nodeIds: cards.map(c => c.node.id),
          inPort: { x, y: midY },
          outPort: { x: x + width, y: midY },
        };
        let list = subFramesByParent.get(sf.parentGroupId);
        if (!list) {
          list = [];
          subFramesByParent.set(sf.parentGroupId, list);
        }
        list.push(subFrame);
      }

      for (const plan of destClusterPlans) {
        if (!plan.framed) continue;
        const clusterId = plan.frameId;
        const memberIds = [...plan.members, ...plan.collapsedNodes].map(n => n.id);
        const cards = memberIds.map(id => nodeById.get(id)).filter((c): c is LayoutNode => Boolean(c));
        const childGeoFrames = subFramesByParent.get(clusterId) ?? [];
        const directSiteFrames = siteSubFramesByParent.get(clusterId) ?? [];
        const allChildBoxes = [...childGeoFrames, ...directSiteFrames];
        buildFrame(
          clusterId,
          plan.label,
          "dest_cluster",
          cards,
          {
            ...(plan.hubId ? { hubId: plan.hubId } : {}),
            ...(plan.dominantRule ? { dominantRule: plan.dominantRule } : {}),
            ...(plan.egressInterface ? { egressInterface: plan.egressInterface } : {}),
            ...(plan.hiddenCount > 0 ? { hiddenCount: plan.hiddenCount } : {}),
            semantic: plan.semantic,
          },
          allChildBoxes.length > 0 ? allChildBoxes : undefined,
        );
        for (const sf of childGeoFrames) {
          groups.push(sf);
          groupById.set(sf.id, sf);
          const nestedSites = siteSubFramesByParent.get(sf.id);
          if (nestedSites?.length) {
            for (const ssf of nestedSites) {
              groups.push(ssf);
              groupById.set(ssf.id, ssf);
            }
          }
        }
        for (const ssf of directSiteFrames) {
          groups.push(ssf);
          groupById.set(ssf.id, ssf);
        }
      }
    }
  };
  measureGroups();

  let moved = options.placementCache && stabilizeTopologyPlacement(
    layoutNodes, groups, options.placementCache, options.anchorNodeIds, MIN_CARD_CLEARANCE, worldHeight,
  );
  if (options.manualPositions?.size) {
    for (const card of layoutNodes) {
      const manual = options.manualPositions.get(card.node.id);
      if (!manual) continue;
      card.x = Math.round(manual.x);
      card.y = Math.round(manual.y);
      moved = true;
    }
  }
  if (moved) measureGroups();

  // Sync inPort, outPort, and portAnchors after AABB separation!
  for (const ln of layoutNodes) {
    const meta = cardMeta.get(ln.node.id)!;
    ln.inPort = { x: ln.x, y: ln.y + ln.height / 2 };
    ln.outPort = { x: ln.x + ln.width, y: ln.y + ln.height / 2 };
    if (meta.portOffsets.length) {
      ln.portAnchors = meta.portOffsets.map(({ port, offsetY }) => ({
        key: `${port.protocol}:${port.port}:${port.l7 || ""}`,
        port: port.port,
        protocol: port.protocol,
        l7: port.l7,
        flows: port.flows,
        active_flows: port.active_flows,
        y: ln.y + offsetY,
      }));
    }
  }

  // Build column metadata descriptors (used for Expand/Collapse counts).
  const columns: LayoutColumnHeader[] = activeColumns.map((column, colIdx) => {
    const colCards = layoutNodes.filter(ln => ln.node.column === column);
    const minX = colCards.length ? Math.min(...colCards.map(c => c.x)) : paddingX;
    const maxX = colCards.length ? Math.max(...colCards.map(c => c.x + c.width)) : minX + colWidths[column];
    const minY = colCards.length ? Math.min(...colCards.map(c => c.y)) : cardsTopY;
    const maxY = colCards.length ? Math.max(...colCards.map(c => c.y + c.height)) : minY + 120;
    return {
      column,
      colIndex: colIdx,
      title: COLUMN_TITLES[column],
      x: minX,
      y: minY,
      width: maxX - minX,
      height: Math.max(80, maxY - minY),
      visibleCount: orderByCol[colIdx]!.length,
      totalCount: colTotals[colIdx]!.total,
      hiddenCount: colTotals[colIdx]!.hidden,
    };
  });

  // 5. Partition logical edges into Aggregate Trunk Connectors vs Direct 1-to-1 Connectors (ZERO grid slicing!).
  let maxTotalMetric = 0;
  for (const edge of activeEdges) {
    const upRate = edge.upload_rate_bps || 0;
    const dnRate = edge.download_rate_bps || 0;
    const upBytes = edge.upload_bytes || 0;
    const dnBytes = edge.download_bytes || 0;
    const totM = Math.log1p((upRate + dnRate) * 2 + (upBytes + dnBytes) / 64 + (edge.active_flows || 0) * 256);
    if (totM > maxTotalMetric) maxTotalMetric = totM;
  }

  interface TrunkBucket {
    id: string;
    kind: LayoutTrunk["kind"];
    sourceId: string;
    targetId: string;
    sourceLabel: string;
    targetLabel: string;
    hubNodeId: string;
    edges: TopologyEdge[];
    memberNodeIds: Set<string>;
  }

  const trunkBuckets = new Map<string, TrunkBucket>();
  const directActiveEdges: TopologyEdge[] = [];

  for (const edge of activeEdges) {
    const sourceNode = nodeById.get(edge.source);
    const targetNode = nodeById.get(edge.target);
    if (!sourceNode || !targetNode) continue;

    // 5a. Trunked source zone (WAN / LAN / Local) and/or multi-column Col 1 target zone (`LAN · <iface>` / `Local`):
    // NEVER slice resting wires across cards inside a multi-column source or target zone frame!
    const isSourceTrunkTarget = targetNode.colIndex > sourceNode.colIndex;
    if (
      sourceNode.node.column === "source" &&
      (sourceNode.node.kind !== "collapsed" || isInboundCollapsedNode(sourceNode.node)) &&
      isSourceTrunkTarget
    ) {
      const zoneId = sourceNodeToZoneId.get(sourceNode.node.id);
      const zoneFrame = zoneId && trunkedSourceZoneIds.has(zoneId) ? groupById.get(zoneId) : undefined;
      const targetZoneId = targetNode.node.column === "source" ? sourceNodeToZoneId.get(targetNode.node.id) : undefined;
      const targetZoneFrame =
        targetZoneId && trunkedSourceZoneIds.has(targetZoneId) ? groupById.get(targetZoneId) : undefined;

      if (zoneFrame && targetZoneFrame && zoneId && targetZoneId) {
        // Col 0 trunked WAN zone -> Col 1 multi-column LAN/Local zone: border-to-border zone trunk!
        const trunkId = `trunk:${zoneId}->${targetZoneId}`;
        let bucket = trunkBuckets.get(trunkId);
        if (!bucket) {
          bucket = {
            id: trunkId,
            kind: "zone_to_zone",
            sourceId: zoneId,
            targetId: targetZoneId,
            sourceLabel: `${zoneFrame.label} (${zoneFrame.nodeIds.length})`,
            targetLabel: `${targetZoneFrame.label} (${targetZoneFrame.nodeIds.length})`,
            hubNodeId: targetZoneId,
            edges: [],
            memberNodeIds: new Set(),
          };
          trunkBuckets.set(trunkId, bucket);
        }
        bucket.edges.push(edge);
        bucket.memberNodeIds.add(edge.source);
        bucket.memberNodeIds.add(edge.target);
        continue;
      }

      if (!zoneFrame && targetZoneFrame && targetZoneId) {
        // Col 0 1-col WAN peer card -> Col 1 multi-column LAN/Local zone: terminate cleanly at zone left border!
        const trunkId = `trunk:${edge.source}->${targetZoneId}`;
        let bucket = trunkBuckets.get(trunkId);
        if (!bucket) {
          const regularCount = targetZoneFrame.nodeIds.filter(id => nodeById.get(id)?.node.kind !== "collapsed").length;
          bucket = {
            id: trunkId,
            kind: "hub_to_cluster",
            sourceId: edge.source,
            targetId: targetZoneId,
            sourceLabel: sourceNode.displayLabel,
            targetLabel: `${targetZoneFrame.label} (${regularCount})`,
            hubNodeId: edge.source,
            edges: [],
            memberNodeIds: new Set(),
          };
          trunkBuckets.set(trunkId, bucket);
        }
        bucket.edges.push(edge);
        bucket.memberNodeIds.add(edge.target);
        continue;
      }

      if (zoneFrame && zoneId) {
        const trunkId = `trunk:${zoneId}->${edge.target}`;
        let bucket = trunkBuckets.get(trunkId);
        if (!bucket) {
          bucket = {
            id: trunkId,
            kind: "zone_to_hub",
            sourceId: zoneId,
            targetId: edge.target,
            sourceLabel: `${zoneFrame.label} (${zoneFrame.nodeIds.length})`,
            targetLabel: targetNode.displayLabel,
            hubNodeId: edge.target,
            edges: [],
            memberNodeIds: new Set(),
          };
          trunkBuckets.set(trunkId, bucket);
        }
        bucket.edges.push(edge);
        bucket.memberNodeIds.add(edge.source);
        continue;
      }
    }

    // 5b. Any upstream node (outbound/mitm/policy/source) -> clustered destination inside `cluster:<hubId>`, `cluster:shared`, or trunked `geo:<cc>`!
    if (
      sourceNode.colIndex < targetNode.colIndex &&
      targetNode.node.column === "destination"
    ) {
      const targetClusterId =
        destGroupBy === "geo"
          ? destToGeoFrameId.get(edge.target) ?? null
          : destToClusterId.get(edge.target) ?? null;
      if (targetClusterId) {
        const clusterFrame = groupById.get(targetClusterId);
        if (clusterFrame) {
          const trunkId = `trunk:${edge.source}->${targetClusterId}`;
          let bucket = trunkBuckets.get(trunkId);
          if (!bucket) {
            const regularCount = clusterFrame.nodeIds.filter(id => nodeById.get(id)?.node.kind !== "collapsed").length;
            bucket = {
              id: trunkId,
              kind: "hub_to_cluster",
              sourceId: edge.source,
              targetId: targetClusterId,
              sourceLabel: sourceNode.displayLabel,
              targetLabel: `${clusterFrame.label} (${regularCount} destinations)`,
              hubNodeId: edge.source,
              edges: [],
              memberNodeIds: new Set(),
            };
            trunkBuckets.set(trunkId, bucket);
          }
          bucket.edges.push(edge);
          bucket.memberNodeIds.add(edge.target);
          continue;
        }
      }
    }

    directActiveEdges.push(edge);
  }

  // Compute clean anchor offsets for direct 1-to-1 edges + trunks leaving/entering hubs and zone frames!
  const outDirectByNode = new Map<string, TopologyEdge[]>();
  const inDirectByNode = new Map<string, TopologyEdge[]>();
  for (const edge of directActiveEdges) {
    let outList = outDirectByNode.get(edge.source);
    if (!outList) {
      outList = [];
      outDirectByNode.set(edge.source, outList);
    }
    outList.push(edge);
    let inList = inDirectByNode.get(edge.target);
    if (!inList) {
      inList = [];
      inDirectByNode.set(edge.target, inList);
    }
    inList.push(edge);
  }

  const outAnchorOffset = new Map<string, number>();
  const inAnchorOffset = new Map<string, number>();

  // Compact organic port anchor offsets so fan-in / fan-out streams bundle cleanly with subtle 1-2px braid cohesion.
  for (const [srcId, list] of outDirectByNode) {
    const srcNode = nodeById.get(srcId)!;
    list.sort((a, b) => {
      const ta = nodeById.get(a.target)!;
      const tb = nodeById.get(b.target)!;
      return ta.y + ta.height / 2 - (tb.y + tb.height / 2);
    });
    const count = list.length;
    const maxSpread = Math.min(srcNode.height * 0.14, (count - 1) * 1.4);
    list.forEach((e, idx) => {
      const frac = count <= 1 ? 0 : idx / (count - 1) - 0.5;
      outAnchorOffset.set(e.id, Number((frac * 2 * maxSpread).toFixed(1)));
    });
  }

  for (const [dstId, list] of inDirectByNode) {
    const dstNode = nodeById.get(dstId)!;
    list.sort((a, b) => {
      const sa = nodeById.get(a.source)!;
      const sb = nodeById.get(b.source)!;
      return sa.y + sa.height / 2 - (sb.y + sb.height / 2);
    });
    const count = list.length;
    const maxSpread = Math.min(dstNode.height * 0.14, (count - 1) * 1.4);
    list.forEach((e, idx) => {
      const frac = count <= 1 ? 0 : idx / (count - 1) - 0.5;
      inAnchorOffset.set(e.id, Number((frac * 2 * maxSpread).toFixed(1)));
    });
  }

  // Helper: route smoothly around ANY intermediate column cards AND non-target destination frames (>= 10px padding)!
  interface ObstacleBox {
    x: number;
    y: number;
    width: number;
    height: number;
  }

  const findIntersectingObstacles = (
    geom: HubbleEdgeGeometry,
    x1: number,
    x2: number,
    excludeIds: ReadonlySet<string>,
    excludeFrameIds?: ReadonlySet<string>,
  ): ObstacleBox[] => {
    const minX = Math.min(x1, x2);
    const maxX = Math.max(x1, x2);
    const pad = 10;

    // Fast convex-hull Y-bound pre-filter: skip sampling Bezier points entirely when
    // zero candidate cards or frames intersect the curve's AABB.
    let minY = Number.POSITIVE_INFINITY;
    let maxY = Number.NEGATIVE_INFINITY;
    for (const seg of geom.segments) {
      if (seg.y1 < minY) minY = seg.y1;
      if (seg.cy1 < minY) minY = seg.cy1;
      if (seg.cy2 < minY) minY = seg.cy2;
      if (seg.y2 < minY) minY = seg.y2;
      if (seg.y1 > maxY) maxY = seg.y1;
      if (seg.cy1 > maxY) maxY = seg.cy1;
      if (seg.cy2 > maxY) maxY = seg.cy2;
      if (seg.y2 > maxY) maxY = seg.y2;
    }

    const candCards: ObstacleBox[] = [];
    for (const card of layoutNodes) {
      if (excludeIds.has(card.node.id)) continue;
      if (card.x + card.width <= minX + 2 || card.x >= maxX - 2) continue;
      if (card.y + card.height + pad <= minY || card.y - pad >= maxY) continue;
      candCards.push(card);
    }

    const candFrames: ObstacleBox[] = [];
    for (const frame of groups) {
      if (excludeFrameIds?.has(frame.id)) continue;
      if (frame.kind !== "dest_cluster" && frame.kind !== "dest_geo" && frame.kind !== "geo_subframe") continue;
      if (frame.x + frame.width <= minX + 2 || frame.x >= maxX - 2) continue;
      if (frame.y + frame.height + pad <= minY || frame.y - pad >= maxY) continue;
      candFrames.push(frame);
    }

    if (candCards.length === 0 && candFrames.length === 0) return [];

    const hitBoxes: ObstacleBox[] = [];
    const steps = Math.max(40, geom.segments.length * 18);
    const samples: Array<{ x: number; y: number }> = [];
    for (let s = 1; s < steps; s++) {
      samples.push(evaluateSegmentsPoint(geom.segments, s / steps));
    }

    for (const card of candCards) {
      for (const pt of samples) {
        if (
          pt.x > card.x - pad &&
          pt.x < card.x + card.width + pad &&
          pt.y > card.y - pad &&
          pt.y < card.y + card.height + pad
        ) {
          hitBoxes.push(card);
          break;
        }
      }
    }

    for (const frame of candFrames) {
      for (const pt of samples) {
        if (
          pt.x > frame.x - pad &&
          pt.x < frame.x + frame.width + pad &&
          pt.y > frame.y - pad &&
          pt.y < frame.y + frame.height + pad
        ) {
          hitBoxes.push(frame);
          break;
        }
      }
    }

    return hitBoxes;
  };

  let corridorSlotCounter = 0;
  const routeAroundObstacles = (
    x1: number,
    y1: number,
    x2: number,
    y2: number,
    bundle: { mode: "single" | "fan_in" | "fan_out"; joinX?: number },
    excludeIds: ReadonlySet<string>,
    excludeFrameIds?: ReadonlySet<string>,
  ): HubbleEdgeGeometry => {
    const directGeom = buildBundledStreamPath(x1, y1, x2, y2, bundle);
    const hitBoxes = findIntersectingObstacles(directGeom, x1, x2, excludeIds, excludeFrameIds);
    if (!hitBoxes.length) return directGeom;

    const spanMinX = Math.min(x1, x2);
    const spanMaxX = Math.max(x1, x2);
    const spanObstacles: ObstacleBox[] = [];
    for (const c of layoutNodes) {
      if (!excludeIds.has(c.node.id) && c.x + c.width > spanMinX + 2 && c.x < spanMaxX - 2) {
        spanObstacles.push(c);
      }
    }
    for (const f of groups) {
      if (
        (f.kind === "dest_cluster" || f.kind === "dest_geo" || f.kind === "geo_subframe") &&
        !excludeFrameIds?.has(f.id) &&
        f.x + f.width > spanMinX + 2 &&
        f.x < spanMaxX - 2
      ) {
        spanObstacles.push(f);
      }
    }

    let blockMinX = Number.POSITIVE_INFINITY;
    let blockMaxX = Number.NEGATIVE_INFINITY;
    let blockMinY = Number.POSITIVE_INFINITY;
    let blockMaxY = Number.NEGATIVE_INFINITY;
    for (const c of hitBoxes) {
      blockMinX = Math.min(blockMinX, c.x);
      blockMaxX = Math.max(blockMaxX, c.x + c.width);
      blockMinY = Math.min(blockMinY, c.y);
      blockMaxY = Math.max(blockMaxY, c.y + c.height);
    }

    let allMinX = blockMinX;
    let allMaxX = blockMaxX;
    let allMinY = blockMinY;
    let allMaxY = blockMaxY;
    for (const c of spanObstacles) {
      allMinX = Math.min(allMinX, c.x);
      allMaxX = Math.max(allMaxX, c.x + c.width);
      allMinY = Math.min(allMinY, c.y);
      allMaxY = Math.max(allMaxY, c.y + c.height);
    }

    // Merge Y-intervals of all obstacle cards & left-column destination frames in the horizontal span!
    const intervals = spanObstacles
      .map(c => ({ top: c.y - 10, bottom: c.y + c.height + 10 }))
      .sort((a, b) => a.top - b.top);
    const mergedIntervals: Array<{ top: number; bottom: number }> = [];
    for (const iv of intervals) {
      const last = mergedIntervals[mergedIntervals.length - 1];
      if (!last || iv.top > last.bottom) {
        mergedIntervals.push({ ...iv });
      } else {
        last.bottom = Math.max(last.bottom, iv.bottom);
      }
    }

    const slotIndex = corridorSlotCounter++;
    const slotOffset = (slotIndex % 5) * 7;
    const clearMargin = 16 + slotOffset;
    const midY = (y1 + y2) / 2;

    const candidateCorridorYs: number[] = [];
    for (let i = 0; i < mergedIntervals.length - 1; i++) {
      const gapTop = mergedIntervals[i]!.bottom;
      const gapBot = mergedIntervals[i + 1]!.top;
      if (gapBot - gapTop >= 10) {
        const center = (gapTop + gapBot) / 2;
        const jitter = ((slotIndex % 3) - 1) * Math.min(4, (gapBot - gapTop - 6) * 0.22);
        candidateCorridorYs.push(Math.round(center + jitter));
      }
    }
    if (allMinY - clearMargin >= 6) candidateCorridorYs.push(Math.round(allMinY - clearMargin));
    candidateCorridorYs.push(Math.round(allMaxY + clearMargin));
    if (blockMinY - clearMargin >= 6) candidateCorridorYs.push(Math.round(blockMinY - clearMargin));
    candidateCorridorYs.push(Math.round(blockMaxY + clearMargin));

    candidateCorridorYs.sort((a, b) => Math.abs(a - midY) - Math.abs(b - midY));

    const dirX = x2 >= x1 ? 1 : -1;
    const minRamp = Math.min(48, Math.abs(x2 - x1) * 0.32);
    const gutter1X =
      dirX > 0
        ? Math.max(x1 + minRamp, Math.min(allMinX - 16, blockMinX - 16))
        : Math.min(x1 - minRamp, Math.max(allMaxX + 16, blockMaxX + 16));
    const gutter2X =
      dirX > 0
        ? Math.min(x2 - minRamp, Math.max(allMaxX + 16, blockMaxX + 16))
        : Math.max(x2 + minRamp, Math.min(allMinX - 16, blockMinX - 16));

    for (const cy of candidateCorridorYs) {
      const candidate = buildSmoothCorridorPath(x1, y1, x2, y2, gutter1X, gutter2X, cy);
      if (findIntersectingObstacles(candidate, x1, x2, excludeIds, excludeFrameIds).length === 0) {
        return candidate;
      }
    }

    // Fallback with tighter orthogonal-rounded corridor if smooth S-curve skirts an edge.
    for (const cy of candidateCorridorYs) {
      const tight1 =
        dirX > 0
          ? Math.max(x1 + 16, Math.min(allMinX - 18, blockMinX - 18) - slotOffset * 0.4)
          : Math.min(x1 - 16, Math.max(allMaxX + 18, blockMaxX + 18) + slotOffset * 0.4);
      const tight2 =
        dirX > 0
          ? Math.min(x2 - 16, Math.max(allMaxX + 18, blockMaxX + 18) + slotOffset * 0.4)
          : Math.max(x2 + 16, Math.min(allMinX - 18, blockMinX - 18) - slotOffset * 0.4);
      const candidate = buildOrthogonalCorridorPath(x1, y1, x2, y2, tight1, tight2, cy, 12);
      if (findIntersectingObstacles(candidate, x1, x2, excludeIds, excludeFrameIds).length === 0) {
        return candidate;
      }
    }

    // If no collision-free corridor exists (e.g. tight multi-col grid gap), prefer the clean direct curve
    // instead of returning a broken 90°-elbow corridor that still clips sibling cards.
    return directGeom;
  };

  // Fast allocation-free dual-FNV1a fingerprint for obstacle/connector cache invalidation
  // (replaces giant multi-hundred-KB `JSON.stringify` strings on every layout tick).
  const hashMixStr = (h: number, s: string): number => {
    for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
    return Math.imul(h ^ 0x1f, 16777619);
  };
  const hashMixNum = (h: number, n: number): number => Math.imul(h ^ (n | 0), 16777619);

  const cache = options.geometryCache;
  let obstacles: string | undefined;
  if (cache) {
    let h1 = 2166136261;
    let h2 = 0x9e3779b9;
    h1 = hashMixNum(h1, layoutNodes.length);
    h2 = hashMixNum(h2, groups.length);
    for (const n of layoutNodes) {
      h1 = hashMixStr(h1, n.node.id);
      h1 = hashMixNum(hashMixNum(hashMixNum(hashMixNum(h1, n.x), n.y), n.width), n.height);
      h2 = hashMixNum(hashMixNum(h2, n.x * 31 + n.y), n.width * 17 + n.height);
    }
    for (const g of groups) {
      h1 = hashMixStr(hashMixStr(h1, g.id), g.kind);
      h1 = hashMixNum(hashMixNum(hashMixNum(hashMixNum(h1, g.x), g.y), g.width), g.height);
      h2 = hashMixNum(hashMixNum(h2, g.x * 31 + g.y), g.width * 17 + g.height);
    }
    obstacles = `${layoutNodes.length}:${groups.length}:${(h1 >>> 0).toString(36)}:${(h2 >>> 0).toString(36)}`;
  }
  const previousPaths = cache?.obstacles === obstacles ? cache?.paths : undefined;
  const paths = cache ? new Map<string, { geometry: HubbleEdgeGeometry; slots: number }>() : undefined;
  const buildStreamPath = (
    x1: number, y1: number, x2: number, y2: number,
    bundle: Parameters<typeof routeAroundObstacles>[4],
    excluded?: ReadonlySet<string>, frames?: ReadonlySet<string>,
  ) => {
    const build = () => excluded
      ? routeAroundObstacles(x1, y1, x2, y2, bundle, excluded, frames)
      : buildBundledStreamPath(x1, y1, x2, y2, bundle);
    if (!paths) return build();
    const previousSlots = corridorSlotCounter;
    let key: string;
    if (excluded) {
      let eh = 2166136261;
      for (const id of excluded) eh = hashMixStr(eh, id);
      if (frames) {
        eh = hashMixNum(eh, 0x7f);
        for (const fid of frames) eh = hashMixStr(eh, fid);
      }
      key = `${x1}|${y1}|${x2}|${y2}|${bundle.mode}|${bundle.joinX ?? ""}|${previousSlots}|${excluded.size}|${frames?.size ?? 0}|${(eh >>> 0).toString(36)}`;
    } else {
      key = `${x1}|${y1}|${x2}|${y2}|${bundle.mode}|${bundle.joinX ?? ""}`;
    }
    const found = previousPaths?.get(key);
    if (found) {
      corridorSlotCounter += found.slots;
      paths.set(key, found);
      return found.geometry;
    }
    const geometry = build();
    paths.set(key, { geometry, slots: corridorSlotCounter - previousSlots });
    return geometry;
  };

  // Precompute endpoints for direct edges + trunks so we can assign deterministic non-overlapping vertical bus lanes (`xLane`) per inter-column gutter!
  interface DirectEdgeEndpoints {
    edge: TopologyEdge;
    sourceNode: LayoutNode;
    targetNode: LayoutNode;
    x1: number;
    y1: number;
    x2: number;
    y2: number;
    anchoredPort?: TopologyPort;
    edgePorts?: TopologyPort[];
  }

  const directEndpointsById = new Map<string, DirectEdgeEndpoints>();
  const directEdgeIdSet = new Set(directActiveEdges.map(e => e.id));
  for (const edge of activeEdges) {
    const isDirect = directEdgeIdSet.has(edge.id);
    const sourceNode = nodeById.get(edge.source);
    const targetNode = nodeById.get(edge.target);
    if (!sourceNode || !targetNode) continue;

    const outOff = isDirect ? outAnchorOffset.get(edge.id) ?? 0 : 0;
    const inOff = isDirect ? inAnchorOffset.get(edge.id) ?? 0 : 0;
    let x1 = sourceNode.outPort.x;
    let y1 = sourceNode.outPort.y + outOff;
    let x2 = targetNode.inPort.x;
    let y2 = targetNode.inPort.y + inOff;

    let anchoredPort: TopologyPort | undefined;
    const edgePorts = edge.ports?.length ? edge.ports : undefined;
    if (edgePorts && targetNode.portAnchors?.length) {
      const primary = edgePorts[0]!;
      const matchedAnchor =
        targetNode.portAnchors.find(a => a.port === primary.port && a.protocol === primary.protocol) ??
        targetNode.portAnchors.find(a => a.port === primary.port);
      if (matchedAnchor) {
        y2 = matchedAnchor.y;
        anchoredPort = primary;
      }
    }

    if (targetNode.x + targetNode.width + 18 < sourceNode.x) {
      x1 = sourceNode.x;
      x2 = targetNode.x + targetNode.width;
    }

    directEndpointsById.set(edge.id, {
      edge,
      sourceNode,
      targetNode,
      x1,
      y1,
      x2,
      y2,
      anchoredPort,
      edgePorts,
    });
  }

  // Precompute trunk endpoints & join them with adjacent direct edges in the SAME inter-column gutter lane pool!
  const trunksByZoneSource = new Map<string, TrunkBucket[]>();
  for (const bucket of trunkBuckets.values()) {
    if (bucket.kind === "zone_to_hub" || bucket.kind === "zone_to_zone") {
      let arr = trunksByZoneSource.get(bucket.sourceId);
      if (!arr) {
        arr = [];
        trunksByZoneSource.set(bucket.sourceId, arr);
      }
      arr.push(bucket);
    }
  }
  const bucketTargetCenterY = (b: TrunkBucket): number => {
    if (b.kind === "zone_to_zone") {
      const f = groupById.get(b.targetId);
      return f ? f.y + f.height / 2 : 0;
    }
    const t = nodeById.get(b.targetId);
    return t ? t.inPort.y : 0;
  };
  const zoneTrunkOutY = new Map<string, number>();
  for (const [zoneId, list] of trunksByZoneSource) {
    const frame = groupById.get(zoneId)!;
    list.sort((a, b) => bucketTargetCenterY(a) - bucketTargetCenterY(b));
    const minAnchorY = frame.y + ZONE_FRAME_PAD_TOP + 24;
    const maxAnchorY = Math.max(minAnchorY, frame.y + frame.height - ZONE_FRAME_PAD_BOTTOM - 24);
    if (list.length === 1) {
      const targetY = bucketTargetCenterY(list[0]!);
      zoneTrunkOutY.set(list[0]!.id, Math.round(Math.max(minAnchorY, Math.min(maxAnchorY, targetY))));
    } else {
      const rawYs = list.map((b, idx) => {
        const targetY = bucketTargetCenterY(b);
        const evenY = minAnchorY + ((maxAnchorY - minAnchorY) * (idx + 0.5)) / list.length;
        return Math.round(evenY * 0.45 + Math.max(minAnchorY, Math.min(maxAnchorY, targetY)) * 0.55);
      });
      // Enforce >= 12px vertical exit separation between parallel trunks leaving the same zone border.
      const minGap = Math.min(12, Math.floor((maxAnchorY - minAnchorY) / Math.max(1, list.length - 1)));
      for (let i = 1; i < rawYs.length; i++) {
        if (rawYs[i]! < rawYs[i - 1]! + minGap) rawYs[i] = rawYs[i - 1]! + minGap;
      }
      if (rawYs.length > 0 && rawYs[rawYs.length - 1]! > maxAnchorY) {
        const overflow = rawYs[rawYs.length - 1]! - maxAnchorY;
        for (let i = 0; i < rawYs.length; i++) rawYs[i] = Math.max(minAnchorY, rawYs[i]! - overflow);
      }
      list.forEach((b, idx) => zoneTrunkOutY.set(b.id, rawYs[idx]!));
    }
  }

  const trunksByHubOut = new Map<string, TrunkBucket[]>();
  const trunksByClusterIn = new Map<string, TrunkBucket[]>();
  for (const bucket of trunkBuckets.values()) {
    if (bucket.kind === "hub_to_cluster") {
      let outArr = trunksByHubOut.get(bucket.sourceId);
      if (!outArr) {
        outArr = [];
        trunksByHubOut.set(bucket.sourceId, outArr);
      }
      outArr.push(bucket);
    }
    if (bucket.kind === "hub_to_cluster" || bucket.kind === "zone_to_zone") {
      let inArr = trunksByClusterIn.get(bucket.targetId);
      if (!inArr) {
        inArr = [];
        trunksByClusterIn.set(bucket.targetId, inArr);
      }
      inArr.push(bucket);
    }
  }
  const hubTrunkOutOffset = new Map<string, number>();
  for (const [hubId, list] of trunksByHubOut) {
    if (list.length <= 1) continue;
    const hub = nodeById.get(hubId);
    if (!hub) continue;
    list.sort((a, b) => {
      const fa = groupById.get(a.targetId);
      const fb = groupById.get(b.targetId);
      return (fa ? fa.y + fa.height / 2 : 0) - (fb ? fb.y + fb.height / 2 : 0);
    });
    const spread = Math.min(hub.height * 0.22, (list.length - 1) * 9);
    list.forEach((b, idx) => {
      const frac = idx / (list.length - 1) - 0.5;
      hubTrunkOutOffset.set(b.id, Math.round(frac * 2 * spread));
    });
  }
  const bucketSourceCenterY = (b: TrunkBucket): number => {
    if (b.kind === "zone_to_zone") {
      return zoneTrunkOutY.get(b.id) ?? (() => {
        const f = groupById.get(b.sourceId);
        return f ? f.y + f.height / 2 : 0;
      })();
    }
    const h = nodeById.get(b.sourceId);
    return h ? h.outPort.y : 0;
  };
  const clusterTrunkInY = new Map<string, number>();
  for (const [clusterId, list] of trunksByClusterIn) {
    const frame = groupById.get(clusterId);
    if (!frame) continue;
    if (list.length === 1) {
      const trunk = list[0]!;
      if (trunk.kind === "zone_to_zone") {
        const range = attachmentRange(frame.y, frame.y + frame.height, true);
        clusterTrunkInY.set(trunk.id, Math.round(Math.min(range.bottom, Math.max(range.top, bucketSourceCenterY(trunk)))));
        continue;
      }
      const hub = nodeById.get(trunk.sourceId);
      if (hub && frame.hubId === hub.node.id) {
        const range = attachmentRange(frame.y, frame.y + frame.height, true);
        clusterTrunkInY.set(trunk.id, Math.round(Math.min(range.bottom, Math.max(range.top, hub.outPort.y))));
      }
      continue;
    }
    list.sort((a, b) => bucketSourceCenterY(a) - bucketSourceCenterY(b));
    const minInY = frame.y + ZONE_FRAME_PAD_TOP + 22;
    const maxInY = Math.max(minInY, frame.y + frame.height - ZONE_FRAME_PAD_BOTTOM - 22);
    list.forEach((b, idx) => {
      const evenY = minInY + ((maxInY - minInY) * (idx + 0.5)) / list.length;
      clusterTrunkInY.set(b.id, Math.round(evenY));
    });
  }

  const trunkEndpointsById = new Map<string, { x1: number; y1: number; x2: number; y2: number; srcCol: number; dstCol: number }>();
  for (const bucket of trunkBuckets.values()) {
    if (bucket.kind === "zone_to_zone") {
      const sourceFrame = groupById.get(bucket.sourceId);
      const targetFrame = groupById.get(bucket.targetId);
      if (!sourceFrame || !targetFrame) continue;
      const x1 = sourceFrame.x + sourceFrame.width;
      const y1 = zoneTrunkOutY.get(bucket.id) ?? sourceFrame.outPort.y;
      const x2 = targetFrame.x;
      const minInY = targetFrame.y + ZONE_FRAME_PAD_TOP + 18;
      const maxInY = Math.max(minInY, targetFrame.y + targetFrame.height - ZONE_FRAME_PAD_BOTTOM - 18);
      const y2 = clusterTrunkInY.get(bucket.id) ?? Math.round(Math.max(minInY, Math.min(maxInY, y1)));
      const srcCol = sourceFrame.kind === "wan" ? 0 : hasInboundColumn ? sourceColIdx + 1 : sourceColIdx;
      const dstCol =
        targetFrame.kind === "lan" || targetFrame.kind === "local"
          ? (hasInboundColumn ? sourceColIdx + 1 : sourceColIdx)
          : dstColIdx !== undefined
            ? (hasInboundColumn ? dstColIdx + 1 : dstColIdx)
            : srcCol + 1;
      trunkEndpointsById.set(bucket.id, { x1, y1, x2, y2, srcCol, dstCol });
      continue;
    }
    const hubNode = nodeById.get(bucket.hubNodeId);
    if (!hubNode) continue;
    if (bucket.kind === "zone_to_hub") {
      const frame = groupById.get(bucket.sourceId);
      if (!frame) continue;
      const x1 = frame.x + frame.width;
      const y1 = zoneTrunkOutY.get(bucket.id) ?? frame.outPort.y;
      const x2 = hubNode.inPort.x;
      const hasDirectIn = (inDirectByNode.get(hubNode.node.id)?.length ?? 0) > 0;
      const y2 = hubNode.inPort.y - (hasDirectIn ? 6 : 0);
      const zoneCol = frame.kind === "wan" ? 0 : hasInboundColumn ? sourceColIdx + 1 : sourceColIdx;
      trunkEndpointsById.set(bucket.id, { x1, y1, x2, y2, srcCol: zoneCol, dstCol: hubNode.colIndex });
    } else {
      const clusterFrame = groupById.get(bucket.targetId);
      if (!clusterFrame) continue;
      const x1 = hubNode.outPort.x;
      const y1 = hubNode.outPort.y + (hubTrunkOutOffset.get(bucket.id) ?? 0);
      const x2 = clusterFrame.x;
      const fannedInY = clusterTrunkInY.get(bucket.id);
      let y2: number;
      if (fannedInY !== undefined) {
        y2 = fannedInY;
      } else {
        const minInY = clusterFrame.y + ZONE_FRAME_PAD_TOP + 18;
        const maxInY = Math.max(minInY, clusterFrame.y + clusterFrame.height - ZONE_FRAME_PAD_BOTTOM - 18);
        y2 = Math.round(Math.max(minInY, Math.min(maxInY, y1)));
        clusterFrame.inPort = { x: x2, y: y2 };
      }
      const shiftedDstCol =
        clusterFrame.kind === "lan" || clusterFrame.kind === "local"
          ? (hasInboundColumn ? sourceColIdx + 1 : sourceColIdx)
          : dstColIdx !== undefined
            ? (hasInboundColumn ? dstColIdx + 1 : dstColIdx)
            : hubNode.colIndex + 1;
      trunkEndpointsById.set(bucket.id, {
        x1,
        y1,
        x2,
        y2,
        srcCol: hubNode.colIndex,
        dstCol: shiftedDstCol,
      });
    }
  }

  // Late-Branching Same-Color Stream Bundling per inter-column gutter:
  // - Only links sharing BOTH the same visual color/style AND a common source (fan-out) or target (fan-in) bundle!
  // - Fan-out (same source + same color -> multiple targets): ride ONE unified horizontal trunk for ~68% of the span,
  //   then fork smoothly via C1-continuous cubic Beziers near the terminal end.
  // - Fan-in (multiple sources + same color -> same target): curve smoothly early and merge into ONE unified horizontal
  //   trunk for the remaining ~68% of the span into the target.
  interface StreamBundlePlan {
    mode: "single" | "fan_in" | "fan_out";
    joinX?: number;
    stemKey?: string;
    stemX1?: number;
    stemY1?: number;
    stemX2?: number;
    stemY2?: number;
  }

  const gutterSourceCounts = new Map<string, number>();
  const gutterTargetCounts = new Map<string, number>();
  const gutterFanInMaxSrcX = new Map<string, number>();
  const gutterFanOutMinDstX = new Map<string, number>();
  const gutterFanInMaxDy = new Map<string, number>();
  const gutterFanOutMaxDy = new Map<string, number>();

  const bumpGutterCounts = (
    gutterKey: string,
    style: EdgeVisualStyle,
    srcKey: string,
    dstKey: string,
    x1: number,
    y1: number,
    x2: number,
    y2: number,
  ) => {
    const sk = `${gutterKey}|${style}|S:${srcKey}`;
    const tk = `${gutterKey}|${style}|T:${dstKey}`;
    const absDy = Math.abs(y2 - y1);
    gutterSourceCounts.set(sk, (gutterSourceCounts.get(sk) ?? 0) + 1);
    gutterTargetCounts.set(tk, (gutterTargetCounts.get(tk) ?? 0) + 1);
    gutterFanInMaxSrcX.set(tk, Math.max(gutterFanInMaxSrcX.get(tk) ?? x1, x1));
    gutterFanOutMinDstX.set(sk, Math.min(gutterFanOutMinDstX.get(sk) ?? x2, x2));
    gutterFanInMaxDy.set(tk, Math.max(gutterFanInMaxDy.get(tk) ?? 0, absDy));
    gutterFanOutMaxDy.set(sk, Math.max(gutterFanOutMaxDy.get(sk) ?? 0, absDy));
  };

  for (const edge of directActiveEdges) {
    const ep = directEndpointsById.get(edge.id);
    if (!ep || ep.x2 <= ep.x1 + 32) continue;
    bumpGutterCounts(
      `${ep.sourceNode.colIndex}->${ep.targetNode.colIndex}`,
      classifyEdgeVisualStyle(edge),
      edge.source,
      edge.target,
      ep.x1,
      ep.y1,
      ep.x2,
      ep.y2,
    );
  }
  const trunkVisualStyleById = new Map<string, EdgeVisualStyle>();
  for (const [trunkId, ep] of trunkEndpointsById) {
    const bucket = trunkBuckets.get(trunkId);
    if (!bucket) continue;
    let verdict: TopologyEdge["verdict"];
    let datapath: TopologyEdge["datapath"];
    let blockedFlows = 0;
    let totalFlows = 0;
    let mitmFlows = 0;
    for (const e of bucket.edges) {
      verdict = mergeTag(verdict, e.verdict) as TopologyEdge["verdict"];
      datapath = mergeTag(datapath, e.datapath) as TopologyEdge["datapath"];
      blockedFlows += e.blocked_flows || 0;
      totalFlows += e.total_flows || 0;
      mitmFlows += e.mitm_flows || 0;
    }
    const style = classifyEdgeVisualStyle({
      id: trunkId,
      source: bucket.sourceId,
      target: bucket.targetId,
      verdict,
      datapath,
      active_flows: 0,
      total_flows: totalFlows,
      blocked_flows: blockedFlows,
      mitm_flows: mitmFlows,
      upload_bytes: 0,
      download_bytes: 0,
      upload_rate_bps: 0,
      download_rate_bps: 0,
    });
    trunkVisualStyleById.set(trunkId, style);
    if (ep.x2 <= ep.x1 + 32) continue;
    bumpGutterCounts(`${ep.srcCol}->${ep.dstCol}`, style, bucket.sourceId, bucket.targetId, ep.x1, ep.y1, ep.x2, ep.y2);
  }

  // Parallel same-gutter shared-stem channel separation (>= 12px horizontal stagger at fork/merge bends
  // so distinct parallel late-branching trunks never collide on top of one another in the same gutter!)
  const gutterStemJoinX = new Map<string, number>();
  const gutterUsedJoinXs = new Map<string, Array<{ joinX: number; stemY: number }>>();
  const allocateSeparatedJoinX = (
    gutterKey: string,
    stemKey: string,
    preferredJoinX: number,
    stemY: number,
    minX: number,
    maxX: number,
  ): number => {
    const existing = gutterStemJoinX.get(stemKey);
    if (existing !== undefined) return existing;
    const used = gutterUsedJoinXs.get(gutterKey) ?? [];
    const MIN_JOIN_SEP_X = 12;
    let candidate = Math.round(Math.max(minX, Math.min(maxX, preferredJoinX)));
    const collides = (x: number) => used.some(u => Math.abs(u.joinX - x) < MIN_JOIN_SEP_X);
    if (collides(candidate)) {
      for (let step = 1; step <= 6; step++) {
        const delta = step * MIN_JOIN_SEP_X;
        const left = candidate - delta;
        if (left >= minX && !collides(left)) {
          candidate = left;
          break;
        }
        const right = candidate + delta;
        if (right <= maxX && !collides(right)) {
          candidate = right;
          break;
        }
      }
    }
    used.push({ joinX: candidate, stemY });
    gutterUsedJoinXs.set(gutterKey, used);
    gutterStemJoinX.set(stemKey, candidate);
    return candidate;
  };

  const resolveStreamBundle = (
    gutterKey: string,
    style: EdgeVisualStyle,
    srcKey: string,
    dstKey: string,
    x1: number,
    y1: number,
    x2: number,
    y2: number,
    srcCenterY: number,
    dstCenterY: number,
    bundleOpts: { allowFanOut?: boolean; allowFanIn?: boolean } = {},
  ): StreamBundlePlan => {
    const dx = x2 - x1;
    if (dx < 54) return { mode: "single" };
    // High-aspect steep drops skip flat stems so the S-curve uses the full gutter width (smooth R_min >= 24px).
    if (Math.abs(y2 - y1) > 1.8 * dx) return { mode: "single" };
    const allowFanIn = bundleOpts.allowFanIn ?? true;
    const allowFanOut = bundleOpts.allowFanOut ?? true;
    const sk = `${gutterKey}|${style}|S:${srcKey}`;
    const tk = `${gutterKey}|${style}|T:${dstKey}`;
    const srcDeg = gutterSourceCounts.get(sk) ?? 1;
    const dstDeg = gutterTargetCounts.get(tk) ?? 1;
    if (allowFanIn && dstDeg >= 2 && (dstDeg >= srcDeg || !allowFanOut || srcDeg <= 1)) {
      // Late-stem fan-in: branches curve cleanly across ~32% near sources, then ride ONE unified
      // same-color shared stem for ~68% of the gutter straight into the shared target!
      const gutterStart = Math.max(x1, gutterFanInMaxSrcX.get(tk) ?? x1);
      const openSpan = Math.max(24, x2 - gutterStart);
      const maxDy = gutterFanInMaxDy.get(tk) ?? Math.abs(y2 - y1);
      const desiredCurve = Math.min(openSpan * 0.48, Math.max(openSpan * 0.32, maxDy * 0.28));
      const stemY = Math.round(dstCenterY);
      const stemKey = `stem:in:${gutterKey}:${style}:${dstKey}@${stemY}`;
      const minSafeJoin = Math.ceil(gutterStart + Math.min(40, openSpan * 0.28));
      const maxSafeJoin = Math.floor(x2 - Math.min(24, openSpan * 0.25));
      const mergeX = allocateSeparatedJoinX(
        gutterKey,
        stemKey,
        gutterStart + desiredCurve,
        dstCenterY,
        Math.min(minSafeJoin, maxSafeJoin),
        Math.max(minSafeJoin, maxSafeJoin),
      );
      return {
        mode: "fan_in",
        joinX: mergeX,
        stemKey,
        stemX1: mergeX,
        stemY1: dstCenterY,
        stemX2: x2,
        stemY2: dstCenterY,
      };
    }
    if (allowFanOut && srcDeg >= 2) {
      // Late-branching fan-out: same-color links stay unified along ONE shared horizontal stem
      // for ~68% of the gutter, forking smoothly via C1-continuous cubic Beziers near the terminal end!
      const gutterEnd = Math.min(x2, gutterFanOutMinDstX.get(sk) ?? x2);
      const openSpan = Math.max(24, gutterEnd - x1);
      const maxDy = gutterFanOutMaxDy.get(sk) ?? Math.abs(y2 - y1);
      const desiredCurve = Math.min(openSpan * 0.48, Math.max(openSpan * 0.32, maxDy * 0.28));
      const stemY = Math.round(srcCenterY);
      const stemKey = `stem:out:${gutterKey}:${style}:${srcKey}@${stemY}`;
      const minSafeJoin = Math.ceil(x1 + Math.min(24, openSpan * 0.25));
      const maxSafeJoin = Math.floor(gutterEnd - Math.min(40, openSpan * 0.28));
      const forkX = allocateSeparatedJoinX(
        gutterKey,
        stemKey,
        gutterEnd - desiredCurve,
        srcCenterY,
        Math.min(minSafeJoin, maxSafeJoin),
        Math.max(minSafeJoin, maxSafeJoin),
      );
      return {
        mode: "fan_out",
        joinX: forkX,
        stemKey,
        stemX1: x1,
        stemY1: srcCenterY,
        stemX2: forkX,
        stemY2: srcCenterY,
      };
    }
    return { mode: "single" };
  };

  interface SharedStemAccum {
    id: string;
    kind: "fan_in" | "fan_out";
    x1: number;
    y1: number;
    x2: number;
    y2: number;
    upRate: number;
    dnRate: number;
    upBytes: number;
    dnBytes: number;
    activeFlows: number;
    totalFlows: number;
    blockedFlows: number;
    mitmFlows: number;
    verdict?: TopologyEdge["verdict"];
    datapath?: TopologyEdge["datapath"];
    memberEdgeIds: string[];
    memberTrunkIds: string[];
  }
  const sharedStemMap = new Map<string, SharedStemAccum>();

  const recordSharedStem = (
    plan: StreamBundlePlan,
    stemSeg: CubicBezierSegment,
    metrics: {
      edgeId?: string;
      trunkId?: string;
      upRate: number;
      dnRate: number;
      upBytes: number;
      dnBytes: number;
      activeFlows: number;
      totalFlows: number;
      blockedFlows: number;
      mitmFlows: number;
      verdict?: TopologyEdge["verdict"];
      datapath?: TopologyEdge["datapath"];
    },
  ) => {
    if (!plan.stemKey || (plan.mode !== "fan_in" && plan.mode !== "fan_out")) return;
    const sx1 = Math.min(stemSeg.x1, stemSeg.x2);
    const sx2 = Math.max(stemSeg.x1, stemSeg.x2);
    const sy1 = stemSeg.y1;
    const sy2 = stemSeg.y2;
    let acc = sharedStemMap.get(plan.stemKey);
    if (!acc) {
      acc = {
        id: plan.stemKey,
        kind: plan.mode,
        x1: sx1,
        y1: sy1,
        x2: sx2,
        y2: sy2,
        upRate: 0,
        dnRate: 0,
        upBytes: 0,
        dnBytes: 0,
        activeFlows: 0,
        totalFlows: 0,
        blockedFlows: 0,
        mitmFlows: 0,
        memberEdgeIds: [],
        memberTrunkIds: [],
      };
      sharedStemMap.set(plan.stemKey, acc);
    } else {
      acc.x1 = Math.min(acc.x1, sx1);
      acc.x2 = Math.max(acc.x2, sx2);
    }
    acc.upRate += metrics.upRate;
    acc.dnRate += metrics.dnRate;
    acc.upBytes += metrics.upBytes;
    acc.dnBytes += metrics.dnBytes;
    acc.activeFlows += metrics.activeFlows;
    acc.totalFlows += metrics.totalFlows;
    acc.blockedFlows += metrics.blockedFlows;
    acc.mitmFlows += metrics.mitmFlows;
    acc.verdict = mergeTag(acc.verdict, metrics.verdict) as TopologyEdge["verdict"];
    acc.datapath = mergeTag(acc.datapath, metrics.datapath) as TopologyEdge["datapath"];
    if (metrics.edgeId) acc.memberEdgeIds.push(metrics.edgeId);
    if (metrics.trunkId) acc.memberTrunkIds.push(metrics.trunkId);
  };

  // Helper to materialize a single LayoutEdge with silky bundled Merge-Then-Fork S-curve geometry.
  // Bundled fan_out / fan_in edges anchor at the EXACT shared stemY (zero stepped seams!).
  const pendingEdgeBranchPath = new Map<string, string>();
  const pendingTrunkBranchPath = new Map<string, string>();
  const framesByNode = new Map<string, string[]>();
  for (const group of groups) {
    for (const node of group.nodeIds) {
      const frames = framesByNode.get(node);
      if (frames) frames.push(group.id);
      else framesByNode.set(node, [group.id]);
    }
  }

  const materializeLayoutEdge = (edge: TopologyEdge, isDirect: boolean): LayoutEdge | null => {
    const ep = directEndpointsById.get(edge.id);
    if (!ep) return null;
    const { sourceNode, targetNode, x1, x2, anchoredPort, edgePorts } = ep;
    let { y1, y2 } = ep;

    const colSpan = Math.abs(targetNode.colIndex - sourceNode.colIndex);
    const gutterKey = `${sourceNode.colIndex}->${targetNode.colIndex}`;
    const bundlePlan = isDirect
      ? resolveStreamBundle(
          gutterKey,
          classifyEdgeVisualStyle(edge),
          edge.source,
          edge.target,
          x1,
          y1,
          x2,
          y2,
          sourceNode.outPort.y,
          anchoredPort ? y2 : targetNode.inPort.y,
          { allowFanOut: true, allowFanIn: !anchoredPort },
        )
      : { mode: "single" as const };

    if (isDirect && bundlePlan.mode === "fan_out") {
      y1 = sourceNode.outPort.y;
    } else if (isDirect && bundlePlan.mode === "fan_in" && !anchoredPort) {
      y2 = targetNode.inPort.y;
    }

    let geom: HubbleEdgeGeometry;
    // Resting direct edges (`isDirect`) route cleanly around resting cards/frames.
    // Trunked spotlight-only edges (`!isDirect`) render strictly in the elevated spotlight layer over ~12% dimmed
    // background cards, so they ALWAYS use a direct, smooth single cubic Bezier curve (zero 90° crack-snaking!).
    if (isDirect) {
      const excludeIds = new Set([sourceNode.node.id, targetNode.node.id]);
      const excludeFrameIds = new Set([
        ...(framesByNode.get(sourceNode.node.id) ?? []),
        ...(framesByNode.get(targetNode.node.id) ?? []),
      ]);
      geom = buildStreamPath(x1, y1, x2, y2, bundlePlan, excludeIds, excludeFrameIds);
    } else {
      geom = buildStreamPath(x1, y1, x2, y2, bundlePlan);
    }

    const policyLabels = mergedPolicyLabels.get(edge.id);
    const rules = mergeStringLists(edge.rules, policyLabels);
    const upRate = edge.upload_rate_bps || 0;
    const dnRate = edge.download_rate_bps || 0;
    const upBytes = edge.upload_bytes || 0;
    const dnBytes = edge.download_bytes || 0;

    if (isDirect && geom.bundleMode && geom.bundleMode !== "single" && geom.segments.length >= 2) {
      const stemSeg = geom.bundleMode === "fan_out" ? geom.segments[0]! : geom.segments[1]!;
      const branchSeg = geom.bundleMode === "fan_out" ? geom.segments[1]! : geom.segments[0]!;
      pendingEdgeBranchPath.set(edge.id, segmentsToSvgPath([branchSeg]));
      recordSharedStem(bundlePlan, stemSeg, {
        edgeId: edge.id,
        upRate,
        dnRate,
        upBytes,
        dnBytes,
        activeFlows: edge.active_flows || 0,
        totalFlows: edge.total_flows || 0,
        blockedFlows: edge.blocked_flows || 0,
        mitmFlows: edge.mitm_flows || 0,
        verdict: edge.verdict,
        datapath: edge.datapath,
      });
    }

    return {
      edge,
      sourceNode,
      targetNode,
      x1,
      y1,
      cx1: geom.cx1,
      cy1: geom.cy1,
      cx2: geom.cx2,
      cy2: geom.cy2,
      x2,
      y2,
      segments: geom.segments,
      centerPath: geom.centerPath,
      midpoint: geom.midpoint,
      mainSegmentIndex: geom.mainSegmentIndex,
      laneX: geom.laneX,
      thickness: computeEdgeThickness(upRate + dnRate, upBytes + dnBytes, edge.active_flows || 0, maxTotalMetric),
      totalRateBps: upRate + dnRate,
      totalBytes: upBytes + dnBytes,
      hasUpload: upRate > 0 || upBytes > 0,
      hasDownload: dnRate > 0 || dnBytes > 0,
      semantic: classifyEdgeSemantic(edge),
      ...(anchoredPort ? { anchoredPort } : {}),
      ...(edgePorts ? { ports: edgePorts } : {}),
      ...(policyLabels?.length ? { policyLabels } : {}),
      ...(rules?.length ? { rules } : {}),
    };
  };

  const layoutEdges: LayoutEdge[] = [];
  const edgeById = new Map<string, LayoutEdge>();
  const logicalEdges: LayoutEdge[] = [];
  const logicalEdgeById = new Map<string, LayoutEdge>();

  for (const edge of activeEdges) {
    const isDirect = directEdgeIdSet.has(edge.id);
    const materialized = materializeLayoutEdge(edge, isDirect);
    if (!materialized) continue;
    logicalEdges.push(materialized);
    logicalEdgeById.set(edge.id, materialized);
    if (isDirect) {
      layoutEdges.push(materialized);
      edgeById.set(edge.id, materialized);
    }
  }

  const trunks: LayoutTrunk[] = [];
  const trunkById = new Map<string, LayoutTrunk>();
  let maxTrunkMetric = maxTotalMetric;
  for (const bucket of trunkBuckets.values()) {
    let upR = 0;
    let dnR = 0;
    let upB = 0;
    let dnB = 0;
    let act = 0;
    for (const e of bucket.edges) {
      upR += e.upload_rate_bps || 0;
      dnR += e.download_rate_bps || 0;
      upB += e.upload_bytes || 0;
      dnB += e.download_bytes || 0;
      act += e.active_flows || 0;
    }
    const m = Math.log1p((upR + dnR) * 2 + (upB + dnB) / 64 + act * 256);
    if (m > maxTrunkMetric) maxTrunkMetric = m;
  }

  for (const bucket of trunkBuckets.values()) {
    const ep = trunkEndpointsById.get(bucket.id);
    const hubNode = bucket.kind === "zone_to_zone" ? undefined : nodeById.get(bucket.hubNodeId);
    if (!ep || (bucket.kind !== "zone_to_zone" && !hubNode)) continue;

    let upRate = 0;
    let dnRate = 0;
    let upBytes = 0;
    let dnBytes = 0;
    let activeFlows = 0;
    let totalFlows = 0;
    let blockedFlows = 0;
    let mitmFlows = 0;
    let verdict: TopologyEdge["verdict"];
    let datapath: TopologyEdge["datapath"];
    let ports: TopologyPort[] | undefined;
    let rules: string[] | undefined;

    for (const e of bucket.edges) {
      upRate += e.upload_rate_bps || 0;
      dnRate += e.download_rate_bps || 0;
      upBytes += e.upload_bytes || 0;
      dnBytes += e.download_bytes || 0;
      activeFlows += e.active_flows || 0;
      totalFlows += e.total_flows || 0;
      blockedFlows += e.blocked_flows || 0;
      mitmFlows += e.mitm_flows || 0;
      verdict = mergeTag(verdict, e.verdict) as TopologyEdge["verdict"];
      datapath = mergeTag(datapath, e.datapath) as TopologyEdge["datapath"];
      ports = mergePorts(ports, e.ports);
      rules = mergeStringLists(rules, mergeStringLists(e.rules, mergedPolicyLabels.get(e.id)));
    }

    const { x1, x2 } = ep;
    let { y1, y2 } = ep;
    const gutterKey = `${ep.srcCol}->${ep.dstCol}`;
    const trunkBundle = resolveStreamBundle(
      gutterKey,
      trunkVisualStyleById.get(bucket.id) ?? "mixed",
      bucket.sourceId,
      bucket.targetId,
      x1,
      y1,
      x2,
      y2,
      bucket.kind === "hub_to_cluster" && hubNode ? hubNode.outPort.y : y1,
      bucket.kind === "zone_to_hub" && hubNode ? hubNode.inPort.y : y2,
      // Frame-border spread ports (`zone_to_hub` fan_out, `hub_to_cluster` fan_in, `zone_to_zone` both)
      // have distinct Ys and must NEVER collapse into a single shared stem (prevents disconnected mid-air trunk gaps!).
      { allowFanOut: bucket.kind === "hub_to_cluster", allowFanIn: bucket.kind === "zone_to_hub" },
    );
    if (trunkBundle.mode === "fan_out" && bucket.kind === "hub_to_cluster" && hubNode) {
      y1 = hubNode.outPort.y;
    } else if (trunkBundle.mode === "fan_in" && bucket.kind === "zone_to_hub" && hubNode) {
      y2 = hubNode.inPort.y;
    }
    const excludeIds = new Set<string>(
      bucket.kind === "zone_to_zone" ? [...bucket.memberNodeIds] : [bucket.hubNodeId, ...bucket.memberNodeIds],
    );
    const excludeFrameIds = new Set<string>([bucket.sourceId, bucket.targetId]);
    const geom = buildStreamPath(x1, y1, x2, y2, trunkBundle, excludeIds, excludeFrameIds);

    if (geom.bundleMode && geom.bundleMode !== "single" && geom.segments.length >= 2) {
      const stemSeg = geom.bundleMode === "fan_out" ? geom.segments[0]! : geom.segments[1]!;
      const branchSeg = geom.bundleMode === "fan_out" ? geom.segments[1]! : geom.segments[0]!;
      pendingTrunkBranchPath.set(bucket.id, segmentsToSvgPath([branchSeg]));
      recordSharedStem(trunkBundle, stemSeg, {
        trunkId: bucket.id,
        upRate,
        dnRate,
        upBytes,
        dnBytes,
        activeFlows,
        totalFlows,
        blockedFlows,
        mitmFlows,
        verdict,
        datapath,
      });
    }

    const synthEdge: TopologyEdge = {
      id: bucket.id,
      source: bucket.sourceId,
      target: bucket.targetId,
      verdict,
      datapath,
      active_flows: activeFlows,
      total_flows: totalFlows,
      blocked_flows: blockedFlows,
      mitm_flows: mitmFlows,
      upload_bytes: upBytes,
      download_bytes: dnBytes,
      upload_rate_bps: upRate,
      download_rate_bps: dnRate,
      ports,
      rules,
    };
    const rawThickness = computeEdgeThickness(upRate + dnRate, upBytes + dnBytes, activeFlows, maxTrunkMetric);
    const thickness = Number(Math.min(10, Math.max(2.5, rawThickness + 0.5)).toFixed(2));
    const regularMemberCount = [...bucket.memberNodeIds].filter(id => nodeById.get(id)?.node.kind !== "collapsed").length;

    const trunk: LayoutTrunk = {
      id: bucket.id,
      kind: bucket.kind,
      sourceId: bucket.sourceId,
      targetId: bucket.targetId,
      sourceLabel: bucket.sourceLabel,
      targetLabel: bucket.targetLabel,
      hubNodeId: bucket.hubNodeId,
      memberNodeIds: [...bucket.memberNodeIds],
      memberEdgeIds: bucket.edges.map(e => e.id),
      x1,
      y1,
      cx1: geom.cx1,
      cy1: geom.cy1,
      cx2: geom.cx2,
      cy2: geom.cy2,
      x2,
      y2,
      segments: geom.segments,
      centerPath: geom.centerPath,
      midpoint: geom.midpoint,
      mainSegmentIndex: geom.mainSegmentIndex,
      laneX: geom.laneX,
      thickness,
      totalRateBps: upRate + dnRate,
      totalBytes: upBytes + dnBytes,
      uploadRateBps: upRate,
      downloadRateBps: dnRate,
      uploadBytes: upBytes,
      downloadBytes: dnBytes,
      activeFlows,
      totalFlows,
      blockedFlows,
      mitmFlows,
      hasUpload: upRate > 0 || upBytes > 0,
      hasDownload: dnRate > 0 || dnBytes > 0,
      verdict,
      datapath,
      semantic: classifyEdgeSemantic(synthEdge),
      visualStyle: classifyEdgeVisualStyle(synthEdge),
      ...(ports?.length ? { ports } : {}),
      ...(rules?.length ? { rules } : {}),
      summaryPill: formatTrunkSummaryPill(ports, upRate, dnRate, upBytes + dnBytes, Math.max(1, regularMemberCount), activeFlows),
    };
    trunks.push(trunk);
    trunkById.set(trunk.id, trunk);
  }

  // Materialize unified Sankey-weighted shared stems where >= 2 bundled streams merge or fork.
  const sharedStems: LayoutSharedStem[] = [];
  for (const acc of sharedStemMap.values()) {
    const count = acc.memberEdgeIds.length + acc.memberTrunkIds.length;
    if (count < 2 || Math.abs(acc.x2 - acc.x1) < 10) continue;
    const synthEdge: TopologyEdge = {
      id: acc.id,
      source: acc.id,
      target: acc.id,
      verdict: acc.verdict,
      datapath: acc.datapath,
      active_flows: acc.activeFlows,
      total_flows: acc.totalFlows,
      blocked_flows: acc.blockedFlows,
      mitm_flows: acc.mitmFlows,
      upload_bytes: acc.upBytes,
      download_bytes: acc.dnBytes,
      upload_rate_bps: acc.upRate,
      download_rate_bps: acc.dnRate,
    };
    const rawT = computeEdgeThickness(acc.upRate + acc.dnRate, acc.upBytes + acc.dnBytes, acc.activeFlows, maxTrunkMetric);
    sharedStems.push({
      id: acc.id,
      kind: acc.kind,
      x1: acc.x1,
      y1: acc.y1,
      x2: acc.x2,
      y2: acc.y2,
      thickness: Number(Math.min(11, Math.max(3.2, rawT + 1.1)).toFixed(2)),
      semantic: classifyEdgeSemantic(synthEdge),
      visualStyle: classifyEdgeVisualStyle(synthEdge),
      memberEdgeIds: acc.memberEdgeIds,
      memberTrunkIds: acc.memberTrunkIds,
    });
    // Attach branch-only resting paths ONLY for connectors belonging to a materialized shared stem
    // so the shared stem is drawn ONCE without alpha double-stacking!
    for (const eid of acc.memberEdgeIds) {
      const bp = pendingEdgeBranchPath.get(eid);
      const le = edgeById.get(eid);
      if (bp && le) le.branchPath = bp;
    }
    for (const tid of acc.memberTrunkIds) {
      const bp = pendingTrunkBranchPath.get(tid);
      const lt = trunkById.get(tid);
      if (bp && lt) lt.branchPath = bp;
    }
  }

  // Ensure every resting arrowhead sits cleanly outside ALL node cards (+10px) and never stacks onto sibling arrowheads!
  const placedArrowCenters: Point2D[] = [];
  const restingConnectors: Array<{
    id: string;
    target: LayoutEdge | LayoutTrunk;
    isBidirectional: boolean;
    arrowOffsetPx: number;
  }> = [
    ...trunks.map(t => ({
      id: t.id,
      target: t,
      isBidirectional: t.hasUpload && t.hasDownload && t.visualStyle !== "block",
      arrowOffsetPx: 9.2,
    })),
    ...layoutEdges.map(e => ({
      id: e.edge.id,
      target: e,
      isBidirectional: e.hasUpload && e.hasDownload && classifyEdgeVisualStyle(e.edge) !== "block",
      arrowOffsetPx: 8.2,
    })),
  ].sort((a, b) => a.id.localeCompare(b.id));
  let arrowsKey: string | undefined;
  if (cache) {
    let ah = 2166136261;
    ah = hashMixNum(ah, restingConnectors.length);
    for (const conn of restingConnectors) {
      ah = hashMixStr(ah, conn.id);
      ah = hashMixNum(ah, conn.isBidirectional ? 1 : 0);
      ah = hashMixStr(ah, conn.target.centerPath);
      ah = hashMixNum(ah, conn.target.mainSegmentIndex);
    }
    arrowsKey = `${restingConnectors.length}:${(ah >>> 0).toString(36)}`;
  }
  const cachedArrows = cache && cache.obstacles === obstacles && cache.arrowsKey === arrowsKey
    ? cache.arrows
    : undefined;

  const arrowHitsCard = (pts: readonly Point2D[], margin: number): boolean => {
    for (const pt of pts) {
      for (const card of layoutNodes) {
        if (
          pt.x > card.x - margin &&
          pt.x < card.x + card.width + margin &&
          pt.y > card.y - margin &&
          pt.y < card.y + card.height + margin
        ) {
          return true;
        }
      }
    }
    return false;
  };

  const minDistToPlacedArrows = (pts: readonly Point2D[]): number => {
    if (!placedArrowCenters.length) return Number.POSITIVE_INFINITY;
    let best = Number.POSITIVE_INFINITY;
    for (const pt of pts) {
      for (const other of placedArrowCenters) {
        const d = Math.hypot(pt.x - other.x, pt.y - other.y);
        if (d < best) best = d;
      }
    }
    return best;
  };

  const evalArrowPointsAt = (
    seg: CubicBezierSegment,
    t: number,
    isBidirectional: boolean,
    offsetPx: number,
  ): { mid: EdgeMidpoint; points: Point2D[] } => {
    const mid = computeSegmentMidpoint(seg, t);
    if (!isBidirectional) return { mid, points: [mid] };
    const center = cubicBezierPoint(seg.x1, seg.y1, seg.cx1, seg.cy1, seg.cx2, seg.cy2, seg.x2, seg.y2, t);
    const speed = Math.hypot(center.dx, center.dy);
    const denom = speed > 1 ? speed : approxSegmentLength(seg);
    const dt = denom > 1 ? Math.max(-0.34, Math.min(0.34, offsetPx / denom)) : 0;
    const fwd = computeSegmentMidpoint(seg, Math.max(0.06, Math.min(0.94, t + dt)));
    const bwd = computeSegmentMidpoint(seg, Math.max(0.06, Math.min(0.94, t - dt)));
    return { mid, points: [mid, fwd, bwd] };
  };

  const primaryTCandidates = [0.5, 0.42, 0.58, 0.34, 0.66, 0.26, 0.74, 0.18, 0.82, 0.12, 0.88];
  const secondaryTCandidates = [0.5, 0.36, 0.64, 0.24, 0.76];
  const ARROW_CARD_CLEAR_STRICT = 15;
  const ARROW_CARD_CLEAR_MIN = 11;
  const MIN_ARROW_STACK_DIST = 24;

  for (const conn of restingConnectors) {
    const { target, isBidirectional, arrowOffsetPx } = conn;
    if (!target.segments.length) continue;
    if (cachedArrows) {
      Object.assign(target, cachedArrows.get(conn.id));
      continue;
    }

    const segIndices: number[] = [target.mainSegmentIndex];
    const otherSegs = target.segments
      .map((seg, idx) => ({ idx, len: approxSegmentLength(seg) }))
      .filter(it => it.idx !== target.mainSegmentIndex && it.len >= 22)
      .sort((a, b) => b.len - a.len);
    for (const o of otherSegs) segIndices.push(o.idx);

    let chosen: { segIdx: number; t: number; mid: EdgeMidpoint; points: Point2D[] } | null = null;
    let bestStrictCardOnly: { segIdx: number; t: number; mid: EdgeMidpoint; points: Point2D[]; spacing: number } | null = null;
    let bestMinCardOnly: { segIdx: number; t: number; mid: EdgeMidpoint; points: Point2D[]; spacing: number } | null = null;

    outer: for (const segIdx of segIndices) {
      const seg = target.segments[segIdx];
      if (!seg) continue;
      const tList = segIdx === target.mainSegmentIndex ? primaryTCandidates : secondaryTCandidates;
      for (const t of tList) {
        const { mid, points } = evalArrowPointsAt(seg, t, isBidirectional, arrowOffsetPx);
        const clearStrict = !arrowHitsCard(points, ARROW_CARD_CLEAR_STRICT);
        const spacing = minDistToPlacedArrows(points);
        if (clearStrict && spacing >= MIN_ARROW_STACK_DIST) {
          chosen = { segIdx, t, mid, points };
          break outer;
        }
        if (clearStrict) {
          if (!bestStrictCardOnly || spacing > bestStrictCardOnly.spacing) {
            bestStrictCardOnly = { segIdx, t, mid, points, spacing };
          }
        } else if (!arrowHitsCard(points, ARROW_CARD_CLEAR_MIN)) {
          if (!bestMinCardOnly || spacing > bestMinCardOnly.spacing) {
            bestMinCardOnly = { segIdx, t, mid, points, spacing };
          }
        }
      }
    }

    const picked = chosen ?? bestStrictCardOnly ?? bestMinCardOnly;
    if (picked) {
      target.mainSegmentIndex = picked.segIdx;
      target.arrowT = picked.t;
      target.midpoint = picked.mid;
      for (const pt of picked.points) placedArrowCenters.push(pt);
    } else {
      placedArrowCenters.push(target.midpoint);
    }
  }
  if (cache) {
    cache.obstacles = obstacles;
    cache.paths = paths;
    cache.arrowsKey = arrowsKey;
    cache.arrows = cachedArrows ?? new Map(restingConnectors.map(({ id, target }) => [id, {
      mainSegmentIndex: target.mainSegmentIndex,
      arrowT: target.arrowT,
      midpoint: target.midpoint,
    }]));
  }

  // Compute exact overall bounds from nodes, zone frames, and rerouted corridor connectors with compact margin.
  let minBoundX = Infinity, minBoundY = Infinity;
  let maxBoundX = 0, maxBoundY = 0;
  for (const box of [...layoutNodes, ...groups]) {
    minBoundX = Math.min(minBoundX, box.x);
    minBoundY = Math.min(minBoundY, box.y);
    maxBoundX = Math.max(maxBoundX, box.x + box.width);
    maxBoundY = Math.max(maxBoundY, box.y + box.height);
  }
  for (const conn of [...trunks, ...layoutEdges]) {
    for (const seg of conn.segments) {
      minBoundX = Math.min(minBoundX, seg.x1, seg.x2, seg.cx1, seg.cx2);
      minBoundY = Math.min(minBoundY, seg.y1, seg.y2, seg.cy1, seg.cy2);
      maxBoundX = Math.max(maxBoundX, seg.x1, seg.x2, seg.cx1, seg.cx2);
      maxBoundY = Math.max(maxBoundY, seg.y1, seg.y2, seg.cy1, seg.cy2);
    }
  }
  const totalWidth = Math.max(600, Math.round(maxBoundX + paddingX));
  const totalHeight = Math.max(320, Math.round(maxBoundY + paddingY + 12));

  if (options.placementCache) {
    prunePlacementCache(options.placementCache, new Set(groups.map(g => g.id)));
  }

  return {
    showPolicy,
    destGroupBy,
    rowGap,
    activeColumns,
    columnWidths: colWidths,
    localDomainSuffix,
    groups,
    nodes: layoutNodes,
    edges: layoutEdges,
    trunks,
    sharedStems,
    logicalEdges,
    nodeById,
    edgeById,
    trunkById,
    logicalEdgeById,
    columns,
    gridCols: activeColumns.length + Math.max(0, srcCols - 1) + Math.max(0, maxDstSubCols - 1),
    occupied: { x: minBoundX, y: minBoundY, width: maxBoundX - minBoundX, height: maxBoundY - minBoundY },
    bounds: { width: totalWidth, height: totalHeight },
  };
}

/** Concisely summarize a routing rule expression cleanly while preserving readable matcher syntax. */
export function summarizeRuleLabel(rawRule: string): string {
  return formatRuleReadable(rawRule);
}

function truncateText(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  return `${text.slice(0, Math.max(1, maxChars - 1))}…`;
}

function compactRateLabel(bps: number, fallbackBytes: number): string {
  const val = bps > 0 ? bps : fallbackBytes;
  if (val >= 1_000_000) return `${(val / 1_000_000).toFixed(1)}M`;
  if (val >= 1_000) return `${Math.round(val / 1_000)}K`;
  return `${Math.round(val)}B`;
}

/**
 * Build a readable, non-truncated spotlight edge pill showing Port + full readable Matched Rule
 * (e.g. `:443 · dip(geoip: cn)`, `:443 · domain(suffix: bilibili.com)`, `:53/UDP · l4proto(udp)`).
 */
export function formatEdgePillLabel(edge: LayoutEdge): string {
  const topPort = edge.ports?.[0] ?? edge.anchoredPort;
  const portPart = topPort ? `:${topPort.port}${topPort.protocol === "udp" ? "/UDP" : ""}` : "";
  const rawRule = edge.rules?.[0] ?? edge.policyLabels?.[0];
  const rulePart = rawRule ? summarizeRuleLabel(rawRule) : "";

  if (portPart && rulePart) {
    return truncateText(`${portPart} · ${rulePart}`, 56);
  }
  if (rulePart) {
    return truncateText(rulePart, 56);
  }
  if (portPart) {
    const protoFull = topPort ? `:${topPort.port} ${topPort.protocol.toUpperCase()}` : portPart;
    if (edge.totalRateBps > 0 || edge.totalBytes > 0) {
      const dn = compactRateLabel(edge.edge.download_rate_bps, edge.edge.download_bytes);
      return truncateText(`${protoFull} · ↓${dn}`, 36);
    }
    return truncateText(protoFull, 36);
  }
  const up = compactRateLabel(edge.edge.upload_rate_bps, edge.edge.upload_bytes);
  const dn = compactRateLabel(edge.edge.download_rate_bps, edge.edge.download_bytes);
  if (edge.hasUpload && edge.hasDownload) return truncateText(`↑${up} ↓${dn}`, 28);
  return edge.hasUpload ? `↑${up}` : `↓${dn}`;
}

export interface TrunkPillPlacement {
  trunk: LayoutTrunk;
  label: string;
  x: number;
  y: number;
  width: number;
  height: number;
}

/**
 * 2D label-box collision avoidance for inline edge pills:
 * - Zero duplicate identical pills at rest (deduplicates repetitive `:443 · fallback` spam!)
 * - Max 4 non-overlapping pills on individual 1-to-1 edges at rest; focused/hovered edges prioritized.
 * - Guarantees NO edge pill overlaps any other pill OR any card bounding box!
 */
export function computeEdgePillPlacements(
  layout: TopologyLayout,
  options: {
    hoveredEdgeId?: string | null;
    selectedEdgeId?: string | null;
    highlightedEdgeIds?: ReadonlySet<string>;
    maxPills?: number;
    occupiedBoxes?: ReadonlyArray<{ x: number; y: number; width: number; height: number }>;
  } = {},
): EdgePillPlacement[] {
  const { hoveredEdgeId, selectedEdgeId, highlightedEdgeIds, occupiedBoxes } = options;
  const hasFocus = Boolean(hoveredEdgeId || selectedEdgeId || (highlightedEdgeIds && highlightedEdgeIds.size > 0));
  const maxPills = options.maxPills ?? (hasFocus ? 4 : 4);

  const priorityScore = (e: LayoutEdge): number => {
    if (e.edge.id === hoveredEdgeId) return 1_000_000_000;
    if (e.edge.id === selectedEdgeId) return 900_000_000;
    const inHighlight = highlightedEdgeIds?.has(e.edge.id) ? 100_000_000 : 0;
    const hasMeta = (e.ports?.length ? 20_000 : 0) + (e.rules?.length ? 20_000 : 0);
    return inHighlight + hasMeta + e.totalRateBps + Math.log1p(e.totalBytes) * 100;
  };

  const candidates = layout.edges
    .filter(e => {
      if (hasFocus) {
        return e.edge.id === hoveredEdgeId || e.edge.id === selectedEdgeId || Boolean(highlightedEdgeIds?.has(e.edge.id));
      }
      return Boolean(e.ports?.length || e.rules?.length || e.totalRateBps > 0);
    })
    .sort((a, b) => priorityScore(b) - priorityScore(a));

  const placed: EdgePillPlacement[] = [];
  const seenLabels = new Set<string>();
  const cardPad = 8;
  const pillPad = 10;
  const pillH = 18;

  const collidesCard = (x: number, y: number, w: number, h: number): boolean => {
    const left = x - w / 2 - cardPad;
    const right = x + w / 2 + cardPad;
    const top = y - h / 2 - cardPad;
    const bottom = y + h / 2 + cardPad;
    for (const n of layout.nodes) {
      if (right > n.x && left < n.x + n.width && bottom > n.y && top < n.y + n.height) {
        return true;
      }
    }
    // Also keep pills strictly clear of dashed zone & cluster frame headers (`LAN · N`, `Local · N`, `via ...`).
    for (const g of layout.groups) {
      if (right > g.x - 2 && left < g.x + g.width + 2 && bottom > g.y - 4 && top < g.y + 26) {
        return true;
      }
    }
    return false;
  };

  const collidesBox = (x: number, y: number, w: number, h: number): boolean => {
    const left = x - w / 2 - pillPad;
    const right = x + w / 2 + pillPad;
    const top = y - h / 2 - pillPad;
    const bottom = y + h / 2 + pillPad;
    for (const p of placed) {
      if (right > p.x - p.width / 2 && left < p.x + p.width / 2 && bottom > p.y - p.height / 2 && top < p.y + p.height / 2) {
        return true;
      }
    }
    if (occupiedBoxes) {
      for (const b of occupiedBoxes) {
        if (right > b.x - b.width / 2 && left < b.x + b.width / 2 && bottom > b.y - b.height / 2 && top < b.y + b.height / 2) {
          return true;
        }
      }
    }
    return false;
  };

  const tCandidates = [0.5, 0.36, 0.64];
  const normalOffsets = [-21, 21, -33, 33];

  for (const edge of candidates) {
    if (placed.length >= maxPills) break;
    const isExplicitlyFocused = edge.edge.id === hoveredEdgeId || edge.edge.id === selectedEdgeId;
    if (!isExplicitlyFocused && edge.targetNode.node.kind === "collapsed") continue;
    const label = formatEdgePillLabel(edge);
    if (!isExplicitlyFocused && seenLabels.has(label.toLowerCase())) continue;

    const width = Math.min(310, Math.max(58, Math.round(label.length * 5.9 + 18)));
    const mainSeg = edge.segments[edge.mainSegmentIndex] ?? edge.segments[0];
    if (!mainSeg) continue;

    let chosen: { x: number; y: number } | null = null;
    outer: for (const t of tCandidates) {
      const pt = computeSegmentMidpoint(mainSeg, t);
      // Offset perpendicular to curve tangent (pointing upward first) so pills never slice across sloped curves or arrowheads!
      let nx = -Math.sin(pt.angleRad);
      let ny = Math.cos(pt.angleRad);
      if (ny > 0) {
        nx = -nx;
        ny = -ny;
      }
      for (const nOff of normalOffsets) {
        const cx = pt.x + nx * nOff;
        const cy = pt.y + ny * nOff;
        // Keep clear of the midpoint bidirectional arrowheads.
        if (Math.hypot(cx - edge.midpoint.x, cy - edge.midpoint.y) < 16) continue;
        if (!collidesCard(cx, cy, width, pillH) && !collidesBox(cx, cy, width, pillH)) {
          chosen = { x: cx, y: cy };
          break outer;
        }
      }
    }
    if (chosen) {
      seenLabels.add(label.toLowerCase());
      placed.push({ edge, label, x: chosen.x, y: chosen.y, width, height: pillH });
    }
  }

  return placed;
}

/** Place ONE crisp summary pill cleanly on each Hubble Trunk Connector without colliding with cards or sibling pills. */
export function computeTrunkPillPlacements(
  layout: TopologyLayout,
  options: {
    activeTrunkIds?: ReadonlySet<string>;
    dimmed?: boolean;
  } = {},
): TrunkPillPlacement[] {
  const placed: TrunkPillPlacement[] = [];
  const cardPad = 8;
  const pillPad = 8;
  const pillH = 20;

  const collidesCard = (x: number, y: number, w: number, h: number): boolean => {
    const left = x - w / 2 - cardPad;
    const right = x + w / 2 + cardPad;
    const top = y - h / 2 - cardPad;
    const bottom = y + h / 2 + cardPad;
    for (const n of layout.nodes) {
      if (right > n.x && left < n.x + n.width && bottom > n.y && top < n.y + n.height) {
        return true;
      }
    }
    for (const g of layout.groups) {
      if (right > g.x - 2 && left < g.x + g.width + 2 && bottom > g.y - 4 && top < g.y + 26) {
        return true;
      }
    }
    return false;
  };

  const collidesPill = (x: number, y: number, w: number, h: number): boolean => {
    const left = x - w / 2 - pillPad;
    const right = x + w / 2 + pillPad;
    const top = y - h / 2 - pillPad;
    const bottom = y + h / 2 + pillPad;
    for (const p of placed) {
      if (right > p.x - p.width / 2 && left < p.x + p.width / 2 && bottom > p.y - p.height / 2 && top < p.y + p.height / 2) {
        return true;
      }
    }
    return false;
  };

  const sorted = [...layout.trunks].sort((a, b) => {
    const aAct = options.activeTrunkIds?.has(a.id) ? 1 : 0;
    const bAct = options.activeTrunkIds?.has(b.id) ? 1 : 0;
    if (aAct !== bAct) return bAct - aAct;
    return b.totalRateBps - a.totalRateBps || b.totalBytes - a.totalBytes;
  });

  const yOffsets = [-22, 22, -36, 36];
  const tCandidates = [0.5, 0.42, 0.58, 0.34, 0.66, 0.28, 0.72];

  for (const trunk of sorted) {
    if (options.dimmed && options.activeTrunkIds && !options.activeTrunkIds.has(trunk.id)) continue;
    const label = trunk.summaryPill;
    if (!label) continue;
    const width = Math.min(168, Math.max(62, Math.round(label.length * 5.8 + 16)));
    const mainSeg = trunk.segments[trunk.mainSegmentIndex] ?? trunk.segments[0];
    if (!mainSeg) continue;

    let chosen: { x: number; y: number } | null = null;
    outer: for (const t of tCandidates) {
      const pt = computeSegmentMidpoint(mainSeg, t);
      for (const yOff of yOffsets) {
        const cx = pt.x;
        const cy = pt.y + yOff;
        if (!collidesCard(cx, cy, width, pillH) && !collidesPill(cx, cy, width, pillH)) {
          chosen = { x: cx, y: cy };
          break outer;
        }
      }
    }
    if (chosen) {
      placed.push({ trunk, label, x: chosen.x, y: chosen.y, width, height: pillH });
    }
  }

  return placed;
}

export interface SpotlightPillPlacement {
  label: string;
  /** Center X coordinate of the spotlight pill. */
  x: number;
  /** Center Y coordinate of the spotlight pill. */
  y: number;
  width: number;
  height: number;
}

/**
 * Compute a guaranteed zero-overlap placement for a spotlight edge pill against ALL visible
 * node cards (`+ 8px` margin). Nudges along horizontal arms, vertical bus spines, and open
 * gutter space so a spotlight pill NEVER overlaps any node card (even on sharp vertical drops).
 */
export function computeSpotlightPillPlacement(
  layout: TopologyLayout,
  edge: LayoutEdge,
  customLabel?: string,
  cardMargin = 8,
): SpotlightPillPlacement {
  const label = customLabel || formatEdgePillLabel(edge);
  const width = Math.min(320, Math.max(64, Math.round(label.length * 6.0 + 18)));
  const height = 21;
  const geom = edge.segments.length
    ? {
        segments: edge.segments,
        midpoint: edge.midpoint,
        mainSegmentIndex: edge.mainSegmentIndex,
        laneX: edge.laneX,
      }
    : buildHubbleEdgePath(edge.x1, edge.y1, edge.x2, edge.y2, edge.laneX);

  const collidesAnyCard = (cx: number, cy: number): boolean => {
    const left = cx - width / 2 - cardMargin;
    const right = cx + width / 2 + cardMargin;
    const top = cy - height / 2 - cardMargin;
    const bottom = cy + height / 2 + cardMargin;
    for (const n of layout.nodes) {
      if (right > n.x && left < n.x + n.width && bottom > n.y && top < n.y + n.height) {
        return true;
      }
    }
    return false;
  };

  const collidesGroupHeader = (cx: number, cy: number): boolean => {
    const left = cx - width / 2 - 4;
    const right = cx + width / 2 + 4;
    const top = cy - height / 2 - 4;
    const bottom = cy + height / 2 + 4;
    for (const g of layout.groups) {
      if (right > g.x - 2 && left < g.x + g.width + 2 && bottom > g.y - 4 && top < g.y + 26) {
        return true;
      }
    }
    return false;
  };

  const inWorld = (cx: number, cy: number): boolean =>
    cx - width / 2 >= 4 && cy - height / 2 >= 4;

  const anchorX = geom.midpoint.x;
  const anchorY = geom.midpoint.y;

  const best: {
    clean: { x: number; y: number; dist: number } | null;
    cardOnly: { x: number; y: number; dist: number } | null;
  } = { clean: null, cardOnly: null };

  const consider = (cx: number, cy: number) => {
    if (!inWorld(cx, cy)) return;
    if (collidesAnyCard(cx, cy)) return;
    const dist = Math.hypot(cx - anchorX, cy - anchorY);
    if (!collidesGroupHeader(cx, cy)) {
      if (!best.clean || dist < best.clean.dist) best.clean = { x: cx, y: cy, dist };
    } else if (!best.cardOnly || dist < best.cardOnly.dist) {
      best.cardOnly = { x: cx, y: cy, dist };
    }
  };

  // 1. Test along the main segment + horizontal shifts into open gutter space.
  const mainSeg = geom.segments[geom.mainSegmentIndex] ?? geom.segments[0];
  if (mainSeg) {
    for (const t of [0.5, 0.35, 0.65, 0.2, 0.8]) {
      const pt = computeSegmentMidpoint(mainSeg, t);
      for (const dy of [-21, 21, -35, 35, -50, 50]) {
        for (const dx of [0, 32, -32, 68, -68, 108, -108]) {
          consider(pt.x + dx, pt.y + dy);
        }
      }
    }
  }

  // 2. Test along the vertical bus spine segment (great for sharp vertical orthogonal drops!).
  for (const seg of geom.segments) {
    const isVertical = Math.abs(seg.x2 - seg.x1) < 1 && Math.abs(seg.y2 - seg.y1) > 12;
    if (isVertical) {
      for (const t of [0.5, 0.35, 0.65, 0.2, 0.8, 0.12, 0.88]) {
        const pt = computeSegmentMidpoint(seg, t);
        for (const dx of [0, 28, -28, 60, -60, 96, -96, 136, -136]) {
          for (const dy of [0, -18, 18]) {
            consider(pt.x + dx, pt.y + dy);
          }
        }
      }
    } else {
      for (const t of [0.5, 0.3, 0.7]) {
        const pt = computeSegmentMidpoint(seg, t);
        for (const dy of [-21, 21, -36, 36]) {
          consider(pt.x, pt.y + dy);
        }
      }
    }
  }

  const getBestClean = () => best.clean;
  const getBestCardOnly = () => best.cardOnly;

  const firstClean = getBestClean();
  if (firstClean) return { label, x: firstClean.x, y: firstClean.y, width, height };

  // 3. Sweep open vertical gutter space around laneX and midpoint in 18px vertical steps.
  const laneCenter = geom.laneX ?? (edge.x1 + edge.x2) / 2;
  const midSpanY = (edge.y1 + edge.y2) / 2;
  const sweepXs = [
    laneCenter,
    (edge.x1 + edge.x2) / 2,
    laneCenter + 48,
    laneCenter - 48,
    laneCenter + 96,
    laneCenter - 96,
    edge.x2 - width / 2 - 12,
    edge.x1 + width / 2 + 12,
  ];
  for (let step = 0; step <= 18; step++) {
    const delta = step * 18;
    const ys = delta === 0 ? [midSpanY] : [midSpanY - delta, midSpanY + delta];
    for (const cy of ys) {
      for (const cx of sweepXs) {
        consider(cx, cy);
      }
    }
    const sweptClean = getBestClean();
    if (sweptClean) return { label, x: sweptClean.x, y: sweptClean.y, width, height };
  }

  const cardOnly = getBestCardOnly();
  if (cardOnly) return { label, x: cardOnly.x, y: cardOnly.y, width, height };

  // 4. Guaranteed collision-free fallback strictly above top-most card or strictly below bottom-most card.
  let minCardY = Number.POSITIVE_INFINITY;
  let maxCardBottom = 0;
  for (const n of layout.nodes) {
    if (n.y < minCardY) minCardY = n.y;
    if (n.y + n.height > maxCardBottom) maxCardBottom = n.y + n.height;
  }
  const clampedX = Math.max(width / 2 + 8, Math.min(Math.max(width / 2 + 8, layout.bounds.width - width / 2 - 8), laneCenter));
  const aboveY = minCardY - height / 2 - cardMargin - 4;
  if (Number.isFinite(aboveY) && aboveY - height / 2 >= 4 && !collidesAnyCard(clampedX, aboveY)) {
    return { label, x: clampedX, y: aboveY, width, height };
  }
  const belowY = maxCardBottom + height / 2 + cardMargin + 4;
  return { label, x: clampedX, y: belowY, width, height };
}

/** Count pairwise crossings between edges spanning adjacent columns/tiers. */
export function countEdgeCrossings(layout: TopologyLayout): number {
  let crossings = 0;
  for (let colIdx = 0; colIdx < layout.activeColumns.length - 1; colIdx++) {
    const span = layout.edges.filter(
      e => e.sourceNode.colIndex === colIdx && e.targetNode.colIndex === colIdx + 1,
    );
    for (let i = 0; i < span.length; i++) {
      const a = span[i]!;
      for (let j = i + 1; j < span.length; j++) {
        const b = span[j]!;
        const srcDiff = a.sourceNode.rowIndex - b.sourceNode.rowIndex;
        const dstDiff = a.targetNode.rowIndex - b.targetNode.rowIndex;
        if ((srcDiff < 0 && dstDiff > 0) || (srcDiff > 0 && dstDiff < 0)) {
          crossings++;
        }
      }
    }
  }
  return crossings;
}

/** Evaluate point & tangent along a LayoutEdge (1 or multi-segment Bezier path) at `t in [0, 1]`. */
export function evaluateLayoutEdgePoint(
  edge: Pick<LayoutEdge, "segments" | "x1" | "y1" | "cx1" | "cy1" | "cx2" | "cy2" | "x2" | "y2">,
  t: number,
): { x: number; y: number; dx: number; dy: number } {
  const segs = edge.segments;
  if (!segs?.length) {
    return cubicBezierPoint(edge.x1, edge.y1, edge.cx1, edge.cy1, edge.cx2, edge.cy2, edge.x2, edge.y2, t);
  }
  return evaluateSegmentsPoint(segs, t);
}

/**
 * Geometric invariant verifier: counts how many rendered connectors (direct edges + trunks)
 * have an interior sample slicing through the interior of any card.
 */
export function countEdgeCardIntersections(layout: TopologyLayout, samples = 36): number {
  let intersections = 0;
  const inset = 1;
  const connectors: Array<Pick<LayoutEdge, "segments" | "x1" | "y1" | "cx1" | "cy1" | "cx2" | "cy2" | "x2" | "y2">> = [
    ...layout.edges,
    ...layout.trunks,
  ];
  for (const conn of connectors) {
    const hitCards = new Set<string>();
    const totalSamples = Math.max(samples, conn.segments.length * 20);
    for (let s = 1; s < totalSamples; s++) {
      const t = s / totalSamples;
      const pt = evaluateLayoutEdgePoint(conn, t);
      for (const card of layout.nodes) {
        if (hitCards.has(card.node.id)) continue;
        if (
          pt.x > card.x + inset &&
          pt.x < card.x + card.width - inset &&
          pt.y > card.y + inset &&
          pt.y < card.y + card.height - inset
        ) {
          hitCards.add(card.node.id);
          intersections++;
        }
      }
    }
  }
  return intersections;
}

/**
 * Geometric invariant verifier: counts resting arrowheads (on trunks & direct edges)
 * whose center falls within `margin` px of any node card bounding box.
 */
export function countRestingArrowCardOverlaps(layout: TopologyLayout, margin = 10): number {
  let overlaps = 0;
  const checkPoints = (points: readonly Point2D[]) => {
    for (const pt of points) {
      for (const card of layout.nodes) {
        if (
          pt.x > card.x - margin &&
          pt.x < card.x + card.width + margin &&
          pt.y > card.y - margin &&
          pt.y < card.y + card.height + margin
        ) {
          overlaps++;
          return;
        }
      }
    }
  };
  for (const trunk of layout.trunks) {
    const isBi = trunk.hasUpload && trunk.hasDownload && trunk.visualStyle !== "block";
    const pts = isBi
      ? [trunk.midpoint, evaluateEdgeArrowPoint(trunk, 9.2), evaluateEdgeArrowPoint(trunk, -9.2)]
      : [trunk.midpoint];
    checkPoints(pts);
  }
  for (const edge of layout.edges) {
    const isBi = edge.hasUpload && edge.hasDownload && classifyEdgeVisualStyle(edge.edge) !== "block";
    const pts = isBi
      ? [edge.midpoint, evaluateEdgeArrowPoint(edge, 8.2), evaluateEdgeArrowPoint(edge, -8.2)]
      : [edge.midpoint];
    checkPoints(pts);
  }
  return overlaps;
}

/**
 * Compute all upstream and downstream nodes, logical edges, and trunks connected to the anchor
 * node, edge, or trunk.
 */
export function computeHighlightedSubgraph(
  layout: TopologyLayout,
  anchor: { nodeId?: string | null; edgeId?: string | null; trunkId?: string | null },
  paths: readonly VisibleFlowPath[] = [],
): HighlightedSubgraph {
  const nodeIds = new Set<string>();
  const edgeIds = new Set<string>();
  const trunkIds = new Set<string>();

  const outAdj = new Map<string, LayoutEdge[]>();
  const inAdj = new Map<string, LayoutEdge[]>();
  for (const edge of layout.logicalEdges) {
    let out = outAdj.get(edge.edge.source);
    if (!out) {
      out = [];
      outAdj.set(edge.edge.source, out);
    }
    out.push(edge);

    let inc = inAdj.get(edge.edge.target);
    if (!inc) {
      inc = [];
      inAdj.set(edge.edge.target, inc);
    }
    inc.push(edge);
  }

  const nodeId = anchor.nodeId && layout.nodeById.has(anchor.nodeId) ? anchor.nodeId : null;
  const trunk = anchor.trunkId ? layout.trunkById.get(anchor.trunkId) : undefined;
  const seedEdges = new Set(trunk?.memberEdgeIds);
  if (anchor.edgeId && layout.logicalEdgeById.has(anchor.edgeId)) seedEdges.add(anchor.edgeId);
  if (!nodeId && !seedEdges.size) return { active: false, nodeIds, edgeIds, trunkIds };
  if (nodeId) nodeIds.add(nodeId);
  for (const id of seedEdges) edgeIds.add(id);

  // An aggregate edge proves adjacency. A subset of traffic reaching a shared
  // hop cannot be assigned to one of its outgoing branches without a flow.
  function followAggregates(reverse: boolean) {
    const incoming = reverse ? outAdj : inAdj;
    const outgoing = reverse ? inAdj : outAdj;
    const reached = new Set(seedEdges);
    const whole = new Set(seedEdges);
    for (const column of reverse ? layout.activeColumns.toReversed() : layout.activeColumns) {
      for (const { node } of layout.nodes) {
        if (node.column !== column) continue;
        const before = incoming.get(node.id) ?? [];
        if (node.id !== nodeId && !before.some(e => reached.has(e.edge.id))) continue;
        const all = node.id === nodeId || before.every(e => whole.has(e.edge.id));
        const after = outgoing.get(node.id) ?? [];
        if (!all && after.length !== 1) continue;
        for (const { edge } of after) {
          reached.add(edge.id);
          edgeIds.add(edge.id);
          if (all) whole.add(edge.id);
        }
      }
    }
  }
  followAggregates(false);
  followAggregates(true);

  // A retained flow can cross ambiguous fan-in / fan-out. Keep its adjacent
  // pairs together instead of joining independently observed endpoint sets.
  // Only add edges that actually exist in layout.logicalEdgeById (never light up orphaned nodes without edges!).
  const anchorNodes = new Set(nodeId ? [nodeId] : []);
  for (const path of paths) {
    if (!flowPathMatches(path, anchorNodes, seedEdges)) continue;
    for (let i = 1; i < path.length; i++) {
      const v = path[i], u = path[i - 1];
      if (u && v) {
        const edge = layout.logicalEdgeById.get(`${u}->${v}`);
        if (edge) edgeIds.add(edge.edge.id);
      }
    }
  }

  for (const id of edgeIds) {
    const le = layout.logicalEdgeById.get(id);
    if (le) {
      nodeIds.add(le.edge.source);
      nodeIds.add(le.edge.target);
    }
  }

  for (const trunk of layout.trunks) {
    if (trunk.memberEdgeIds.some(eId => edgeIds.has(eId))) {
      trunkIds.add(trunk.id);
    }
  }

  return { active: true, nodeIds, edgeIds, trunkIds };
}

export interface FlowSpotlightResult {
  highlight: HighlightedSubgraph;
  spotlightArcs: LayoutEdge[];
  pillEdge: LayoutEdge | null;
  pillLabel?: string;
}

export function visibleTopologyIds(layout: TopologyLayout): Map<string, string> {
  const ids = new Map<string, string>();
  for (const item of layout.nodes) {
    for (const member of item.collapsedIds ?? []) ids.set(topologyIdentityKey(member), item.node.id);
  }
  for (const item of layout.nodes) ids.set(topologyIdentityKey(item.node.id), item.node.id);
  return ids;
}

function resolveFlowPath(layout: TopologyLayout, visible: ReadonlyMap<string, string>, flow: FlowRecord) {
  const resolve = (id: string) => visible.get(id) ?? null;
  if (isInboundFlow(flow)) {
    // Unified direct inbound path: Col 0 `in:wan:<peer>` -> Col 1 canonical LAN/Local card (ZERO duplicate internal cards!)
    return [resolve(flowSourceId(flow)), resolve(flowDestinationId(flow))];
  }
  const path = [resolve(flowSourceId(flow))];
  if (layout.showPolicy) path.push(resolve(topologyPolicyIdentity(flow).id));
  const mitm = isMITMFlow(flow);
  if (mitm) path.push(resolve("mitm:gateway"));
  if (!mitm || hasTopologyMITMUpstreamOutbound(flow)) {
    const outbound = topologyOutboundIdentity(flow);
    let id = resolve(outbound.id);
    if (!id && outbound.kind === "node" && outbound.sublabel) id = resolve(`out:group:${outbound.sublabel.toLowerCase()}`);
    if (!id && outbound.kind === "direct") id = resolve("out:direct");
    path.push(id);
  }
  path.push(resolve(flowDestinationId(flow)));
  return path;
}

export type VisibleFlowPath = readonly (string | null)[];

export function flowPathMatches(path: VisibleFlowPath | undefined, nodes: ReadonlySet<string>, edges: ReadonlySet<string>): boolean {
  return path?.some((v, i) => {
    if (!v) return false;
    if (nodes.has(v)) return true;
    const u = path[i - 1];
    return Boolean(edges.size && u && edges.has(`${u}->${v}`));
  }) ?? false;
}

function sameFlowRoute(a: FlowRecord, b: FlowRecord, showPolicy: boolean) {
  return a === b || (a.direction === b.direction && a.mac === b.mac && a.source_ip === b.source_ip && a.origin === b.origin &&
    (!isInboundFlow(a) || (flowIngressInterface(a) === flowIngressInterface(b) && hasInboundDnat(a) === hasInboundDnat(b) &&
      isForwardedInbound(a) === isForwardedInbound(b) && a.egress_interface === b.egress_interface)) &&
    a.process_name === b.process_name && a.dest_ip === b.dest_ip && a.domain === b.domain &&
    a.sni === b.sni && a.dest_geo?.country_code === b.dest_geo?.country_code &&
    a.node_id === b.node_id && a.node_name === b.node_name && a.outbound === b.outbound &&
    a.verdict === b.verdict && a.datapath === b.datapath && isMITMFlow(a) === isMITMFlow(b) &&
    (!showPolicy || (a.reason === b.reason && a.rule?.expression === b.rule?.expression &&
      a.rule?.policy === b.rule?.policy && a.rule?.rule_id === b.rule?.rule_id && a.rule?.generation === b.rule?.generation)));
}

function flowRouteFingerprint(flow: FlowRecord, showPolicy: boolean): string {
  if (isInboundFlow(flow)) {
    return [flowSourceId(flow), flowDestinationId(flow)].join("\x1f");
  }
  const base = `${flow.mac ?? ""}\x1f${flow.source_ip ?? ""}\x1f${flow.origin ?? ""}\x1f${flow.process_name ?? ""}\x1f${flow.dest_ip ?? ""}\x1f${flow.domain ?? ""}\x1f${flow.sni ?? ""}\x1f${flow.dest_geo?.country_code ?? ""}\x1f${flow.node_id ?? ""}\x1f${flow.node_name ?? ""}\x1f${flow.outbound ?? ""}\x1f${flow.verdict ?? ""}\x1f${flow.datapath ?? ""}\x1f${isMITMFlow(flow) ? 1 : 0}`;
  if (!showPolicy) return base;
  return `${base}\x1f${flow.reason ?? ""}\x1f${flow.rule?.expression ?? ""}\x1f${flow.rule?.policy ?? ""}\x1f${flow.rule?.rule_id ?? ""}\x1f${flow.rule?.generation ?? ""}`;
}

function visiblePathKey(path: VisibleFlowPath): string {
  let out = "";
  for (let i = 0; i < path.length; i++) {
    if (i > 0) out += "\x1f";
    const seg = path[i];
    if (seg) out += seg;
  }
  return out;
}

export function indexVisibleFlowPaths(layout: TopologyLayout, flows: readonly FlowRecord[], previous?: FlowPathIndex): FlowPathIndex {
  const visible = visibleTopologyIds(layout);
  let compatible = Boolean(previous && layout.showPolicy === previous.showPolicy && visible.size === previous.visible.size);
  if (compatible && previous) {
    for (const [id, mapped] of visible) {
      if (previous.visible.get(id) !== mapped) {
        compatible = false;
        break;
      }
    }
  }

  const byFlowId = new Map<string, VisibleFlowPath>();
  const pathMap = new Map<string, VisibleFlowPath>();
  const routeKeys = new Map<string, string>();
  let allSameFlows = compatible && previous !== undefined && flows.length === previous.routeKeys.size;

  for (const flow of flows) {
    const fp = flowRouteFingerprint(flow, layout.showPolicy);
    const prevFp = compatible ? previous!.routeKeys.get(flow.id) : undefined;
    let path: VisibleFlowPath;
    if (prevFp === fp) {
      path = previous!.byFlowId.get(flow.id)!;
    } else {
      allSameFlows = false;
      path = resolveFlowPath(layout, visible, flow);
    }
    const key = visiblePathKey(path);
    const known = pathMap.get(key);
    if (!known) pathMap.set(key, path);
    byFlowId.set(flow.id, known ?? path);
    routeKeys.set(flow.id, fp);
  }

  if (allSameFlows && previous) return previous;

  // Preserve `previous.paths` array reference when the set of unique topology routes did NOT change,
  // preventing unnecessary `TopologyCanvas` re-renders on routine 150ms flow batches!
  let paths: VisibleFlowPath[];
  let pathKeys: Set<string>;
  if (previous && previous.pathKeys.size === pathMap.size) {
    let sameUniquePaths = true;
    for (const key of pathMap.keys()) {
      if (!previous.pathKeys.has(key)) {
        sameUniquePaths = false;
        break;
      }
    }
    if (sameUniquePaths) {
      paths = previous.paths;
      pathKeys = previous.pathKeys;
    } else {
      paths = [...pathMap.values()];
      pathKeys = new Set(pathMap.keys());
    }
  } else {
    paths = [...pathMap.values()];
    pathKeys = new Set(pathMap.keys());
  }

  return { paths, pathKeys, byFlowId, visible, routeKeys, showPolicy: layout.showPolicy };
}

export interface FlowPathIndex {
  paths: VisibleFlowPath[];
  pathKeys: Set<string>;
  byFlowId: Map<string, VisibleFlowPath>;
  visible: Map<string, string>;
  /** Compact route fingerprint strings keyed by flow.id (retains ZERO strong FlowRecord objects!). */
  routeKeys: Map<string, string>;
  showPolicy: boolean;
}

/**
 * Resolve exact end-to-end topology nodes, edges, trunks, and readable spotlight pill(s)
 * for one or more selected Traffic Log rows (bi-directional Traffic Log -> Topology spotlight).
 */
export function computeFlowsSpotlightSubgraph(
  layout: TopologyLayout,
  flows: readonly FlowRecord[],
  indexedPaths?: ReadonlyMap<string, VisibleFlowPath>,
): FlowSpotlightResult {
  const nodeIds = new Set<string>();
  const edgeIds = new Set<string>();
  const trunkIds = new Set<string>();
  const spotlightArcs: LayoutEdge[] = [];
  const seenArcIds = new Set<string>();
  let commonPill: { edge: LayoutEdge; label: string; rule: string } | undefined;
  let canShowPill = true;

  if (!flows.length || !layout.nodes.length) {
    return {
      highlight: { active: false, nodeIds, edgeIds, trunkIds },
      spotlightArcs,
      pillEdge: null,
    };
  }

  const visible = visibleTopologyIds(layout);
  for (const flow of flows) {
    const chain = indexedPaths?.get(flow.id) ?? resolveFlowPath(layout, visible, flow);
    let terminalEdge: LayoutEdge | undefined;
    for (const id of chain) if (id) nodeIds.add(id);

    for (let i = 0; i < chain.length - 1; i++) {
      const u = chain[i], v = chain[i + 1];
      if (!u || !v) continue;
      const eid = `${u}->${v}`;
      const le = layout.logicalEdgeById.get(eid);
      if (le) {
        edgeIds.add(le.edge.id);
        if (!layout.edgeById.has(le.edge.id) && !seenArcIds.has(le.edge.id)) {
          seenArcIds.add(le.edge.id);
          spotlightArcs.push(le);
        }
        if (i === chain.length - 2 && le.targetNode.node.column === "destination") terminalEdge = le;
      }
    }

    if (!terminalEdge) canShowPill = false;
    if (terminalEdge && canShowPill) {
      const port = flow.dest_port ? `:${flow.dest_port}${flow.protocol === "udp" ? "/UDP" : ""}` : "";
      const rule = flow.rule?.expression || flow.rule?.policy || "";
      const label = [port, rule && formatRuleReadable(rule)].filter(Boolean).join(" · ");
      if (!commonPill) commonPill = { edge: terminalEdge, label, rule };
      else if (commonPill.edge !== terminalEdge || commonPill.label !== label || commonPill.rule !== rule) canShowPill = false;
    }
  }

  for (const trunk of layout.trunks) {
    if (trunk.memberEdgeIds.some(eId => edgeIds.has(eId))) {
      trunkIds.add(trunk.id);
    }
  }

  return {
    highlight: {
      active: nodeIds.size > 0 || edgeIds.size > 0 || trunkIds.size > 0,
      nodeIds,
      edgeIds,
      trunkIds,
    },
    spotlightArcs,
    pillEdge: canShowPill ? commonPill?.edge ?? null : null,
    pillLabel: canShowPill && commonPill?.label ? truncateText(commonPill.label, 56) : undefined,
  };
}

/** Map a topology zone/interface/bridge-port/egress frame header click to its structured FlowFilter patch. */
export function groupToFilterPatch(group: LayoutGroupFrame): Partial<FlowFilter> | null {
  if (group.kind === "bridge_port_subframe") {
    const port = group.bridgePortName?.trim();
    return port ? { bridge_ports: [port] } : null;
  }
  if (group.kind === "lan" && group.interfaceName?.trim()) {
    return { ingress_interfaces: [group.interfaceName.trim()] };
  }
  if (group.kind === "wan" && group.interfaceName?.trim()) {
    return { directions: ["inbound"], ingress_interfaces: [group.interfaceName.trim()] };
  }
  if (group.kind === "dest_cluster" && group.egressInterface?.trim()) {
    return { egress_interfaces: [group.egressInterface.trim()] };
  }
  return null;
}

/** Map a topology node to a structured FlowFilter patch matching backend IDs. */
export function nodeToFilterPatch(node: TopologyNode, memberIds?: readonly string[]): Partial<FlowFilter> | null {
  if (node.kind === "collapsed") return null;

  if (
    node.id === "mitm:gateway" ||
    node.id === "out:mitm:local" ||
    node.kind === "mitm" ||
    node.column === "mitm"
  ) {
    return { mitm_only: true };
  }

  const isInboundIpGroup = node.id.startsWith("in:ipgroup:");
  if (isInboundIpGroup || node.id.startsWith("dst:ipgroup:")) {
    const ips = memberIds?.map(ipFromTopologyNodeId).filter(ip => ip !== null).sort();
    if (!ips?.length) return null;
    if (!isInboundIpGroup) return { dest_ips: ips, has_domain: false };
    const iface = node.interface?.trim();
    return { source_ips: ips, directions: ["inbound"], ...(iface ? { ingress_interfaces: [iface] } : {}) };
  }

  if (node.id.startsWith("in:wan:") || node.id.startsWith("src:wan:")) {
    const prefixLen = node.id.startsWith("in:wan:") ? 7 : 8;
    const rest = node.id.slice(prefixLen);
    const slash = rest.indexOf("/");
    const idIface = slash > 0 ? rest.slice(0, slash) : "";
    const idIp = slash >= 0 ? rest.slice(slash + 1) : rest;
    const ip = isIpLiteral(node.label) ? node.label : isIpLiteral(idIp) ? idIp : "";
    if (!ip) return null;
    const iface = node.interface?.trim() || idIface;
    return {
      source_ips: [ip],
      directions: ["inbound"],
      ...(iface ? { ingress_interfaces: [iface] } : {}),
    };
  }

  switch (node.kind) {
    case "device": {
      if (node.id.startsWith("dst:lan:")) {
        const key = node.id.slice("dst:lan:".length);
        if (MAC_PATTERN.test(key)) {
          return { device_ids: [key.toLowerCase()], directions: ["inbound"] };
        }
        return { dest_ips: [key], directions: ["inbound"] };
      }
      if (node.id.startsWith("src:dev:")) {
        return { device_ids: [node.id.slice("src:dev:".length).toLowerCase()] };
      }
      if (node.id.startsWith("src:ip:")) {
        const ip = node.id.slice("src:ip:".length);
        return node.direction === "inbound"
          ? { dest_ips: [ip], directions: ["inbound"] }
          : { source_ips: [ip] };
      }
      if (node.sublabel && MAC_PATTERN.test(node.sublabel)) {
        return { device_ids: [node.sublabel.toLowerCase()] };
      }
      if (MAC_PATTERN.test(node.label)) {
        return { device_ids: [node.label.toLowerCase()] };
      }
      if (IPV4_PATTERN.test(node.label) || node.label.includes(":")) {
        return node.column === "destination" ? { dest_ips: [node.label] } : { source_ips: [node.label] };
      }
      return { search: node.label };
    }
    case "inbound":
      return null;
    case "local": {
      if (node.id.startsWith("src:local:")) {
        const key = node.id.slice("src:local:".length);
        if (isIpLiteral(key)) return { dest_ips: [key], directions: ["inbound"] };
      }
      if (node.label && node.label !== "router" && !isIpLiteral(node.label)) {
        return { directions: ["inbound"], processes: [node.label] };
      }
      return { directions: ["inbound"] };
    }
    case "process":
      return { processes: [node.label] };
    case "policy":
    case "rule":
      return node.rule ? { rule: node.rule } : null;
    case "direct": {
      if (node.id === "out:direct:mitm") {
        return { mitm_only: true, effective_outbounds: ["direct"] };
      }
      if (node.id === "out:direct:kernel") {
        return { verdicts: ["direct"], datapaths: ["kernel"] };
      }
      if (node.id === "out:direct:userspace") {
        return { verdicts: ["direct"], datapaths: ["userspace"] };
      }
      return { verdicts: ["direct"] };
    }
    case "block":
      return { verdicts: ["block"] };
    case "outbound":
      return { effective_outbounds: [node.label] };
    case "node": {
      const nodeId = node.id.startsWith("out:node:") ? node.id.slice("out:node:".length) : node.label;
      return { nodes: [nodeId] };
    }
    case "domain": {
      if (node.id.startsWith("dst:site:")) {
        const site = node.id.slice("dst:site:".length).split("@")[0]!.trim().toLowerCase();
        return { domains: [`suffix:${site}`] };
      }
      const rawDom = (node.id.startsWith("dst:domain:") ? node.id.slice("dst:domain:".length) : node.label)
        .trim()
        .toLowerCase();
      return { domains: [`full:${rawDom}`] };
    }
    case "country": {
      const cc =
        node.geo?.country_code ||
        (node.id.startsWith("dst:country:")
          ? node.id.slice("dst:country:".length)
          : node.sublabel || node.label);
      return { countries: [cc.toUpperCase()], has_domain: false };
    }
    case "ip": {
      if (node.column === "source") {
        const ip = node.id.startsWith("src:ip:") ? node.id.slice("src:ip:".length) : node.label;
        return node.direction === "inbound" ? { source_ips: [ip], directions: ["inbound"] } : { source_ips: [ip] };
      }
      const ip = node.id.startsWith("dst:ip:") ? node.id.slice("dst:ip:".length) : node.label;
      return { dest_ips: [ip] };
    }
    default:
      return { search: node.label };
  }
}

export function edgeToFilterPatch(
  edge: TopologyEdge,
  nodeById: ReadonlyMap<string, LayoutNode>,
): Partial<FlowFilter> | null {
  const source = nodeById.get(edge.source);
  const target = nodeById.get(edge.target);
  const srcPatch = source && nodeToFilterPatch(source.node, source.collapsedIds);
  const dstPatch = target && nodeToFilterPatch(target.node, target.collapsedIds);
  if (!srcPatch || !dstPatch) return null;

  const combined: FlowFilter = {};
  const apply = (patch: Partial<FlowFilter> | null) => {
    if (!patch) return;
    for (const [key, value] of Object.entries(patch)) {
      if (value === undefined) continue;
      if (Array.isArray(value)) {
        const prev = (combined as Record<string, unknown>)[key];
        const existing = Array.isArray(prev) ? prev : [];
        (combined as Record<string, unknown>)[key] = [...existing, ...value];
      } else if ((combined as Record<string, unknown>)[key] === undefined) {
        (combined as Record<string, unknown>)[key] = value;
      }
    }
  };
  apply(srcPatch);
  apply(dstPatch);

  if (edge.verdict && edge.verdict !== "mixed" && !combined.verdicts?.length) {
    combined.verdicts = [edge.verdict];
  }
  if (edge.datapath && edge.datapath !== "mixed" && !combined.datapaths?.length) {
    combined.datapaths = [edge.datapath];
  }
  const normalized = normalizeFilter(combined);
  return Object.keys(normalized).length ? normalized : null;
}

export function trunkToFilterPatches(trunk: LayoutTrunk, layout: TopologyLayout): Partial<FlowFilter>[] {
  const patches: Partial<FlowFilter>[] = [];
  for (const id of trunk.memberEdgeIds) {
    const edge = layout.logicalEdgeById.get(id);
    const patch = edge && edgeToFilterPatch(edge.edge, layout.nodeById);
    if (!patch) return [];
    patches.push(patch);
  }
  return patches;
}

/** Toggle a filter patch on/off cleanly against the current FlowFilter. */
export function toggleFilterPatch(current: FlowFilter, patch: Partial<FlowFilter>): FlowFilter {
  const base = normalizeFilter(current);
  const normPatch = normalizeFilter(patch);
  const entries = Object.entries(normPatch);
  if (!entries.length) return base;

  const allAlreadyPresent = entries.every(([key, value]) => {
    const curVal = (base as Record<string, unknown>)[key];
    if (Array.isArray(value)) {
      if (!Array.isArray(curVal)) return false;
      const curSet = new Set(curVal.map(v => String(v).toLowerCase()));
      return value.every(v => curSet.has(String(v).toLowerCase()));
    }
    return JSON.stringify(curVal) === JSON.stringify(value);
  });

  const next: FlowFilter = { ...base };
  for (const [key, value] of entries) {
    const curVal = (next as Record<string, unknown>)[key];
    if (allAlreadyPresent) {
      if (Array.isArray(value) && Array.isArray(curVal)) {
        const drop = new Set(value.map(v => String(v).toLowerCase()));
        const kept = curVal.filter(v => !drop.has(String(v).toLowerCase()));
        if (kept.length) (next as Record<string, unknown>)[key] = kept;
        else delete (next as Record<string, unknown>)[key];
      } else {
        delete (next as Record<string, unknown>)[key];
      }
    } else if (Array.isArray(value)) {
      const existing = Array.isArray(curVal) ? curVal : [];
      (next as Record<string, unknown>)[key] = [...existing, ...value];
    } else {
      (next as Record<string, unknown>)[key] = value;
    }
  }
  return normalizeFilter(next);
}

/** Negate a compound selector as one path, while preserving the single-dimension chip semantics. */
export function toggleExcludeFilterPatch(current: FlowFilter, patch: Partial<FlowFilter>): FlowFilter {
  const base = normalizeFilter(current);
  const path = normalizeExclude(patch);
  if (!path) return base;
  const excludeEntries = Object.entries(path);
  if (excludeEntries.length > 1 || path.rule) return toggleExcludedPaths(base, [path]);

  const curExclude = (base.exclude ?? {}) as Record<string, unknown>;
  const allAlreadyExcluded = excludeEntries.every(([key, value]) => {
    const curVal = curExclude[key];
    if (Array.isArray(value)) {
      if (!Array.isArray(curVal)) return false;
      const curSet = new Set(curVal.map(v => String(v).toLowerCase()));
      return value.every(v => curSet.has(String(v).toLowerCase()));
    }
    return JSON.stringify(curVal) === JSON.stringify(value);
  });

  const next: FlowFilter = {
    ...base,
    exclude: { ...(base.exclude ?? {}) },
  };
  const nextExclude = next.exclude as Record<string, unknown>;
  const nextInclude = next as Record<string, unknown>;

  for (const [key, value] of excludeEntries) {
    const curExVal = nextExclude[key];
    if (allAlreadyExcluded) {
      if (Array.isArray(value) && Array.isArray(curExVal)) {
        const drop = new Set(value.map(v => String(v).toLowerCase()));
        const kept = curExVal.filter(v => !drop.has(String(v).toLowerCase()));
        if (kept.length) nextExclude[key] = kept;
        else delete nextExclude[key];
      } else {
        delete nextExclude[key];
      }
    } else {
      if (Array.isArray(value)) {
        const existing = Array.isArray(curExVal) ? curExVal : [];
        nextExclude[key] = [...existing, ...value];
        const curIncVal = nextInclude[key];
        if (Array.isArray(curIncVal)) {
          const drop = new Set(value.map(v => String(v).toLowerCase()));
          const keptInc = curIncVal.filter(v => !drop.has(String(v).toLowerCase()));
          if (keptInc.length) nextInclude[key] = keptInc;
          else delete nextInclude[key];
        }
      } else {
        nextExclude[key] = value;
        if (JSON.stringify(nextInclude[key]) === JSON.stringify(value)) delete nextInclude[key];
      }
    }
  }
  return normalizeFilter(next);
}

export function toggleExcludedPaths(current: FlowFilter, patches: readonly Partial<FlowFilter>[]): FlowFilter {
  const base = normalizeFilter(current);
  const paths = new Map((base.exclude_paths ?? []).map(path => [JSON.stringify(path), path]));
  const candidates = patches.flatMap(patch => normalizeExclude(patch) ?? []);
  const remove = candidates.every(path => paths.has(JSON.stringify(path)));
  for (const path of candidates) {
    const key = JSON.stringify(path);
    if (remove) paths.delete(key);
    else paths.set(key, path);
  }
  return normalizeFilter({ ...base, exclude_paths: [...paths.values()] });
}

/** Check whether a topology node's filter patch is currently active in a pre-normalized `FlowFilter`. */
export function isNodeActiveInNormalizedFilter(node: TopologyNode, base: FlowFilter, memberIds?: readonly string[]): boolean {
  const patch = nodeToFilterPatch(node, memberIds);
  if (!patch) return false;
  const normPatch = normalizeFilter(patch);
  const entries = Object.entries(normPatch);
  if (!entries.length) return false;
  return entries.every(([key, value]) => {
    const curVal = (base as Record<string, unknown>)[key];
    if (Array.isArray(value)) {
      if (!Array.isArray(curVal)) return false;
      const curSet = new Set(curVal.map(v => String(v).toLowerCase()));
      return value.every(v => curSet.has(String(v).toLowerCase()));
    }
    return JSON.stringify(curVal) === JSON.stringify(value);
  });
}

/** Check whether a topology node's filter patch is currently active in `filter`. */
export function isNodeActiveInFilter(node: TopologyNode, filter: FlowFilter): boolean {
  return isNodeActiveInNormalizedFilter(node, normalizeFilter(filter));
}

/** Evaluate point & tangent along a cubic Bezier curve at `t in [0, 1]`. */
export function cubicBezierPoint(
  x1: number,
  y1: number,
  cx1: number,
  cy1: number,
  cx2: number,
  cy2: number,
  x2: number,
  y2: number,
  t: number,
): { x: number; y: number; dx: number; dy: number } {
  const u = 1 - t;
  const tt = t * t;
  const uu = u * u;
  const uuu = uu * u;
  const ttt = tt * t;

  const x = uuu * x1 + 3 * uu * t * cx1 + 3 * u * tt * cx2 + ttt * x2;
  const y = uuu * y1 + 3 * uu * t * cy1 + 3 * u * tt * cy2 + ttt * y2;

  const dx = 3 * uu * (cx1 - x1) + 6 * u * t * (cx2 - cx1) + 3 * tt * (x2 - cx2);
  const dy = 3 * uu * (cy1 - y1) + 6 * u * t * (cy2 - cy1) + 3 * tt * (y2 - cy2);

  return { x, y, dx, dy };
}

export function hitTestNode(layout: TopologyLayout, worldX: number, worldY: number): LayoutNode | null {
  for (let i = layout.nodes.length - 1; i >= 0; i--) {
    const item = layout.nodes[i]!;
    if (
      worldX >= item.x &&
      worldX <= item.x + item.width &&
      worldY >= item.y &&
      worldY <= item.y + item.height
    ) {
      return item;
    }
  }
  const padY = (layout.rowGap ?? SUBGRID_GAP_Y) / 2 + 1;
  let best: LayoutNode | null = null;
  let bestDist = Number.POSITIVE_INFINITY;
  for (let i = layout.nodes.length - 1; i >= 0; i--) {
    const item = layout.nodes[i]!;
    if (
      worldX >= item.x &&
      worldX <= item.x + item.width &&
      worldY >= item.y - padY &&
      worldY <= item.y + item.height + padY
    ) {
      const dist = Math.abs(worldY - (item.y + item.height / 2));
      if (dist < bestDist) {
        bestDist = dist;
        best = item;
      }
    }
  }
  return best;
}

export function hitTestEdge(
  layout: TopologyLayout,
  worldX: number,
  worldY: number,
  tolerance = 9,
): LayoutEdge | null {
  let best: LayoutEdge | null = null;
  let bestDistSq = tolerance * tolerance;
  const steps = 16;

  for (const item of layout.edges) {
    const minX = Math.min(item.x1, item.x2, item.cx1, item.cx2) - tolerance;
    const maxX = Math.max(item.x1, item.x2, item.cx1, item.cx2) + tolerance;
    const minY = Math.min(item.y1, item.y2, item.cy1, item.cy2) - tolerance;
    const maxY = Math.max(item.y1, item.y2, item.cy1, item.cy2) + tolerance;
    if (worldX < minX || worldX > maxX || worldY < minY || worldY > maxY) continue;

    const thresh = Math.max(tolerance, item.thickness * 0.8 + 4);
    const threshSq = thresh * thresh;
    const totalSteps = steps * Math.max(1, item.segments.length);
    for (let s = 0; s <= totalSteps; s++) {
      const pt = evaluateLayoutEdgePoint(item, s / totalSteps);
      const dx = worldX - pt.x;
      const dy = worldY - pt.y;
      const dSq = dx * dx + dy * dy;
      if (dSq <= threshSq && dSq < bestDistSq) {
        bestDistSq = dSq;
        best = item;
      }
    }
  }
  return best;
}

function inferL7FromPort(port: number, protocol: "tcp" | "udp", explicit?: string): string | undefined {
  if (explicit) return explicit;
  if (port === 443) return protocol === "udp" ? "quic" : "https";
  if (port === 80) return "http";
  if (port === 53) return "dns";
  if (port === 853) return "dot";
  if (port === 22) return "ssh";
  return undefined;
}

/** Mirror control/observe_topology.go hasTopologyMITMUpstreamOutbound. */
export function hasTopologyMITMUpstreamOutbound(flow: FlowRecord): boolean {
  if (flow.node_id || flow.node_name) return true;
  const ob = (flow.outbound ?? "").trim();
  if (ob && ob.toLowerCase() !== "mitm") return true;
  return flow.verdict === "direct" || flow.verdict === "block";
}

function topologyPolicyIdentity(flow: FlowRecord): Pick<TopologyNode, "id" | "column" | "kind" | "label" | "sublabel" | "rule" | "direction"> {
  if (isInboundFlow(flow)) {
    const dnat = hasInboundDnat(flow);
    return {
      id: dnat ? "pol:inbound:dnat" : "pol:inbound:local",
      column: "policy",
      kind: "policy",
      direction: "inbound",
      label: dnat ? "DNAT" : "inbound",
      sublabel: dnat && flow.nat_dest_port ? `:${flow.nat_dest_port}` : flowIngressInterface(flow) || undefined,
    };
  }
  const recorded = flow.rule;
  if (recorded?.expression || recorded?.policy) {
    const policy = recorded.policy ?? "";
    const generation = recorded.generation ? `:g:${recorded.generation}` : "";
    const rule = { generation: recorded.generation, policy };
    if (recorded.expression) {
      const id = recorded.rule_id
        ? `pol:rule:${policy}:${recorded.rule_id}`
        : `pol:expr:${policy}:${recorded.expression}`;
      return {
        id: id + generation, column: "policy", kind: "rule",
        label: recorded.expression, sublabel: recorded.policy,
        rule: recorded.rule_id ? { ...rule, id: recorded.rule_id } : { ...rule, expression: recorded.expression },
      };
    }
    return { id: `pol:policy:${policy}${generation}`, column: "policy", kind: "policy", label: policy, rule };
  }
  const reason = flow.reason || "default";
  return { id: `pol:reason:${reason}`, column: "policy", kind: "policy", label: reason };
}

function topologyDirectOutboundID(flow: FlowRecord): string {
  if (isMITMFlow(flow) && flow.outbound?.trim().toLowerCase() === "direct") return "out:direct:mitm";
  return flow.datapath === "userspace" || flow.datapath === "mitm"
    ? "out:direct:userspace"
    : "out:direct:kernel";
}

function topologyOutboundIdentity(flow: FlowRecord): Pick<TopologyNode, "id" | "kind" | "column" | "label" | "sublabel" | "geo"> {
  const outbound = flow.outbound?.trim() ?? "";
  if (flow.verdict !== "direct" && flow.verdict !== "block") {
    if (flow.node_id || flow.node_name) {
      return {
        id: `out:node:${flow.node_id || flow.node_name}`, column: "outbound", kind: "node",
        label: flow.node_name || flow.node_id!, sublabel: outbound, geo: flow.node_geo,
      };
    }
    if (outbound && !["direct", "block"].includes(outbound.toLowerCase())) {
      return { id: `out:group:${outbound.toLowerCase()}`, column: "outbound", kind: "outbound", label: outbound };
    }
  }
  if (flow.verdict === "block" || (flow.verdict !== "direct" && outbound.toLowerCase() === "block")) {
    return { id: "out:block", column: "outbound", kind: "block", label: "block" };
  }
  const id = topologyDirectOutboundID(flow);
  const [label, sublabel] = id === "out:direct:mitm" ? ["direct (MITM)", "MITM upstream"]
    : id === "out:direct:userspace" ? ["direct (userspace)", "userspace"]
    : ["direct (kernel)", "eBPF fast path"];
  return { id, column: "outbound", kind: "direct", label, sublabel };
}

/**
 * Fallback client-side 4-tier topology synthesis from live flows when no
 * server topology snapshot has arrived yet (populates `origin`, node `ports`, edge `ports`, `tags`, `rules`).
 */
export function deriveTopologyFromFlows(
  flows: readonly FlowRecord[],
  window: ObserveTimeWindow,
  generation = 0,
  memberships?: Map<string, ProjectionMembership>,
): TopologyResponse {
  const nodes = new Map<string, TopologyNode>();
  const edges = new Map<string, TopologyEdge>();
  const contractedEdges = new Map<string, TopologyEdge>();
  const nodePortAgg = new Map<string, Map<string, TopologyPort>>();
  const edgePortAgg = new Map<string, Map<string, TopologyPort>>();
  const tagAgg = new Map<string, Set<string>>();
  let membership: ProjectionMembership | undefined;

  const addTag = (nodeId: string, tag: string) => {
    const clean = tag.trim();
    if (!clean) return;
    let set = tagAgg.get(nodeId);
    if (!set) {
      set = new Set();
      tagAgg.set(nodeId, set);
    }
    if (set.size < 6) set.add(clean);
  };

  const addPortToAgg = (
    agg: Map<string, Map<string, TopologyPort>>,
    ownerId: string,
    port: number,
    protocol: "tcp" | "udp",
    l7: string | undefined,
    active: boolean,
  ) => {
    if (!port) return;
    let map = agg.get(ownerId);
    if (!map) {
      map = new Map();
      agg.set(ownerId, map);
    }
    const resolvedL7 = inferL7FromPort(port, protocol, l7);
    const key = `${protocol}:${port}:${resolvedL7 || ""}`;
    const existing = map.get(key);
    if (!existing) {
      map.set(key, {
        port,
        protocol,
        ...(resolvedL7 ? { l7: resolvedL7 } : {}),
        flows: 1,
        active_flows: active ? 1 : 0,
      });
    } else {
      existing.flows += 1;
      if (active) existing.active_flows = (existing.active_flows || 0) + 1;
    }
  };

  const ensureNode = (
    seed: Omit<
      TopologyNode,
      "active_flows" | "total_flows" | "upload_bytes" | "download_bytes" | "upload_rate_bps" | "download_rate_bps"
    >,
  ): TopologyNode => {
    const existing = nodes.get(seed.id);
    if (existing) {
      if (!existing.geo && seed.geo) existing.geo = seed.geo;
      if (!existing.sublabel && seed.sublabel) existing.sublabel = seed.sublabel;
      if (!existing.origin && seed.origin) existing.origin = seed.origin;
      if (!existing.interface && seed.interface) existing.interface = seed.interface;
      if (!existing.bridge_port && seed.bridge_port) existing.bridge_port = seed.bridge_port;
      if (!existing.bridge_vlan && seed.bridge_vlan) existing.bridge_vlan = seed.bridge_vlan;
      if (seed.direction) {
        existing.direction = mergeTag(existing.direction, seed.direction) as TopologyNode["direction"];
      }
      return existing;
    }
    const created: TopologyNode = {
      ...seed,
      active_flows: 0,
      total_flows: 0,
      blocked_flows: 0,
      mitm_flows: 0,
      upload_bytes: 0,
      download_bytes: 0,
      upload_rate_bps: 0,
      download_rate_bps: 0,
    };
    nodes.set(seed.id, created);
    return created;
  };

  const addFlowToNode = (node: TopologyNode, flow: FlowRecord, active: boolean) => {
    membership?.targets.push(node);
    node.total_flows += 1;
    if (active) node.active_flows += 1;
    if (flow.verdict === "block") node.blocked_flows = (node.blocked_flows || 0) + 1;
    if (isMITMFlow(flow)) node.mitm_flows = (node.mitm_flows || 0) + 1;
    node.upload_bytes += flow.upload_bytes || 0;
    node.download_bytes += flow.download_bytes || 0;
    node.upload_rate_bps += flow.upload_rate_bps || 0;
    node.download_rate_bps += flow.download_rate_bps || 0;
  };

  const addEdge = (src: string, dst: string, flow: FlowRecord, active: boolean, graph = edges) => {
    const id = `${src}->${dst}`;
    let edge = graph.get(id);
    const ruleExpr = flow.rule?.expression;
    if (!edge) {
      edge = {
        id,
        source: src,
        target: dst,
        direction: isInboundFlow(flow) ? "inbound" : "outbound",
        verdict: flow.verdict,
        datapath: flow.datapath,
        active_flows: 0,
        total_flows: 0,
        blocked_flows: 0,
        mitm_flows: 0,
        upload_bytes: 0,
        download_bytes: 0,
        upload_rate_bps: 0,
        download_rate_bps: 0,
        ...(ruleExpr ? { rules: [ruleExpr] } : {}),
      };
      graph.set(id, edge);
    } else {
      edge.verdict = mergeTag(edge.verdict, flow.verdict) as TopologyEdge["verdict"];
      edge.datapath = mergeTag(edge.datapath, flow.datapath) as TopologyEdge["datapath"];
      if (ruleExpr) edge.rules = mergeStringLists(edge.rules, [ruleExpr]);
    }
    membership?.targets.push(edge);
    edge.total_flows += 1;
    if (active) edge.active_flows += 1;
    if (flow.verdict === "block") edge.blocked_flows = (edge.blocked_flows || 0) + 1;
    if (isMITMFlow(flow)) edge.mitm_flows = (edge.mitm_flows || 0) + 1;
    edge.upload_bytes += flow.upload_bytes || 0;
    edge.download_bytes += flow.download_bytes || 0;
    edge.upload_rate_bps += flow.upload_rate_bps || 0;
    edge.download_rate_bps += flow.download_rate_bps || 0;
    if (flow.dest_port && (flow.protocol === "tcp" || flow.protocol === "udp")) {
      addPortToAgg(edgePortAgg, id, flow.dest_port, flow.protocol, flow.l7_protocol, active);
    }
  };

  for (const flow of flows) {
    if (memberships) {
      membership = { flow, targets: [] };
      memberships.set(flow.id, membership);
    }
    const active = isActiveFlow(flow);
    if (isInboundFlow(flow)) {
      const ingress = flowIngressInterface(flow);
      const egress = flow.egress_interface?.trim();
      const city = flow.dest_geo?.city?.trim();
      const cc = flow.dest_geo?.country_code?.trim().toUpperCase();
      const peerSub = city && cc ? `${city}, ${cc}` : city || cc || undefined;
      const src = ensureNode({
        id: flowSourceId(flow),
        column: "source",
        kind: "inbound",
        origin: "wan",
        direction: "inbound",
        interface: ingress || undefined,
        label: flow.source_ip?.trim() || "unknown",
        sublabel: peerSub,
        geo: flow.dest_geo,
      });
      // Reuse the EXACT canonical Col 1 internal LAN/Local node (ZERO duplicate internal cards!)
      const dst = isForwardedInbound(flow)
        ? ensureNode({
            id: flowDestinationId(flow),
            column: "source",
            kind: "device",
            origin: "lan",
            direction: "inbound",
            label: flow.hostname?.trim() || flow.mac?.toLowerCase() || flow.dest_ip?.trim() || "LAN",
            sublabel: flow.hostname?.trim()
              ? flow.mac?.toLowerCase() || flow.dest_ip?.trim()
              : flow.mac
                ? flow.dest_ip?.trim()
                : undefined,
            interface: egress || undefined,
            bridge_port: flow.bridge_port?.trim() || undefined,
            bridge_vlan: flow.bridge_vlan || undefined,
          })
        : flow.process_name?.trim()
          ? ensureNode({
              id: flowDestinationId(flow),
              column: "source",
              kind: "process",
              origin: "local",
              direction: "inbound",
              label: flow.process_name.trim(),
              sublabel: flow.dest_ip?.trim() || undefined,
            })
          : ensureNode({
              id: flowDestinationId(flow),
              column: "source",
              kind: "local",
              origin: "local",
              direction: "inbound",
              label: flow.dest_ip?.trim() || "router",
              sublabel: flow.dest_ip?.trim() ? "router" : undefined,
            });
      if (flow.dest_port && (flow.protocol === "tcp" || flow.protocol === "udp")) {
        addPortToAgg(nodePortAgg, src.id, flow.dest_port, flow.protocol, flow.l7_protocol, active);
        addPortToAgg(nodePortAgg, dst.id, flow.dest_port, flow.protocol, flow.l7_protocol, active);
      }
      addFlowToNode(src, flow, active);
      addFlowToNode(dst, flow, active);
      // Direct edge in BOTH `edges` and `contractedEdges` (matches control/observe_topology.go!)
      addEdge(src.id, dst.id, flow, active);
      addEdge(src.id, dst.id, flow, active, contractedEdges);
      continue;
    }

    const resolvedOrigin: TopologyNode["origin"] =
      flow.origin === "local" || flow.origin === "daemon"
        ? flow.origin
        : flow.mac
          ? "lan"
          : flow.process_name
            ? "local"
            : "lan";

    const src =
      flow.process_name && (flow.origin === "local" || flow.origin === "daemon" || !flow.mac)
        ? ensureNode({
            id: flowSourceId(flow),
            column: "source",
            kind: "process",
            origin: resolvedOrigin,
            direction: "outbound",
            interface: flowIngressInterface(flow) || undefined,
            label: flow.process_name,
            sublabel: flow.source_ip,
          })
        : flow.mac
          ? ensureNode({
              id: flowSourceId(flow),
              column: "source",
              kind: "device",
              origin: resolvedOrigin,
              direction: "outbound",
              interface: flowIngressInterface(flow) || undefined,
              bridge_port: flow.bridge_port?.trim() || undefined,
              bridge_vlan: flow.bridge_vlan || undefined,
              label: flow.hostname || flow.mac.toLowerCase(),
              sublabel: flow.hostname ? flow.source_ip || flow.mac.toLowerCase() : flow.source_ip,
            })
          : ensureNode({
              id: flowSourceId(flow),
              column: "source",
              kind: "device",
              origin: resolvedOrigin,
              direction: "outbound",
              interface: flowIngressInterface(flow) || undefined,
              bridge_port: flow.bridge_port?.trim() || undefined,
              bridge_vlan: flow.bridge_vlan || undefined,
              label: flow.source_ip || "unknown",
            });

    if (flow.client_sets?.length) {
      for (const s of flow.client_sets) addTag(src.id, `set: ${s}`);
    }

    const pol = ensureNode(topologyPolicyIdentity(flow));

    const isMitmFlow = isMITMFlow(flow);
    const hasUpstreamOutbound = !isMitmFlow || hasTopologyMITMUpstreamOutbound(flow);

    const out = hasUpstreamOutbound ? ensureNode(topologyOutboundIdentity(flow)) : null;
    if (out && flow.datapath) addTag(out.id, `datapath: ${flow.datapath}`);

    const domainLabel = flowDomainLabel(flow);
    const destinationId = flowDestinationId(flow);
    const dst = domainLabel
      ? ensureNode({
          id: destinationId,
          column: "destination",
          kind: "domain",
          label: domainLabel,
          sublabel: flow.dest_geo?.country_code || flow.dest_ip,
          geo: flow.dest_geo,
        })
      : flow.dest_ip
        ? ensureNode({
            id: destinationId,
            column: "destination",
            kind: "ip",
            label: flow.dest_ip,
            sublabel: flow.dest_geo?.country_code,
            geo: flow.dest_geo,
          })
        : flow.dest_geo?.country_code
          ? ensureNode({
              id: destinationId,
              column: "destination",
              kind: "country",
              label: flow.dest_geo.country_name || flow.dest_geo.country_code.toUpperCase(),
              sublabel: flow.dest_geo.country_code.toUpperCase(),
              geo: flow.dest_geo,
            })
          : ensureNode({
              id: destinationId,
              column: "destination",
              kind: "ip",
              label: "unknown",
              geo: flow.dest_geo,
            });

    if (flow.dest_port && (flow.protocol === "tcp" || flow.protocol === "udp")) {
      addPortToAgg(nodePortAgg, dst.id, flow.dest_port, flow.protocol, flow.l7_protocol, active);
    }
    if (flow.rule?.expression) addTag(dst.id, `rule: ${flow.rule.expression}`);

    addFlowToNode(src, flow, active);
    addFlowToNode(pol, flow, active);
    if (out) addFlowToNode(out, flow, active);
    addFlowToNode(dst, flow, active);

    addEdge(src.id, pol.id, flow, active);
    if (isMitmFlow) {
      const mitm = ensureNode({
        id: "mitm:gateway",
        column: "mitm",
        kind: "mitm",
        label: "MITM",
        sublabel: "L7 & Plugins",
      });
      addFlowToNode(mitm, flow, active);
      if (flow.dest_port && (flow.protocol === "tcp" || flow.protocol === "udp")) {
        addPortToAgg(nodePortAgg, mitm.id, flow.dest_port, flow.protocol, flow.l7_protocol, active);
      }
      if (flow.rule?.expression) addTag(mitm.id, `rule: ${flow.rule.expression}`);
      addEdge(pol.id, mitm.id, flow, active);
      addEdge(src.id, mitm.id, flow, active, contractedEdges);
      if (out) {
        addEdge(mitm.id, out.id, flow, active);
        addEdge(out.id, dst.id, flow, active);
      } else {
        // Local MITM flows wire directly `Policy -> mitm:gateway -> Destination` (no synthetic out:mitm:local!).
        addEdge(mitm.id, dst.id, flow, active);
      }
    } else if (out) {
      addEdge(pol.id, out.id, flow, active);
      addEdge(src.id, out.id, flow, active, contractedEdges);
      addEdge(out.id, dst.id, flow, active);
    }
  }

  for (const [id, node] of nodes) {
    const pMap = nodePortAgg.get(id);
    if (pMap?.size) {
      node.ports = [...pMap.values()]
        .sort((a, b) => (b.active_flows || 0) - (a.active_flows || 0) || b.flows - a.flows || a.port - b.port)
        .slice(0, 4);
    }
    const tSet = tagAgg.get(id);
    if (tSet?.size) {
      node.tags = [...tSet];
    }
  }

  for (const edge of [...edges.values(), ...contractedEdges.values()]) {
    const pMap = edgePortAgg.get(edge.id);
    if (pMap?.size) {
      edge.ports = [...pMap.values()]
        .sort((a, b) => (b.active_flows || 0) - (a.active_flows || 0) || b.flows - a.flows || a.port - b.port)
        .slice(0, 4);
    }
  }

  return {
    schema: 1,
    generation,
    window,
    observed_at: new Date().toISOString(),
    nodes: [...nodes.values()],
    edges: [...edges.values()],
    contracted_edges: [...contractedEdges.values()],
  };
}

interface ProjectionMembership {
  flow: FlowRecord;
  targets: (TopologyNode | TopologyEdge)[];
}

type FlowPathProjection = { topology: TopologyResponse | null; pinned: Set<string> };

export interface FlowProjectionCache {
  current?: {
    rows: Map<string, ProjectionMembership>;
    paths: TopologyResponse;
    snapshot: TopologyResponse | null;
    passiveHover: boolean;
    result: FlowPathProjection;
  };
}

function sameLocation(a: FlowRecord["dest_geo"], b: FlowRecord["dest_geo"]) {
  return a === b || (a && b && a.country_code === b.country_code && a.country_name === b.country_name &&
    a.continent_code === b.continent_code && a.city === b.city && a.latitude === b.latitude &&
    a.longitude === b.longitude && a.asn === b.asn && a.as_org === b.as_org);
}

function sameProjectedMetadata(a: FlowRecord, b: FlowRecord) {
  return a === b || (sameFlowRoute(a, b, true) && a.hostname === b.hostname && a.protocol === b.protocol &&
    a.dest_port === b.dest_port && a.l7_protocol === b.l7_protocol && isActiveFlow(a) === isActiveFlow(b) &&
    flowIngressInterface(a) === flowIngressInterface(b) && a.bridge_port === b.bridge_port && a.bridge_vlan === b.bridge_vlan &&
    a.nat_dest_port === b.nat_dest_port &&
    (a.client_sets === b.client_sets || (a.client_sets && b.client_sets && a.client_sets.length === b.client_sets.length &&
      a.client_sets.every((set, i) => set === b.client_sets![i]))) &&
    sameLocation(a.dest_geo, b.dest_geo) && sameLocation(a.node_geo, b.node_geo));
}

// A log row may outlive the snapshot that contained it, or rank below its
// server-side Top K. Add only its missing hops for the life of the preview.
export function projectFlowPaths(
  snapshot: TopologyResponse | null, flows: readonly FlowRecord[], window: ObserveTimeWindow, passiveHover = false,
  cache?: FlowProjectionCache,
): FlowPathProjection {
  if (!flows.length) {
    if (cache) cache.current = undefined;
    return { topology: snapshot, pinned: new Set() };
  }
  const previous = cache?.current;
  let paths: TopologyResponse;
  let rows = previous?.rows;
  if (previous && previous.paths.window === window && previous.paths.generation === (snapshot?.generation ?? 0) &&
    previous.rows.size === flows.length && flows.every(flow => {
      const row = previous.rows.get(flow.id);
      return row && sameProjectedMetadata(row.flow, flow);
    })) {
    const sameSnapshot = previous.snapshot === snapshot && previous.passiveHover === passiveHover;
    if (sameSnapshot && previous.result.topology === snapshot) return previous.result;

    // These aggregates are private to the cache. Published synthetic hops are
    // copied below so a subsequent sample cannot mutate a rendered snapshot.
    paths = previous.paths;
    let changed = false;
    for (const flow of flows) {
      const row = previous.rows.get(flow.id)!;
      const old = row.flow;
      if (flow === old) continue;
      const up = flow.upload_bytes - old.upload_bytes, down = flow.download_bytes - old.download_bytes;
      const upRate = (flow.upload_rate_bps ?? 0) - (old.upload_rate_bps ?? 0);
      const downRate = (flow.download_rate_bps ?? 0) - (old.download_rate_bps ?? 0);
      row.flow = flow;
      if (!up && !down && !upRate && !downRate) continue;
      changed = true;
      for (const target of row.targets) {
        target.upload_bytes += up;
        target.download_bytes += down;
        target.upload_rate_bps += upRate;
        target.download_rate_bps += downRate;
      }
    }
    if (sameSnapshot && !changed) return previous.result;
  } else {
    rows = cache ? new Map() : undefined;
    paths = deriveTopologyFromFlows(flows, window, snapshot?.generation, rows);
  }
  const result = mergeProjectedFlowPaths(snapshot, flows, paths, passiveHover);
  if (cache && rows) cache.current = { rows, paths, snapshot, passiveHover, result };
  return result;
}

function mergeProjectedFlowPaths(
  snapshot: TopologyResponse | null, flows: readonly FlowRecord[], paths: TopologyResponse, passiveHover: boolean,
): FlowPathProjection {
  const pinned = new Set<string>();
  const known = new Map(snapshot?.nodes.map(n => [topologyIdentityKey(n.id), n.id]));
  // Some snapshots represent a route by its outbound group. This is a
  // supported parent of the concrete node, even when it has several members.
  for (const n of paths.nodes) {
    if (known.has(n.id)) continue;
    const group = n.kind === "node" && n.sublabel ? known.get(`out:group:${n.sublabel.toLowerCase()}`)
      : n.kind === "direct" ? known.get("out:direct") : undefined;
    if (group) known.set(n.id, group);
  }
  if (snapshot && passiveHover && flows.length === 1) {
    const flow = flows[0]!;
    const destination = flowDestinationId(flow);
    const terminal = paths.edges.find(edge => edge.target === destination);
    const from = terminal && known.get(terminal.source), to = known.get(destination);
    if (known.has(flowSourceId(flow)) && from && to && snapshot.edges.some(e => e.source === from && e.target === to)) {
      // The pointer can trace the existing terminal hop without inserting new
      // layout tiers. Clicking the row reveals every recorded intermediate hop.
      return { topology: snapshot, pinned };
    }
  }
  const extraNodes = paths.nodes.filter(n => !known.has(n.id)).map(n => ({ ...n }));
  for (const node of paths.nodes) pinned.add(known.get(node.id) ?? node.id);
  if (!snapshot) return { pinned, topology: { ...paths, observed_at: new Date().toISOString(), nodes: extraNodes,
    edges: paths.edges.map(e => ({ ...e })), contracted_edges: paths.contracted_edges?.map(e => ({ ...e })),
  } };

  const missingEdges = (observed: readonly TopologyEdge[], existing: Set<string>) => {
    const extra: TopologyEdge[] = [];
    for (const edge of observed) {
      const source = known.get(edge.source) ?? edge.source, target = known.get(edge.target) ?? edge.target;
      const id = `${source}->${target}`;
      if (!existing.has(id)) extra.push({ ...edge, id, source, target });
    }
    return extra;
  };
  const key = (edge: TopologyEdge) => `${edge.source}->${edge.target}`;
  const existing = new Set(snapshot.edges.map(key));
  const extraEdges = missingEdges(paths.edges, existing);
  for (const edge of snapshot.contracted_edges ?? []) existing.add(key(edge));
  const contracted = missingEdges(paths.contracted_edges ?? [], existing);
  if (!extraNodes.length && !extraEdges.length && !contracted.length) return { topology: snapshot, pinned };
  return { pinned, topology: { ...snapshot,
    nodes: [...snapshot.nodes, ...extraNodes],
    edges: [...snapshot.edges, ...extraEdges],
    contracted_edges: [...(snapshot.contracted_edges ?? []), ...contracted],
  } };
}
