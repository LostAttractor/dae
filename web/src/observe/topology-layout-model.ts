import type { TopologyPlacementCache } from "./topology-placement.ts";
import type { TopologyEdge, TopologyNode, TopologyPort, TopologyResponse } from "./types.ts";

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
  separated?: {
    top: number;
    boxes: { id: string; x: number; y: number; width: number; height: number; placedX: number; placedY: number }[];
  };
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

export type TopologyLayoutInput = Pick<TopologyResponse, "nodes" | "edges" | "contracted_edges" | "interfaces" | "inbound_probes"> | null | undefined;
