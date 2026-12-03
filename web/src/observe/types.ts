import type { components } from "../api.generated.ts";
import type { ObserveTrafficSettings } from "../url-state.ts";

type Schema<Name extends keyof components["schemas"]> = components["schemas"][Name];

export type GeoLocation = Schema<"GeoLocation">;
export type NodeGeo = Schema<"NodeGeo">;
export type FlowRuleAttribution = Schema<"FlowRuleAttribution">;
export type FlowRecord = Schema<"FlowRecord"> & { last_seen_only?: true };
export function isActiveFlow(flow: FlowRecord) {
  return flow.state === "active" && !flow.last_seen_only;
}

export function lastSeenFlow(flow: FlowRecord): FlowRecord {
  return { ...flow, last_seen_only: true, upload_rate_bps: 0, download_rate_bps: 0 };
}

export function isInboundFlow(flow: FlowRecord) {
  return flow.direction === "inbound" || flow.origin === "wan";
}

export function hasInboundDnat(flow: FlowRecord): boolean {
  return Boolean(flow.nat_dest_ip || (flow.nat_dest_port ?? 0) > 0);
}

export function isForwardedInbound(flow: FlowRecord): boolean {
  return isInboundFlow(flow) && Boolean(hasInboundDnat(flow) || flow.egress_ifindex || flow.egress_interface?.trim());
}

export function flowDeviceIP(flow: FlowRecord): string | undefined {
  if (!isInboundFlow(flow)) return flow.source_ip;
  return isForwardedInbound(flow) ? flow.dest_ip : undefined;
}

export function flowDeviceMAC(flow: FlowRecord): string | undefined {
  return !isInboundFlow(flow) || isForwardedInbound(flow) ? flow.mac : undefined;
}

export function isLocalOrigin(flow: FlowRecord) {
  return flow.origin === "local" || flow.origin === "daemon";
}

export function flowIngressInterface(flow: FlowRecord) {
  return flow.ingress_interface?.trim() || (isLocalOrigin(flow) ? "" : flow.interface?.trim() || "");
}

export function flowEgressInterface(flow: FlowRecord) {
  return flow.egress_interface?.trim() || (isLocalOrigin(flow) ? flow.interface?.trim() || "" : "");
}

export type FlowFilter = Schema<"FlowFilter">;
export type FlowFilterExclude = Schema<"FlowFilterExclude">;
export type FlowQueryRequest = Schema<"FlowQueryRequest">;
export type FlowQueryResponse = Schema<"FlowQueryResponse">;
export type FlowDetailResponse = Schema<"FlowDetailResponse">;
export type DNSAnswerRecord = Schema<"DNSAnswerRecord">;
export type DNSQueryRecord = Schema<"DNSQueryRecord">;
export type DomainEvidenceRecord = Schema<"DomainEvidenceRecord">;
export type FlowNetworkContext = Schema<"FlowNetworkContext">;
export type FlowKeylogSummary = Schema<"FlowKeylogSummary">;
export type DNSFilter = Schema<"DNSFilter">;
export type DNSQueryRequest = Schema<"DNSQueryRequest">;
export type DNSQueryResponse = Schema<"DNSQueryResponse">;
export type ObserveStreamRequest = Schema<"ObserveStreamRequest">;
export type ObserveStreamEvent = Schema<"ObserveStreamEvent">;
export type FlowExplainRequest = Schema<"FlowExplainRequest">;
export type FlowExplainResponse = Schema<"FlowExplainResponse">;
export type ObserveStatsRequest = Schema<"ObserveStatsRequest">;
export type ObserveStatsResponse = Schema<"ObserveStatsResponse"> & { tab_closed_flows?: number };
export type ObserveStatsSummary = Schema<"ObserveStatsSummary">;
export type ObserveSeriesPoint = Schema<"ObserveSeriesPoint">;
export type ObserveGeoTarget = Schema<"ObserveGeoTarget">;
export type ObserveGeoCityStat = Schema<"ObserveGeoCityStat">;
export type ObserveGeoStat = Schema<"ObserveGeoStat">;
export type ObserveTrafficArc = Schema<"ObserveTrafficArc">;

export function trafficArcPeerCountry(arc: ObserveTrafficArc): string {
  return (arc.direction === "inbound" ? arc.source_country ?? "" : arc.dest_country).toUpperCase();
}

export function trafficArcPeerCity(arc: ObserveTrafficArc): string {
  return (arc.direction === "inbound" ? arc.source_city : arc.dest_city)?.trim() ?? "";
}

export function geoCityKey(city: string | undefined, lat: number, lon: number): string {
  const name = city?.trim().toLowerCase() ?? "";
  if (Number.isFinite(lat) && Number.isFinite(lon) && Math.abs(lat) <= 90 && Math.abs(lon) <= 180 &&
    (Math.abs(lat) > 0.001 || Math.abs(lon) > 0.001)) {
    return JSON.stringify([name, Math.round(lat * 10), Math.round(lon * 10)]);
  }
  return name ? JSON.stringify([name]) : "";
}

export function trafficArcKey(arc: ObserveTrafficArc): string {
  const peerCity = trafficArcPeerCity(arc);
  const peerLat = arc.direction === "inbound" ? arc.source_lat : arc.dest_lat;
  const peerLon = arc.direction === "inbound" ? arc.source_lon : arc.dest_lon;
  const cityTag = geoCityKey(peerCity, peerLat, peerLon);
  return JSON.stringify([arc.direction, arc.verdict, arc.via_node_id ?? "", trafficArcPeerCountry(arc), cityTag]);
}
export type ObserveTopEntry = Schema<"ObserveTopEntry">;
export type TopologyRequest = Schema<"TopologyRequest">;
export type TopologyResponse = Schema<"TopologyResponse">;
export type TopologyNode = Schema<"TopologyNode">;
export type TopologyPort = Schema<"TopologyPort">;
export type TopologyEdge = Schema<"TopologyEdge">;
export type L7Timings = Schema<"L7Timings">;
export type L7Header = Schema<"L7Header">;
export type L7HeaderDiff = Schema<"L7HeaderDiff">;
export type L7PluginStep = Schema<"L7PluginStep">;
export type L7WSFrame = Schema<"L7WSFrame">;
export type L7GRPCInfo = Schema<"L7GRPCInfo">;
export type L7Upstream = Schema<"L7Upstream">;
export type L7ClientInfo = Schema<"L7ClientInfo">;
export type L7Exchange = Schema<"L7Exchange">;
export type L7ExchangeDetail = Schema<"L7ExchangeDetail">;
export type L7Filter = Schema<"L7Filter">;
export type L7QueryRequest = Schema<"L7QueryRequest">;
export type L7QueryResponse = Schema<"L7QueryResponse">;
export type L7BodyPayload = Schema<"L7BodyPayload">;
export type L7BodyResponse = Schema<"L7BodyResponse">;
export type InspectConfig = Schema<"InspectConfig">;
export type InspectUpdateRequest = Schema<"InspectUpdateRequest">;
export type InspectStatus = Schema<"InspectStatus">;
export type KeylogStatus = Schema<"KeylogStatus">;
export type KeylogUpdateRequest = Schema<"KeylogUpdateRequest">;
export type KeylogExportRequest = Schema<"KeylogExportRequest">;
export type ObserveGeoIPCapability = Schema<"ObserveGeoIPCapability">;
export type ObserveCapabilities = Schema<"ObserveCapabilities">;
export type ObserveSettingsRequest = Schema<"ObserveSettingsRequest">;

export type ObserveSection = "topology" | "flows" | "traffic" | "inspect";
export type ObserveWindow = "1m" | "15m" | "1h" | "24h";
export type ObserveTimeWindow = ObserveWindow | "all";
export type ObserveChannel = NonNullable<ObserveStreamRequest["channels"]>[number];
export type StreamStatus = "idle" | "connecting" | "live" | "paused" | "reconnecting" | "error";
export type TopologyStreamStatus = "waiting" | "live" | "disconnected";
export type FlowSortMode = "timeline" | "rate" | "bytes";

export interface ObserveStoreState {
  flows: FlowRecord[];
  serverFlowTotal: number | null;
  nextFlowCursor: string | null;
  serverFlowActive: number | null;
  l7Exchanges: L7Exchange[];
  dnsQueries: DNSQueryRecord[];
  topology: TopologyResponse | null;
  topologyStreamStatus: TopologyStreamStatus;
  topologyColumnLimits: Record<string, number>;
  topologyMaxNodes: number;
  stats: ObserveStatsResponse | null;
  capabilities: ObserveCapabilities | null;
  filter: FlowFilter;
  pinnedFilter: FlowFilter;
  filterDraft: string;
  filterDraftError: string | null;
  l7Filter: L7Filter;
  dnsFilter: DNSFilter;
  window: ObserveWindow;
  liveWindow: ObserveTimeWindow;
  paused: boolean;
  streamStatus: StreamStatus;
  streamError: string | null;
  droppedCount: number;
  eventsPerSec: number;
  lastSeq: number;
  generation: number;
  selectedFlowId: string | null;
  selectedFlowIds: ReadonlySet<string>;
  selectedL7Id: string | null;
  selectedDNSId: string | null;
}

export interface TopologyFetchOptions {
  columnLimits?: Record<string, number>;
  maxNodes?: number;
}

type HistoryQueryOptions<T> = T & {
  /** Automatic backfill honors the tab's history clear cutoff. */
  automatic?: boolean;
};

export interface ObserveQueryRange {
  window?: ObserveWindow;
  liveWindow?: ObserveTimeWindow;
}

export interface ObserveStore {
  getState(): ObserveStoreState;
  now(): number;
  subscribe(listener: () => void): () => void;
  setFilter(next: FlowFilter): void;
  patchFilter(patch: Partial<FlowFilter>): void;
  setFilterDraft(text: string, composing?: boolean): void;
  commitFilterDraft(): Promise<boolean>;
  setFilterAndDraft(pinned: FlowFilter, draft: string, range?: ObserveQueryRange): void;
  resetFilter(): void;
  setL7Filter(next: L7Filter): void;
  patchL7Filter(patch: Partial<L7Filter>): void;
  resetL7Filter(): void;
  setDNSFilter(next: DNSFilter): void;
  patchDNSFilter(patch: Partial<DNSFilter>): void;
  resetDNSFilter(): void;
  setWindow(window: ObserveWindow): void;
  setLiveWindow(window: ObserveTimeWindow): void;
  applyTimeWindowTrim(window: ObserveTimeWindow, nowMs?: number): void;
  setTopologyLimits(columnLimits: Record<string, number>, maxNodes?: number): void;
  setPaused(paused: boolean): void;
  clear(): void;
  selectFlow(id: string | null): void;
  setSelectedFlowIds(ids: ReadonlySet<string> | readonly string[]): void;
  toggleSelectFlow(id: string, opts?: { multi?: boolean; rangeIds?: readonly string[] }): void;
  clearSelectedFlows(): void;
  selectL7(id: string | null): void;
  selectDNS(id: string | null): void;
  ingestEvent(event: ObserveStreamEvent): void;
  setStreamStatus(status: StreamStatus, error?: string | null): void;
  startStream(channels: ObserveChannel[]): void;
  stopStream(): void;
  refreshCapabilities(confirmed?: Partial<Pick<ObserveCapabilities, "mitm_enabled" | "inspect_enabled" | "keylog_enabled">>): Promise<ObserveCapabilities | null>;
  setKernelFlowEvents(enabled: boolean): Promise<ObserveCapabilities | null>;
  queryFlows(req?: HistoryQueryOptions<FlowQueryRequest>): Promise<FlowQueryResponse & { appendedIds: string[] }>;
  queryL7(req?: HistoryQueryOptions<L7QueryRequest>): Promise<L7QueryResponse>;
  queryDNS(req?: HistoryQueryOptions<DNSQueryRequest>): Promise<DNSQueryResponse>;
  fetchStats(window?: ObserveWindow, filter?: FlowFilter): Promise<ObserveStatsResponse>;
  fetchTopology(
    window?: ObserveTimeWindow,
    filter?: FlowFilter,
    options?: TopologyFetchOptions,
  ): Promise<TopologyResponse>;
  destroy(): void;
}

export interface TopologyViewProps {
  store: ObserveStore;
  active?: boolean;
  onSelectFlow: (flow: FlowRecord) => void;
  onNavigate: (section: ObserveSection) => void;
}

export interface TrafficMapViewProps {
  store: ObserveStore;
  active?: boolean;
  trafficSettings?: ObserveTrafficSettings;
  onTrafficSettingsChange?: (patch: Partial<ObserveTrafficSettings>) => void;
  onJumpToFlows: (patch: Partial<FlowFilter>) => void;
}
