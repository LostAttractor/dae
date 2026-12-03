// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"time"
)

// Observe errors shared by stores and their HTTP handlers.
var (
	ErrObserveNotFound    = errors.New("observed record not found")
	ErrObserveInvalid     = errors.New("invalid observability request")
	ErrObserveConflict    = errors.New("observability state conflict")
	ErrObserveUnavailable = errors.New("observability subsystem unavailable")
)

const ObserveSchemaVersion = 1

const ObserveStreamStartHeader = "X-Dae-Stream-Started-At"

// GeoLocation describes geographic and autonomous system metadata resolved for an IP.
type GeoLocation struct {
	CountryCode   string  `json:"country_code,omitempty"`
	CountryName   string  `json:"country_name,omitempty"`
	ContinentCode string  `json:"continent_code,omitempty"`
	City          string  `json:"city,omitempty"`
	Latitude      float64 `json:"latitude,omitzero"`
	Longitude     float64 `json:"longitude,omitzero"`
	ASN           uint32  `json:"asn,omitzero"`
	ASOrg         string  `json:"as_org,omitempty"`
}

// MarshalJSONTo emits a known point with both coordinates, including a zero axis.
func (g GeoLocation) MarshalJSONTo(enc *jsontext.Encoder) error {
	if (g.Latitude == 0) == (g.Longitude == 0) {
		return errors.ErrUnsupported // Ordinary omitzero handles two zero or two nonzero axes.
	}
	type fields GeoLocation
	return json.MarshalEncode(enc, struct {
		fields
		Latitude  float64 `json:"latitude"`
		Longitude float64 `json:"longitude"`
	}{fields(g), g.Latitude, g.Longitude})
}

// NodeGeo associates an outbound proxy node with its resolved geographic location.
type NodeGeo struct {
	NodeID     string      `json:"node_id"`
	NodeName   string      `json:"node_name"`
	Outbound   string      `json:"outbound,omitempty"`
	Address    string      `json:"address,omitempty"`
	ResolvedIP string      `json:"resolved_ip,omitempty"`
	Location   GeoLocation `json:"location"`
}

// FlowRuleAttribution captures the routing policy and rule matched when a flow started.
type FlowRuleAttribution struct {
	Generation uint32             `json:"generation"`
	Policy     string             `json:"policy,omitempty"`
	RuleID     string             `json:"rule_id,omitempty"`
	Expression string             `json:"expression,omitempty"`
	Sources    []DiagnosticSource `json:"sources,omitempty"`
}

// FlowRecord describes an active, closed, or blocked L3/L4 flow observed by dae.
type FlowRecord struct {
	ID                string               `json:"id"`
	FlowID            uint64               `json:"flow_id,string"`
	State             string               `json:"state"`               // active, closed, blocked
	Direction         string               `json:"direction,omitempty"` // outbound, inbound
	Datapath          string               `json:"datapath"`            // kernel, userspace, mitm
	Verdict           string               `json:"verdict"`             // direct, proxy, block, mitm
	Protocol          string               `json:"protocol"`            // tcp, udp
	IPVersion         int                  `json:"ip_version"`
	StartedAt         time.Time            `json:"started_at"`
	UpdatedAt         time.Time            `json:"updated_at"`
	ClosedAt          time.Time            `json:"closed_at,omitzero"`
	CompletionSeq     uint64               `json:"completion_seq,omitzero"`
	DurationMS        int64                `json:"duration_ms"`
	CloseReason       string               `json:"close_reason,omitempty"` // fin, rst, udp_timeout, error, evicted, state_lost
	DialMS            float64              `json:"dial_ms,omitzero"`
	TTFBMS            float64              `json:"ttfb_ms,omitzero"`
	DNSMS             float64              `json:"dns_ms,omitzero"`
	Error             string               `json:"error,omitempty"`
	TLSVersion        string               `json:"tls_version,omitempty"`
	TLSCipher         string               `json:"tls_cipher,omitempty"`
	SourceIP          string               `json:"source_ip"`
	SourcePort        int                  `json:"source_port"`
	DestIP            string               `json:"dest_ip"`
	DestPort          int                  `json:"dest_port"`
	Domain            string               `json:"domain,omitempty"`
	SNI               string               `json:"sni,omitempty"`
	ALPN              string               `json:"alpn,omitempty"`
	Origin            string               `json:"origin,omitempty"` // lan, local, daemon, wan
	MAC               string               `json:"mac,omitempty"`
	Hostname          string               `json:"hostname,omitempty"`
	ClientSets        []string             `json:"client_sets,omitempty"`
	Interface         string               `json:"interface,omitempty"`
	IfIndex           uint32               `json:"ifindex,omitzero"`
	PhysicalIfIndex   uint32               `json:"physical_ifindex,omitzero"`
	IngressInterface  string               `json:"ingress_interface,omitempty"`
	IngressIfIndex    uint32               `json:"ingress_ifindex,omitzero"`
	BridgePort        string               `json:"bridge_port,omitempty"`
	BridgePortIfIndex uint32               `json:"bridge_port_ifindex,omitzero"`
	BridgeVLAN        int                  `json:"bridge_vlan,omitzero"`
	EgressInterface   string               `json:"egress_interface,omitempty"`
	EgressIfIndex     uint32               `json:"egress_ifindex,omitzero"`
	NATDestIP         string               `json:"nat_dest_ip,omitempty"`
	NATDestPort       int                  `json:"nat_dest_port,omitzero"`
	PID               uint32               `json:"pid,omitzero"`
	ProcessName       string               `json:"process_name,omitempty"`
	DSCP              int                  `json:"dscp,omitzero"`
	Mark              uint32               `json:"mark,omitzero"`
	Outbound          string               `json:"outbound,omitempty"`
	OriginalOutbound  string               `json:"original_outbound,omitempty"`
	NodeID            string               `json:"node_id,omitempty"`
	NodeName          string               `json:"node_name,omitempty"`
	Reason            string               `json:"reason,omitempty"` // policy, no_connectivity, skipped_no_connectivity, fallback
	Rule              *FlowRuleAttribution `json:"rule,omitempty"`
	DestGeo           *GeoLocation         `json:"dest_geo,omitempty"`
	NodeGeo           *GeoLocation         `json:"node_geo,omitempty"`
	UploadBytes       uint64               `json:"upload_bytes"`
	DownloadBytes     uint64               `json:"download_bytes"`
	UploadRateBPS     uint64               `json:"upload_rate_bps,omitzero"`
	DownloadRateBPS   uint64               `json:"download_rate_bps,omitzero"`
	MITM              bool                 `json:"mitm,omitzero"`
	L7Count           int                  `json:"l7_count,omitzero"`
	L7Protocol        string               `json:"l7_protocol,omitempty"` // http, h2, h3, ws, grpc
	HasKeylog         bool                 `json:"has_keylog,omitzero"`
	DNSCount          int                  `json:"dns_count,omitzero"`
	DNSUpstream       string               `json:"dns_upstream,omitempty"`
	DNSRCode          string               `json:"dns_rcode,omitempty"`
}

// FlowRuleSelector identifies a rule by its position in a given policy generation.
// Expression identifies rules that have no positional ID.
type FlowRuleSelector struct {
	Generation uint32 `json:"generation"`
	Policy     string `json:"policy"`
	ID         string `json:"id,omitempty"`
	Expression string `json:"expression,omitempty"`
}

// FlowFilterExclude specifies structured negation criteria for FlowFilter.
// Any flow matching any populated dimension is rejected (union of exclusions).
type FlowFilterExclude struct {
	Verdicts    []string `json:"verdicts,omitempty"`
	Datapaths   []string `json:"datapaths,omitempty"`
	Protocols   []string `json:"protocols,omitempty"`
	Outbounds   []string `json:"outbounds,omitempty"`
	Nodes       []string `json:"nodes,omitempty"`
	MACs        []string `json:"macs,omitempty"`
	DeviceIDs   []string `json:"device_ids,omitempty"` // Outbound source or inbound forwarded destination MAC or IP.
	SourceIPs   []string `json:"source_ips,omitempty"`
	DestIPs     []string `json:"dest_ips,omitempty"`
	Ports       []int    `json:"ports,omitempty"`
	DestPorts   []int    `json:"dest_ports,omitempty"`
	Domains     []string `json:"domains,omitempty"`
	Processes   []string `json:"processes,omitempty"`
	Countries   []string `json:"countries,omitempty"`
	ASNs        []uint32 `json:"asns,omitempty"`
	L7Protocols []string `json:"l7_protocols,omitempty"`
	HasDomain   *bool    `json:"has_domain,omitempty"`
	HasMAC      *bool    `json:"has_mac,omitempty"`
	Search      string   `json:"search,omitempty"`
	SearchTerms []string `json:"search_terms,omitempty"`

	EffectiveOutbounds []string          `json:"effective_outbounds,omitempty"`
	MITMOnly           bool              `json:"mitm_only,omitzero"`
	Rule               *FlowRuleSelector `json:"rule,omitempty"`
	CloseReasons       []string          `json:"close_reasons,omitempty"`
	HasError           *bool             `json:"has_error,omitempty"`
	HasKeylog          *bool             `json:"has_keylog,omitempty"`
	Directions         []string          `json:"directions,omitempty"`
	IngressInterfaces  []string          `json:"ingress_interfaces,omitempty"`
	BridgePorts        []string          `json:"bridge_ports,omitempty"`
	EgressInterfaces   []string          `json:"egress_interfaces,omitempty"`
}

// FlowFilter combines structured filter fields, optional structured exclusions,
// and server-compiled predicate expressions. All positive search terms and
// expressions must match. Additional values follow Search and Expr.
type FlowFilter struct {
	Verdicts    []string           `json:"verdicts,omitempty"`
	Datapaths   []string           `json:"datapaths,omitempty"`
	Protocols   []string           `json:"protocols,omitempty"`
	Outbounds   []string           `json:"outbounds,omitempty"`
	Nodes       []string           `json:"nodes,omitempty"`
	MACs        []string           `json:"macs,omitempty"`
	DeviceIDs   []string           `json:"device_ids,omitempty"` // Outbound source or inbound forwarded destination MAC or IP.
	SourceIPs   []string           `json:"source_ips,omitempty"`
	DestIPs     []string           `json:"dest_ips,omitempty"`
	Ports       []int              `json:"ports,omitempty"`
	DestPorts   []int              `json:"dest_ports,omitempty"`
	Domains     []string           `json:"domains,omitempty"`
	Processes   []string           `json:"processes,omitempty"`
	Countries   []string           `json:"countries,omitempty"`
	ASNs        []uint32           `json:"asns,omitempty"`
	L7Protocols []string           `json:"l7_protocols,omitempty"`
	HasDomain   *bool              `json:"has_domain,omitempty"`
	HasMAC      *bool              `json:"has_mac,omitempty"`
	ActiveOnly  bool               `json:"active_only,omitzero"`
	MITMOnly    bool               `json:"mitm_only,omitzero"`
	Search      string             `json:"search,omitempty"`
	SearchTerms []string           `json:"search_terms,omitempty"`
	Expr        string             `json:"expr,omitempty"`
	Expressions []string           `json:"expressions,omitempty"`
	Exclude     *FlowFilterExclude `json:"exclude,omitempty"`
	Window      string             `json:"window,omitempty"`
	Since       time.Time          `json:"since,omitzero"`
	Until       time.Time          `json:"until,omitzero"`

	ExcludePaths       []FlowFilterExclude `json:"exclude_paths,omitempty"`
	EffectiveOutbounds []string            `json:"effective_outbounds,omitempty"`
	Rule               *FlowRuleSelector   `json:"rule,omitempty"`
	CloseReasons       []string            `json:"close_reasons,omitempty"`
	HasError           *bool               `json:"has_error,omitempty"`
	HasKeylog          *bool               `json:"has_keylog,omitempty"`
	Directions         []string            `json:"directions,omitempty"`
	IngressInterfaces  []string            `json:"ingress_interfaces,omitempty"`
	BridgePorts        []string            `json:"bridge_ports,omitempty"`
	EgressInterfaces   []string            `json:"egress_interfaces,omitempty"`
	MinBytes           uint64              `json:"min_bytes,omitzero"`
	MinDurationMS      int64               `json:"min_duration_ms,omitzero"`
}

type FlowQueryRequest struct {
	Filter FlowFilter `json:"filter,omitzero"`
	SortBy string     `json:"sort_by,omitempty"` // updated_at, started_at, bytes, upload_bytes, download_bytes, duration_ms
	Order  string     `json:"order,omitempty"`   // desc, asc
	Cursor string     `json:"cursor,omitempty"`
	Limit  int        `json:"limit,omitzero"`
}

type FlowQueryResponse struct {
	Schema     int          `json:"schema"`
	Generation uint32       `json:"generation"`
	ObservedAt time.Time    `json:"observed_at"`
	Flows      []FlowRecord `json:"flows"`
	Total      int          `json:"total"`
	Active     int          `json:"active"`
	NextCursor string       `json:"next_cursor,omitempty"`
}

// DNSAnswerRecord describes a single DNS answer resource record.
type DNSAnswerRecord struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}

// DNSQueryRecord describes an observed DNS query and its resolved answer or error.
type DNSQueryRecord struct {
	ID               string            `json:"id"`
	Timestamp        time.Time         `json:"timestamp"`
	DurationMS       float64           `json:"duration_ms"`
	Protocol         string            `json:"protocol"` // udp, tcp, doh, dot, doq, plugin
	QName            string            `json:"qname"`
	QType            string            `json:"qtype"`
	RCode            string            `json:"rcode"`
	CNAMEs           []string          `json:"cnames,omitempty"`
	Answers          []DNSAnswerRecord `json:"answers,omitempty"`
	AnswerIPs        []string          `json:"answer_ips,omitempty"`
	AnswersTruncated bool              `json:"answers_truncated,omitzero"`
	CorrelationTTLs  map[string]uint32 `json:"correlation_ttls,omitempty"` // Validated address TTLs from response completion.
	Upstream         string            `json:"upstream,omitempty"`
	Outbound         string            `json:"outbound,omitempty"`
	CacheHit         bool              `json:"cache_hit,omitzero"`
	ClientIP         string            `json:"client_ip,omitempty"`
	ClientMAC        string            `json:"client_mac,omitempty"`
	Hostname         string            `json:"hostname,omitempty"`
	RuleSummary      string            `json:"rule_summary,omitempty"`
	Error            string            `json:"error,omitempty"`
}

// DomainEvidenceRecord describes a DomainRegistry mapping entry currently retained for a destination IP.
type DomainEvidenceRecord struct {
	Domain     string    `json:"domain"`
	IP         string    `json:"ip"`
	LastSeen   time.Time `json:"last_seen"`
	TTLSeconds int64     `json:"ttl_seconds"`
	Stale      bool      `json:"stale"`
	Sources    []string  `json:"sources,omitempty"`
}

// FlowNetworkContext captures L2/L3 interface, mark, DSCP, and dial-target details for a flow.
type FlowNetworkContext struct {
	Direction         string `json:"direction,omitempty"` // outbound, inbound
	InInterface       string `json:"in_interface,omitempty"`
	PhysInInterface   string `json:"phys_in_interface,omitempty"`
	IfIndex           uint32 `json:"ifindex,omitzero"`
	PhysInIf          uint32 `json:"physinif,omitzero"`
	BridgePort        string `json:"bridge_port,omitempty"`
	BridgePortIfIndex uint32 `json:"bridge_port_ifindex,omitzero"`
	BridgeVLAN        int    `json:"bridge_vlan,omitzero"`
	EgressInterface   string `json:"egress_interface,omitempty"`
	EgressIfIndex     uint32 `json:"egress_ifindex,omitzero"`
	NATDestIP         string `json:"nat_dest_ip,omitempty"`
	NATDestPort       int    `json:"nat_dest_port,omitzero"`
	Mark              uint32 `json:"mark,omitzero"`
	DSCP              int    `json:"dscp,omitzero"`
	IPVersion         int    `json:"ip_version,omitzero"`
	Origin            string `json:"origin,omitempty"`
	OriginalOutbound  string `json:"original_outbound,omitempty"`
	DialTarget        string `json:"dial_target,omitempty"`
	Failover          bool   `json:"failover,omitzero"`
}

// FlowKeylogSummary exposes metadata about TLS handshakes captured for a flow without raw secrets.
type FlowKeylogSummary struct {
	Available      bool     `json:"available"`
	HandshakeCount int      `json:"handshake_count"`
	Legs           []string `json:"legs,omitempty"`
	ClientRandoms  []string `json:"client_randoms,omitempty"`
}

// DNSFilter scopes observed DNS query history and live DNS stream events.
type DNSFilter struct {
	QName    string    `json:"qname,omitempty"`
	IP       string    `json:"ip,omitempty"`
	MAC      string    `json:"mac,omitempty"`
	RCode    string    `json:"rcode,omitempty"`
	QType    string    `json:"qtype,omitempty"`
	Upstream string    `json:"upstream,omitempty"`
	Protocol string    `json:"protocol,omitempty"`
	Outbound string    `json:"outbound,omitempty"`
	Search   string    `json:"search,omitempty"`
	Window   string    `json:"window,omitempty"`
	Since    time.Time `json:"since,omitzero"`
	Until    time.Time `json:"until,omitzero"`
}

type DNSQueryRequest struct {
	Filter DNSFilter `json:"filter,omitzero"`
	Cursor string    `json:"cursor,omitempty"`
	Limit  int       `json:"limit,omitzero"`
}

type DNSQueryResponse struct {
	Schema     int              `json:"schema"`
	ObservedAt time.Time        `json:"observed_at"`
	Queries    []DNSQueryRecord `json:"queries"`
	Total      int              `json:"total"`
	NextCursor string           `json:"next_cursor,omitempty"`
}

type FlowDetailResponse struct {
	Schema         int                    `json:"schema"`
	Generation     uint32                 `json:"generation"`
	ObservedAt     time.Time              `json:"observed_at"`
	Flow           FlowRecord             `json:"flow"`
	L7Exchanges    []L7Exchange           `json:"l7_exchanges,omitempty"`
	DNSQueries     []DNSQueryRecord       `json:"dns_queries,omitempty"`
	DomainEvidence []DomainEvidenceRecord `json:"domain_evidence,omitempty"`
	Network        *FlowNetworkContext    `json:"network,omitempty"`
	Keylog         *FlowKeylogSummary     `json:"keylog,omitempty"`
	RelatedFlows   []FlowRecord           `json:"related_flows,omitempty"`
}

// ObserveStreamRequest configures the Server-Sent Events stream opened via POST /api/moon/stream.
type ObserveStreamRequest struct {
	Channels             []string       `json:"channels,omitempty"` // flows, topology, stats, l7, dns, keylog_status
	Filter               FlowFilter     `json:"filter,omitzero"`
	L7Filter             *L7Filter      `json:"l7_filter,omitempty"`
	DNSFilter            *DNSFilter     `json:"dns_filter,omitempty"`
	Window               string         `json:"window,omitempty"` // 1m, 15m, 1h, 24h, all
	ThrottleMS           int            `json:"throttle_ms,omitzero"`
	BatchMS              int            `json:"batch_ms,omitzero"` // Optional server-side flow event coalescing window (0 = immediate).
	Snapshot             bool           `json:"snapshot,omitzero"`
	TopK                 int            `json:"top_k,omitzero"`
	TopologyMaxNodes     int            `json:"topology_max_nodes,omitzero"`
	TopologyColumnLimits map[string]int `json:"topology_column_limits,omitempty"`
}

// ObserveStreamEvent is the JSON payload encoded inside each SSE data frame.
type ObserveStreamEvent struct {
	Seq            uint64                `json:"seq"`
	Type           string                `json:"type"` // flow_open, flow_update, flow_close, flow_remove, flow_batch, flow_snapshot, topology, stats, l7, dns, keylog_status, reload, heartbeat, dropped
	Timestamp      time.Time             `json:"timestamp"`
	Generation     uint32                `json:"generation,omitzero"`
	Flow           *FlowRecord           `json:"flow,omitempty"`
	FlowID         string                `json:"flow_id,omitempty"`          // flow_remove: corrected metadata no longer matches this subscription
	RemovedFlowIDs []string              `json:"removed_flow_ids,omitempty"` // flow_batch: retained flows whose corrected metadata no longer matches
	Flows          []FlowRecord          `json:"flows,omitempty"`
	Topology       *TopologyResponse     `json:"topology,omitempty"`
	Stats          *ObserveStatsResponse `json:"stats,omitempty"`
	L7             *L7Exchange           `json:"l7,omitempty"`
	DNS            *DNSQueryRecord       `json:"dns,omitempty"`
	KeylogStatus   *KeylogStatus         `json:"keylog_status,omitempty"`
	Dropped        uint64                `json:"dropped,omitzero"`

	// ActiveComplete reports whether the flow snapshot includes every matching active flow.
	ActiveComplete bool `json:"flow_snapshot_active_complete,omitzero"`
}

type FlowExplainRequest struct {
	Compare *DiagnosticAssumptions `json:"compare,omitempty"`
	Detail  string                 `json:"detail,omitempty"` // rules or predicates
}

// FlowExplainResponse pairs a flow's captured historical rule attribution with a live Explain replay.
type FlowExplainResponse struct {
	Schema             int                  `json:"schema"`
	FlowID             string               `json:"flow_id"`
	OriginalGeneration uint32               `json:"original_generation"`
	CurrentGeneration  uint32               `json:"current_generation"`
	Drifted            bool                 `json:"drifted"`
	OriginalRule       *FlowRuleAttribution `json:"original_rule,omitempty"`
	Flow               FlowRecord           `json:"flow"`
	Explain            *ExplainResponse     `json:"explain,omitempty"`
	L7PluginSteps      []L7PluginStep       `json:"l7_plugin_steps,omitempty"`
}

type ObserveStatsRequest struct {
	Window string     `json:"window,omitempty"` // 1m, 15m, 1h, 24h, all
	TopK   int        `json:"top_k,omitzero"`
	Filter FlowFilter `json:"filter,omitzero"`
}

type ObserveSeriesPoint struct {
	Timestamp         time.Time `json:"timestamp"`
	UploadBPS         uint64    `json:"upload_bps"`
	DownloadBPS       uint64    `json:"download_bps"`
	DirectUploadBPS   uint64    `json:"direct_upload_bps"`
	DirectDownloadBPS uint64    `json:"direct_download_bps"`
	ProxyUploadBPS    uint64    `json:"proxy_upload_bps"`
	ProxyDownloadBPS  uint64    `json:"proxy_download_bps"`
	ActiveConnections int64     `json:"active_connections"`
	NewFlows          uint64    `json:"new_flows"`
	BlockedFlows      uint64    `json:"blocked_flows"`
	ErrorFlows        uint64    `json:"error_flows,omitzero"`
	MITMUploadBPS     uint64    `json:"mitm_upload_bps,omitzero"`
	MITMDownloadBPS   uint64    `json:"mitm_download_bps,omitzero"`
	Incomplete        bool      `json:"incomplete,omitzero"`
}

type ObserveStatsSummary struct {
	ActiveConnections      int64   `json:"active_connections"`
	TotalFlows             uint64  `json:"total_flows"`
	DirectFlows            uint64  `json:"direct_flows"`
	ProxyFlows             uint64  `json:"proxy_flows"`
	BlockedFlows           uint64  `json:"blocked_flows"`
	MITMFlows              uint64  `json:"mitm_flows"`
	ErrorFlows             uint64  `json:"error_flows,omitzero"`
	UploadBytes            uint64  `json:"upload_bytes"`
	DownloadBytes          uint64  `json:"download_bytes"`
	DirectUploadBytes      uint64  `json:"direct_upload_bytes"`
	DirectDownloadBytes    uint64  `json:"direct_download_bytes"`
	ProxyUploadBytes       uint64  `json:"proxy_upload_bytes"`
	ProxyDownloadBytes     uint64  `json:"proxy_download_bytes"`
	MITMUploadBytes        uint64  `json:"mitm_upload_bytes,omitzero"`
	MITMDownloadBytes      uint64  `json:"mitm_download_bytes,omitzero"`
	UploadRateBPS          uint64  `json:"upload_rate_bps"`
	DownloadRateBPS        uint64  `json:"download_rate_bps"`
	ActiveDevices          int     `json:"active_devices"`
	Countries              int     `json:"countries"`
	DNSQueries             uint64  `json:"dns_queries,omitzero"`
	DNSErrors              uint64  `json:"dns_errors,omitzero"`
	DNSCacheHits           uint64  `json:"dns_cache_hits,omitzero"`
	AvgDNSMS               float64 `json:"avg_dns_ms,omitzero"`
	AvgDialMS              float64 `json:"avg_dial_ms,omitzero"`
	InboundFlows           uint64  `json:"inbound_flows,omitzero"`
	InboundActiveFlows     int64   `json:"inbound_active_flows,omitzero"`
	InboundUploadBytes     uint64  `json:"inbound_upload_bytes,omitzero"`
	InboundDownloadBytes   uint64  `json:"inbound_download_bytes,omitzero"`
	InboundUploadRateBPS   uint64  `json:"inbound_upload_rate_bps,omitzero"`
	InboundDownloadRateBPS uint64  `json:"inbound_download_rate_bps,omitzero"`
}

// ObserveDNSSummary aggregates DNS resolution metrics over the requested window.
type ObserveDNSSummary struct {
	Queries    uint64            `json:"queries"`
	Errors     uint64            `json:"errors"`
	CacheHits  uint64            `json:"cache_hits"`
	AvgMS      float64           `json:"avg_ms,omitzero"`
	P95MS      float64           `json:"p95_ms,omitzero"`
	ByRCode    map[string]uint64 `json:"by_rcode,omitempty"`
	ByUpstream map[string]uint64 `json:"by_upstream,omitempty"`
}

// ObserveGeoTarget summarizes a distinct destination (domain/SNI or peer IP)
// within a country, city, or traffic arc.
type ObserveGeoTarget struct {
	Label       string `json:"label"`
	Flows       uint64 `json:"flows"`
	ActiveFlows int64  `json:"active_flows"`
	Bytes       uint64 `json:"bytes"`
	Verdict     string `json:"verdict,omitempty"` // direct, proxy, block
}

// ObserveGeoCityStat aggregates traffic to a resolved city or sub-country coordinate within a country.
type ObserveGeoCityStat struct {
	City          string             `json:"city,omitempty"`
	Latitude      float64            `json:"latitude"`
	Longitude     float64            `json:"longitude"`
	Flows         uint64             `json:"flows"`
	ActiveFlows   int64              `json:"active_flows"`
	UploadBytes   uint64             `json:"upload_bytes"`
	DownloadBytes uint64             `json:"download_bytes"`
	TargetCount   int                `json:"target_count,omitzero"`
	TopTargets    []ObserveGeoTarget `json:"top_targets,omitempty"`
}

type ObserveGeoStat struct {
	CountryCode   string               `json:"country_code"`
	CountryName   string               `json:"country_name"`
	ContinentCode string               `json:"continent_code,omitempty"`
	Latitude      float64              `json:"latitude"`
	Longitude     float64              `json:"longitude"`
	Flows         uint64               `json:"flows"`
	ActiveFlows   int64                `json:"active_flows"`
	DirectFlows   uint64               `json:"direct_flows"`
	ProxyFlows    uint64               `json:"proxy_flows"`
	BlockedFlows  uint64               `json:"blocked_flows"`
	UploadBytes   uint64               `json:"upload_bytes"`
	DownloadBytes uint64               `json:"download_bytes"`
	TargetCount   int                  `json:"target_count,omitzero"`
	TopTargets    []ObserveGeoTarget   `json:"top_targets,omitempty"`
	Cities        []ObserveGeoCityStat `json:"cities,omitempty"`
}

// ObserveTrafficArc gives endpoints in connection order and byte totals relative to the router.
type ObserveTrafficArc struct {
	Direction     string             `json:"direction"` // outbound, inbound
	SourceCountry string             `json:"source_country,omitempty"`
	SourceCity    string             `json:"source_city,omitempty"`
	SourceLat     float64            `json:"source_lat"`
	SourceLon     float64            `json:"source_lon"`
	ViaNodeID     string             `json:"via_node_id,omitempty"`
	ViaNodeName   string             `json:"via_node_name,omitempty"`
	ViaCountry    string             `json:"via_country,omitempty"`
	ViaCity       string             `json:"via_city,omitempty"`
	ViaLat        float64            `json:"via_lat,omitzero"`
	ViaLon        float64            `json:"via_lon,omitzero"`
	DestCountry   string             `json:"dest_country"`
	DestCity      string             `json:"dest_city,omitempty"`
	DestLat       float64            `json:"dest_lat"`
	DestLon       float64            `json:"dest_lon"`
	Verdict       string             `json:"verdict"` // direct, proxy, block
	Flows         uint64             `json:"flows"`
	ActiveFlows   int64              `json:"active_flows"`
	UploadBytes   uint64             `json:"upload_bytes"`
	DownloadBytes uint64             `json:"download_bytes"`
	TargetCount   int                `json:"target_count,omitzero"`
	TopTargets    []ObserveGeoTarget `json:"top_targets,omitempty"`
}

// MarshalJSONTo omits the via point only when both coordinates are unknown.
func (a ObserveTrafficArc) MarshalJSONTo(enc *jsontext.Encoder) error {
	if (a.ViaLat == 0) == (a.ViaLon == 0) {
		return errors.ErrUnsupported // Ordinary omitzero handles two zero or two nonzero axes.
	}
	type fields ObserveTrafficArc
	return json.MarshalEncode(enc, struct {
		fields
		ViaLat float64 `json:"via_lat"`
		ViaLon float64 `json:"via_lon"`
	}{fields(a), a.ViaLat, a.ViaLon})
}

type ObserveTopEntry struct {
	Key             string            `json:"key"`
	Label           string            `json:"label"`
	Sublabel        string            `json:"sublabel,omitempty"`
	CountryCode     string            `json:"country_code,omitempty"`
	ClientSets      []string          `json:"client_sets,omitempty"`
	Rule            *FlowRuleSelector `json:"rule,omitempty"`
	Flows           uint64            `json:"flows"`
	ActiveFlows     int64             `json:"active_flows"`
	BlockedFlows    uint64            `json:"blocked_flows,omitzero"`
	UploadBytes     uint64            `json:"upload_bytes"`
	DownloadBytes   uint64            `json:"download_bytes"`
	UploadRateBPS   uint64            `json:"upload_rate_bps,omitzero"`
	DownloadRateBPS uint64            `json:"download_rate_bps,omitzero"`
}

// ObserveGlobalBytes reports authoritative Store counters for an unfiltered request.
// Fixed windows include only whole sampled intervals. An absent Until denotes
// cumulative process counters.
type ObserveGlobalBytes struct {
	UploadBytes   uint64    `json:"upload_bytes"`
	DownloadBytes uint64    `json:"download_bytes"`
	Since         time.Time `json:"since,omitzero"`
	Until         time.Time `json:"until,omitzero"`
	Incomplete    bool      `json:"incomplete,omitzero"`
}

type ObserveStatsResponse struct {
	// CompletedThrough is present when this snapshot excludes completed flows.
	CompletedThrough      *uint64              `json:"completed_through,omitempty"`
	Schema                int                  `json:"schema"`
	Generation            uint32               `json:"generation"`
	Window                string               `json:"window"` // 1m, 15m, 1h, 24h, all
	StepSeconds           int                  `json:"step_seconds"`
	ObservedAt            time.Time            `json:"observed_at"`
	Summary               ObserveStatsSummary  `json:"summary"`
	Series                []ObserveSeriesPoint `json:"series"`
	KernelFlowEventsSince time.Time            `json:"kernel_flow_events_since,omitzero"`
	WindowBytesIncomplete bool                 `json:"window_bytes_incomplete,omitzero"`
	SeriesScoped          bool                 `json:"series_scoped,omitzero"`
	Geo                   []ObserveGeoStat     `json:"geo"`
	LocalOrigin           *GeoLocation         `json:"local_origin,omitempty"`
	NodeLocations         []NodeGeo            `json:"node_locations"`
	Arcs                  []ObserveTrafficArc  `json:"arcs,omitempty"`
	TopOutbounds          []ObserveTopEntry    `json:"top_outbounds"`
	TopNodes              []ObserveTopEntry    `json:"top_nodes"`
	TopDevices            []ObserveTopEntry    `json:"top_devices"`
	TopDomains            []ObserveTopEntry    `json:"top_domains"`
	TopProcesses          []ObserveTopEntry    `json:"top_processes"`
	TopRules              []ObserveTopEntry    `json:"top_rules,omitempty"`
	DNS                   *ObserveDNSSummary   `json:"dns,omitempty"`
	InboundProbes         *InboundProbeSummary `json:"inbound_probes,omitempty"`

	GlobalBytes *ObserveGlobalBytes `json:"global_bytes,omitempty"`
}

// TopologyInterface describes a Linux network interface (or bridge member port)
// and its observed traffic totals for LAN/WAN interface zoning and bridge expansion.
type TopologyInterface struct {
	IfIndex         uint32   `json:"ifindex"`
	Name            string   `json:"name"`
	Kind            string   `json:"kind"` // bridge, ethernet, wifi, veth, vlan, wireguard, ppp, tun, bond, loopback, other
	Role            string   `json:"role,omitempty"`
	MasterIfIndex   uint32   `json:"master_ifindex,omitzero"`
	MasterName      string   `json:"master_name,omitempty"`
	BridgePorts     []uint32 `json:"bridge_ports,omitempty"`
	Up              bool     `json:"up,omitzero"`
	ActiveFlows     int64    `json:"active_flows,omitzero"`
	TotalFlows      uint64   `json:"total_flows,omitzero"`
	InboundFlows    uint64   `json:"inbound_flows,omitzero"`
	UploadBytes     uint64   `json:"upload_bytes,omitzero"`
	DownloadBytes   uint64   `json:"download_bytes,omitzero"`
	UploadRateBPS   uint64   `json:"upload_rate_bps,omitzero"`
	DownloadRateBPS uint64   `json:"download_rate_bps,omitzero"`
}

// InboundProbeSummary counts WAN ingress packets without a matching local
// socket before NAT and inbound flow observation budget drops.
type InboundProbeSummary struct {
	TCPSYNNoLocalListener uint64            `json:"tcp_syn_no_local_listener,omitzero"`
	UDPNoLocalListener    uint64            `json:"udp_no_local_listener,omitzero"`
	BudgetDropped         uint64            `json:"budget_dropped,omitzero"`
	ByInterface           map[string]uint64 `json:"by_interface,omitempty"`
}

type TopologyRequest struct {
	Window       string         `json:"window,omitempty"` // 1m, 15m, 1h, 24h, all
	Filter       FlowFilter     `json:"filter,omitzero"`
	MaxNodes     int            `json:"max_nodes,omitzero"`
	ColumnLimits map[string]int `json:"column_limits,omitempty"`
}

// TopologyPort summarizes traffic targeting a specific destination port and protocol.
type TopologyPort struct {
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`     // tcp, udp
	L7          string `json:"l7,omitempty"` // https, http, h2, h3, grpc, ws, dns, quic, tls
	Flows       uint64 `json:"flows"`
	ActiveFlows int64  `json:"active_flows,omitzero"`
}

// TopologyNode represents one vertex in the topology DAG
// (source -> policy -> [mitm] -> outbound -> destination).
type TopologyNode struct {
	ID              string         `json:"id"`
	Column          string         `json:"column"` // source, policy, mitm, outbound, destination
	Kind            string         `json:"kind"`   // device, process, policy, rule, mitm, outbound, node, direct, block, inbound, local, domain, country, ip, collapsed
	Label           string         `json:"label"`
	Sublabel        string         `json:"sublabel,omitempty"`
	Origin          string         `json:"origin,omitempty"`      // lan, local, daemon, wan
	Direction       string         `json:"direction,omitempty"`   // outbound, inbound, mixed
	Interface       string         `json:"interface,omitempty"`   // primary ingress (LAN/WAN) interface name
	BridgePort      string         `json:"bridge_port,omitempty"` // primary Linux bridge member port
	BridgeVLAN      int            `json:"bridge_vlan,omitzero"`
	EgressInterface string         `json:"egress_interface,omitempty"` // primary egress interface name
	Health          string         `json:"health,omitempty"`           // healthy, warning, degraded, unknown
	Geo             *GeoLocation   `json:"geo,omitempty"`
	Ports           []TopologyPort `json:"ports,omitempty"`
	Tags            []string       `json:"tags,omitempty"`
	ActiveFlows     int64          `json:"active_flows"`
	TotalFlows      uint64         `json:"total_flows"`
	BlockedFlows    uint64         `json:"blocked_flows,omitzero"`
	MITMFlows       uint64         `json:"mitm_flows,omitzero"`
	UploadBytes     uint64         `json:"upload_bytes"`
	DownloadBytes   uint64         `json:"download_bytes"`
	UploadRateBPS   uint64         `json:"upload_rate_bps"`
	DownloadRateBPS uint64         `json:"download_rate_bps"`
	CollapsedCount  int            `json:"collapsed_count,omitzero"`

	Rule *FlowRuleSelector `json:"rule,omitempty"`
}

type TopologyEdge struct {
	ID              string         `json:"id"`
	Source          string         `json:"source"`
	Target          string         `json:"target"`
	Verdict         string         `json:"verdict,omitempty"`          // direct, proxy, block, mitm, mixed
	Datapath        string         `json:"datapath,omitempty"`         // kernel, userspace, mitm, mixed
	Direction       string         `json:"direction,omitempty"`        // outbound, inbound, mixed
	Interface       string         `json:"interface,omitempty"`        // primary ingress interface name
	BridgePort      string         `json:"bridge_port,omitempty"`      // primary bridge member port
	EgressInterface string         `json:"egress_interface,omitempty"` // primary egress interface name
	Rules           []string       `json:"rules,omitempty"`
	Ports           []TopologyPort `json:"ports,omitempty"`
	ActiveFlows     int64          `json:"active_flows"`
	TotalFlows      uint64         `json:"total_flows"`
	BlockedFlows    uint64         `json:"blocked_flows,omitzero"`
	MITMFlows       uint64         `json:"mitm_flows,omitzero"`
	UploadBytes     uint64         `json:"upload_bytes"`
	DownloadBytes   uint64         `json:"download_bytes"`
	UploadRateBPS   uint64         `json:"upload_rate_bps"`
	DownloadRateBPS uint64         `json:"download_rate_bps"`
	LatencyMS       float64        `json:"latency_ms,omitzero"`
}

type TopologyResponse struct {
	Schema     int            `json:"schema"`
	Generation uint32         `json:"generation"`
	Window     string         `json:"window"`
	ObservedAt time.Time      `json:"observed_at"`
	Nodes      []TopologyNode `json:"nodes"`
	Edges      []TopologyEdge `json:"edges"`

	// ContractedEdges replaces policy-adjacent edges when the policy column is hidden.
	ContractedEdges []TopologyEdge       `json:"contracted_edges,omitempty"`
	Interfaces      []TopologyInterface  `json:"interfaces,omitempty"`
	InboundProbes   *InboundProbeSummary `json:"inbound_probes,omitempty"`
}

type L7Timings struct {
	TLSMS        float64 `json:"tls_ms,omitzero"`
	PluginReqMS  float64 `json:"plugin_req_ms,omitzero"`
	DialMS       float64 `json:"dial_ms,omitzero"`
	TTFBMS       float64 `json:"ttfb_ms,omitzero"`
	PluginRespMS float64 `json:"plugin_resp_ms,omitzero"`
	TransferMS   float64 `json:"transfer_ms,omitzero"`
}

type L7Header struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Redacted bool   `json:"redacted,omitzero"`
	Length   int    `json:"length,omitzero"`
}

type L7HeaderDiff struct {
	Side   string `json:"side"`   // request, response
	Action string `json:"action"` // add, modify, remove
	Name   string `json:"name"`
}

type L7PluginStep struct {
	InstanceID    string         `json:"instance_id"`
	Type          string         `json:"type"`
	MatchedScope  string         `json:"matched_scope,omitempty"`
	DurationMS    float64        `json:"duration_ms"`
	Action        string         `json:"action"` // pass, rewrite, local_response, abort, error
	RewrittenURL  string         `json:"rewritten_url,omitempty"`
	LocalStatus   int            `json:"local_status,omitzero"`
	HeaderChanges []L7HeaderDiff `json:"header_changes,omitempty"`
	BodyAction    string         `json:"body_action,omitempty"` // none, replaced, transformed
	Error         string         `json:"error,omitempty"`
}

type L7WSFrame struct {
	Seq        uint64    `json:"seq"`
	Direction  string    `json:"direction"` // tx, rx
	Timestamp  time.Time `json:"timestamp"`
	Opcode     string    `json:"opcode"` // continuation, text, binary, close, ping, pong
	Fin        bool      `json:"fin"`
	PayloadLen int64     `json:"payload_len"`
	Preview    string    `json:"preview,omitempty"`
	Encoding   string    `json:"encoding,omitempty"` // utf8, base64
	Truncated  bool      `json:"truncated,omitzero"`
}

type L7GRPCInfo struct {
	Service         string  `json:"service,omitempty"`
	Method          string  `json:"method,omitempty"`
	Encoding        string  `json:"encoding,omitempty"`
	Status          string  `json:"status,omitempty"`
	Message         string  `json:"message,omitempty"`
	RequestFrames   int     `json:"request_frames"`
	ResponseFrames  int     `json:"response_frames"`
	RequestLengths  []int64 `json:"request_lengths,omitempty"`
	ResponseLengths []int64 `json:"response_lengths,omitempty"`
}

type L7Upstream struct {
	Outbound         string `json:"outbound,omitempty"`
	OriginalOutbound string `json:"original_outbound,omitempty"`
	Dialer           string `json:"dialer,omitempty"`
	Target           string `json:"target,omitempty"`
	Mark             uint32 `json:"mark,omitzero"`
	Direct           bool   `json:"direct,omitzero"`
	Reused           bool   `json:"reused,omitzero"`
	Policy           string `json:"policy,omitempty"`
}

type L7ClientInfo struct {
	SourceIP    string `json:"source_ip,omitempty"`
	SourcePort  int    `json:"source_port,omitzero"`
	MAC         string `json:"mac,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	PID         uint32 `json:"pid,omitzero"`
	ProcessName string `json:"process_name,omitempty"`
	IfIndex     uint32 `json:"ifindex,omitzero"`
}

type L7Exchange struct {
	ID               string        `json:"id"`
	FlowID           uint64        `json:"flow_id,string"`
	ConnectionID     string        `json:"connection_id,omitempty"`
	RequestID        string        `json:"request_id,omitempty"`
	StartedAt        time.Time     `json:"started_at"`
	DurationMS       float64       `json:"duration_ms"`
	Scheme           string        `json:"scheme"`   // http, https, ws, wss
	Protocol         string        `json:"protocol"` // HTTP/1.1, HTTP/2.0, HTTP/3.0
	Kind             string        `json:"kind"`     // http, websocket, grpc
	ALPN             string        `json:"alpn,omitempty"`
	SNI              string        `json:"sni,omitempty"`
	ConnectionHost   string        `json:"connection_host,omitempty"`
	RequestAuthority string        `json:"request_authority,omitempty"`
	Coalesced        bool          `json:"coalesced,omitzero"`
	Method           string        `json:"method"`
	URL              string        `json:"url"`
	Host             string        `json:"host"`
	Path             string        `json:"path"`
	Status           int           `json:"status"`
	Outcome          string        `json:"outcome"` // ok, error, aborted, local_response, upgraded
	ContentType      string        `json:"content_type,omitempty"`
	RequestBytes     int64         `json:"request_bytes"`
	ResponseBytes    int64         `json:"response_bytes"`
	HasRequestBody   bool          `json:"has_request_body,omitzero"`
	HasResponseBody  bool          `json:"has_response_body,omitzero"`
	PluginMutated    bool          `json:"plugin_mutated,omitzero"`
	LocalResponse    bool          `json:"local_response,omitzero"`
	TLSClientRandom  string        `json:"tls_client_random,omitempty"`
	Upstream         *L7Upstream   `json:"upstream,omitempty"`
	Client           *L7ClientInfo `json:"client,omitempty"`
	Error            string        `json:"error,omitempty"`
}

type L7ExchangeDetail struct {
	Schema                int            `json:"schema"`
	Exchange              L7Exchange     `json:"exchange"`
	Timings               L7Timings      `json:"timings"`
	RequestHeaders        []L7Header     `json:"request_headers"`
	ResponseHeaders       []L7Header     `json:"response_headers"`
	ResponseTrailers      []L7Header     `json:"response_trailers,omitempty"`
	PluginSteps           []L7PluginStep `json:"plugin_steps,omitempty"`
	RequestHeadIncomplete bool           `json:"request_head_incomplete,omitzero"`
	RequestBodyTruncated  bool           `json:"request_body_truncated,omitzero"`
	RequestBodyOmitted    string         `json:"request_body_omitted,omitempty"`
	ResponseBodyTruncated bool           `json:"response_body_truncated,omitzero"`
	ResponseBodyOmitted   string         `json:"response_body_omitted,omitempty"`
	WSRxBytes             uint64         `json:"ws_rx_bytes,omitzero"`
	WSTxBytes             uint64         `json:"ws_tx_bytes,omitzero"`
	WSRxFrames            uint64         `json:"ws_rx_frames,omitzero"`
	WSTxFrames            uint64         `json:"ws_tx_frames,omitzero"`
	WSFrames              []L7WSFrame    `json:"ws_frames,omitempty"`
	GRPC                  *L7GRPCInfo    `json:"grpc,omitempty"`
}

type L7Filter struct {
	FlowID      uint64    `json:"flow_id,string,omitzero"`
	Hosts       []string  `json:"hosts,omitempty"`
	Methods     []string  `json:"methods,omitempty"`
	Statuses    []int     `json:"statuses,omitempty"`
	StatusMin   int       `json:"status_min,omitzero"`
	StatusMax   int       `json:"status_max,omitzero"`
	Protocols   []string  `json:"protocols,omitempty"` // http, h2, h3, websocket, grpc
	Outbounds   []string  `json:"outbounds,omitempty"`
	Plugins     []string  `json:"plugins,omitempty"`
	MutatedOnly bool      `json:"mutated_only,omitzero"`
	Search      string    `json:"search,omitempty"`
	Window      string    `json:"window,omitempty"`
	Since       time.Time `json:"since,omitzero"`
	Until       time.Time `json:"until,omitzero"`
}

type L7QueryRequest struct {
	Filter L7Filter `json:"filter,omitzero"`
	Cursor string   `json:"cursor,omitempty"`
	Limit  int      `json:"limit,omitzero"`
}

type L7QueryResponse struct {
	Schema     int          `json:"schema"`
	ObservedAt time.Time    `json:"observed_at"`
	Exchanges  []L7Exchange `json:"exchanges"`
	Total      int          `json:"total"`
	NextCursor string       `json:"next_cursor,omitempty"`
}

type L7BodyPayload struct {
	ContentType     string `json:"content_type,omitempty"`
	ContentEncoding string `json:"content_encoding,omitempty"`
	Encoding        string `json:"encoding"` // utf8, base64
	Data            string `json:"data"`
	Decoded         bool   `json:"decoded,omitzero"`
	RawBytes        int64  `json:"raw_bytes"`
	CapturedBytes   int64  `json:"captured_bytes"`
	Truncated       bool   `json:"truncated,omitzero"`
	OmittedReason   string `json:"omitted_reason,omitempty"`
}

type L7BodyResponse struct {
	Schema   int            `json:"schema"`
	ID       string         `json:"id"`
	Request  *L7BodyPayload `json:"request,omitempty"`
	Response *L7BodyPayload `json:"response,omitempty"`
}

type InspectConfig struct {
	Enabled       bool     `json:"enabled"`
	Hosts         []string `json:"hosts,omitempty"`
	Ports         []int    `json:"ports,omitempty"`
	CaptureBody   bool     `json:"capture_body"`
	MaxBodyBytes  int64    `json:"max_body_bytes,omitzero"`
	RedactHeaders *bool    `json:"redact_headers,omitempty"`
}

// InspectUpdateRequest updates only the fields supplied by the caller.
type InspectUpdateRequest struct {
	Enabled       *bool    `json:"enabled,omitempty"`
	Hosts         []string `json:"hosts,omitzero"`
	AddHosts      []string `json:"add_hosts,omitempty"`
	RemoveHosts   []string `json:"remove_hosts,omitempty"`
	Ports         []int    `json:"ports,omitzero"`
	CaptureBody   *bool    `json:"capture_body,omitempty"`
	MaxBodyBytes  *int64   `json:"max_body_bytes,omitempty"`
	RedactHeaders *bool    `json:"redact_headers,omitempty"`
}

func (u InspectUpdateRequest) Apply(cfg InspectConfig) InspectConfig {
	if u.Enabled != nil {
		cfg.Enabled = *u.Enabled
	}
	if u.Hosts != nil {
		cfg.Hosts = slices.Clone(u.Hosts)
	}
	if len(u.AddHosts) > 0 {
		cfg.Hosts = slices.Clone(cfg.Hosts)
		for _, raw := range u.AddHosts {
			h := strings.TrimSpace(raw)
			if h == "" || slices.Contains(cfg.Hosts, h) {
				continue
			}
			cfg.Hosts = append(cfg.Hosts, h)
		}
	}
	if len(u.RemoveHosts) > 0 && len(cfg.Hosts) > 0 {
		removeSet := make(map[string]struct{}, len(u.RemoveHosts))
		for _, raw := range u.RemoveHosts {
			if h := strings.TrimSpace(raw); h != "" {
				removeSet[h] = struct{}{}
			}
		}
		if len(removeSet) > 0 {
			cfg.Hosts = slices.DeleteFunc(slices.Clone(cfg.Hosts), func(h string) bool {
				_, drop := removeSet[strings.TrimSpace(h)]
				return drop
			})
		}
	}
	if u.Ports != nil {
		cfg.Ports = slices.Clone(u.Ports)
	}
	if u.CaptureBody != nil {
		cfg.CaptureBody = *u.CaptureBody
	}
	if u.MaxBodyBytes != nil {
		cfg.MaxBodyBytes = *u.MaxBodyBytes
	}
	if u.RedactHeaders != nil {
		cfg.RedactHeaders = u.RedactHeaders
	}
	return cfg
}

type InspectStatus struct {
	Schema            int           `json:"schema"`
	MITMEnabled       bool          `json:"mitm_enabled"`
	Active            bool          `json:"active"`
	Config            InspectConfig `json:"config"`
	CapturedCount     int64         `json:"captured_count"`
	DroppedCount      uint64        `json:"dropped_count"`
	BudgetUsed        int64         `json:"budget_used"`
	BudgetLimit       int64         `json:"budget_limit"`
	OmittedCandidates int           `json:"omitted_candidates,omitzero"`
}

type KeylogStatus struct {
	Schema           int      `json:"schema"`
	Enabled          bool     `json:"enabled"`
	Legs             []string `json:"legs"` // mitm_downstream, mitm_upstream, proxy_outbound, dns_upstream
	FileConfigured   bool     `json:"file_configured"`
	FileActive       bool     `json:"file_active,omitzero"`
	FilePath         string   `json:"file_path,omitempty"`
	RingCapacity     int      `json:"ring_capacity"`
	RingUsed         int      `json:"ring_used"`
	RingBytes        int64    `json:"ring_bytes"`
	RingMaxBytes     int64    `json:"ring_max_bytes"`
	HandshakesTotal  uint64   `json:"handshakes_total"`
	LinesTotal       uint64   `json:"lines_total"`
	DroppedTotal     uint64   `json:"dropped_total"`
	FileDroppedTotal uint64   `json:"file_dropped_total,omitzero"`
	FileErrorsTotal  uint64   `json:"file_errors_total,omitzero"`
	ActiveStreams    int      `json:"active_streams,omitzero"`
	ActiveLeases     int      `json:"active_leases,omitzero"`
	LastError        string   `json:"last_error,omitempty"`
}

type KeylogUpdateRequest struct {
	Enabled *bool    `json:"enabled,omitempty"`
	Legs    []string `json:"legs,omitzero"`
	Purge   bool     `json:"purge,omitzero"`
}

type KeylogExportRequest struct {
	FlowID       uint64    `json:"flow_id,string,omitzero"`
	ConnID       string    `json:"conn_id,omitempty"`
	ClientRandom string    `json:"client_random,omitempty"`
	Legs         []string  `json:"legs,omitempty"`
	Since        time.Time `json:"since,omitzero"`
}

// KeylogStreamRequest configures POST /api/moon/keylog/stream.
type KeylogStreamRequest struct {
	FlowID       uint64    `json:"flow_id,string,omitzero"`
	ConnID       string    `json:"conn_id,omitempty"`
	ClientRandom string    `json:"client_random,omitempty"`
	Legs         []string  `json:"legs,omitempty"`
	Hosts        []string  `json:"hosts,omitempty"`
	Backfill     *bool     `json:"backfill,omitempty"` // default true
	Since        time.Time `json:"since,omitzero"`
	AutoEnable   bool      `json:"auto_enable,omitzero"`   // Acquire a stream-scoped capture lease; released automatically on disconnect.
	PurgeOnExit  bool      `json:"purge_on_exit,omitzero"` // With auto_enable, purge buffered secrets if releasing the last lease disables capture.
}

// KeylogStreamEvent is the JSON payload encoded inside each SSE frame on POST /api/moon/keylog/stream.
type KeylogStreamEvent keylogStreamEvent[string]

// KeylogStreamRecord transfers ownership of a daemon subscription line to its reader.
// Clear Line after writing or discarding the event. The SDK receives the same line as JSON text.
type KeylogStreamRecord keylogStreamEvent[[]byte]

type keylogStreamEvent[T string | []byte] struct {
	Seq          uint64        `json:"seq"`
	Epoch        string        `json:"epoch,omitempty"`
	Type         string        `json:"type"` // keylog, keylog_status, dropped, reload
	Timestamp    time.Time     `json:"timestamp"`
	Leg          string        `json:"leg,omitempty"`
	FlowID       uint64        `json:"flow_id,string,omitzero"`
	ConnID       string        `json:"conn_id,omitempty"`
	Host         string        `json:"host,omitempty"`
	ClientRandom string        `json:"client_random,omitempty"`
	Line         T             `json:"line,omitempty"`
	KeylogStatus *KeylogStatus `json:"keylog_status,omitempty"`
	Dropped      uint64        `json:"dropped,omitzero"`
	Reason       string        `json:"reason,omitempty"` // epoch_mismatch, evicted, overflow
}

// FlowClearResponse summarizes completed records removed by DELETE /api/moon/flows.
type FlowClearResponse struct {
	Schema       int `json:"schema"`
	ClearedFlows int `json:"cleared_flows"`
	ClearedDNS   int `json:"cleared_dns"`
}

// FlowExportRequest configures POST /api/moon/flows/export.
type FlowExportRequest struct {
	Filter FlowFilter `json:"filter,omitzero"`
	SortBy string     `json:"sort_by,omitempty"`
	Order  string     `json:"order,omitempty"`
	Limit  int        `json:"limit,omitzero"`
	Format string     `json:"format,omitempty"` // jsonl (default), csv
}

// L7ExportRequest configures POST /api/moon/l7/export.
type L7ExportRequest struct {
	Filter        L7Filter `json:"filter,omitzero"`
	ExchangeIDs   []string `json:"exchange_ids,omitzero"`
	Limit         int      `json:"limit,omitzero"`
	IncludeBodies bool     `json:"include_bodies,omitzero"`
	Format        string   `json:"format,omitempty"` // har (default), jsonl
}

type ObserveGeoIPCapability struct {
	Available    bool   `json:"available"`
	Source       string `json:"source"` // mmdb, geoip_dat, none
	DatabaseType string `json:"database_type,omitempty"`
	HasCity      bool   `json:"has_city"`
	HasCoords    bool   `json:"has_coords"`
	HasASN       bool   `json:"has_asn"`
	BuildEpoch   uint64 `json:"build_epoch,omitzero"`
}

type ObserveCapabilities struct {
	Schema                     int                    `json:"schema"`
	Generation                 uint32                 `json:"generation"`
	GeoIP                      ObserveGeoIPCapability `json:"geoip"`
	KernelFlowEventsSupported  bool                   `json:"kernel_flow_events_supported"`
	KernelFlowEventsConfigured bool                   `json:"kernel_flow_events_configured"`
	KernelFlowEventsEnabled    bool                   `json:"kernel_flow_events_enabled"`
	KernelFlowEventsError      string                 `json:"kernel_flow_events_error,omitempty"`
	FlowHistorySize            int                    `json:"flow_history_size"`
	MITMEnabled                bool                   `json:"mitm_enabled"`
	InspectEnabled             bool                   `json:"inspect_enabled"`
	KeylogEnabled              bool                   `json:"keylog_enabled"`
	Windows                    []string               `json:"windows"`
}

type ObserveSettingsRequest struct {
	KernelFlowEvents *bool `json:"kernel_flow_events,omitempty"`
}
