// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/keylog"
	log "github.com/sirupsen/logrus"
)

func (h *ObserveHub) findFlowByID(rawID string) (api.FlowRecord, bool, error) {
	id, err := parseFlowIDParam(rawID)
	if err != nil {
		return api.FlowRecord{}, false, err
	}
	flow, found := h.flowByID(id)
	return flow, found, nil
}

func (h *ObserveHub) flowByID(id uint64) (api.FlowRecord, bool) {
	var (
		cp    api.FlowRecord
		found bool
	)
	h.flowsMu.RLock()
	if entry := h.activeByID[id]; entry != nil {
		cp = entry.flow
		found = true
	} else if slot, ok := h.historySlotByID[id]; ok && slot >= 0 && slot < len(h.history) && h.history[slot] != nil && h.history[slot].FlowID == id {
		cp = *h.history[slot]
		found = true
	}
	h.flowsMu.RUnlock()
	if !found {
		return api.FlowRecord{}, false
	}
	cp = cloneFlowRecord(cp)
	cp.HasKeylog = h.Keylog.HasFlow(id)
	return cp, true
}

func parseFlowIDParam(raw string) (uint64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("%w: empty flow id", ErrObserveInvalid)
	}
	s = strings.TrimPrefix(s, "flow-")
	id, err := strconv.ParseUint(s, 10, 64)
	if err != nil || id == 0 {
		return 0, fmt.Errorf("%w: invalid flow id %q", ErrObserveInvalid, raw)
	}
	return id, nil
}

func (h *ObserveHub) Capabilities(ctx context.Context) (api.ObserveCapabilities, error) {
	if err := ctx.Err(); err != nil {
		return api.ObserveCapabilities{}, err
	}
	hooks := h.hooks.Load()
	caps := api.ObserveCapabilities{
		Schema:                     api.ObserveSchemaVersion,
		Generation:                 h.generation.Load(),
		GeoIP:                      h.Geo.Capability(),
		KernelFlowEventsConfigured: h.kernelEventsCfg.Load(),

		KeylogEnabled: h.Keylog != nil && h.Keylog.Enabled(),
		Windows: []string{
			api.TrafficWindow1m,
			api.TrafficWindow15m,
			api.TrafficWindow1h,
			api.TrafficWindow24h,
			api.ObserveWindowAll,
		},
	}
	h.kernelObsMu.Lock()
	caps.KernelFlowEventsEnabled = h.kernelObserveLive && h.kernelReaderReadyLocked()
	caps.KernelFlowEventsError = h.kernelIssue
	if !caps.KernelFlowEventsEnabled && h.kernelObserveLive && caps.KernelFlowEventsError == "" {
		caps.KernelFlowEventsError = "Kernel flow event reader stopped"
	}
	h.kernelObsMu.Unlock()
	h.flowsMu.RLock()
	caps.FlowHistorySize = h.histCap
	h.flowsMu.RUnlock()
	if hooks != nil {
		caps.KernelFlowEventsSupported = hooks.KernelFlowEventsSupported
		caps.MITMEnabled = hooks.MITMEnabled
		if hooks.InspectStatus != nil {
			if st, err := hooks.InspectStatus(ctx); err == nil {
				caps.MITMEnabled = st.MITMEnabled
				caps.InspectEnabled = st.Active
			}
		}
	}
	return caps, nil
}

func (h *ObserveHub) UpdateSettings(ctx context.Context, req api.ObserveSettingsRequest) (api.ObserveCapabilities, error) {
	if err := ctx.Err(); err != nil {
		return api.ObserveCapabilities{}, err
	}
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	if req.KernelFlowEvents != nil {
		hooks := h.hooks.Load()
		if *req.KernelFlowEvents && (hooks == nil || !hooks.KernelFlowEventsSupported) {
			return api.ObserveCapabilities{}, fmt.Errorf("%w: kernel flow events unsupported", ErrObserveConflict)
		}
		prev := h.kernelEventsCfg.Swap(*req.KernelFlowEvents)
		if err := h.reconcileKernelObserve(false); err != nil {
			h.kernelEventsCfg.Store(prev)
			return api.ObserveCapabilities{}, err
		}
	}
	return h.Capabilities(ctx)
}

func (h *ObserveHub) QueryFlows(ctx context.Context, req api.FlowQueryRequest) (api.FlowQueryResponse, error) {
	return h.queryFlowsPage(ctx, req, maxObserveFlowQueryLimit)
}

type flowQueryPosition struct {
	ID         uint64    `json:"id"`
	Time       time.Time `json:"time,omitzero"`
	Bytes      uint64    `json:"bytes,omitzero"`
	DurationMS int64     `json:"duration_ms,omitzero"`
}

type flowQueryCursor struct {
	ObservedAt time.Time         `json:"observed_at,omitzero"`
	SortBy     string            `json:"sort_by"`
	Order      string            `json:"order"`
	Position   flowQueryPosition `json:"position"`
}

// Encoded cursors contain only two timestamps, numeric positions and sort enums.
const maxFlowQueryCursorBytes = 512

func (h *ObserveHub) queryFlowsPage(ctx context.Context, req api.FlowQueryRequest, maxLimit int) (api.FlowQueryResponse, error) {
	if err := ctx.Err(); err != nil {
		return api.FlowQueryResponse{}, err
	}
	filter, err := CompileFlowFilter(req.Filter)
	if err != nil {
		return api.FlowQueryResponse{}, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}
	limit := req.Limit
	if limit <= 0 {
		limit = defaultObserveFlowQueryLimit
	}
	limit = min(limit, maxLimit)
	sortBy := strings.ToLower(strings.TrimSpace(req.SortBy))
	if sortBy == "" {
		sortBy = "updated_at"
	}
	switch sortBy {
	case "updated_at", "started_at", "bytes", "upload_bytes", "download_bytes", "duration_ms":
	default:
		return api.FlowQueryResponse{}, fmt.Errorf("%w: invalid sort_by %q", ErrObserveInvalid, req.SortBy)
	}
	order := strings.ToLower(strings.TrimSpace(req.Order))
	if order == "" {
		order = "desc"
	}
	if order != "desc" && order != "asc" {
		return api.FlowQueryResponse{}, fmt.Errorf("%w: invalid order %q", ErrObserveInvalid, req.Order)
	}
	var cursor flowQueryCursor
	durationQuery := sortBy == "duration_ms" || filter.minDurationMS > 0
	if req.Cursor != "" {
		if len(req.Cursor) > maxFlowQueryCursorBytes {
			return api.FlowQueryResponse{}, fmt.Errorf("%w: flow cursor too long", ErrObserveInvalid)
		}
		wire, err := base64.RawURLEncoding.DecodeString(req.Cursor)
		if err != nil || json.Unmarshal(wire, &cursor) != nil || cursor.SortBy != sortBy || cursor.Order != order || cursor.Position.ID == 0 || cursor.ObservedAt.IsZero() {
			return api.FlowQueryResponse{}, fmt.Errorf("%w: invalid flow cursor for the requested sort order", ErrObserveInvalid)
		}
	}

	snapshot := h.snapshotFlowsWithCoverage()
	if cursor.ObservedAt.After(snapshot.observedAt) {
		return api.FlowQueryResponse{}, fmt.Errorf("%w: flow cursor is in the future", ErrObserveInvalid)
	}
	now := snapshot.observedAt
	if durationQuery && req.Cursor != "" {
		now = cursor.ObservedAt
	}
	active, recent := snapshot.active, snapshot.recent
	for _, flow := range active {
		flow.DurationMS = flowDurationAt(flow, now)
	}
	seen := make(map[uint64]struct{}, len(active)+len(recent))
	matched := make([]*api.FlowRecord, 0, len(active)+len(recent))
	activeMatched := 0
	needKeylog := filter.HasKeylogPredicates()

	appendIfMatched := func(list []*api.FlowRecord) {
		for _, f := range list {
			if f == nil || durationQuery && f.StartedAt.After(now) {
				continue
			}
			if f.FlowID != 0 {
				if _, dup := seen[f.FlowID]; dup {
					continue
				}
				seen[f.FlowID] = struct{}{}
			}
			cand := f
			if needKeylog || f.ClosedAt.After(now) {
				cp := *f
				cp.DurationMS = flowDurationAt(f, now)
				if needKeylog {
					cp.HasKeylog = h.Keylog.HasFlow(cp.FlowID)
				}
				cand = &cp
			}
			if !filter.MatchFlowWithStoreAt(cand, h.L7Store, now) {
				continue
			}
			if strings.EqualFold(cand.State, "active") {
				activeMatched++
			}
			matched = append(matched, cand)
		}
	}
	appendIfMatched(active)
	appendIfMatched(recent)

	position := func(f *api.FlowRecord) flowQueryPosition {
		p := flowQueryPosition{ID: f.FlowID}
		switch sortBy {
		case "started_at":
			p.Time = f.StartedAt.UTC()
		case "bytes":
			p.Bytes = f.UploadBytes + f.DownloadBytes
		case "upload_bytes":
			p.Bytes = f.UploadBytes
		case "download_bytes":
			p.Bytes = f.DownloadBytes
		case "duration_ms":
			p.DurationMS = f.DurationMS
		default:
			p.Time = f.UpdatedAt.UTC()
		}
		return p
	}
	compare := func(a, b flowQueryPosition) int {
		c := cmp.Or(a.Time.Compare(b.Time), cmp.Compare(a.Bytes, b.Bytes), cmp.Compare(a.DurationMS, b.DurationMS), cmp.Compare(a.ID, b.ID))
		if order == "desc" {
			return -c
		}
		return c
	}
	slices.SortFunc(matched, func(a, b *api.FlowRecord) int {
		return compare(position(a), position(b))
	})

	startIdx := 0
	if req.Cursor != "" {
		startIdx = sort.Search(len(matched), func(i int) bool {
			return compare(position(matched[i]), cursor.Position) > 0
		})
	}
	endIdx := min(len(matched), startIdx+limit)
	page := make([]api.FlowRecord, endIdx-startIdx)
	for i := range page {
		page[i] = cloneFlowRecord(*matched[startIdx+i])
		if !needKeylog {
			page[i].HasKeylog = h.Keylog.HasFlow(page[i].FlowID)
		}
	}

	var nextCursor string
	if endIdx < len(matched) && len(page) > 0 {
		wire, err := json.Marshal(flowQueryCursor{ObservedAt: now, SortBy: sortBy, Order: order, Position: position(matched[endIdx-1])})
		if err != nil {
			return api.FlowQueryResponse{}, fmt.Errorf("encode flow cursor: %w", err)
		}
		nextCursor = base64.RawURLEncoding.EncodeToString(wire)
	}

	return api.FlowQueryResponse{
		Schema:     api.ObserveSchemaVersion,
		Generation: h.generation.Load(),
		ObservedAt: now,
		Flows:      page,
		Total:      len(matched),
		Active:     activeMatched,
		NextCursor: nextCursor,
	}, nil
}

func (h *ObserveHub) findRelatedFlows(target api.FlowRecord, limit int) []api.FlowRecord {
	if h == nil || limit <= 0 {
		return nil
	}
	targetMAC := normalizeMACFilter(target.MAC)
	targetSrcIP := normalizeIPString(target.SourceIP)
	if targetMAC == "" && targetSrcIP == "" {
		return nil
	}
	targetHost := normalizeDNSName(firstNonEmpty(target.Domain, target.SNI))
	targetDstIP := normalizeIPString(target.DestIP)
	if targetHost == "" && targetDstIP == "" {
		return nil
	}

	active, recent := h.snapshotFlows()
	seen := make(map[uint64]struct{}, 16)
	if target.FlowID != 0 {
		seen[target.FlowID] = struct{}{}
	}
	matched := make([]*api.FlowRecord, 0, limit)
	checkList := func(list []*api.FlowRecord) {
		for _, cand := range list {
			if cand == nil || (target.FlowID != 0 && cand.FlowID == target.FlowID) {
				continue
			}
			if cand.FlowID != 0 {
				if _, dup := seen[cand.FlowID]; dup {
					continue
				}
			}
			// Same client (client_mac || source_ip)
			sameClient := false
			if targetMAC != "" && cand.MAC != "" {
				sameClient = normalizeMACFilter(cand.MAC) == targetMAC
			} else if targetSrcIP != "" && cand.SourceIP != "" {
				sameClient = normalizeIPString(cand.SourceIP) == targetSrcIP
			}
			if !sameClient {
				continue
			}
			// Same destination (domain || dest_ip)
			candHost := normalizeDNSName(firstNonEmpty(cand.Domain, cand.SNI))
			sameDest := (targetHost != "" && candHost == targetHost) ||
				(targetDstIP != "" && normalizeIPString(cand.DestIP) == targetDstIP)
			if !sameDest {
				continue
			}
			if cand.FlowID != 0 {
				seen[cand.FlowID] = struct{}{}
			}
			matched = append(matched, cand)
		}
	}
	checkList(active)
	checkList(recent)

	if len(matched) == 0 {
		return nil
	}
	slices.SortFunc(matched, func(a, b *api.FlowRecord) int {
		if c := b.UpdatedAt.Compare(a.UpdatedAt); c != 0 {
			return c
		}
		if c := b.StartedAt.Compare(a.StartedAt); c != 0 {
			return c
		}
		return cmp.Compare(b.FlowID, a.FlowID)
	})
	out := make([]api.FlowRecord, min(len(matched), limit))
	for i := range out {
		out[i] = cloneFlowRecord(*matched[i])
		out[i].HasKeylog = h.Keylog.HasFlow(out[i].FlowID)
	}
	return out
}

func (h *ObserveHub) Flow(ctx context.Context, id string) (api.FlowDetailResponse, error) {
	if err := ctx.Err(); err != nil {
		return api.FlowDetailResponse{}, err
	}
	flow, ok, err := h.findFlowByID(id)
	if err != nil {
		return api.FlowDetailResponse{}, err
	}
	if !ok {
		return api.FlowDetailResponse{}, fmt.Errorf("%w: flow %q", ErrObserveNotFound, id)
	}
	var l7 []api.L7Exchange
	if h.L7Store != nil {
		l7 = h.L7Store.ByFlow(flow.FlowID, 64)
		for i := range l7 {
			h.projectExchangeKeylog(&l7[i])
		}
	}
	var dnsQueries []api.DNSQueryRecord
	if h.DNSStore != nil {
		dnsQueries = h.DNSStore.CorrelateFlow(flow, 8)
		if len(dnsQueries) > 0 && flow.DNSCount == 0 {
			flow.DNSCount = len(dnsQueries)
			if flow.DNSUpstream == "" {
				flow.DNSUpstream = dnsQueries[0].Upstream
			}
			if flow.DNSRCode == "" {
				flow.DNSRCode = dnsQueries[0].RCode
			}
			if flow.DNSMS == 0 && dnsQueries[0].DurationMS > 0 {
				flow.DNSMS = dnsQueries[0].DurationMS
			}
		}
	}
	var domainEvidence []api.DomainEvidenceRecord
	if hooks := h.hooks.Load(); hooks != nil && hooks.DomainEvidence != nil && flow.DestIP != "" {
		if addr, parseErr := netip.ParseAddr(flow.DestIP); parseErr == nil {
			domainEvidence = hooks.DomainEvidence(addr.Unmap())
		}
	}

	h.flowsMu.RLock()
	dialTarget := h.dialTargets[flow.FlowID]
	h.flowsMu.RUnlock()
	if dialTarget == "" && len(l7) > 0 && l7[0].Upstream != nil {
		dialTarget = l7[0].Upstream.Target
	}

	inIface := flow.IngressInterface
	if inIface == "" && flow.IngressIfIndex > 0 {
		inIface = h.resolveInterfaceName(flow.IngressIfIndex)
	}
	var physInIface string
	if flow.PhysicalIfIndex > 0 {
		physInIface = h.resolveInterfaceName(flow.PhysicalIfIndex)
	}
	bridgePort := flow.BridgePort
	if bridgePort == "" && flow.BridgePortIfIndex > 0 {
		bridgePort = h.resolveInterfaceName(flow.BridgePortIfIndex)
	}
	if bridgePort == "" {
		bridgePort = physInIface
	}
	egressIface := flow.EgressInterface
	if egressIface == "" && flow.EgressIfIndex > 0 {
		egressIface = h.resolveInterfaceName(flow.EgressIfIndex)
	}
	networkCtx := &api.FlowNetworkContext{
		Direction:         flowDirection(&flow),
		InInterface:       inIface,
		PhysInInterface:   physInIface,
		IfIndex:           flow.IngressIfIndex,
		PhysInIf:          flow.PhysicalIfIndex,
		BridgePort:        bridgePort,
		BridgePortIfIndex: cmp.Or(flow.BridgePortIfIndex, flow.PhysicalIfIndex),
		BridgeVLAN:        flow.BridgeVLAN,
		EgressInterface:   egressIface,
		EgressIfIndex:     flow.EgressIfIndex,
		NATDestIP:         flow.NATDestIP,
		NATDestPort:       flow.NATDestPort,
		Mark:              flow.Mark,
		DSCP:              flow.DSCP,
		IPVersion:         flow.IPVersion,
		Origin:            flow.Origin,
		OriginalOutbound:  flow.OriginalOutbound,
		DialTarget:        dialTarget,
		Failover:          flow.OriginalOutbound != "" && flow.Outbound != "" && !strings.EqualFold(flow.OriginalOutbound, flow.Outbound),
	}

	var keylogSummary *api.FlowKeylogSummary
	if h.Keylog != nil {
		ks := h.Keylog.FlowSummary(flow.FlowID)
		keylogSummary = &api.FlowKeylogSummary{
			Available:      ks.Available,
			HandshakeCount: ks.HandshakeCount,
			Legs:           ks.Legs,
			ClientRandoms:  ks.ClientRandoms,
		}
		flow.HasKeylog = ks.Available
	}

	relatedFlows := h.findRelatedFlows(flow, 8)
	observedAt := time.Now()
	flow.DurationMS = flowDurationAt(&flow, observedAt)
	for i := range relatedFlows {
		relatedFlows[i].DurationMS = flowDurationAt(&relatedFlows[i], observedAt)
	}
	return api.FlowDetailResponse{
		Schema:         api.ObserveSchemaVersion,
		Generation:     h.generation.Load(),
		ObservedAt:     observedAt,
		Flow:           flow,
		L7Exchanges:    l7,
		DNSQueries:     dnsQueries,
		DomainEvidence: domainEvidence,
		Network:        networkCtx,
		Keylog:         keylogSummary,
		RelatedFlows:   relatedFlows,
	}, nil
}

func (h *ObserveHub) QueryDNS(ctx context.Context, req api.DNSQueryRequest) (api.DNSQueryResponse, error) {
	if err := ctx.Err(); err != nil {
		return api.DNSQueryResponse{}, err
	}
	if h.DNSStore == nil {
		return api.DNSQueryResponse{
			Schema:     api.ObserveSchemaVersion,
			ObservedAt: time.Now(),
			Queries:    []api.DNSQueryRecord{},
		}, nil
	}
	resp, err := h.DNSStore.Query(req, time.Now())
	if err != nil {
		return api.DNSQueryResponse{}, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}
	return resp, nil
}

func (h *ObserveHub) ExplainFlow(ctx context.Context, id string, req api.FlowExplainRequest) (api.FlowExplainResponse, error) {
	if err := ctx.Err(); err != nil {
		return api.FlowExplainResponse{}, err
	}
	flow, ok, err := h.findFlowByID(id)
	if err != nil {
		return api.FlowExplainResponse{}, err
	}
	if !ok {
		return api.FlowExplainResponse{}, fmt.Errorf("%w: flow %q", ErrObserveNotFound, id)
	}
	flow.DurationMS = flowDurationAt(&flow, time.Now())

	if flowDirection(&flow) == "inbound" {
		return api.FlowExplainResponse{}, fmt.Errorf("%w: rule replay is unavailable for inbound WAN flows", ErrObserveInvalid)
	}

	hooks := h.hooks.Load()
	if hooks == nil || hooks.Explain == nil {
		return api.FlowExplainResponse{}, fmt.Errorf("%w: explain engine unavailable", ErrObserveUnavailable)
	}

	var origGen uint32
	if flow.Rule != nil {
		origGen = flow.Rule.Generation
	}
	curGen := hooks.Generation
	if curGen == 0 {
		curGen = h.generation.Load()
	}
	drifted := origGen != 0 && curGen != 0 && origGen != curGen

	var latestL7 *api.L7Exchange
	var pluginSteps []api.L7PluginStep
	if h.L7Store != nil {
		if exs := h.L7Store.ByFlow(flow.FlowID, 1); len(exs) > 0 {
			latestL7 = &exs[0]
			if detail, ok := h.L7Store.Get(exs[0].ID); ok {
				pluginSteps = detail.PluginSteps
			}
		}
	}

	allowPolicy := !drifted
	if allowPolicy && flow.Rule != nil && flow.Rule.Policy != "" && hooks.HasPolicy != nil {
		allowPolicy = hooks.HasPolicy(flow.Rule.Policy)
	}

	explainReq := buildExplainRequestFromFlow(&flow, req, allowPolicy, latestL7)
	explainResp, err := hooks.Explain(ctx, explainReq)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrObserveUnavailable) {
			return api.FlowExplainResponse{}, err
		}
		return api.FlowExplainResponse{}, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}

	return api.FlowExplainResponse{
		Schema:             api.ObserveSchemaVersion,
		FlowID:             flow.ID,
		OriginalGeneration: origGen,
		CurrentGeneration:  curGen,
		Drifted:            drifted,
		OriginalRule:       cloneRuleAttribution(flow.Rule),
		Flow:               flow,
		Explain:            &explainResp,
		L7PluginSteps:      pluginSteps,
	}, nil
}

func buildExplainRequestFromFlow(flow *api.FlowRecord, req api.FlowExplainRequest, allowPolicy bool, latestL7 *api.L7Exchange) api.ExplainRequest {
	dctx := api.DiagnosticContext{
		Origin:   flow.Origin,
		SourceIP: flow.SourceIP,
		MAC:      flow.MAC,
	}
	if flow.SourcePort > 0 {
		dctx.SourcePort = new(flow.SourcePort)
	}
	if flow.IfIndex > 0 {
		dctx.IfIndex = new(flow.IfIndex)
	} else if flow.Interface != "" {
		dctx.Interface = flow.Interface
	}
	if flow.PhysicalIfIndex > 0 {
		dctx.PhysicalIfIndex = new(flow.PhysicalIfIndex)
	}
	if flow.ProcessName != "" && (flow.Origin == "" || strings.EqualFold(flow.Origin, "local") || strings.EqualFold(flow.Origin, "daemon")) {
		dctx.ProcessName = new(flow.ProcessName)
	}
	if flow.DSCP > 0 {
		dctx.DSCP = new(flow.DSCP)
	}
	if allowPolicy && flow.Rule != nil && flow.Rule.Policy != "" {
		dctx.Policy = flow.Rule.Policy
	}

	dflow := api.DiagnosticFlow{
		Protocol: flow.Protocol,
		Destination: api.DiagnosticTarget{
			IP:     flow.DestIP,
			Domain: flow.Domain,
			Port:   flow.DestPort,
		},
	}
	sni := flow.SNI
	if sni == "" && latestL7 != nil && latestL7.SNI != "" {
		sni = latestL7.SNI
	}
	if sni == "" && flow.Domain != "" && (strings.EqualFold(flow.L7Protocol, "h3") || strings.EqualFold(flow.Protocol, "udp") || (latestL7 != nil && strings.EqualFold(latestL7.Scheme, "https"))) {
		sni = flow.Domain
	}
	if sni != "" {
		dflow.SNI = new(sni)
	}
	if latestL7 != nil && latestL7.URL != "" {
		if u, err := url.Parse(latestL7.URL); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil {
			dflow.HTTP = &api.DiagnosticHTTP{
				URL:    u.String(),
				Method: latestL7.Method,
				Host:   latestL7.Host,
			}
		}
	}

	return api.ExplainRequest{
		Kind:    "flow",
		Context: dctx,
		Flow:    dflow,
		Compare: req.Compare,
		Detail:  req.Detail,
	}
}

func (h *ObserveHub) Stats(ctx context.Context, req api.ObserveStatsRequest) (api.ObserveStatsResponse, error) {
	if err := ctx.Err(); err != nil {
		return api.ObserveStatsResponse{}, err
	}
	filter, err := CompileFlowFilter(req.Filter)
	if err != nil {
		return api.ObserveStatsResponse{}, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}
	snapshot := h.snapshotFlowsWithCoverage()
	var nodeLocs []api.NodeGeo
	if h.Geo != nil {
		nodeLocs = h.Geo.NodeLocations()
	}
	resp, err := h.Aggregator.buildStatsWithFilter(req, filter, h.L7Store, h.DNSStore, h.Keylog, snapshot.active, snapshot.recent, snapshot.discarded, nodeLocs, h.generation.Load(), snapshot.observedAt)
	if err != nil {
		return api.ObserveStatsResponse{}, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}
	resp.CompletedThrough = snapshot.completedThrough
	resp.KernelFlowEventsSince = h.kernelCoverageStart()
	resp.InboundProbes = h.readInboundProbes()
	return resp, nil
}

func (h *ObserveHub) Topology(ctx context.Context, req api.TopologyRequest) (api.TopologyResponse, error) {
	if err := ctx.Err(); err != nil {
		return api.TopologyResponse{}, err
	}
	filter, err := CompileFlowFilter(req.Filter)
	if err != nil {
		return api.TopologyResponse{}, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}
	rawWin := strings.TrimSpace(req.Window)
	if rawWin == "" && filter != nil && filter.window != "" {
		rawWin = filter.window
	}
	normWin, _, _, _, err := api.NormalizeObserveWindow(rawWin)
	if err != nil {
		return api.TopologyResponse{}, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}
	now := time.Now()
	var sticky *topologyStickiness
	if key, keyErr := topologyRequestKey(req, normWin); keyErr == nil {
		sticky = h.topologySticky.Get(key, now)
	}
	active, recent := h.snapshotFlows()
	var nodeHealth map[string]ObserveNodeHealth
	if hooks := h.hooks.Load(); hooks != nil && hooks.NodeHealth != nil {
		nodeHealth = hooks.NodeHealth()
	}
	resp, _, err := buildObserveTopologyWithFilter(req, filter, h.L7Store, h.Keylog, sticky, nodeHealth, h.readInterfaceSnapshot(), h.readInboundProbes(), active, recent, h.generation.Load(), now)
	if err != nil {
		return api.TopologyResponse{}, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}
	return resp, nil
}

func (h *ObserveHub) QueryL7(ctx context.Context, req api.L7QueryRequest) (api.L7QueryResponse, error) {
	if err := ctx.Err(); err != nil {
		return api.L7QueryResponse{}, err
	}
	if h.L7Store == nil {
		return api.L7QueryResponse{Schema: api.ObserveSchemaVersion, ObservedAt: time.Now(), Exchanges: []api.L7Exchange{}}, nil
	}
	resp, err := h.L7Store.Query(req, time.Now())
	if err != nil {
		return api.L7QueryResponse{}, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}
	for i := range resp.Exchanges {
		h.projectExchangeKeylog(&resp.Exchanges[i])
	}
	return resp, nil
}

func (h *ObserveHub) projectExchangeKeylog(ex *api.L7Exchange) {
	if ex.TLSClientRandom != "" && !h.Keylog.HasClientRandom(ex.TLSClientRandom) {
		ex.TLSClientRandom = ""
	}
}

func (h *ObserveHub) L7Exchange(ctx context.Context, id string) (api.L7ExchangeDetail, error) {
	if err := ctx.Err(); err != nil {
		return api.L7ExchangeDetail{}, err
	}
	if strings.TrimSpace(id) == "" {
		return api.L7ExchangeDetail{}, fmt.Errorf("%w: empty exchange id", ErrObserveInvalid)
	}
	if h.L7Store == nil {
		return api.L7ExchangeDetail{}, fmt.Errorf("%w: exchange %q", ErrObserveNotFound, id)
	}
	detail, ok := h.L7Store.Get(id)
	if !ok {
		return api.L7ExchangeDetail{}, fmt.Errorf("%w: exchange %q", ErrObserveNotFound, id)
	}
	h.projectExchangeKeylog(&detail.Exchange)
	return detail, nil
}

func (h *ObserveHub) L7Body(ctx context.Context, id string) (api.L7BodyResponse, error) {
	if err := ctx.Err(); err != nil {
		return api.L7BodyResponse{}, err
	}
	if strings.TrimSpace(id) == "" {
		return api.L7BodyResponse{}, fmt.Errorf("%w: empty exchange id", ErrObserveInvalid)
	}
	if h.L7Store == nil {
		return api.L7BodyResponse{}, fmt.Errorf("%w: exchange %q", ErrObserveNotFound, id)
	}
	resp, ok, err := h.L7Store.GetBody(ctx, id)
	if err != nil {
		return api.L7BodyResponse{}, err
	}
	if !ok {
		return api.L7BodyResponse{}, fmt.Errorf("%w: exchange %q", ErrObserveNotFound, id)
	}
	return resp, nil
}

func (h *ObserveHub) InspectStatus(ctx context.Context) (api.InspectStatus, error) {
	if err := ctx.Err(); err != nil {
		return api.InspectStatus{}, err
	}
	var st api.InspectStatus
	st.Schema = api.ObserveSchemaVersion
	if hooks := h.hooks.Load(); hooks != nil {
		st.MITMEnabled = hooks.MITMEnabled
		if hooks.InspectStatus != nil {
			got, err := hooks.InspectStatus(ctx)
			if err != nil {
				return api.InspectStatus{}, err
			}
			st = got
			st.Schema = api.ObserveSchemaVersion
		}
	}
	if h.L7Store != nil {
		captured, dropped, used, limit := h.L7Store.Stats()
		st.CapturedCount = captured
		st.DroppedCount = dropped
		st.BudgetUsed = used
		st.BudgetLimit = limit
	}
	return st, nil
}

func (h *ObserveHub) UpdateInspect(ctx context.Context, cfg api.InspectUpdateRequest) (api.InspectStatus, error) {
	if err := ctx.Err(); err != nil {
		return api.InspectStatus{}, err
	}
	hooks := h.hooks.Load()
	if hooks == nil || hooks.UpdateInspect == nil {
		return api.InspectStatus{}, fmt.Errorf("%w: MITM inspect control unavailable", ErrObserveUnavailable)
	}
	if cfg.Enabled == nil && cfg.Hosts == nil && len(cfg.AddHosts) == 0 && len(cfg.RemoveHosts) == 0 &&
		cfg.Ports == nil && cfg.CaptureBody == nil && cfg.MaxBodyBytes == nil && cfg.RedactHeaders == nil {
		return api.InspectStatus{}, fmt.Errorf("%w: at least one inspect field is required", ErrObserveInvalid)
	}
	if cfg.Enabled != nil && *cfg.Enabled && hooks.InspectStatus == nil && !hooks.MITMEnabled {
		return api.InspectStatus{}, fmt.Errorf("%w: mitm is disabled in configuration", ErrObserveConflict)
	}
	st, err := hooks.UpdateInspect(ctx, cfg)
	if err != nil {
		return api.InspectStatus{}, err
	}
	// The control-plane hook publishes the capture gate inside its policy transaction.
	st.Schema = api.ObserveSchemaVersion
	if h.L7Store != nil {
		captured, dropped, used, limit := h.L7Store.Stats()
		st.CapturedCount = captured
		st.DroppedCount = dropped
		st.BudgetUsed = used
		st.BudgetLimit = limit
	}
	return st, nil
}

func (h *ObserveHub) KeylogStatus(ctx context.Context) (api.KeylogStatus, error) {
	if err := ctx.Err(); err != nil {
		return api.KeylogStatus{}, err
	}
	if h.Keylog == nil {
		return api.KeylogStatus{Schema: api.ObserveSchemaVersion, Legs: []string{}}, nil
	}
	return keylogStatusToAPI(h.Keylog.Status()), nil
}

func (h *ObserveHub) UpdateKeylog(ctx context.Context, req api.KeylogUpdateRequest) (api.KeylogStatus, error) {
	if err := ctx.Err(); err != nil {
		return api.KeylogStatus{}, err
	}
	if h.Keylog == nil {
		return api.KeylogStatus{}, fmt.Errorf("%w: keylog manager unavailable", ErrObserveUnavailable)
	}
	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()
	base := h.Keylog.BaseConfig()
	next := keylog.Config{
		Enabled:        base.Enabled,
		Legs:           base.Legs,
		FilePath:       base.FilePath,
		MaxFileMB:      base.MaxFileMB,
		MaxBackups:     base.MaxBackups,
		MaxAgeDays:     base.MaxAgeDays,
		RingCapacity:   base.RingCapacity,
		RingMaxBytes:   base.RingMaxBytes,
		PurgeOnDisable: req.Purge,
	}
	if req.Enabled != nil {
		next.Enabled = *req.Enabled
	}
	if req.Legs != nil && len(req.Legs) == 0 {
		return api.KeylogStatus{}, fmt.Errorf("%w: select at least one leg, or disable key logging", ErrObserveInvalid)
	}
	if len(req.Legs) > 0 {
		mask, err := keylog.ParseLegs(req.Legs)
		if err != nil {
			return api.KeylogStatus{}, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
		}
		next.Legs = mask
	}
	configure := h.Keylog.Configure
	if req.Enabled != nil && !*req.Enabled {
		configure = h.Keylog.Disable
	}
	if err := configure(next); err != nil {
		log.WithError(err).Warn("Could not apply Moon keylog settings")
		return api.KeylogStatus{}, fmt.Errorf("%w: could not apply keylog settings", ErrObserveUnavailable)
	}
	if req.Purge && next.Enabled {
		h.Keylog.Clear()
	}
	return keylogStatusToAPI(h.Keylog.Status()), nil
}

func (h *ObserveHub) ClearKeylog(ctx context.Context) (api.KeylogStatus, error) {
	if err := ctx.Err(); err != nil {
		return api.KeylogStatus{}, err
	}
	if h.Keylog == nil {
		return api.KeylogStatus{}, fmt.Errorf("%w: keylog manager unavailable", ErrObserveUnavailable)
	}
	h.Keylog.Clear()
	return keylogStatusToAPI(h.Keylog.Status()), nil
}

func (h *ObserveHub) ExportKeylog(ctx context.Context, req api.KeylogExportRequest) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h.Keylog == nil {
		return nil, fmt.Errorf("%w: keylog manager unavailable", ErrObserveUnavailable)
	}
	filter := keylog.ExportFilter{
		FlowID:       req.FlowID,
		ConnID:       req.ConnID,
		ClientRandom: req.ClientRandom,
		Since:        req.Since,
	}
	if len(req.Legs) > 0 {
		mask, err := keylog.ParseLegs(req.Legs)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
		}
		filter.Leg = mask
	}
	return h.Keylog.Export(filter), nil
}

func keylogStatusToAPI(st keylog.Status) api.KeylogStatus {
	legs := st.Legs
	if legs == nil {
		legs = []string{}
	}
	return api.KeylogStatus{
		Schema:           api.ObserveSchemaVersion,
		Enabled:          st.Enabled,
		Legs:             legs,
		FileConfigured:   st.FilePath != "",
		FileActive:       st.FileActive,
		FilePath:         st.FilePath,
		RingCapacity:     st.RingCapacity,
		RingUsed:         st.Handshakes,
		RingBytes:        st.RingBytes,
		RingMaxBytes:     st.RingMaxBytes,
		HandshakesTotal:  st.HandshakesSeen,
		LinesTotal:       st.TotalLines,
		DroppedTotal:     st.DroppedInvalid + st.Evicted,
		FileDroppedTotal: st.FileDropped,
		FileErrorsTotal:  st.FileErrors,
		ActiveStreams:    st.ActiveStreams,
		ActiveLeases:     st.ActiveLeases,
		LastError:        st.LastError,
	}
}
