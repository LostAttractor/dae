// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/keylog"
)

const (
	defaultTopologyMaxNodes        = 96
	maxTopologyNodes               = 500
	topologyPrimaryColumns         = 4
	minTopologyColumnNodes         = 4
	defaultMinInboundTopologyNodes = 24
	maxTopologyColumnNodes         = 200
	maxTopologyNodePorts           = 4
	maxTopologyEdgePorts           = 4
	maxTopologyNodeTags            = 4
	maxTopologyEdgeRules           = 3
	topologyScoreDecayTauSec       = 45.0
	topologyIncumbentDwell         = 30 * time.Second
	topologyIncumbentBonusFactor   = 1.40
	topologyStickyStoreMaxEntries  = 64
	topologyStickyStoreTTL         = 2 * time.Minute
)

const (
	topologyDatapathKernel uint8 = 1 << iota
	topologyDatapathUserspace
	topologyDatapathMITM
)

type topologyPortKey struct {
	port     int
	protocol string
}

type topologyPortAcc struct {
	port       int
	protocol   string
	l7         string
	l7Priority int
	flows      uint64
	active     int64
}

type topologyNodeAcc struct {
	node         api.TopologyNode
	l7Flows      uint64
	lastSeen     time.Time
	decayedFlows float64
	decayedBytes float64
	rankTier     uint8
	rankScore    float64

	// Source / directional interface metadata
	clientSets   map[string]struct{}
	sourceIPs    map[string]uint64
	ifaces       map[string]uint64
	bridgePorts  map[string]uint64
	bridgeVLANs  map[int]uint64
	egressIfaces map[string]uint64

	// Outbound metadata
	outGroup  string
	datapaths uint8

	// Destination / MITM metadata
	ports map[topologyPortKey]*topologyPortAcc
	rules map[string]uint64
}

type topologyEdgeKey struct {
	source string
	target string
}

// ObserveNodeHealth conveys live dialer/group health and latency to topology builders.
type ObserveNodeHealth struct {
	Health    string // healthy, warning, degraded, unknown
	LatencyMS float64
}

type topologyEdgeAcc struct {
	edge         api.TopologyEdge
	ruleCounts   map[string]uint64
	ports        map[topologyPortKey]*topologyPortAcc
	ifaces       map[string]uint64
	bridgePorts  map[string]uint64
	egressIfaces map[string]uint64
	latencySum   float64
	latencyCount uint64
}

var topologyColumns = [...]string{"source", "policy", "mitm", "outbound", "destination"}

type topologyBucketIncumbents struct {
	updated time.Time
	entries map[string]topologyIncumbentEntry
}

type topologyIncumbentEntry struct {
	promotedAt time.Time
	lastSeenAt time.Time
}

// topologyStickiness retains recently uncollapsed Top-N incumbents per bucket
// ("inbound" or column) for a single (window, filter, limits) topology view so
// fleeting 1-2s bursts do not bounce established cards into collapsed:*.
type topologyStickiness struct {
	mu         sync.Mutex
	lastUsed   time.Time // protected by topologyStickyStore.mu
	incumbents map[string]topologyBucketIncumbents
}

func newTopologyStickiness(now time.Time) *topologyStickiness {
	return &topologyStickiness{
		lastUsed:   now,
		incumbents: make(map[string]topologyBucketIncumbents, len(topologyColumns)+1),
	}
}

func (s *topologyStickiness) bucketSnapshot(bucket string) map[string]topologyIncumbentEntry {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// recordKept replaces the map, so readers can keep this snapshot.
	return s.incumbents[bucket].entries
}

func (s *topologyStickiness) recordKept(bucket string, kept []*topologyNodeAcc, now time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	last := s.incumbents[bucket]
	if now.Before(last.updated) {
		return
	}
	prev := last.entries
	next := make(map[string]topologyIncumbentEntry, len(kept))
	for _, acc := range kept {
		id := acc.node.ID
		if prevEntry, ok := prev[id]; ok && now.Sub(prevEntry.lastSeenAt) < topologyIncumbentDwell {
			next[id] = topologyIncumbentEntry{
				promotedAt: prevEntry.promotedAt,
				lastSeenAt: now,
			}
		} else {
			next[id] = topologyIncumbentEntry{
				promotedAt: now,
				lastSeenAt: now,
			}
		}
	}
	// Briefly retain incumbents that temporarily disappeared for less than dwell
	// (capped tightly to keep memory bounded).
	const maxRetainedPerBucket = maxTopologyColumnNodes * 2
	var absent []string
	for id, entry := range prev {
		if _, present := next[id]; !present && now.Sub(entry.lastSeenAt) < topologyIncumbentDwell {
			absent = append(absent, id)
		}
	}
	if len(next)+len(absent) > maxRetainedPerBucket {
		slices.SortFunc(absent, func(a, b string) int {
			return cmp.Or(prev[b].lastSeenAt.Compare(prev[a].lastSeenAt), strings.Compare(a, b))
		})
		absent = absent[:maxRetainedPerBucket-len(next)]
	}
	for _, id := range absent {
		next[id] = prev[id]
	}
	s.incumbents[bucket] = topologyBucketIncumbents{now, next}
}

// topologyStickyStore manages bounded per-view topologyStickiness entries keyed
// by canonical (window, filter, maxNodes, columnLimits) request signatures.
type topologyStickyStore struct {
	mu      sync.Mutex
	entries map[string]*topologyStickiness
}

func newTopologyStickyStore() *topologyStickyStore {
	return &topologyStickyStore{
		entries: make(map[string]*topologyStickiness),
	}
}

func (st *topologyStickyStore) Get(key string, now time.Time) *topologyStickiness {
	if st == nil || key == "" {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if s := st.entries[key]; s != nil && now.Sub(s.lastUsed) < topologyStickyStoreTTL {
		if now.After(s.lastUsed) {
			s.lastUsed = now
		}
		return s
	}
	// Evict expired or oldest entries before inserting so store stays bounded.
	for k, s := range st.entries {
		if now.Sub(s.lastUsed) >= topologyStickyStoreTTL {
			delete(st.entries, k)
		}
	}
	for len(st.entries) >= topologyStickyStoreMaxEntries {
		var oldestKey string
		var oldestAt time.Time
		for k, s := range st.entries {
			lu := s.lastUsed
			if oldestKey == "" || lu.Before(oldestAt) {
				oldestKey, oldestAt = k, lu
			}
		}
		if oldestKey == "" {
			break
		}
		delete(st.entries, oldestKey)
	}
	s := newTopologyStickiness(now)
	st.entries[key] = s
	return s
}

func (st *topologyStickyStore) Clear() {
	if st == nil {
		return
	}
	st.mu.Lock()
	clear(st.entries)
	st.mu.Unlock()
}

func topologyRequestKey(req api.TopologyRequest, normalizedWindow string) (string, error) {
	canonical := api.TopologyRequest{
		Window:       normalizedWindow,
		Filter:       req.Filter,
		MaxNodes:     normalizeTopologyMaxNodes(req.MaxNodes),
		ColumnLimits: normalizeTopologyColumnLimits(req.ColumnLimits),
	}
	raw, err := json.Marshal(canonical, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// BuildObserveTopology constructs the topology DAG (source -> policy ->
// [mitm] -> [outbound] -> destination) from active and recent flows, applying
// req.Filter, window cutoff, and per-column tail collapsing (+N more).
func BuildObserveTopology(
	req api.TopologyRequest,
	activeFlows []*api.FlowRecord,
	recentFlows []*api.FlowRecord,
	generation uint32,
	now time.Time,
) (api.TopologyResponse, error) {
	filter, err := CompileFlowFilter(req.Filter)
	if err != nil {
		return api.TopologyResponse{}, err
	}
	topology, _, err := buildObserveTopologyWithFilter(req, filter, nil, nil, nil, nil, nil, nil, activeFlows, recentFlows, generation, now)
	return topology, err
}

func normalizeTopologyMaxNodes(n int) int {
	if n <= 0 {
		return defaultTopologyMaxNodes
	}
	return min(n, maxTopologyNodes)
}

func normalizeTopologyColumnLimits(raw map[string]int) map[string]int {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]int, len(raw))
	for k, v := range raw {
		if v <= 0 {
			continue
		}
		col := strings.ToLower(strings.TrimSpace(k))
		switch col {
		case "inbound", "source", "policy", "mitm", "outbound", "destination":
			// Multiple spellings of a column must yield the same budget and cache key.
			out[col] = min(cmp.Or(out[col], maxTopologyColumnNodes), max(minTopologyColumnNodes, v))
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// The second result reports whether a collapsed column still has time-dependent ranks.
func buildObserveTopologyWithFilter(
	req api.TopologyRequest,
	filter *CompiledFlowFilter,
	l7Store *ObserveL7Store,
	keylogMgr *keylog.Manager,
	sticky *topologyStickiness,
	nodeHealth map[string]ObserveNodeHealth,
	baseInterfaces []api.TopologyInterface,
	inboundProbes *api.InboundProbeSummary,
	activeFlows []*api.FlowRecord,
	recentFlows []*api.FlowRecord,
	generation uint32,
	now time.Time,
) (api.TopologyResponse, bool, error) {
	if now.IsZero() {
		now = time.Now()
	}
	rawWin := strings.TrimSpace(req.Window)
	if rawWin == "" && filter != nil && filter.window != "" {
		rawWin = filter.window
	}
	window, winDur, _, isAll, err := api.NormalizeObserveWindow(rawWin)
	if err != nil {
		return api.TopologyResponse{}, false, err
	}
	maxNodes := normalizeTopologyMaxNodes(req.MaxNodes)
	perColumnLimit := max(minTopologyColumnNodes, maxNodes/topologyPrimaryColumns)
	colLimits := normalizeTopologyColumnLimits(req.ColumnLimits)

	cutoff, _ := observeAggregateTimeRange(filter, winDur, isAll, now)
	flows := collectWindowFlows(activeFlows, recentFlows, filter, l7Store, keylogMgr, cutoff, now)

	nodesByID := make(map[string]*topologyNodeAcc)
	edges := make(map[topologyEdgeKey]*topologyEdgeAcc)
	contractedEdges := make(map[topologyEdgeKey]*topologyEdgeAcc)
	ifaceAcc := newTopologyInterfaceAccumulator(baseInterfaces)

	for _, f := range flows {
		active := strings.EqualFold(f.State, "active")
		inbound := flowDirection(f) == "inbound"
		ifaceAcc.recordFlow(f, active, inbound)

		if inbound {
			wanNode := ensureTopologyNode(nodesByID, topologyInboundSourceNode(f))
			targetNode := ensureTopologyNode(nodesByID, topologyInboundTargetNode(f))

			accumulateNodeMetrics(wanNode, f, active, now)
			accumulateNodeMetrics(targetNode, f, active, now)

			accumulateInboundSourceMeta(wanNode, f, active)
			accumulateInboundTargetMeta(targetNode, f)

			addTopologyEdge(edges, wanNode.node.ID, targetNode.node.ID, f, active)
			addTopologyEdge(contractedEdges, wanNode.node.ID, targetNode.node.ID, f, active)
			continue
		}

		srcNode := ensureTopologyNode(nodesByID, topologySourceNode(f))
		polNode := ensureTopologyNode(nodesByID, topologyPolicyNode(f))
		dstNode := ensureTopologyNode(nodesByID, topologyDestNode(f))

		accumulateNodeMetrics(srcNode, f, active, now)
		accumulateNodeMetrics(polNode, f, active, now)
		accumulateNodeMetrics(dstNode, f, active, now)

		accumulateSourceMeta(srcNode, f)
		accumulateNodeInterfaces(srcNode, f, false)
		accumulateDestMeta(dstNode, f, active)

		addTopologyEdge(edges, srcNode.node.ID, polNode.node.ID, f, active)
		if isObservedMITMFlow(f) {
			mitmNode := ensureTopologyNode(nodesByID, topologyMITMGatewayNode())
			accumulateNodeMetrics(mitmNode, f, active, now)
			accumulateMITMMeta(mitmNode, f, active)
			addTopologyEdge(edges, polNode.node.ID, mitmNode.node.ID, f, active)
			addTopologyEdge(contractedEdges, srcNode.node.ID, mitmNode.node.ID, f, active)
			if hasTopologyMITMUpstreamOutbound(f) {
				outNode := ensureTopologyNode(nodesByID, topologyOutboundNode(f))
				accumulateNodeMetrics(outNode, f, active, now)
				accumulateOutboundMeta(outNode, f)
				accumulateNodeInterfaces(outNode, f, false)
				addTopologyEdge(edges, mitmNode.node.ID, outNode.node.ID, f, active)
				addTopologyEdge(edges, outNode.node.ID, dstNode.node.ID, f, active)
			} else {
				addTopologyEdge(edges, mitmNode.node.ID, dstNode.node.ID, f, active)
			}
		} else {
			outNode := ensureTopologyNode(nodesByID, topologyOutboundNode(f))
			accumulateNodeMetrics(outNode, f, active, now)
			accumulateOutboundMeta(outNode, f)
			accumulateNodeInterfaces(outNode, f, false)
			addTopologyEdge(edges, polNode.node.ID, outNode.node.ID, f, active)
			addTopologyEdge(contractedEdges, srcNode.node.ID, outNode.node.ID, f, active)
			addTopologyEdge(edges, outNode.node.ID, dstNode.node.ID, f, active)
		}
	}

	// Partition by column, sort deterministically, and collapse tails by
	// direction so the browser can hide inbound traffic without mixed counters.
	if len(nodeHealth) > 0 {
		for _, acc := range nodesByID {
			if acc.node.Column != "outbound" {
				continue
			}
			if h, ok := nodeHealth[acc.node.ID]; ok && h.Health != "" {
				acc.node.Health = h.Health
			}
		}
	}
	colNodes := make(map[string][]*topologyNodeAcc, len(topologyColumns))
	var inboundNodes []*topologyNodeAcc
	for _, n := range nodesByID {
		if n.node.Kind == "inbound" {
			inboundNodes = append(inboundNodes, n)
			continue
		}
		colNodes[n.node.Column] = append(colNodes[n.node.Column], n)
	}

	var ranksCanChange bool
	remap := make(map[string]string)
	finalNodes := make([]api.TopologyNode, 0, len(nodesByID))

	// Collapse inbound WAN peers independently from canonical LAN/Local source
	// nodes so WAN peers never crowd out internal devices or merge into self-loops.
	if len(inboundNodes) > 0 {
		fading := rankTopologyBucket(inboundNodes, "inbound", sticky, now)
		inboundLimit := perColumnLimit
		if override, ok := colLimits["inbound"]; ok {
			inboundLimit = override
		} else if override, ok := colLimits["source"]; ok {
			inboundLimit = max(defaultMinInboundTopologyNodes, override)
		} else if len(colLimits) > 0 {
			inboundLimit = max(defaultMinInboundTopologyNodes, perColumnLimit)
		}
		if len(inboundNodes) <= inboundLimit {
			sticky.recordKept("inbound", inboundNodes, now)
			for _, n := range inboundNodes {
				n.finalizeMetadata()
				finalNodes = append(finalNodes, n.node)
			}
		} else {
			ranksCanChange = fading
			keep := inboundLimit - 1
			sticky.recordKept("inbound", inboundNodes[:keep], now)
			for _, n := range inboundNodes[:keep] {
				n.finalizeMetadata()
				finalNodes = append(finalNodes, n.node)
			}
			collapsed := api.TopologyNode{
				ID:        "collapsed:inbound",
				Column:    "source",
				Kind:      "collapsed",
				Origin:    "wan",
				Direction: "inbound",
			}
			for _, acc := range inboundNodes[keep:] {
				n := &acc.node
				remap[n.ID] = collapsed.ID
				collapsed.CollapsedCount++
				collapsed.ActiveFlows += n.ActiveFlows
				collapsed.TotalFlows += n.TotalFlows
				collapsed.BlockedFlows += n.BlockedFlows
				collapsed.MITMFlows += n.MITMFlows
				collapsed.UploadBytes += n.UploadBytes
				collapsed.DownloadBytes += n.DownloadBytes
				collapsed.UploadRateBPS += n.UploadRateBPS
				collapsed.DownloadRateBPS += n.DownloadRateBPS
			}
			if collapsed.CollapsedCount > 0 {
				collapsed.Label = fmt.Sprintf("+%d more", collapsed.CollapsedCount)
				finalNodes = append(finalNodes, collapsed)
			}
		}
	}

	for _, col := range topologyColumns {
		list := colNodes[col]
		fading := rankTopologyBucket(list, col, sticky, now)
		colLimit := perColumnLimit
		if override, ok := colLimits[col]; ok {
			colLimit = override
		}
		if len(list) <= colLimit {
			sticky.recordKept(col, list, now)
			for _, n := range list {
				n.finalizeMetadata()
				finalNodes = append(finalNodes, n.node)
			}
			continue
		}
		ranksCanChange = ranksCanChange || fading
		keep := colLimit - 1
		var inbound, outbound bool
		for _, acc := range list[keep:] {
			if acc.node.Direction == "inbound" {
				inbound = true
			} else {
				outbound = true
			}
			if inbound && outbound {
				keep--
				break
			}
		}
		sticky.recordKept(col, list[:keep], now)
		for _, n := range list[:keep] {
			n.finalizeMetadata()
			finalNodes = append(finalNodes, n.node)
		}
		collapsedID := "collapsed:" + col
		buckets := [...]api.TopologyNode{
			{ID: collapsedID, Column: col, Kind: "collapsed", Direction: "outbound"},
			{ID: collapsedID + ":inbound", Column: col, Kind: "collapsed", Direction: "inbound"},
		}
		for _, acc := range list[keep:] {
			n := &acc.node
			collapsed := &buckets[0]
			if n.Direction == "inbound" {
				collapsed = &buckets[1]
			}
			remap[n.ID] = collapsed.ID
			collapsed.CollapsedCount++
			collapsed.ActiveFlows += n.ActiveFlows
			collapsed.TotalFlows += n.TotalFlows
			collapsed.BlockedFlows += n.BlockedFlows
			collapsed.MITMFlows += n.MITMFlows
			collapsed.UploadBytes += n.UploadBytes
			collapsed.DownloadBytes += n.DownloadBytes
			collapsed.UploadRateBPS += n.UploadRateBPS
			collapsed.DownloadRateBPS += n.DownloadRateBPS
		}
		for _, collapsed := range buckets {
			if collapsed.CollapsedCount > 0 {
				collapsed.Label = fmt.Sprintf("+%d more", collapsed.CollapsedCount)
				finalNodes = append(finalNodes, collapsed)
			}
		}
	}

	return api.TopologyResponse{
		Schema:          api.ObserveSchemaVersion,
		Generation:      generation,
		Window:          window,
		ObservedAt:      now,
		Nodes:           finalNodes,
		Edges:           finalizeTopologyEdges(edges, remap, nodeHealth),
		ContractedEdges: finalizeTopologyEdges(contractedEdges, remap, nodeHealth),
		Interfaces:      ifaceAcc.finalize(),
		InboundProbes:   cloneInboundProbeSummary(inboundProbes),
	}, ranksCanChange, nil
}

func finalizeTopologyEdges(edges map[topologyEdgeKey]*topologyEdgeAcc, remap map[string]string, nodeHealth map[string]ObserveNodeHealth) []api.TopologyEdge {
	if len(remap) > 0 {
		edges = mergeCollapsedTopologyEdges(edges, remap)
	}
	final := make([]api.TopologyEdge, 0, len(edges))
	for key, e := range edges {
		e.edge.ID = key.source + "->" + key.target
		e.edge.Source = key.source
		e.edge.Target = key.target
		e.edge.Rules = topCountedStrings(e.ruleCounts, maxTopologyEdgeRules)
		e.edge.Ports = topTopologyPorts(e.ports, maxTopologyEdgePorts)
		if e.edge.Interface == "" {
			e.edge.Interface = topCountedString(e.ifaces)
		}
		if e.edge.BridgePort == "" {
			e.edge.BridgePort = topCountedString(e.bridgePorts)
		}
		if e.edge.EgressInterface == "" {
			e.edge.EgressInterface = topCountedString(e.egressIfaces)
		}
		if e.latencyCount > 0 {
			e.edge.LatencyMS = e.latencySum / float64(e.latencyCount)
		} else if len(nodeHealth) > 0 {
			if h, ok := nodeHealth[key.target]; ok && h.LatencyMS > 0 {
				e.edge.LatencyMS = h.LatencyMS
			} else if h, ok := nodeHealth[key.source]; ok && h.LatencyMS > 0 {
				e.edge.LatencyMS = h.LatencyMS
			}
		}
		final = append(final, e.edge)
	}
	slices.SortFunc(final, func(a, b api.TopologyEdge) int {
		return cmp.Or(
			cmp.Compare(b.UploadBytes+b.DownloadBytes, a.UploadBytes+a.DownloadBytes),
			cmp.Compare(b.TotalFlows, a.TotalFlows),
			cmp.Compare(a.ID, b.ID),
		)
	})
	return final
}

func mergeCollapsedTopologyEdges(edges map[topologyEdgeKey]*topologyEdgeAcc, remap map[string]string) map[topologyEdgeKey]*topologyEdgeAcc {
	mergedEdges := make(map[topologyEdgeKey]*topologyEdgeAcc, len(edges))
	for key, e := range edges {
		collapsed := topologyEdgeKey{source: cmp.Or(remap[key.source], key.source), target: cmp.Or(remap[key.target], key.target)}
		cur := mergedEdges[collapsed]
		if cur == nil {
			mergedEdges[collapsed] = e
			continue
		}
		cur.edge.ActiveFlows += e.edge.ActiveFlows
		cur.edge.TotalFlows += e.edge.TotalFlows
		cur.edge.BlockedFlows += e.edge.BlockedFlows
		cur.edge.MITMFlows += e.edge.MITMFlows
		cur.edge.UploadBytes += e.edge.UploadBytes
		cur.edge.DownloadBytes += e.edge.DownloadBytes
		cur.edge.UploadRateBPS += e.edge.UploadRateBPS
		cur.edge.DownloadRateBPS += e.edge.DownloadRateBPS
		cur.latencySum += e.latencySum
		cur.latencyCount += e.latencyCount
		cur.edge.Verdict = mergeMixedTag(cur.edge.Verdict, e.edge.Verdict)
		cur.edge.Datapath = mergeMixedTag(cur.edge.Datapath, e.edge.Datapath)
		cur.edge.Direction = mergeMixedTag(cur.edge.Direction, e.edge.Direction)
		mergeCountMap(&cur.ifaces, e.ifaces)
		mergeCountMap(&cur.bridgePorts, e.bridgePorts)
		mergeCountMap(&cur.egressIfaces, e.egressIfaces)
		if len(e.ruleCounts) > 0 {
			if cur.ruleCounts == nil {
				cur.ruleCounts = make(map[string]uint64, len(e.ruleCounts))
			}
			for r, cnt := range e.ruleCounts {
				cur.ruleCounts[r] += cnt
			}
		}
		mergeTopologyPorts(&cur.ports, e.ports)
	}

	return mergedEdges
}

func topologyFlowRecencyDecay(f *api.FlowRecord, active bool, now time.Time) (time.Time, float64) {
	if active {
		return now, 1.0
	}
	ts := cmp.Or(f.ClosedAt, f.UpdatedAt, f.StartedAt)
	if ts.IsZero() {
		return time.Time{}, 1.0
	}
	ageSec := max(0.0, now.Sub(ts).Seconds())
	return ts, math.Exp(-ageSec / topologyScoreDecayTauSec)
}

func topologyNodePriorityScore(acc *topologyNodeAcc, now time.Time) (float64, bool) {
	n := &acc.node
	var score float64
	if n.MITMFlows > 0 || acc.l7Flows > 0 {
		score += 1000
	}
	if n.BlockedFlows > 0 {
		score += 600
	}
	if n.Kind == "domain" {
		score += 110
	}
	if n.ActiveFlows > 0 {
		score += math.Log2(1+float64(n.ActiveFlows)) * 10
	}
	score += math.Log2(1+float64(n.UploadBytes)+float64(n.DownloadBytes)) * 4
	score += math.Log2(1+float64(n.TotalFlows)) * 4
	score += math.Log2(1+float64(n.UploadRateBPS)+float64(n.DownloadRateBPS)) * 4
	settled := score
	// Smooth exponential recency decay instead of a binary ActiveFlows cliff so
	// recently active nodes cool down gracefully after their last flow closes.
	recency := 1.0
	if n.ActiveFlows == 0 && !acc.lastSeen.IsZero() {
		ageSec := max(0.0, now.Sub(acc.lastSeen).Seconds())
		recency = math.Exp(-ageSec / topologyScoreDecayTauSec)
	}
	score += 50 * recency
	score += math.Log2(1+acc.decayedBytes) * 6
	score += math.Log2(1+acc.decayedFlows) * 10
	// Once the fading terms round away they cannot change an idle ranking again.
	return score, !acc.lastSeen.IsZero() && score != settled
}

func topologyNodePriorityTier(acc *topologyNodeAcc, bucket string) uint8 {
	n := &acc.node
	if n.MITMFlows > 0 || acc.l7Flows > 0 || n.BlockedFlows > 0 || n.Kind == "mitm" || n.Kind == "block" {
		return 2
	}
	if bucket == "inbound" && (n.ActiveFlows > 0 || n.UploadRateBPS > 0 || n.DownloadRateBPS > 0) {
		return 1
	}
	return 0
}

func rankTopologyBucket(list []*topologyNodeAcc, bucket string, sticky *topologyStickiness, now time.Time) bool {
	if len(list) == 0 {
		return false
	}
	var ranksCanChange bool
	incumbents := sticky.bucketSnapshot(bucket)
	for _, acc := range list {
		acc.rankTier = topologyNodePriorityTier(acc, bucket)
		score, fading := topologyNodePriorityScore(acc, now)
		ranksCanChange = ranksCanChange || fading
		if entry, ok := incumbents[acc.node.ID]; ok && now.Sub(entry.lastSeenAt) < topologyIncumbentDwell {
			withinDwell := now.Sub(entry.promotedAt) < topologyIncumbentDwell
			recentlyActive := acc.node.ActiveFlows > 0 || (!acc.lastSeen.IsZero() && now.Sub(acc.lastSeen) < topologyIncumbentDwell)
			if withinDwell || recentlyActive {
				score *= topologyIncumbentBonusFactor
				ranksCanChange = true
			}
		}
		acc.rankScore = score
	}
	slices.SortFunc(list, compareTopologyNodes)
	return ranksCanChange
}

func compareTopologyNodes(a, b *topologyNodeAcc) int {
	return cmp.Or(
		cmp.Compare(b.rankTier, a.rankTier),
		cmp.Compare(b.rankScore, a.rankScore),
		cmp.Compare(b.node.UploadBytes+b.node.DownloadBytes, a.node.UploadBytes+a.node.DownloadBytes),
		cmp.Compare(b.node.TotalFlows, a.node.TotalFlows),
		cmp.Compare(a.node.ID, b.node.ID),
	)
}

func ensureTopologyNode(nodes map[string]*topologyNodeAcc, seed api.TopologyNode) *topologyNodeAcc {
	if existing, ok := nodes[seed.ID]; ok {
		if existing.node.Kind == "device" {
			if mac, hasMAC := strings.CutPrefix(existing.node.ID, "src:dev:"); hasMAC {
				existingIsMAC := existing.node.Label == "" || strings.EqualFold(normalizeMACFilter(existing.node.Label), mac)
				seedIsHostname := seed.Label != "" && !strings.EqualFold(normalizeMACFilter(seed.Label), mac)
				if existingIsMAC && seedIsHostname {
					existing.node.Label = seed.Label
					existing.node.Sublabel = mac
				}
			}
		}
		if existing.node.Geo == nil && seed.Geo != nil {
			geoCopy := *seed.Geo
			existing.node.Geo = &geoCopy
		} else if existing.node.Geo != nil && seed.Geo != nil && existing.node.Geo.ASN == 0 && seed.Geo.ASN > 0 {
			existing.node.Geo.ASN = seed.Geo.ASN
			if existing.node.Geo.ASOrg == "" {
				existing.node.Geo.ASOrg = seed.Geo.ASOrg
			}
		}
		if existing.node.Sublabel == "" && seed.Sublabel != "" {
			existing.node.Sublabel = seed.Sublabel
		}
		if existing.node.Origin == "" && seed.Origin != "" {
			existing.node.Origin = seed.Origin
		}
		return existing
	}
	cp := seed
	if seed.Geo != nil {
		geoCopy := *seed.Geo
		cp.Geo = &geoCopy
	}
	acc := &topologyNodeAcc{node: cp}
	nodes[cp.ID] = acc
	return acc
}

func accumulateNodeMetrics(acc *topologyNodeAcc, f *api.FlowRecord, active bool, now time.Time) {
	n := &acc.node
	n.TotalFlows++
	if active {
		n.ActiveFlows++
	}
	if strings.EqualFold(f.Verdict, "block") {
		n.BlockedFlows++
	}
	if isObservedMITMFlow(f) {
		n.MITMFlows++
	}
	if f.L7Count > 0 || strings.TrimSpace(f.L7Protocol) != "" {
		acc.l7Flows++
	}
	n.Direction = mergeMixedTag(n.Direction, flowDirection(f))
	n.UploadBytes += f.UploadBytes
	n.DownloadBytes += f.DownloadBytes
	n.UploadRateBPS += f.UploadRateBPS
	n.DownloadRateBPS += f.DownloadRateBPS
	ts, decay := topologyFlowRecencyDecay(f, active, now)
	if !ts.IsZero() && ts.After(acc.lastSeen) {
		acc.lastSeen = ts
	}
	acc.decayedFlows += decay
	acc.decayedBytes += float64(f.UploadBytes+f.DownloadBytes) * decay
}

func accumulateNodeInterfaces(acc *topologyNodeAcc, f *api.FlowRecord, inbound bool) {
	ingress := flowIngressInterface(f)
	if ingress != "" {
		if acc.ifaces == nil {
			acc.ifaces = make(map[string]uint64, 2)
		}
		acc.ifaces[ingress]++
	}
	if bp := strings.TrimSpace(f.BridgePort); bp != "" {
		if acc.bridgePorts == nil {
			acc.bridgePorts = make(map[string]uint64, 2)
		}
		acc.bridgePorts[bp]++
	}
	if f.BridgeVLAN > 0 {
		if acc.bridgeVLANs == nil {
			acc.bridgeVLANs = make(map[int]uint64, 2)
		}
		acc.bridgeVLANs[f.BridgeVLAN]++
	}
	if eg := strings.TrimSpace(f.EgressInterface); eg != "" {
		if acc.egressIfaces == nil {
			acc.egressIfaces = make(map[string]uint64, 2)
		}
		acc.egressIfaces[eg]++
	}
	if inbound && acc.node.Column == "destination" && f.EgressInterface != "" {
		if acc.ifaces == nil {
			acc.ifaces = make(map[string]uint64, 2)
		}
		acc.ifaces[strings.TrimSpace(f.EgressInterface)]++
	}
}

func accumulateInboundSourceMeta(acc *topologyNodeAcc, f *api.FlowRecord, active bool) {
	accumulateNodeInterfaces(acc, f, true)
	accumulateTopologyPort(&acc.ports, f, active)
}

func accumulateInboundTargetMeta(acc *topologyNodeAcc, f *api.FlowRecord) {
	if len(f.ClientSets) > 0 {
		if acc.clientSets == nil {
			acc.clientSets = make(map[string]struct{}, len(f.ClientSets))
		}
		for _, raw := range f.ClientSets {
			if cs := strings.TrimSpace(raw); cs != "" {
				acc.clientSets[cs] = struct{}{}
			}
		}
	}
	if isForwardedInbound(f) {
		if ip := strings.TrimSpace(f.DestIP); ip != "" {
			if acc.sourceIPs == nil {
				acc.sourceIPs = make(map[string]uint64, 2)
			}
			acc.sourceIPs[ip]++
		}
		if eg := strings.TrimSpace(f.EgressInterface); eg != "" {
			if acc.ifaces == nil {
				acc.ifaces = make(map[string]uint64, 2)
			}
			acc.ifaces[eg]++
		}
		if bp := strings.TrimSpace(f.BridgePort); bp != "" {
			if acc.bridgePorts == nil {
				acc.bridgePorts = make(map[string]uint64, 2)
			}
			acc.bridgePorts[bp]++
		}
		if f.BridgeVLAN > 0 {
			if acc.bridgeVLANs == nil {
				acc.bridgeVLANs = make(map[int]uint64, 2)
			}
			acc.bridgeVLANs[f.BridgeVLAN]++
		}
	}
}

func accumulateSourceMeta(acc *topologyNodeAcc, f *api.FlowRecord) {
	if len(f.ClientSets) > 0 {
		if acc.clientSets == nil {
			acc.clientSets = make(map[string]struct{}, len(f.ClientSets))
		}
		for _, raw := range f.ClientSets {
			if cs := strings.TrimSpace(raw); cs != "" {
				acc.clientSets[cs] = struct{}{}
			}
		}
	}
	if ip := strings.TrimSpace(f.SourceIP); ip != "" {
		if acc.sourceIPs == nil {
			acc.sourceIPs = make(map[string]uint64, 2)
		}
		acc.sourceIPs[ip]++
	}
	if iface := strings.TrimSpace(f.Interface); iface != "" {
		if acc.ifaces == nil {
			acc.ifaces = make(map[string]uint64, 2)
		}
		acc.ifaces[iface]++
	}
}

func accumulateOutboundMeta(acc *topologyNodeAcc, f *api.FlowRecord) {
	if acc.node.Kind == "node" && acc.outGroup == "" {
		if ob := strings.TrimSpace(f.Outbound); ob != "" {
			acc.outGroup = ob
		}
	}
	switch strings.ToLower(strings.TrimSpace(f.Datapath)) {
	case "kernel":
		acc.datapaths |= topologyDatapathKernel
	case "userspace":
		acc.datapaths |= topologyDatapathUserspace
	case "mitm":
		acc.datapaths |= topologyDatapathMITM
	}
}

func accumulateTopologyPort(ports *map[topologyPortKey]*topologyPortAcc, f *api.FlowRecord, active bool) {
	if f.DestPort <= 0 {
		return
	}
	proto := strings.ToLower(strings.TrimSpace(f.Protocol))
	if proto == "" {
		return
	}
	key := topologyPortKey{port: f.DestPort, protocol: proto}
	if *ports == nil {
		*ports = make(map[topologyPortKey]*topologyPortAcc, 4)
	}
	pa := (*ports)[key]
	if pa == nil {
		pa = &topologyPortAcc{port: f.DestPort, protocol: proto}
		(*ports)[key] = pa
	}
	pa.flows++
	if active {
		pa.active++
	}
	if l7, prio := inferTopologyPortL7(f, proto); l7 != "" {
		if prio > pa.l7Priority || (prio == pa.l7Priority && (pa.l7 == "" || l7 < pa.l7)) {
			pa.l7 = l7
			pa.l7Priority = prio
		}
	}
}

func mergeTopologyPorts(dst *map[topologyPortKey]*topologyPortAcc, src map[topologyPortKey]*topologyPortAcc) {
	if len(src) == 0 {
		return
	}
	if *dst == nil {
		*dst = make(map[topologyPortKey]*topologyPortAcc, len(src))
	}
	for k, spa := range src {
		dpa := (*dst)[k]
		if dpa == nil {
			cp := *spa
			(*dst)[k] = &cp
			continue
		}
		dpa.flows += spa.flows
		dpa.active += spa.active
		if spa.l7 != "" {
			if spa.l7Priority > dpa.l7Priority || (spa.l7Priority == dpa.l7Priority && (dpa.l7 == "" || spa.l7 < dpa.l7)) {
				dpa.l7 = spa.l7
				dpa.l7Priority = spa.l7Priority
			}
		}
	}
}

func topTopologyPorts(portMap map[topologyPortKey]*topologyPortAcc, limit int) []api.TopologyPort {
	if len(portMap) == 0 || limit <= 0 {
		return nil
	}
	ports := make([]api.TopologyPort, 0, len(portMap))
	for _, pa := range portMap {
		ports = append(ports, api.TopologyPort{
			Port:        pa.port,
			Protocol:    pa.protocol,
			L7:          pa.l7,
			Flows:       pa.flows,
			ActiveFlows: pa.active,
		})
	}
	slices.SortFunc(ports, func(a, b api.TopologyPort) int {
		return cmp.Or(
			cmp.Compare(b.ActiveFlows, a.ActiveFlows),
			cmp.Compare(b.Flows, a.Flows),
			cmp.Compare(a.Port, b.Port),
			cmp.Compare(a.Protocol, b.Protocol),
		)
	})
	if len(ports) > limit {
		ports = ports[:limit]
	}
	return ports
}

func accumulateMITMMeta(acc *topologyNodeAcc, f *api.FlowRecord, active bool) {
	accumulateTopologyPort(&acc.ports, f, active)
	if ruleTag := flowDestRuleTag(f); ruleTag != "" {
		if acc.rules == nil {
			acc.rules = make(map[string]uint64, 4)
		}
		acc.rules[ruleTag]++
	}
}

func accumulateDestMeta(acc *topologyNodeAcc, f *api.FlowRecord, active bool) {
	accumulateTopologyPort(&acc.ports, f, active)
	if ruleTag := flowDestRuleTag(f); ruleTag != "" {
		if acc.rules == nil {
			acc.rules = make(map[string]uint64, 4)
		}
		acc.rules[ruleTag]++
	}
}

func (acc *topologyNodeAcc) finalizeMetadata() {
	if acc.node.Interface == "" {
		acc.node.Interface = topCountedString(acc.ifaces)
	}
	if acc.node.BridgePort == "" {
		acc.node.BridgePort = topCountedString(acc.bridgePorts)
	}
	if acc.node.BridgeVLAN == 0 {
		acc.node.BridgeVLAN = topCountedInt(acc.bridgeVLANs)
	}
	if acc.node.EgressInterface == "" {
		acc.node.EgressInterface = topCountedString(acc.egressIfaces)
	}
	switch acc.node.Column {
	case "source":
		if acc.node.Kind == "inbound" {
			acc.node.Ports = topTopologyPorts(acc.ports, maxTopologyNodePorts)
			var tags []string
			if asTag := formatGeoASTag(acc.node.Geo); asTag != "" {
				tags = appendUniqueTag(tags, asTag)
			}
			if acc.node.Interface != "" && len(tags) < maxTopologyNodeTags {
				tags = appendUniqueTag(tags, acc.node.Interface)
			}
			acc.node.Tags = tags
			break
		}
		primaryIP := topCountedString(acc.sourceIPs)
		if primaryIP == acc.node.Label || primaryIP == acc.node.Sublabel {
			primaryIP = ""
		}
		primaryIface := topCountedString(acc.ifaces)
		if primaryIface == acc.node.Label || primaryIface == acc.node.Sublabel || primaryIface == primaryIP {
			primaryIface = ""
		}
		reserved := 0
		if primaryIP != "" {
			reserved++
		}
		if primaryIface != "" {
			reserved++
		}
		var tags []string
		if len(acc.clientSets) > 0 {
			sets := make([]string, 0, len(acc.clientSets))
			for cs := range acc.clientSets {
				sets = append(sets, cs)
			}
			slices.Sort(sets)
			maxSets := maxTopologyNodeTags - reserved
			for _, cs := range sets {
				if len(tags) >= maxSets {
					break
				}
				tags = appendUniqueTag(tags, "set:"+cs)
			}
		}
		if primaryIP != "" && len(tags) < maxTopologyNodeTags {
			tags = appendUniqueTag(tags, primaryIP)
		}
		if primaryIface != "" && len(tags) < maxTopologyNodeTags {
			tags = appendUniqueTag(tags, primaryIface)
		}
		acc.node.Tags = tags

	case "mitm":
		acc.node.Ports = topTopologyPorts(acc.ports, maxTopologyNodePorts)
		var tags []string
		for _, ruleTag := range topCountedStrings(acc.rules, maxTopologyNodeTags) {
			tags = appendUniqueTag(tags, ruleTag)
		}
		acc.node.Tags = tags

	case "outbound":
		var tags []string
		if acc.node.Kind == "node" {
			ob := acc.outGroup
			if ob == "" {
				ob = strings.TrimSpace(acc.node.Sublabel)
			}
			if ob != "" && !strings.EqualFold(ob, acc.node.Label) {
				tags = appendUniqueTag(tags, "group:"+ob)
			}
		}
		if acc.datapaths&topologyDatapathKernel != 0 && len(tags) < maxTopologyNodeTags {
			tags = appendUniqueTag(tags, "datapath:kernel")
		}
		if acc.datapaths&topologyDatapathUserspace != 0 && len(tags) < maxTopologyNodeTags {
			tags = appendUniqueTag(tags, "datapath:userspace")
		}
		if acc.datapaths&topologyDatapathMITM != 0 && len(tags) < maxTopologyNodeTags {
			tags = appendUniqueTag(tags, "datapath:mitm")
		}
		acc.node.Tags = tags

	case "destination":
		acc.node.Ports = topTopologyPorts(acc.ports, maxTopologyNodePorts)

		asTag := formatGeoASTag(acc.node.Geo)
		hasMITM := acc.node.MITMFlows > 0
		reserved := 0
		if asTag != "" {
			reserved++
		}
		if hasMITM {
			reserved++
		}
		var tags []string
		for _, ruleTag := range topCountedStrings(acc.rules, maxTopologyNodeTags-reserved) {
			tags = appendUniqueTag(tags, ruleTag)
		}
		if asTag != "" && len(tags) < maxTopologyNodeTags {
			tags = appendUniqueTag(tags, asTag)
		}
		if hasMITM && len(tags) < maxTopologyNodeTags {
			tags = appendUniqueTag(tags, "mitm")
		}
		acc.node.Tags = tags
	}
}

func inferTopologyPortL7(f *api.FlowRecord, proto string) (string, int) {
	if l7 := strings.ToLower(strings.TrimSpace(f.L7Protocol)); l7 != "" {
		switch l7 {
		case "grpc":
			return "grpc", 100
		case "ws", "websocket":
			return "ws", 95
		case "h3", "http3":
			return "h3", 90
		case "h2", "http2":
			return "h2", 85
		case "https":
			return "https", 82
		case "http", "http1", "http/1.1":
			return "http", 80
		default:
			return l7, 75
		}
	}
	if alpn := strings.ToLower(strings.TrimSpace(f.ALPN)); alpn != "" {
		switch {
		case alpn == "h3" || strings.HasPrefix(alpn, "h3-"):
			return "h3", 65
		case alpn == "h2":
			return "h2", 60
		case alpn == "doq":
			return "doq", 58
		case alpn == "dot":
			return "dot", 57
		case alpn == "http/1.1" || alpn == "http/1.0":
			if f.DestPort == 443 || strings.TrimSpace(f.SNI) != "" {
				return "https", 55
			}
			return "http", 54
		}
	}
	switch f.DestPort {
	case 443:
		if proto == "udp" {
			return "quic", 40
		}
		if proto == "tcp" {
			return "https", 40
		}
	case 80:
		if proto == "tcp" {
			return "http", 40
		}
	case 53:
		return "dns", 40
	case 853:
		if proto == "udp" {
			return "doq", 40
		}
		if proto == "tcp" {
			return "dot", 40
		}
	case 22:
		if proto == "tcp" {
			return "ssh", 40
		}
	}
	if strings.TrimSpace(f.SNI) != "" {
		if proto == "udp" {
			return "quic", 30
		}
		if proto == "tcp" {
			return "tls", 30
		}
	}
	return "", 0
}

func flowDestRuleTag(f *api.FlowRecord) string {
	if f.Rule == nil {
		return ""
	}
	if expr := strings.TrimSpace(f.Rule.Expression); expr != "" {
		return "rule:" + expr
	}
	if pol := strings.TrimSpace(f.Rule.Policy); pol != "" {
		return "policy:" + pol
	}
	return ""
}

func flowEdgeRuleLabel(f *api.FlowRecord) string {
	if f.Rule != nil {
		if expr := strings.TrimSpace(f.Rule.Expression); expr != "" {
			return expr
		}
		if pol := strings.TrimSpace(f.Rule.Policy); pol != "" {
			return pol
		}
	}
	if flowDirection(f) == "inbound" && (f.NATDestIP != "" || f.NATDestPort > 0) {
		if f.NATDestPort > 0 {
			return fmt.Sprintf("DNAT :%d", f.NATDestPort)
		}
		return "DNAT"
	}
	return ""
}

func formatGeoASTag(g *api.GeoLocation) string {
	if g == nil || g.ASN == 0 {
		return ""
	}
	if org := strings.TrimSpace(g.ASOrg); org != "" {
		return fmt.Sprintf("AS%d %s", g.ASN, org)
	}
	return fmt.Sprintf("AS%d", g.ASN)
}

func appendUniqueTag(tags []string, tag string) []string {
	if tag == "" || slices.Contains(tags, tag) {
		return tags
	}
	return append(tags, tag)
}

func topCountedString(counts map[string]uint64) string {
	var best string
	var bestCount uint64
	for k, c := range counts {
		if c > bestCount || (c == bestCount && (best == "" || k < best)) {
			best = k
			bestCount = c
		}
	}
	return best
}

func topCountedStrings(counts map[string]uint64, limit int) []string {
	if len(counts) == 0 || limit <= 0 {
		return nil
	}
	type pair struct {
		key   string
		count uint64
	}
	items := make([]pair, 0, len(counts))
	for k, c := range counts {
		items = append(items, pair{key: k, count: c})
	}
	slices.SortFunc(items, func(a, b pair) int {
		return cmp.Or(
			cmp.Compare(b.count, a.count),
			cmp.Compare(a.key, b.key),
		)
	})
	if len(items) > limit {
		items = items[:limit]
	}
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.key
	}
	return out
}

func addTopologyEdge(edges map[topologyEdgeKey]*topologyEdgeAcc, src, dst string, f *api.FlowRecord, active bool) {
	key := topologyEdgeKey{source: src, target: dst}
	dir := flowDirection(f)
	acc := edges[key]
	if acc == nil {
		acc = &topologyEdgeAcc{
			edge: api.TopologyEdge{
				Verdict:   strings.ToLower(f.Verdict),
				Datapath:  strings.ToLower(f.Datapath),
				Direction: dir,
			},
		}
		edges[key] = acc
	} else {
		acc.edge.Verdict = mergeMixedTag(acc.edge.Verdict, strings.ToLower(f.Verdict))
		acc.edge.Datapath = mergeMixedTag(acc.edge.Datapath, strings.ToLower(f.Datapath))
		acc.edge.Direction = mergeMixedTag(acc.edge.Direction, dir)
	}
	if iface := flowIngressInterface(f); iface != "" {
		if acc.ifaces == nil {
			acc.ifaces = make(map[string]uint64, 2)
		}
		acc.ifaces[iface]++
	}
	if bp := strings.TrimSpace(f.BridgePort); bp != "" {
		if acc.bridgePorts == nil {
			acc.bridgePorts = make(map[string]uint64, 2)
		}
		acc.bridgePorts[bp]++
	}
	if eg := strings.TrimSpace(f.EgressInterface); eg != "" {
		if acc.egressIfaces == nil {
			acc.egressIfaces = make(map[string]uint64, 2)
		}
		acc.egressIfaces[eg]++
	}
	e := &acc.edge
	e.TotalFlows++
	if active {
		e.ActiveFlows++
	}
	if strings.EqualFold(f.Verdict, "block") {
		e.BlockedFlows++
	}
	if isObservedMITMFlow(f) {
		e.MITMFlows++
	}
	e.UploadBytes += f.UploadBytes
	e.DownloadBytes += f.DownloadBytes
	e.UploadRateBPS += f.UploadRateBPS
	e.DownloadRateBPS += f.DownloadRateBPS
	if f.DialMS > 0 {
		acc.latencySum += f.DialMS
		acc.latencyCount++
	}
	if rule := flowEdgeRuleLabel(f); rule != "" {
		if acc.ruleCounts == nil {
			acc.ruleCounts = make(map[string]uint64, 4)
		}
		acc.ruleCounts[rule]++
	}
	accumulateTopologyPort(&acc.ports, f, active)
}

func mergeMixedTag(cur, next string) string {
	if cur == "" {
		return next
	}
	if next == "" || cur == next {
		return cur
	}
	return "mixed"
}

func topologySourceNode(f *api.FlowRecord) api.TopologyNode {
	origin := strings.ToLower(strings.TrimSpace(f.Origin))
	if f.ProcessName != "" && (origin == "local" || origin == "daemon" || f.MAC == "") {
		return api.TopologyNode{
			ID:       "src:proc:" + strings.ToLower(f.ProcessName),
			Column:   "source",
			Kind:     "process",
			Label:    f.ProcessName,
			Sublabel: f.SourceIP,
			Origin:   origin,
		}
	}
	if f.MAC != "" {
		mac := normalizeMACFilter(f.MAC)
		label := f.Hostname
		sub := mac
		if label == "" {
			label = mac
			sub = f.SourceIP
		}
		return api.TopologyNode{
			ID:       "src:dev:" + mac,
			Column:   "source",
			Kind:     "device",
			Label:    label,
			Sublabel: sub,
			Origin:   origin,
		}
	}
	ip := f.SourceIP
	if ip == "" {
		ip = "unknown"
	}
	return api.TopologyNode{
		ID:     "src:ip:" + ip,
		Column: "source",
		Kind:   "device",
		Label:  ip,
		Origin: origin,
	}
}

func topologyPolicyNode(f *api.FlowRecord) api.TopologyNode {
	if f.Rule != nil {
		rule := api.FlowRuleSelector{Generation: f.Rule.Generation, Policy: f.Rule.Policy}
		generation := ""
		if f.Rule.Generation != 0 {
			generation = ":g:" + strconv.FormatUint(uint64(f.Rule.Generation), 10)
		}
		if f.Rule.Expression != "" {
			id := "pol:rule:" + f.Rule.Policy + ":" + f.Rule.RuleID
			if f.Rule.RuleID == "" {
				id = "pol:expr:" + f.Rule.Policy + ":" + f.Rule.Expression
				rule.Expression = f.Rule.Expression
			} else {
				rule.ID = f.Rule.RuleID
			}
			return api.TopologyNode{
				ID:       id + generation,
				Column:   "policy",
				Kind:     "rule",
				Label:    f.Rule.Expression,
				Sublabel: f.Rule.Policy,
				Rule:     &rule,
			}
		}
		if f.Rule.Policy != "" {
			return api.TopologyNode{
				ID:     "pol:policy:" + f.Rule.Policy + generation,
				Column: "policy",
				Kind:   "policy",
				Label:  f.Rule.Policy,
				Rule:   &rule,
			}
		}
	}
	reason := f.Reason
	if reason == "" {
		reason = "default"
	}
	return api.TopologyNode{
		ID:     "pol:reason:" + reason,
		Column: "policy",
		Kind:   "policy",
		Label:  reason,
	}
}

func hasTopologyMITMUpstreamOutbound(f *api.FlowRecord) bool {
	if f.NodeID != "" || f.NodeName != "" {
		return true
	}
	ob := strings.TrimSpace(f.Outbound)
	if ob != "" && !strings.EqualFold(ob, "mitm") {
		return true
	}
	verdict := strings.ToLower(strings.TrimSpace(f.Verdict))
	return verdict == "direct" || verdict == "block"
}

func topologyMITMGatewayNode() api.TopologyNode {
	return api.TopologyNode{
		ID:       "mitm:gateway",
		Column:   "mitm",
		Kind:     "mitm",
		Label:    "MITM",
		Sublabel: "L7 & Plugins",
	}
}

func topologyDirectOutboundNode(f *api.FlowRecord) api.TopologyNode {
	if isObservedMITMFlow(f) && strings.EqualFold(f.Outbound, "direct") {
		return api.TopologyNode{
			ID:       "out:direct:mitm",
			Column:   "outbound",
			Kind:     "direct",
			Label:    "direct (MITM)",
			Sublabel: "MITM upstream",
		}
	}
	if strings.EqualFold(f.Datapath, "userspace") || strings.EqualFold(f.Datapath, "mitm") {
		return api.TopologyNode{
			ID:       "out:direct:userspace",
			Column:   "outbound",
			Kind:     "direct",
			Label:    "direct (userspace)",
			Sublabel: "userspace",
		}
	}
	return api.TopologyNode{
		ID:       "out:direct:kernel",
		Column:   "outbound",
		Kind:     "direct",
		Label:    "direct (kernel)",
		Sublabel: "eBPF fast path",
	}
}

func topologyOutboundNode(f *api.FlowRecord) api.TopologyNode {
	verdict := strings.ToLower(strings.TrimSpace(f.Verdict))
	switch verdict {
	case "block":
		return api.TopologyNode{
			ID:     "out:block",
			Column: "outbound",
			Kind:   "block",
			Label:  "block",
		}
	case "direct":
		return topologyDirectOutboundNode(f)
	}
	if f.NodeID != "" || f.NodeName != "" {
		id := f.NodeID
		if id == "" {
			id = f.NodeName
		}
		label := f.NodeName
		if label == "" {
			label = f.NodeID
		}
		return api.TopologyNode{
			ID:       "out:node:" + id,
			Column:   "outbound",
			Kind:     "node",
			Label:    label,
			Sublabel: f.Outbound,
			Geo:      f.NodeGeo,
		}
	}
	ob := strings.TrimSpace(f.Outbound)
	if ob == "" {
		return topologyDirectOutboundNode(f)
	}
	if strings.EqualFold(ob, "direct") {
		return topologyDirectOutboundNode(f)
	}
	if strings.EqualFold(ob, "block") {
		return api.TopologyNode{
			ID:     "out:block",
			Column: "outbound",
			Kind:   "block",
			Label:  "block",
		}
	}
	return api.TopologyNode{
		ID:     "out:group:" + strings.ToLower(ob),
		Column: "outbound",
		Kind:   "outbound",
		Label:  ob,
	}
}

func topologyDestNode(f *api.FlowRecord) api.TopologyNode {
	if dom := flowDomainLabel(f); dom != "" {
		sub := f.DestIP
		if f.DestGeo != nil && f.DestGeo.CountryCode != "" {
			sub = f.DestGeo.CountryCode
		}
		return api.TopologyNode{
			ID:       "dst:domain:" + dom,
			Column:   "destination",
			Kind:     "domain",
			Label:    dom,
			Sublabel: sub,
			Geo:      f.DestGeo,
		}
	}
	if ip := strings.TrimSpace(f.DestIP); ip != "" {
		var sub string
		if f.DestGeo != nil && strings.TrimSpace(f.DestGeo.CountryCode) != "" {
			sub = strings.ToUpper(strings.TrimSpace(f.DestGeo.CountryCode))
		}
		return api.TopologyNode{
			ID:       "dst:ip:" + ip,
			Column:   "destination",
			Kind:     "ip",
			Label:    ip,
			Sublabel: sub,
			Geo:      f.DestGeo,
		}
	}
	if f.DestGeo != nil && strings.TrimSpace(f.DestGeo.CountryCode) != "" {
		cc := strings.ToUpper(strings.TrimSpace(f.DestGeo.CountryCode))
		label := f.DestGeo.CountryName
		if label == "" {
			label = cc
		}
		return api.TopologyNode{
			ID:       "dst:country:" + cc,
			Column:   "destination",
			Kind:     "country",
			Label:    label,
			Sublabel: cc,
			Geo:      f.DestGeo,
		}
	}
	return api.TopologyNode{
		ID:     "dst:ip:unknown",
		Column: "destination",
		Kind:   "ip",
		Label:  "unknown",
		Geo:    f.DestGeo,
	}
}

func topologyInboundSourceNode(f *api.FlowRecord) api.TopologyNode {
	ip := cmp.Or(strings.TrimSpace(f.SourceIP), "unknown")
	iface := flowIngressInterface(f)
	peer := ip
	if iface != "" {
		peer = iface + "/" + ip
	}
	var sub string
	if f.DestGeo != nil {
		cc := strings.ToUpper(strings.TrimSpace(f.DestGeo.CountryCode))
		city := strings.TrimSpace(f.DestGeo.City)
		switch {
		case city != "" && cc != "":
			sub = city + ", " + cc
		case city != "":
			sub = city
		default:
			sub = cc
		}
	}
	return api.TopologyNode{
		ID:        "in:wan:" + peer,
		Column:    "source",
		Kind:      "inbound",
		Label:     ip,
		Sublabel:  sub,
		Origin:    "wan",
		Direction: "inbound",
		Interface: iface,
		Geo:       f.DestGeo,
	}
}

func topologyInboundTargetNode(f *api.FlowRecord) api.TopologyNode {
	if isForwardedInbound(f) {
		ip := strings.TrimSpace(f.DestIP)
		if mac := normalizeMACFilter(f.MAC); mac != "" {
			label := strings.TrimSpace(f.Hostname)
			sub := mac
			if label == "" {
				label = mac
				sub = ip
			}
			return api.TopologyNode{
				ID:        "src:dev:" + mac,
				Column:    "source",
				Kind:      "device",
				Label:     label,
				Sublabel:  sub,
				Origin:    "lan",
				Direction: "inbound",
			}
		}
		if ip == "" {
			ip = "unknown"
		}
		label := cmp.Or(strings.TrimSpace(f.Hostname), ip)
		sub := ""
		if label != ip {
			sub = ip
		}
		return api.TopologyNode{
			ID:        "src:ip:" + ip,
			Column:    "source",
			Kind:      "device",
			Label:     label,
			Sublabel:  sub,
			Origin:    "lan",
			Direction: "inbound",
		}
	}
	ip := strings.TrimSpace(f.DestIP)
	if proc := strings.TrimSpace(f.ProcessName); proc != "" {
		return api.TopologyNode{
			ID:        "src:proc:" + strings.ToLower(proc),
			Column:    "source",
			Kind:      "process",
			Label:     proc,
			Sublabel:  ip,
			Origin:    "local",
			Direction: "inbound",
		}
	}
	return api.TopologyNode{
		ID:        "src:local:" + cmp.Or(ip, "router"),
		Column:    "source",
		Kind:      "local",
		Label:     "router",
		Sublabel:  ip,
		Origin:    "local",
		Direction: "inbound",
	}
}

func topCountedInt(counts map[int]uint64) int {
	var best int
	var bestCount uint64
	for k, c := range counts {
		if c > bestCount || (c == bestCount && (best == 0 || k < best)) {
			best = k
			bestCount = c
		}
	}
	return best
}

func mergeCountMap(dst *map[string]uint64, src map[string]uint64) {
	if len(src) == 0 {
		return
	}
	if *dst == nil {
		*dst = make(map[string]uint64, len(src))
	}
	for k, c := range src {
		(*dst)[k] += c
	}
}

func cloneInboundProbeSummary(src *api.InboundProbeSummary) *api.InboundProbeSummary {
	if src == nil {
		return nil
	}
	cp := *src
	if len(src.ByInterface) > 0 {
		cp.ByInterface = make(map[string]uint64, len(src.ByInterface))
		for k, v := range src.ByInterface {
			cp.ByInterface[k] = v
		}
	}
	return &cp
}

type topologyInterfaceAccumulator struct {
	byName  map[string]*api.TopologyInterface
	byIndex map[uint32]*api.TopologyInterface
}

func newTopologyInterfaceAccumulator(base []api.TopologyInterface) *topologyInterfaceAccumulator {
	acc := &topologyInterfaceAccumulator{
		byName:  make(map[string]*api.TopologyInterface, len(base)+4),
		byIndex: make(map[uint32]*api.TopologyInterface, len(base)+4),
	}
	for i := range base {
		cp := base[i]
		cp.BridgePorts = slices.Clone(base[i].BridgePorts)
		ptr := &cp
		if cp.Name != "" {
			acc.byName[cp.Name] = ptr
		}
		if cp.IfIndex > 0 {
			acc.byIndex[cp.IfIndex] = ptr
		}
	}
	return acc
}

func (a *topologyInterfaceAccumulator) ensure(name string, ifindex uint32, roleHint, kindHint string, masterIdx uint32, masterName string) *api.TopologyInterface {
	name = strings.TrimSpace(name)
	var entry *api.TopologyInterface
	if ifindex > 0 {
		entry = a.byIndex[ifindex]
	}
	if entry == nil && name != "" {
		entry = a.byName[name]
	}
	if entry == nil {
		if name == "" && ifindex == 0 {
			return nil
		}
		if name == "" {
			name = fmt.Sprintf("if%d", ifindex)
		}
		entry = &api.TopologyInterface{
			IfIndex:       ifindex,
			Name:          name,
			Kind:          cmp.Or(kindHint, "other"),
			Role:          roleHint,
			MasterIfIndex: masterIdx,
			MasterName:    masterName,
			Up:            true,
		}
		a.byName[name] = entry
		if ifindex > 0 {
			a.byIndex[ifindex] = entry
		}
		return entry
	}
	if entry.IfIndex == 0 && ifindex > 0 {
		entry.IfIndex = ifindex
		a.byIndex[ifindex] = entry
	}
	if entry.Role == "" && roleHint != "" {
		entry.Role = roleHint
	}
	if entry.MasterIfIndex == 0 && masterIdx > 0 {
		entry.MasterIfIndex = masterIdx
	}
	if entry.MasterName == "" && masterName != "" {
		entry.MasterName = masterName
	}
	return entry
}

func (a *topologyInterfaceAccumulator) addStats(entry *api.TopologyInterface, f *api.FlowRecord, active, inbound bool) {
	if entry == nil {
		return
	}
	entry.TotalFlows++
	if active {
		entry.ActiveFlows++
	}
	if inbound {
		entry.InboundFlows++
	}
	entry.UploadBytes += f.UploadBytes
	entry.DownloadBytes += f.DownloadBytes
	entry.UploadRateBPS += f.UploadRateBPS
	entry.DownloadRateBPS += f.DownloadRateBPS
}

func (a *topologyInterfaceAccumulator) recordFlow(f *api.FlowRecord, active, inbound bool) {
	ingress := flowIngressInterface(f)
	bridgePort := strings.TrimSpace(f.BridgePort)
	egress := strings.TrimSpace(f.EgressInterface)

	var ingressEntry, bridgeEntry, egressEntry *api.TopologyInterface
	if ingress != "" || f.IngressIfIndex > 0 {
		roleHint := ""
		if inbound {
			roleHint = "wan"
		} else if strings.EqualFold(f.Origin, "lan") {
			roleHint = "lan"
		}
		kindHint := "other"
		if bridgePort != "" && !inbound {
			kindHint = "bridge"
		}
		ingressEntry = a.ensure(ingress, f.IngressIfIndex, roleHint, kindHint, 0, "")
		a.addStats(ingressEntry, f, active, inbound)
	}
	if egress != "" || f.EgressIfIndex > 0 {
		roleHint := "wan"
		if inbound {
			roleHint = "lan"
		}
		kindHint := "other"
		if bridgePort != "" && inbound {
			kindHint = "bridge"
		}
		egressEntry = a.ensure(egress, f.EgressIfIndex, roleHint, kindHint, 0, "")
		if egressEntry != ingressEntry {
			a.addStats(egressEntry, f, active, inbound)
		}
	}
	if bridgePort != "" || f.BridgePortIfIndex > 0 {
		var masterIdx uint32
		var masterName string
		masterEntry := ingressEntry
		if inbound && egressEntry != nil {
			masterEntry = egressEntry
		}
		if masterEntry != nil {
			masterIdx = masterEntry.IfIndex
			masterName = masterEntry.Name
		}
		bridgeEntry = a.ensure(bridgePort, f.BridgePortIfIndex, "lan", "ethernet", masterIdx, masterName)
		if bridgeEntry != nil && bridgeEntry != ingressEntry && bridgeEntry != egressEntry {
			a.addStats(bridgeEntry, f, active, inbound)
			if masterEntry != nil && bridgeEntry.IfIndex > 0 && !slices.Contains(masterEntry.BridgePorts, bridgeEntry.IfIndex) {
				masterEntry.BridgePorts = append(masterEntry.BridgePorts, bridgeEntry.IfIndex)
				slices.Sort(masterEntry.BridgePorts)
			}
		}
	}
}

func topologyInterfaceRoleRank(role string) int {
	switch role {
	case "lan":
		return 0
	case "wan":
		return 1
	case "local":
		return 2
	default:
		return 3
	}
}

func (a *topologyInterfaceAccumulator) finalize() []api.TopologyInterface {
	if len(a.byName) == 0 {
		return nil
	}
	out := make([]api.TopologyInterface, 0, len(a.byName))
	for _, entry := range a.byName {
		out = append(out, *entry)
	}
	slices.SortFunc(out, func(x, y api.TopologyInterface) int {
		xIsMember := 0
		if x.MasterIfIndex > 0 || x.MasterName != "" {
			xIsMember = 1
		}
		yIsMember := 0
		if y.MasterIfIndex > 0 || y.MasterName != "" {
			yIsMember = 1
		}
		return cmp.Or(
			cmp.Compare(topologyInterfaceRoleRank(x.Role), topologyInterfaceRoleRank(y.Role)),
			cmp.Compare(xIsMember, yIsMember),
			cmp.Compare(x.Name, y.Name),
			cmp.Compare(x.IfIndex, y.IfIndex),
		)
	})
	return out
}
