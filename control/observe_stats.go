// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/common/stats"
	"github.com/daeuniverse/dae/pkg/geoip"
)

const (
	defaultObserveTopK    = 10
	maxObserveTopK        = 100
	maxObserveArcs        = 128
	maxObserveGeoTargets  = 5
	maxObserveGeoCities   = 16
	maxScopedSeriesPoints = 144
)

type flowCountBucket struct {
	bucketStart       time.Time
	newFlows          uint64
	blockedFlows      uint64
	errorFlows        uint64
	mitmUploadBytes   uint64
	mitmDownloadBytes uint64
}

type flowCountRing struct {
	step    time.Duration
	buckets []flowCountBucket
	count   int
}

func newFlowCountRing(step time.Duration, capacity int) flowCountRing {
	return flowCountRing{
		step:    step,
		buckets: make([]flowCountBucket, capacity),
	}
}

func (r *flowCountRing) ensureBucket(ts time.Time) *flowCountBucket {
	aligned := ts.Truncate(r.step)
	// Event timestamps can arrive out of order, including a delayed CLOSE that
	// carries the first observation of an older flow.
	slot := aligned.Unix() / int64(r.step/time.Second) % int64(len(r.buckets))
	if slot < 0 {
		slot += int64(len(r.buckets))
	}
	b := &r.buckets[slot]
	if !b.bucketStart.Equal(aligned) {
		// An expired event must not replace a newer slot. After a wall-clock
		// rollback a slot dated in the future is free to be reused.
		if b.bucketStart.After(aligned) && !b.bucketStart.After(time.Now()) {
			return nil
		}
		if b.bucketStart.IsZero() {
			r.count++
		}
		*b = flowCountBucket{bucketStart: aligned}
	}
	return b
}

func (r *flowCountRing) recordFlowEvent(ts time.Time, blocked, errored bool) {
	b := r.ensureBucket(ts)
	if b == nil {
		return
	}
	b.newFlows++
	if blocked {
		b.blockedFlows++
	}
	if errored {
		b.errorFlows++
	}
}

func (r *flowCountRing) recordFlowError(ts time.Time) {
	b := r.ensureBucket(ts)
	if b == nil {
		return
	}
	b.errorFlows++
}

func (r *flowCountRing) recordMITMBytes(ts time.Time, up, down uint64) {
	if up == 0 && down == 0 {
		return
	}
	b := r.ensureBucket(ts)
	if b == nil {
		return
	}
	b.mitmUploadBytes += up
	b.mitmDownloadBytes += down
}

func (r *flowCountRing) countsBySlot(now time.Time) map[int64]flowCountBucket {
	if r.count == 0 {
		return nil
	}
	cutoff := now.Add(-r.step * time.Duration(len(r.buckets)))
	out := make(map[int64]flowCountBucket, r.count)
	for _, b := range r.buckets {
		if b.bucketStart.IsZero() || b.bucketStart.Before(cutoff) || b.bucketStart.After(now) {
			continue
		}
		out[b.bucketStart.Unix()] = b
	}
	return out
}

type observedByteDelta struct {
	id       uint64
	at       int64
	up, down uint64
}

type geoCityKey struct {
	name      string
	hasCoords bool
	qLat      int32 // quantized round(lat*10) when name == "" and coords differ from centroid
	qLon      int32 // quantized round(lon*10) when name == "" and coords differ from centroid
}

func (k geoCityKey) isZero() bool {
	return k.name == "" && !k.hasCoords
}

type arcKey struct {
	direction   string
	verdict     string
	viaNodeID   string
	peerCountry string
	peerCity    geoCityKey
}

type geoTargetAcc struct {
	label        string
	flows        uint64
	activeFlows  int64
	bytes        uint64
	directFlows  uint64
	proxyFlows   uint64
	blockedFlows uint64
}

type geoCityAcc struct {
	stat    api.ObserveGeoCityStat
	targets map[string]*geoTargetAcc
}

type geoCountryAcc struct {
	stat    api.ObserveGeoStat
	targets map[string]*geoTargetAcc
	cities  map[geoCityKey]*geoCityAcc
}

type geoArcAcc struct {
	arc     api.ObserveTrafficArc
	targets map[string]*geoTargetAcc
}

// ObserveStatsAggregator projects multi-window traffic series directly from
// stats.Store (with lightweight flow-open/block count overlays) and computes
// filter-scoped time series, Geo breakdowns, Top-K tables, and World Map arcs.
type ObserveStatsAggregator struct {
	store           *stats.Store
	trafficSeriesFn func(window string, now time.Time) (api.TrafficSeriesResponse, error)

	mu             sync.RWMutex
	deltas         []observedByteDelta
	nextDelta      int
	evictedThrough int64
	coverageStart  time.Time
	ring1mFlow     flowCountRing // 12 x 5s flow/block counts
	ring15mFlow    flowCountRing // 90 x 10s flow/block counts
	ring1hFlow     flowCountRing // 60 x 1m flow/block counts
	ring24hFlow    flowCountRing // 144 x 10m flow/block counts

	// Optional router origin location for World Map traffic arcs.
	origin *api.GeoLocation
}

// NewObserveStatsAggregator attaches to store (defaulting to stats.DefaultStore)
// for authoritative global traffic series without duplicating byte-rate rollups.
func NewObserveStatsAggregator(store *stats.Store) *ObserveStatsAggregator {
	if store == nil {
		store = stats.DefaultStore
	}
	return &ObserveStatsAggregator{
		store:         store,
		coverageStart: time.Now(),
		ring1mFlow:    newFlowCountRing(api.TrafficHistoryInterval, api.TrafficHistorySampleCount),
		ring15mFlow:   newFlowCountRing(10*time.Second, 90),
		ring1hFlow:    newFlowCountRing(time.Minute, 60),
		ring24hFlow:   newFlowCountRing(10*time.Minute, 144),
	}
}

// SetRouterOriginLocation publishes the current WAN location, including loss of a known origin.
func (a *ObserveStatsAggregator) SetRouterOriginLocation(loc *api.GeoLocation) {
	if loc != nil {
		cp := *loc
		enrichGeoLocationCentroid(&cp)
		loc = &cp
		if !hasValidGeoCoords(loc.Latitude, loc.Longitude) {
			loc = nil
		}
	}
	a.mu.Lock()
	a.origin = loc
	a.mu.Unlock()
}

// RouterOrigin returns a copy of the currently resolved local router location,
// if available.
func (a *ObserveStatsAggregator) RouterOrigin() *api.GeoLocation {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.origin == nil {
		return nil
	}
	cp := *a.origin
	return &cp
}

// Close releases retained byte deltas.
func (a *ObserveStatsAggregator) Close() {
	a.clearFlowSamples()
}

func (a *ObserveStatsAggregator) clearFlowSamples() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.deltas, a.nextDelta, a.evictedThrough = nil, 0, 0
	for _, ring := range []*flowCountRing{&a.ring1mFlow, &a.ring15mFlow, &a.ring1hFlow, &a.ring24hFlow} {
		clear(ring.buckets)
		ring.count = 0
	}
}

// RecordFlowOpen records a newly observed flow into the lightweight flow-count
// overlay rings.
func (a *ObserveStatsAggregator) RecordFlowOpen(flow *api.FlowRecord) {
	if a == nil || flow == nil {
		return
	}
	ts := flow.StartedAt
	if ts.IsZero() {
		ts = time.Now()
	}
	blocked := strings.EqualFold(flow.Verdict, "block")
	// Closed flows record terminal errors at close time in RecordFlowClose.
	errored := isObservedErrorFlow(flow) && !strings.EqualFold(flow.State, "closed")

	a.mu.Lock()
	a.ring1mFlow.recordFlowEvent(ts, blocked, errored)
	a.ring15mFlow.recordFlowEvent(ts, blocked, errored)
	a.ring1hFlow.recordFlowEvent(ts, blocked, errored)
	a.ring24hFlow.recordFlowEvent(ts, blocked, errored)
	a.mu.Unlock()
}

// RecordFlowDelta records incremental payload byte deltas into stats.Store's
// bounded Prometheus counter dae_geo_traffic_bytes_total{country,direction}.
func (a *ObserveStatsAggregator) RecordFlowDelta(flow *api.FlowRecord, deltaUp, deltaDown uint64) {
	if a == nil || flow == nil || (deltaUp == 0 && deltaDown == 0) {
		return
	}
	at := flow.UpdatedAt
	if at.IsZero() {
		at = time.Now()
	}
	isMITM := isObservedMITMFlow(flow)
	if flow.FlowID != 0 || isMITM {
		a.mu.Lock()
		if flow.FlowID != 0 {
			delta := observedByteDelta{flow.FlowID, at.UnixNano(), deltaUp, deltaDown}
			const maxDeltas = 65536
			if len(a.deltas) < maxDeltas {
				a.deltas = append(a.deltas, delta)
			} else {
				a.evictedThrough = max(a.evictedThrough, a.deltas[a.nextDelta].at)
				a.deltas[a.nextDelta] = delta
				a.nextDelta = (a.nextDelta + 1) % maxDeltas
			}
		}
		if isMITM {
			a.ring1mFlow.recordMITMBytes(at, deltaUp, deltaDown)
			a.ring15mFlow.recordMITMBytes(at, deltaUp, deltaDown)
			a.ring1hFlow.recordMITMBytes(at, deltaUp, deltaDown)
			a.ring24hFlow.recordMITMBytes(at, deltaUp, deltaDown)
		}
		a.mu.Unlock()
	}
	if flow.DestGeo != nil && flow.DestGeo.CountryCode != "" {
		a.store.RecordGeoTraffic(flow.DestGeo.CountryCode, deltaUp, deltaDown)
	}
}

type windowFlowFlags struct {
	direct bool
	mitm   bool
}

// windowBytes attributes counters to the time their increments were observed.
func (a *ObserveStatsAggregator) windowBytes(flows []*api.FlowRecord, start, end time.Time, series []api.ObserveSeriesPoint, stepSec int) (map[uint64]api.TrafficCounters, bool) {
	selected := make(map[uint64]windowFlowFlags, len(flows))
	var earliest time.Time
	for _, f := range flows {
		at := cmp.Or(f.StartedAt, f.UpdatedAt)
		if !at.IsZero() && (earliest.IsZero() || at.Before(earliest)) {
			earliest = at
		}
		selected[f.FlowID] = windowFlowFlags{
			direct: f.Verdict == "direct" || (f.Verdict == "mitm" && f.NodeID == "" && (f.Outbound == "" || f.Outbound == "direct")),
			mitm:   isObservedMITMFlow(f),
		}
	}
	totals := make(map[uint64]api.TrafficCounters, len(flows))
	var first int64
	if len(series) > 0 {
		first = series[0].Timestamp.Unix()
	}
	endNS := end.UnixNano()
	var startNS int64
	if start.IsZero() {
		start = earliest
		if start.IsZero() && len(series) > 0 {
			start = series[0].Timestamp
		}
	}
	if !start.IsZero() {
		startNS = start.UnixNano()
	}
	a.mu.RLock()
	discarded := a.evictedThrough
	coverageStart := a.coverageStart
	incomplete := !start.IsZero() && (discarded >= startNS && discarded != 0 || start.Before(coverageStart))
	deltas := a.deltas
	if len(selected) == 0 {
		deltas = nil
	}
	for _, d := range deltas {
		if d.at < startNS || d.at > endNS {
			continue
		}
		flags, ok := selected[d.id]
		if !ok {
			continue
		}
		c := totals[d.id]
		c.UploadBytes += d.up
		c.DownloadBytes += d.down
		totals[d.id] = c
		if len(series) == 0 {
			continue
		}
		offset := d.at/int64(time.Second) - first
		idx := offset / int64(stepSec)
		if offset < 0 || idx >= int64(len(series)) {
			continue
		}
		pt := &series[idx]
		if flags.direct {
			pt.DirectUploadBPS += d.up
			pt.DirectDownloadBPS += d.down
		} else {
			pt.ProxyUploadBPS += d.up
			pt.ProxyDownloadBPS += d.down
		}
		if flags.mitm {
			pt.MITMUploadBPS += d.up
			pt.MITMDownloadBPS += d.down
		}
	}
	a.mu.RUnlock()
	for i := range series {
		pt := &series[i]
		pt.DirectUploadBPS /= uint64(stepSec)
		pt.DirectDownloadBPS /= uint64(stepSec)
		pt.ProxyUploadBPS /= uint64(stepSec)
		pt.ProxyDownloadBPS /= uint64(stepSec)
		pt.MITMUploadBPS /= uint64(stepSec)
		pt.MITMDownloadBPS /= uint64(stepSec)
		pt.UploadBPS = pt.DirectUploadBPS + pt.ProxyUploadBPS
		pt.DownloadBPS = pt.DirectDownloadBPS + pt.ProxyDownloadBPS
		pt.Incomplete = pt.Incomplete || incomplete && (pt.Timestamp.UnixNano() <= discarded || pt.Timestamp.Before(coverageStart))
	}
	return totals, incomplete
}

// RecordFlowClose applies any final byte delta into stats.Store's bounded
// Prometheus geo traffic counter and tracks terminal error counts.
func (a *ObserveStatsAggregator) RecordFlowClose(flow *api.FlowRecord, finalDeltaUp, finalDeltaDown uint64) {
	if a == nil || flow == nil {
		return
	}
	if isObservedErrorFlow(flow) {
		ts := cmp.Or(flow.ClosedAt, flow.UpdatedAt, time.Now())
		a.mu.Lock()
		a.ring1mFlow.recordFlowError(ts)
		a.ring15mFlow.recordFlowError(ts)
		a.ring1hFlow.recordFlowError(ts)
		a.ring24hFlow.recordFlowError(ts)
		a.mu.Unlock()
	}
	if finalDeltaUp > 0 || finalDeltaDown > 0 {
		a.RecordFlowDelta(flow, finalDeltaUp, finalDeltaDown)
	}
}

// BuildStats computes an api.ObserveStatsResponse combining authoritative
// stats.Store series/rates (when unfiltered) or filter-scoped flow series (when
// filtered or custom Since/Until is set) with Geo stats, Top-K tables, and
// World Map traffic arcs.
func (a *ObserveStatsAggregator) BuildStats(
	req api.ObserveStatsRequest,
	activeFlows []*api.FlowRecord,
	recentFlows []*api.FlowRecord,
	nodeLocations []api.NodeGeo,
	generation uint32,
	now time.Time,
) (api.ObserveStatsResponse, error) {
	filter, err := CompileFlowFilter(req.Filter)
	if err != nil {
		return api.ObserveStatsResponse{}, err
	}
	return a.buildStatsWithFilter(req, filter, nil, nil, nil, activeFlows, recentFlows, discardedFlowHistory{}, nodeLocations, generation, now)
}

func (a *ObserveStatsAggregator) buildStatsWithFilter(
	req api.ObserveStatsRequest,
	filter *CompiledFlowFilter,
	l7Store *ObserveL7Store,
	dnsStore *ObserveDNSStore,
	keylogMgr *keylog.Manager,
	activeFlows []*api.FlowRecord,
	recentFlows []*api.FlowRecord,
	discardedHistory discardedFlowHistory,
	nodeLocations []api.NodeGeo,
	generation uint32,
	now time.Time,
) (api.ObserveStatsResponse, error) {
	if now.IsZero() {
		now = time.Now()
	}
	rawWin := strings.TrimSpace(req.Window)
	if rawWin == "" && filter != nil && filter.window != "" {
		rawWin = filter.window
	}
	window, winDur, stepSec, isAll, err := api.NormalizeObserveWindow(rawWin)
	if err != nil {
		return api.ObserveStatsResponse{}, err
	}
	topK := req.TopK
	if topK <= 0 {
		topK = defaultObserveTopK
	}
	if topK > maxObserveTopK {
		topK = maxObserveTopK
	}

	hasExplicitRange := filter != nil && filter.HasExplicitTimeRange()
	start, end := observeAggregateTimeRange(filter, winDur, isAll, now)
	flows := collectWindowFlows(activeFlows, recentFlows, filter, l7Store, keylogMgr, start, now)

	seriesScoped := filter != nil && filter.HasScopeConstraints()
	var series []api.ObserveSeriesPoint
	var globalBytes *api.ObserveGlobalBytes
	var current api.TrafficSeriesPoint
	if seriesScoped {
		series, stepSec = buildScopedSeries(flows, start, end, stepSec, isAll || hasExplicitRange, now)
	} else {
		series, current = a.buildGlobalSeries(window, now)
		globalBytes, err = a.store.GlobalTrafficBytes(window, now)
		if err != nil {
			return api.ObserveStatsResponse{}, err
		}
	}

	var scopedPoints []api.ObserveSeriesPoint
	if seriesScoped {
		scopedPoints = series
	}
	var totals map[uint64]api.TrafficCounters
	var incomplete bool
	if !isAll || seriesScoped {
		totals, incomplete = a.windowBytes(flows, start, end, scopedPoints, stepSec)
	}
	if (filter == nil || !filter.activeOnly) && !discardedHistory.latestEnd.IsZero() &&
		!discardedHistory.latestEnd.Before(start) && !discardedHistory.earliestStart.After(end) {
		incomplete = true
	}

	var summary api.ObserveStatsSummary
	geoMap := make(map[string]*geoCountryAcc)
	arcMap := make(map[arcKey]*geoArcAcc)
	outbounds := make(map[string]*api.ObserveTopEntry)
	nodes := make(map[string]*api.ObserveTopEntry)
	devices := make(map[string]*api.ObserveTopEntry)
	domains := make(map[string]*api.ObserveTopEntry)
	processes := make(map[string]*api.ObserveTopEntry)
	rules := make(map[string]*api.ObserveTopEntry)
	activeDevSet := make(map[string]struct{})
	var dialMSSum float64
	var dialMSCount uint64

	localOrigin := a.RouterOrigin()
	var originCountry, originCity string
	var originLat, originLon float64
	if localOrigin != nil && hasValidGeoCoords(localOrigin.Latitude, localOrigin.Longitude) {
		originCountry = localOrigin.CountryCode
		originCity = strings.TrimSpace(localOrigin.City)
		originLat = localOrigin.Latitude
		originLon = localOrigin.Longitude
	} else {
		localOrigin = nil
	}

	nodeGeoIdx := make(map[string]api.NodeGeo, len(nodeLocations))
	for _, ng := range nodeLocations {
		nodeGeoIdx[ng.NodeID] = ng
	}

	for _, record := range flows {
		row := *record
		if !isAll || hasExplicitRange {
			counters := totals[row.FlowID]
			row.UploadBytes, row.DownloadBytes = counters.UploadBytes, counters.DownloadBytes
		}
		f := &row
		direction := flowDirection(f)
		active := strings.EqualFold(f.State, "active")
		summary.TotalFlows++
		if active {
			summary.ActiveConnections++
		}
		verdict := strings.ToLower(f.Verdict)
		isMITMProxy := verdict == "mitm" && (f.NodeID != "" || (f.Outbound != "" && !strings.EqualFold(f.Outbound, "direct")))
		switch verdict {
		case "direct":
			summary.DirectFlows++
			summary.DirectUploadBytes += f.UploadBytes
			summary.DirectDownloadBytes += f.DownloadBytes
		case "block":
			summary.BlockedFlows++
		case "mitm":
			summary.MITMFlows++
			if isMITMProxy {
				summary.ProxyFlows++
				summary.ProxyUploadBytes += f.UploadBytes
				summary.ProxyDownloadBytes += f.DownloadBytes
			} else {
				summary.DirectFlows++
				summary.DirectUploadBytes += f.UploadBytes
				summary.DirectDownloadBytes += f.DownloadBytes
			}
		default:
			summary.ProxyFlows++
			summary.ProxyUploadBytes += f.UploadBytes
			summary.ProxyDownloadBytes += f.DownloadBytes
		}
		if f.MITM && verdict != "mitm" {
			summary.MITMFlows++
		}
		if isObservedMITMFlow(f) {
			summary.MITMUploadBytes += f.UploadBytes
			summary.MITMDownloadBytes += f.DownloadBytes
		}
		if isObservedErrorFlow(f) {
			summary.ErrorFlows++
		}
		if f.DialMS > 0 {
			dialMSSum += f.DialMS
			dialMSCount++
		}
		summary.UploadBytes += f.UploadBytes
		summary.DownloadBytes += f.DownloadBytes
		summary.UploadRateBPS += f.UploadRateBPS
		summary.DownloadRateBPS += f.DownloadRateBPS
		if direction == "inbound" {
			summary.InboundFlows++
			if active {
				summary.InboundActiveFlows++
			}
			summary.InboundUploadBytes += f.UploadBytes
			summary.InboundDownloadBytes += f.DownloadBytes
			summary.InboundUploadRateBPS += f.UploadRateBPS
			summary.InboundDownloadRateBPS += f.DownloadRateBPS
		}

		// Outbound Top-K
		if ob := strings.TrimSpace(f.Outbound); ob != "" {
			addTopEntry(outbounds, ob, ob, "", "", nil, f, active)
		}
		// Node Top-K
		if f.NodeID != "" || f.NodeName != "" {
			key := f.NodeID
			if key == "" {
				key = f.NodeName
			}
			label := f.NodeName
			if label == "" {
				label = f.NodeID
			}
			var cc string
			if f.NodeGeo != nil {
				cc = f.NodeGeo.CountryCode
			} else if ng, ok := nodeGeoIdx[f.NodeID]; ok {
				cc = ng.Location.CountryCode
			}
			addTopEntry(nodes, key, label, f.Outbound, cc, nil, f, active)
		}
		// Device Top-K
		deviceMAC, deviceIP := flowDeviceAddress(f)
		if devKey := cmp.Or(normalizeMACFilter(deviceMAC), deviceIP); devKey != "" {
			if active {
				activeDevSet[devKey] = struct{}{}
			}
			label := f.Hostname
			if label == "" {
				label = devKey
			}
			sublabel := deviceIP
			if deviceMAC != "" && label != deviceMAC {
				sublabel = deviceMAC
			}
			addTopEntry(devices, devKey, label, sublabel, "", f.ClientSets, f, active)
		}
		// Domain Top-K
		if dom := flowDomainLabel(f); dom != "" {
			var cc string
			if f.DestGeo != nil {
				cc = f.DestGeo.CountryCode
			}
			addTopEntry(domains, dom, dom, f.DestIP, cc, nil, f, active)
		}
		// Process Top-K
		if f.ProcessName != "" {
			addTopEntry(processes, f.ProcessName, f.ProcessName, f.Origin, "", nil, f, active)
		}
		// Rule Top-K
		if f.Rule != nil && (f.Rule.Expression != "" || f.Rule.Policy != "" || f.Rule.RuleID != "") {
			selector := api.FlowRuleSelector{
				Generation: f.Rule.Generation,
				Policy:     f.Rule.Policy,
			}
			genSuffix := ""
			if f.Rule.Generation != 0 {
				genSuffix = ":g:" + strconv.FormatUint(uint64(f.Rule.Generation), 10)
			}
			var key, label, sub string
			switch {
			case f.Rule.RuleID != "":
				selector.ID = f.Rule.RuleID
				key = "pol:rule:" + f.Rule.Policy + ":" + f.Rule.RuleID + genSuffix
				label = cmp.Or(f.Rule.Expression, f.Rule.Policy)
				sub = f.Rule.Policy
				if sub == label {
					sub = f.Rule.RuleID
				}
			case f.Rule.Expression != "":
				selector.Expression = f.Rule.Expression
				key = "pol:expr:" + f.Rule.Policy + ":" + f.Rule.Expression + genSuffix
				label = f.Rule.Expression
				sub = f.Rule.Policy
			default:
				key = "pol:policy:" + f.Rule.Policy + genSuffix
				label = f.Rule.Policy
			}
			entry := addTopEntry(rules, key, label, sub, "", nil, f, active)
			if entry.Rule == nil {
				selCopy := selector
				entry.Rule = &selCopy
			}
		}

		// Geo breakdown & World Map Traffic Arcs
		if f.DestGeo != nil && f.DestGeo.CountryCode != "" {
			cc := strings.ToUpper(f.DestGeo.CountryCode)
			peerCity, peerLat, peerLon, peerCityKey := resolvePeerGeoPoint(f.DestGeo, cc)
			gAcc := geoMap[cc]
			if gAcc == nil {
				gs := api.ObserveGeoStat{
					CountryCode:   cc,
					CountryName:   f.DestGeo.CountryName,
					ContinentCode: f.DestGeo.ContinentCode,
					Latitude:      peerLat,
					Longitude:     peerLon,
				}
				if c, ok := geoip.LookupCountryCentroid(cc); ok {
					if gs.CountryName == "" {
						gs.CountryName = c.Name
					}
					if gs.ContinentCode == "" {
						gs.ContinentCode = c.Continent
					}
					if hasValidGeoCoords(c.Lat, c.Lon) {
						gs.Latitude = c.Lat
						gs.Longitude = c.Lon
					}
				}
				gAcc = &geoCountryAcc{
					stat:    gs,
					targets: make(map[string]*geoTargetAcc),
				}
				geoMap[cc] = gAcc
			}
			gs := &gAcc.stat
			gs.Flows++
			if active {
				gs.ActiveFlows++
			}
			arcVerdict := verdict
			if arcVerdict == "mitm" {
				if isMITMProxy {
					arcVerdict = "proxy"
				} else {
					arcVerdict = "direct"
				}
			}
			switch arcVerdict {
			case "direct":
				gs.DirectFlows++
			case "block":
				gs.BlockedFlows++
			default:
				gs.ProxyFlows++
			}
			gs.UploadBytes += f.UploadBytes
			gs.DownloadBytes += f.DownloadBytes

			// Coordinates follow connection direction. Byte totals stay router-relative.
			if arcVerdict == "" {
				arcVerdict = "direct"
			}
			targetLabel := flowGeoTargetLabel(f, direction)
			flowBytes := f.UploadBytes + f.DownloadBytes
			addGeoTarget(gAcc.targets, targetLabel, arcVerdict, active, flowBytes)

			if !peerCityKey.isZero() {
				if gAcc.cities == nil {
					gAcc.cities = make(map[geoCityKey]*geoCityAcc)
				}
				cAcc := gAcc.cities[peerCityKey]
				if cAcc == nil {
					cAcc = &geoCityAcc{
						stat: api.ObserveGeoCityStat{
							City:      peerCity,
							Latitude:  peerLat,
							Longitude: peerLon,
						},
						targets: make(map[string]*geoTargetAcc),
					}
					gAcc.cities[peerCityKey] = cAcc
				} else {
					if cAcc.stat.City == "" && peerCity != "" {
						cAcc.stat.City = peerCity
					}
					if !hasValidGeoCoords(cAcc.stat.Latitude, cAcc.stat.Longitude) && hasValidGeoCoords(peerLat, peerLon) {
						cAcc.stat.Latitude = peerLat
						cAcc.stat.Longitude = peerLon
					}
				}
				cAcc.stat.Flows++
				if active {
					cAcc.stat.ActiveFlows++
				}
				cAcc.stat.UploadBytes += f.UploadBytes
				cAcc.stat.DownloadBytes += f.DownloadBytes
				addGeoTarget(cAcc.targets, targetLabel, arcVerdict, active, flowBytes)
			}

			ak := arcKey{
				direction:   direction,
				verdict:     arcVerdict,
				viaNodeID:   f.NodeID,
				peerCountry: cc,
				peerCity:    peerCityKey,
			}
			aAcc := arcMap[ak]
			if aAcc == nil {
				arc := api.ObserveTrafficArc{
					Direction:     direction,
					SourceCountry: originCountry,
					SourceCity:    originCity,
					SourceLat:     originLat,
					SourceLon:     originLon,
					ViaNodeID:     f.NodeID,
					ViaNodeName:   f.NodeName,
					DestCountry:   cc,
					DestCity:      peerCity,
					DestLat:       peerLat,
					DestLon:       peerLon,
					Verdict:       arcVerdict,
				}
				if direction == "inbound" {
					arc.SourceCountry, arc.DestCountry = arc.DestCountry, arc.SourceCountry
					arc.SourceCity, arc.DestCity = arc.DestCity, arc.SourceCity
					arc.SourceLat, arc.DestLat = arc.DestLat, arc.SourceLat
					arc.SourceLon, arc.DestLon = arc.DestLon, arc.SourceLon
				}
				if f.NodeGeo != nil {
					arc.ViaCountry = f.NodeGeo.CountryCode
					arc.ViaCity = strings.TrimSpace(f.NodeGeo.City)
					arc.ViaLat = f.NodeGeo.Latitude
					arc.ViaLon = f.NodeGeo.Longitude
				} else if ng, ok := nodeGeoIdx[f.NodeID]; ok {
					arc.ViaCountry = ng.Location.CountryCode
					arc.ViaCity = strings.TrimSpace(ng.Location.City)
					arc.ViaLat = ng.Location.Latitude
					arc.ViaLon = ng.Location.Longitude
					if arc.ViaNodeName == "" {
						arc.ViaNodeName = ng.NodeName
					}
				}
				aAcc = &geoArcAcc{
					arc:     arc,
					targets: make(map[string]*geoTargetAcc),
				}
				arcMap[ak] = aAcc
			}
			aAcc.arc.Flows++
			if active {
				aAcc.arc.ActiveFlows++
			}
			aAcc.arc.UploadBytes += f.UploadBytes
			aAcc.arc.DownloadBytes += f.DownloadBytes
			addGeoTarget(aAcc.targets, targetLabel, arcVerdict, active, flowBytes)
		}
	}

	// When unfiltered without custom Since/Until, prefer authoritative global
	// rates from stats.Store's latest series sample (which includes both
	// kernel-direct and userspace traffic) rather than summing partial flow rates.
	if !seriesScoped {
		summary.UploadRateBPS = current.UploadBPS
		summary.DownloadRateBPS = current.DownloadBPS
		if summary.ActiveConnections == 0 && current.ActiveConnections > 0 {
			summary.ActiveConnections = current.ActiveConnections
		}
	}

	summary.ActiveDevices = len(activeDevSet)
	summary.Countries = len(geoMap)
	if dialMSCount > 0 {
		summary.AvgDialMS = dialMSSum / float64(dialMSCount)
	}
	var dnsSummary *api.ObserveDNSSummary
	if dnsStore != nil {
		dnsSummary = dnsStore.SummarizeWindow(start, end, filter)
		if dnsSummary != nil {
			summary.DNSQueries = dnsSummary.Queries
			summary.DNSErrors = dnsSummary.Errors
			summary.DNSCacheHits = dnsSummary.CacheHits
			summary.AvgDNSMS = dnsSummary.AvgMS
		}
	}

	geoSlice := make([]api.ObserveGeoStat, 0, len(geoMap))
	for _, gAcc := range geoMap {
		g := gAcc.stat
		g.TargetCount, g.TopTargets = rankGeoTargets(gAcc.targets, maxObserveGeoTargets)
		g.Cities = rankGeoCities(gAcc.cities, maxObserveGeoCities)
		geoSlice = append(geoSlice, g)
	}
	slices.SortFunc(geoSlice, func(a, b api.ObserveGeoStat) int {
		return cmp.Or(
			cmp.Compare(b.UploadBytes+b.DownloadBytes, a.UploadBytes+a.DownloadBytes),
			cmp.Compare(b.Flows, a.Flows),
			cmp.Compare(a.CountryCode, b.CountryCode),
		)
	})

	arcs := make([]api.ObserveTrafficArc, 0, len(arcMap))
	for _, aAcc := range arcMap {
		arc := aAcc.arc
		arc.TargetCount, arc.TopTargets = rankGeoTargets(aAcc.targets, maxObserveGeoTargets)
		arcs = append(arcs, arc)
	}
	slices.SortFunc(arcs, func(a, b api.ObserveTrafficArc) int {
		return cmp.Or(
			cmp.Compare(b.UploadBytes+b.DownloadBytes, a.UploadBytes+a.DownloadBytes),
			cmp.Compare(b.Flows, a.Flows),
			cmp.Compare(a.Direction, b.Direction),
			cmp.Compare(a.SourceCountry, b.SourceCountry),
			cmp.Compare(a.SourceCity, b.SourceCity),
			cmp.Compare(a.DestCountry, b.DestCountry),
			cmp.Compare(a.DestCity, b.DestCity),
			cmp.Compare(a.ViaNodeID, b.ViaNodeID),
			cmp.Compare(a.Verdict, b.Verdict),
			cmp.Compare(a.DestLat, b.DestLat),
			cmp.Compare(a.DestLon, b.DestLon),
			cmp.Compare(a.SourceLat, b.SourceLat),
			cmp.Compare(a.SourceLon, b.SourceLon),
		)
	})
	if len(arcs) > maxObserveArcs {
		arcs = arcs[:maxObserveArcs]
	}

	if nodeLocations == nil {
		nodeLocations = []api.NodeGeo{}
	}

	return api.ObserveStatsResponse{
		Schema:                api.ObserveSchemaVersion,
		Generation:            generation,
		Window:                window,
		StepSeconds:           stepSec,
		ObservedAt:            now,
		Summary:               summary,
		Series:                series,
		SeriesScoped:          seriesScoped,
		WindowBytesIncomplete: incomplete,
		Geo:                   geoSlice,
		LocalOrigin:           localOrigin,
		NodeLocations:         nodeLocations,
		Arcs:                  arcs,
		TopOutbounds:          rankTopEntries(outbounds, topK),
		TopNodes:              rankTopEntries(nodes, topK),
		TopDevices:            rankTopEntries(devices, topK),
		TopDomains:            rankTopEntries(domains, topK),
		TopProcesses:          rankTopEntries(processes, topK),
		TopRules:              rankTopEntries(rules, topK),
		DNS:                   dnsSummary,
		GlobalBytes:           globalBytes,
	}, nil
}

// buildGlobalSeries projects authoritative multi-window rate series directly
// from stats.Store and overlays lightweight flow-open/block counts.
func (a *ObserveStatsAggregator) buildGlobalSeries(window string, now time.Time) ([]api.ObserveSeriesPoint, api.TrafficSeriesPoint) {
	storeWin := window
	if storeWin == api.ObserveWindowAll {
		storeWin = api.TrafficWindow24h
	}
	seriesFn := a.trafficSeriesFn
	if seriesFn == nil {
		seriesFn = a.store.TrafficSeries
	}
	resp, err := seriesFn(storeWin, now)
	latest := resp
	if storeWin != api.TrafficWindow1m {
		latest, _ = seriesFn(api.TrafficWindow1m, now)
	}
	var current api.TrafficSeriesPoint
	if len(latest.Series) > 0 {
		current = latest.Series[len(latest.Series)-1]
	}
	if err != nil || len(resp.Series) == 0 {
		return []api.ObserveSeriesPoint{}, current
	}
	step := time.Duration(resp.StepSeconds) * time.Second
	if step <= 0 {
		step = api.TrafficHistoryInterval
	}

	a.mu.RLock()
	var counts map[int64]flowCountBucket
	switch storeWin {
	case api.TrafficWindow15m:
		counts = a.ring15mFlow.countsBySlot(now)
	case api.TrafficWindow1h:
		counts = a.ring1hFlow.countsBySlot(now)
	case api.TrafficWindow24h:
		counts = a.ring24hFlow.countsBySlot(now)
	default:
		counts = a.ring1mFlow.countsBySlot(now)
	}
	a.mu.RUnlock()

	stepSecs := uint64(max(1, int64(step/time.Second)))
	points := make([]api.ObserveSeriesPoint, len(resp.Series))
	for i, src := range resp.Series {
		pt := api.ObserveSeriesPoint{
			Timestamp:         src.Timestamp,
			UploadBPS:         src.UploadBPS,
			DownloadBPS:       src.DownloadBPS,
			DirectUploadBPS:   src.DirectUploadBPS,
			DirectDownloadBPS: src.DirectDownloadBPS,
			ProxyUploadBPS:    src.ProxyUploadBPS,
			ProxyDownloadBPS:  src.ProxyDownloadBPS,
			ActiveConnections: src.ActiveConnections,
			Incomplete:        src.Incomplete,
		}
		if fc, ok := counts[src.Timestamp.Truncate(step).Unix()]; ok {
			pt.NewFlows = fc.newFlows
			pt.BlockedFlows = fc.blockedFlows
			pt.ErrorFlows = fc.errorFlows
			pt.MITMUploadBPS = fc.mitmUploadBytes / stepSecs
			pt.MITMDownloadBPS = fc.mitmDownloadBytes / stepSecs
		}
		points[i] = pt
	}
	return points, current
}

func chooseStepForSpan(span time.Duration) time.Duration {
	switch {
	case span <= time.Minute:
		return 5 * time.Second
	case span <= 15*time.Minute:
		return 10 * time.Second
	case span <= time.Hour:
		return time.Minute
	case span <= 24*time.Hour:
		return 10 * time.Minute
	default:
		secs := int64(math.Ceil(span.Seconds() / float64(maxScopedSeriesPoints)))
		if secs < 600 {
			secs = 600
		}
		return time.Duration(secs) * time.Second
	}
}

func observeAggregateTimeRange(filter *CompiledFlowFilter, window time.Duration, all bool, now time.Time) (start, end time.Time) {
	if filter.HasExplicitTimeRange() {
		end = now
		if !filter.until.IsZero() {
			end = filter.until
		}
		return filter.since, end
	}
	if !all {
		start = now.Add(-window)
	}
	return start, now
}

// buildScopedSeries constructs the scoped time grid and counts connection lifetimes.
func buildScopedSeries(
	flows []*api.FlowRecord,
	rangeStart, rangeEnd time.Time,
	stepSec int,
	adjustStep bool,
	now time.Time,
) ([]api.ObserveSeriesPoint, int) {
	if rangeStart.IsZero() {
		for _, f := range flows {
			ts := f.StartedAt
			if ts.IsZero() {
				ts = f.UpdatedAt
			}
			if !ts.IsZero() && !ts.After(rangeEnd) && (rangeStart.IsZero() || ts.Before(rangeStart)) {
				rangeStart = ts
			}
		}
		if rangeStart.IsZero() {
			rangeStart = rangeEnd.Add(-15 * time.Minute)
		}
	}

	if rangeEnd.Before(rangeStart) {
		return []api.ObserveSeriesPoint{}, stepSec
	}

	step := time.Duration(stepSec) * time.Second
	if step <= 0 {
		step = api.TrafficHistoryInterval
	}
	if adjustStep {
		step = chooseStepForSpan(rangeEnd.Sub(rangeStart))
		stepSec = int(step / time.Second)
	}

	gridStart := rangeStart.Truncate(step)
	gridEnd := rangeEnd.Truncate(step)
	n := int(gridEnd.Sub(gridStart)/step) + 1
	if n > 200 {
		secs := int64(math.Ceil(rangeEnd.Sub(rangeStart).Seconds() / float64(maxScopedSeriesPoints)))
		if secs < 1 {
			secs = 1
		}
		step = time.Duration(secs) * time.Second
		stepSec = int(secs)
		gridStart = rangeStart.Truncate(step)
		gridEnd = rangeEnd.Truncate(step)
		n = int(gridEnd.Sub(gridStart)/step) + 1
	}
	if n <= 0 {
		return []api.ObserveSeriesPoint{}, stepSec
	}

	points := make([]api.ObserveSeriesPoint, n)
	for i := range points {
		points[i].Timestamp = gridStart.Add(time.Duration(i) * step)
	}
	for _, f := range flows {
		started := cmp.Or(f.StartedAt, f.UpdatedAt, f.ClosedAt)
		if started.IsZero() || started.After(rangeEnd) {
			continue
		}
		lo := int(started.Truncate(step).Sub(gridStart) / step)
		blocked := strings.EqualFold(f.Verdict, "block")
		if lo >= 0 && lo < n && !started.Before(rangeStart) {
			points[lo].NewFlows++
			if blocked {
				points[lo].BlockedFlows++
			}
		}
		if isObservedErrorFlow(f) {
			errAt := cmp.Or(f.ClosedAt, f.UpdatedAt, started)
			if !errAt.IsZero() && !errAt.Before(rangeStart) && !errAt.After(rangeEnd) {
				errIdx := int(errAt.Truncate(step).Sub(gridStart) / step)
				if errIdx >= 0 && errIdx < n {
					points[errIdx].ErrorFlows++
				}
			}
		}
		if blocked {
			continue
		}
		ended := f.ClosedAt
		if ended.IsZero() {
			if strings.EqualFold(f.State, "active") {
				ended = now
			} else {
				ended = f.UpdatedAt
			}
		}
		if ended.Before(rangeStart) {
			continue
		}
		hi := min(n-1, int(ended.Truncate(step).Sub(gridStart)/step))
		for i := max(0, lo); i <= hi; i++ {
			points[i].ActiveConnections++
		}
	}
	return points, stepSec
}

func collectWindowFlows(activeFlows, recentFlows []*api.FlowRecord, filter *CompiledFlowFilter, l7Store *ObserveL7Store, keylogMgr *keylog.Manager, cutoff, now time.Time) []*api.FlowRecord {
	if filter != nil && filter.windowDur > 0 {
		// The aggregation time range already supplies the rolling cutoff.
		cp := *filter
		cp.windowDur = 0
		filter = &cp
	}
	needKeylog := filter != nil && filter.HasKeylogPredicates() && keylogMgr != nil
	seen := make(map[uint64]struct{}, len(activeFlows)+len(recentFlows))
	out := make([]*api.FlowRecord, 0, len(activeFlows)+len(recentFlows))
	consider := func(f *api.FlowRecord, alwaysInWindow bool) {
		if f == nil {
			return
		}
		if f.FlowID != 0 {
			if _, dup := seen[f.FlowID]; dup {
				return
			}
			seen[f.FlowID] = struct{}{}
		}
		if !alwaysInWindow && !cutoff.IsZero() {
			ts := f.UpdatedAt
			if ts.IsZero() {
				ts = f.StartedAt
			}
			if !ts.IsZero() && ts.Before(cutoff) {
				return
			}
		}
		cand := f
		if needKeylog {
			hasKL := keylogMgr.HasFlow(f.FlowID)
			if f.HasKeylog != hasKL {
				cp := *f
				cp.HasKeylog = hasKL
				cand = &cp
			}
		}
		if filter != nil && !filter.MatchFlowWithStoreAt(cand, l7Store, now) {
			return
		}
		out = append(out, cand)
	}
	for _, f := range activeFlows {
		consider(f, true)
	}
	for _, f := range recentFlows {
		consider(f, false)
	}
	return out
}

func flowDomainLabel(f *api.FlowRecord) string {
	if f.Domain != "" {
		return strings.ToLower(strings.TrimSuffix(f.Domain, "."))
	}
	if f.SNI != "" {
		return strings.ToLower(strings.TrimSuffix(f.SNI, "."))
	}
	return ""
}

func flowGeoTargetLabel(f *api.FlowRecord, direction string) string {
	if dom := flowDomainLabel(f); dom != "" {
		return dom
	}
	if direction == "inbound" {
		if ip := strings.TrimSpace(f.SourceIP); ip != "" {
			return ip
		}
	}
	return strings.TrimSpace(f.DestIP)
}

func resolvePeerGeoPoint(g *api.GeoLocation, cc string) (city string, lat, lon float64, key geoCityKey) {
	city = strings.TrimSpace(g.City)
	lat, lon = g.Latitude, g.Longitude
	hasCoords := hasValidGeoCoords(lat, lon)
	centroid, hasCentroid := geoip.LookupCountryCentroid(cc)
	if !hasCoords && hasCentroid {
		lat, lon = centroid.Lat, centroid.Lon
	}
	key.name = strings.ToLower(city)
	if (city != "" && hasValidGeoCoords(lat, lon)) ||
		(hasCoords && (!hasCentroid || math.Abs(lat-centroid.Lat) > 0.05 || math.Abs(lon-centroid.Lon) > 0.05)) {
		key.hasCoords = true
		// Match the browser's Math.round, including negative half values.
		key.qLat = int32(math.Floor(lat*10 + 0.5))
		key.qLon = int32(math.Floor(lon*10 + 0.5))
	}
	return city, lat, lon, key
}

func addGeoTarget(m map[string]*geoTargetAcc, label, verdict string, active bool, totalBytes uint64) {
	if label == "" {
		return
	}
	t := m[label]
	if t == nil {
		t = &geoTargetAcc{label: label}
		m[label] = t
	}
	t.flows++
	if active {
		t.activeFlows++
	}
	t.bytes += totalBytes
	switch verdict {
	case "direct":
		t.directFlows++
	case "block":
		t.blockedFlows++
	default:
		t.proxyFlows++
	}
}

func (t *geoTargetAcc) dominantVerdict() string {
	if t.proxyFlows >= t.directFlows && t.proxyFlows >= t.blockedFlows && t.proxyFlows > 0 {
		return "proxy"
	}
	if t.directFlows >= t.blockedFlows && t.directFlows > 0 {
		return "direct"
	}
	if t.blockedFlows > 0 {
		return "block"
	}
	return ""
}

func rankGeoTargets(m map[string]*geoTargetAcc, limit int) (int, []api.ObserveGeoTarget) {
	total := len(m)
	if total == 0 {
		return 0, nil
	}
	out := make([]api.ObserveGeoTarget, 0, total)
	for _, t := range m {
		out = append(out, api.ObserveGeoTarget{
			Label:       t.label,
			Flows:       t.flows,
			ActiveFlows: t.activeFlows,
			Bytes:       t.bytes,
			Verdict:     t.dominantVerdict(),
		})
	}
	slices.SortFunc(out, func(a, b api.ObserveGeoTarget) int {
		return cmp.Or(
			cmp.Compare(b.Bytes, a.Bytes),
			cmp.Compare(b.Flows, a.Flows),
			cmp.Compare(a.Label, b.Label),
		)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return total, out
}

func rankGeoCities(m map[geoCityKey]*geoCityAcc, limit int) []api.ObserveGeoCityStat {
	if len(m) == 0 {
		return nil
	}
	out := make([]api.ObserveGeoCityStat, 0, len(m))
	for _, c := range m {
		st := c.stat
		st.TargetCount, st.TopTargets = rankGeoTargets(c.targets, maxObserveGeoTargets)
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b api.ObserveGeoCityStat) int {
		return cmp.Or(
			cmp.Compare(b.UploadBytes+b.DownloadBytes, a.UploadBytes+a.DownloadBytes),
			cmp.Compare(b.Flows, a.Flows),
			cmp.Compare(a.City, b.City),
			cmp.Compare(a.Latitude, b.Latitude),
			cmp.Compare(a.Longitude, b.Longitude),
		)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func addTopEntry(m map[string]*api.ObserveTopEntry, key, label, sublabel, countryCode string, clientSets []string, f *api.FlowRecord, active bool) *api.ObserveTopEntry {
	e := m[key]
	if e == nil {
		e = &api.ObserveTopEntry{
			Key:         key,
			Label:       label,
			Sublabel:    sublabel,
			CountryCode: countryCode,
			ClientSets:  slices.Clone(clientSets),
		}
		m[key] = e
	} else if (e.Label == "" || e.Label == e.Key) && label != "" && label != key {
		e.Label = label
		if sublabel != "" {
			e.Sublabel = sublabel
		}
	}
	e.Flows++
	if active {
		e.ActiveFlows++
	}
	if strings.EqualFold(f.Verdict, "block") {
		e.BlockedFlows++
	}
	e.UploadBytes += f.UploadBytes
	e.DownloadBytes += f.DownloadBytes
	e.UploadRateBPS += f.UploadRateBPS
	e.DownloadRateBPS += f.DownloadRateBPS
	return e
}

func rankTopEntries(m map[string]*api.ObserveTopEntry, limit int) []api.ObserveTopEntry {
	out := make([]api.ObserveTopEntry, 0, len(m))
	for _, e := range m {
		out = append(out, *e)
	}
	slices.SortFunc(out, func(a, b api.ObserveTopEntry) int {
		return cmp.Or(
			cmp.Compare(b.UploadBytes+b.DownloadBytes, a.UploadBytes+a.DownloadBytes),
			cmp.Compare(b.Flows, a.Flows),
			cmp.Compare(a.Key, b.Key),
		)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
