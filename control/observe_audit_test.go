// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"compress/gzip"
	"context"

	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/keylog"
)

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestObserveStatsStreamTopK(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()
	for i := range 22 {
		hub.OpenUserspaceFlow(api.FlowRecord{Domain: fmt.Sprintf("host-%d.example", i), Verdict: "direct"})
	}
	events, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"stats"}, TopK: 20, Snapshot: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case event := <-events:
		if event.Stats == nil || len(event.Stats.TopDomains) != 20 {
			t.Fatalf("unexpected stats snapshot: %+v", event)
		}
	case <-time.After(time.Second * 3):
		t.Fatal("stats snapshot timed out")
	}
}

// Audit #15: has_keylog true & false match identically across QueryFlows, Stats, and Topology.
func TestAuditHasKeylogParityAcrossFlowsStatsTopology(t *testing.T) {
	mgr, err := keylog.NewManager(keylog.Config{Enabled: true, Legs: keylog.AllLegs, RingCapacity: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 64, Keylog: mgr})
	defer h.Close()

	withKL := h.OpenUserspaceFlow(api.FlowRecord{
		Verdict: "proxy", Outbound: "proxy", Protocol: "tcp",
		SourceIP: "10.0.0.10", DestIP: "198.51.100.1", DestPort: 443, Domain: "with-kl.example.com",
	})
	withoutKL := h.OpenUserspaceFlow(api.FlowRecord{
		Verdict: "proxy", Outbound: "proxy", Protocol: "tcp",
		SourceIP: "10.0.0.11", DestIP: "198.51.100.2", DestPort: 443, Domain: "no-kl.example.com",
	})
	_ = withoutKL

	// Record keylog AFTER opening the flow so flow.HasKeylog is only true via on-demand Keylog state.
	cr := strings.Repeat("a", 64)
	_, _ = mgr.ConnWriter(keylog.LegProxyOutbound, keylog.ConnMeta{FlowID: withKL, Host: "with-kl.example.com"}).
		Write([]byte("CLIENT_RANDOM " + cr + " deadbeef\n"))

	for _, wantKL := range []bool{true, false} {
		filter := api.FlowFilter{HasKeylog: new(wantKL)}
		qResp, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{Filter: filter})
		if err != nil {
			t.Fatalf("QueryFlows(has_keylog=%v): %v", wantKL, err)
		}
		stResp, err := h.Stats(t.Context(), api.ObserveStatsRequest{Window: "1m", Filter: filter})
		if err != nil {
			t.Fatalf("Stats(has_keylog=%v): %v", wantKL, err)
		}
		tpResp, err := h.Topology(t.Context(), api.TopologyRequest{Window: "1m", Filter: filter})
		if err != nil {
			t.Fatalf("Topology(has_keylog=%v): %v", wantKL, err)
		}

		wantDomain := "with-kl.example.com"
		if !wantKL {
			wantDomain = "no-kl.example.com"
		}
		if qResp.Total != 1 || qResp.Flows[0].Domain != wantDomain {
			t.Fatalf("QueryFlows(has_keylog=%v) = %+v, want only %s", wantKL, qResp.Flows, wantDomain)
		}
		if stResp.Summary.TotalFlows != 1 || len(stResp.TopDomains) != 1 || stResp.TopDomains[0].Label != wantDomain {
			t.Fatalf("Stats(has_keylog=%v) total=%d topDomains=%+v, want only %s", wantKL, stResp.Summary.TotalFlows, stResp.TopDomains, wantDomain)
		}
		var sawWant, sawOther bool
		for _, n := range tpResp.Nodes {
			if n.Column == "destination" {
				if n.Label == wantDomain {
					sawWant = true
				} else {
					sawOther = true
				}
			}
		}
		if !sawWant || sawOther {
			t.Fatalf("Topology(has_keylog=%v) sawWant=%v sawOther=%v nodes=%+v", wantKL, sawWant, sawOther, tpResp.Nodes)
		}
	}
}

// Audit #16: DNS summary applies MAC, src-IP, and device exclusions (removing both queries and errors).
func TestAuditDNSSummaryRespectsDeviceExclusions(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{
		FlowHistorySize: 64,
		DNSStore:        NewObserveDNSStore(ObserveDNSStoreConfig{MaxRecords: 32}),
	})
	defer h.Close()

	now := time.Now().UTC()
	h.RecordDNSQuery(api.DNSQueryRecord{
		Timestamp: now, QName: "ok.example.com", QType: "A", RCode: "NOERROR",
		ClientIP: "10.0.0.10", ClientMAC: "aa:bb:cc:dd:ee:01", DurationMS: 10,
	}, nil)
	h.RecordDNSQuery(api.DNSQueryRecord{
		Timestamp: now, QName: "bad.example.com", QType: "A", RCode: "NXDOMAIN",
		ClientIP: "10.0.0.20", ClientMAC: "aa:bb:cc:dd:ee:02", DurationMS: 20,
	}, nil)

	cases := []struct {
		name   string
		filter api.FlowFilter
		want   uint64
	}{
		{"exclude mac", api.FlowFilter{Exclude: &api.FlowFilterExclude{MACs: []string{"aa:bb:cc:dd:ee:02"}}}, 1},
		{"exclude device_id", api.FlowFilter{Exclude: &api.FlowFilterExclude{DeviceIDs: []string{"aa:bb:cc:dd:ee:02"}}}, 1},
		{"exclude source_ip", api.FlowFilter{Exclude: &api.FlowFilterExclude{SourceIPs: []string{"10.0.0.20"}}}, 1},
		{"exclude_paths device", api.FlowFilter{ExcludePaths: []api.FlowFilterExclude{{MACs: []string{"aa:bb:cc:dd:ee:02"}}}}, 1},
		{"exclude_paths inbound device", api.FlowFilter{ExcludePaths: []api.FlowFilterExclude{{DeviceIDs: []string{"aa:bb:cc:dd:ee:02"}, Directions: []string{"inbound"}}}}, 2},
		{"exclude_paths device egress interface", api.FlowFilter{ExcludePaths: []api.FlowFilterExclude{{DeviceIDs: []string{"aa:bb:cc:dd:ee:02"}, EgressInterfaces: []string{"wan0"}}}}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := h.Stats(t.Context(), api.ObserveStatsRequest{Window: "1m", Filter: tc.filter})
			if err != nil {
				t.Fatalf("Stats: %v", err)
			}
			wantErrors := tc.want - 1
			if st.DNS == nil || st.DNS.Queries != tc.want || st.DNS.Errors != wantErrors {
				t.Fatalf("DNS summary = %+v, want Queries=%d Errors=%d", st.DNS, tc.want, wantErrors)
			}
			if st.Summary.DNSQueries != tc.want || st.Summary.DNSErrors != wantErrors {
				t.Fatalf("Summary DNS = (%d, %d), want (%d, %d)", st.Summary.DNSQueries, st.Summary.DNSErrors, tc.want, wantErrors)
			}
		})
	}
}

// Audit #18: TopRules entries attach FlowRuleSelector for policy-only and identical-expression rules.
func TestAuditTopRulesFlowRuleSelector(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 64})
	defer h.Close()

	f1 := h.OpenUserspaceFlow(api.FlowRecord{
		Verdict: "direct", Protocol: "tcp", SourceIP: "10.0.0.1", DestIP: "198.51.100.1", DestPort: 443,
		Rule: &api.FlowRuleAttribution{Generation: 2, Policy: "direct"}, // policy-only
	})
	f2 := h.OpenUserspaceFlow(api.FlowRecord{
		Verdict: "proxy", Protocol: "tcp", SourceIP: "10.0.0.1", DestIP: "198.51.100.2", DestPort: 443,
		Rule: &api.FlowRuleAttribution{Generation: 2, Policy: "proxy_a", Expression: "domain(example.com)"},
	})
	f3 := h.OpenUserspaceFlow(api.FlowRecord{
		Verdict: "proxy", Protocol: "tcp", SourceIP: "10.0.0.1", DestIP: "198.51.100.3", DestPort: 443,
		Rule: &api.FlowRuleAttribution{Generation: 2, Policy: "proxy_b", Expression: "domain(example.com)"},
	})
	_, _, _ = f1, f2, f3

	st, err := h.Stats(t.Context(), api.ObserveStatsRequest{Window: "1m"})
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if len(st.TopRules) != 3 {
		t.Fatalf("TopRules len = %d, want 3: %+v", len(st.TopRules), st.TopRules)
	}
	// Each TopRules entry must have a non-nil Rule selector that drills down to exactly 1 flow.
	for _, entry := range st.TopRules {
		if entry.Rule == nil {
			t.Fatalf("TopRules entry %+v missing Rule selector", entry)
		}
		q, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{Filter: api.FlowFilter{Rule: entry.Rule}})
		if err != nil {
			t.Fatalf("QueryFlows(rule=%+v): %v", entry.Rule, err)
		}
		if q.Total != 1 {
			t.Fatalf("drill-down for rule %+v matched %d flows, want 1", entry.Rule, q.Total)
		}
	}
}

// Audit #24: Active flow min_duration_ms uses matchTime - StartedAt; closed flow uses final DurationMS.
func TestAuditActiveFlowMinDurationMS(t *testing.T) {
	now := time.Now().UTC()
	idleActive := &api.FlowRecord{
		ID: "1", FlowID: 1, State: "active", Verdict: "direct", Protocol: "tcp",
		StartedAt:  now.Add(-10 * time.Second),
		UpdatedAt:  now.Add(-10 * time.Second),
		DurationMS: 0, // stale because idle with no new bytes
	}
	shortClosed := &api.FlowRecord{
		ID: "2", FlowID: 2, State: "closed", Verdict: "direct", Protocol: "tcp",
		StartedAt:  now.Add(-10 * time.Second),
		UpdatedAt:  now.Add(-9500 * time.Millisecond),
		ClosedAt:   now.Add(-9500 * time.Millisecond),
		DurationMS: 500,
	}

	compiled, err := CompileFlowFilter(api.FlowFilter{MinDurationMS: 5000})
	if err != nil {
		t.Fatal(err)
	}
	if !compiled.MatchAt(idleActive, now) {
		t.Fatal("expected 10s-old idle active flow to match min_duration_ms=5000")
	}
	if compiled.MatchAt(shortClosed, now) {
		t.Fatal("expected 500ms closed flow NOT to match min_duration_ms=5000")
	}
}

// Audit #25: Unfiltered global time series records per-interval MITM deltas.
func TestAuditGlobalSeriesReportsMITMRate(t *testing.T) {
	agg := NewObserveStatsAggregator(nil)
	now := time.Now().UTC().Truncate(api.TrafficHistoryInterval).Add(2 * time.Second)
	bucketTS := now.Truncate(api.TrafficHistoryInterval)
	agg.trafficSeriesFn = func(window string, _ time.Time) (api.TrafficSeriesResponse, error) {
		return api.TrafficSeriesResponse{
			Window:      window,
			StepSeconds: int(api.TrafficHistoryInterval / time.Second),
			Series: []api.TrafficSeriesPoint{{
				Timestamp:         bucketTS,
				UploadBPS:         2000,
				DownloadBPS:       4000,
				ProxyUploadBPS:    2000,
				ProxyDownloadBPS:  4000,
				ActiveConnections: 1,
			}},
		}, nil
	}
	mitmFlow := &api.FlowRecord{
		ID: "1", FlowID: 1, State: "active", Verdict: "mitm", Datapath: "mitm", MITM: true,
		Protocol: "tcp", StartedAt: now, UpdatedAt: now,
		UploadBytes: 10000, DownloadBytes: 20000,
	}
	agg.RecordFlowOpen(mitmFlow)
	agg.RecordFlowDelta(mitmFlow, 10000, 20000)

	// Unfiltered global stats must report non-zero MITMUploadBPS & MITMDownloadBPS.
	globalResp, err := agg.BuildStats(api.ObserveStatsRequest{Window: "1m"}, []*api.FlowRecord{mitmFlow}, nil, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildStats global: %v", err)
	}
	if globalResp.SeriesScoped {
		t.Fatal("expected unfiltered global series (SeriesScoped=false)")
	}
	var sawGlobalMITM bool
	for _, pt := range globalResp.Series {
		if pt.MITMUploadBPS == 2000 && pt.MITMDownloadBPS == 4000 {
			sawGlobalMITM = true
			break
		}
	}
	if !sawGlobalMITM {
		t.Fatalf("unfiltered global series missing expected MITM rates (2000/4000): %+v", globalResp.Series)
	}
}

// Rev2 #5 & #6: Daemon-epoch cursor resync and daemon-coordinated auto-enable leases on ObserveHub.
func TestRev2KeylogEpochMismatchAndAutoEnableHub(t *testing.T) {
	// #5: Daemon restart -> new ObserveHub with distinct keylog epoch.
	oldHub := NewObserveHub(ObserveHubOptions{})
	defer oldHub.Close()
	newHub := NewObserveHub(ObserveHubOptions{})
	defer newHub.Close()
	if err := newHub.Keylog.Configure(keylog.Config{Enabled: true, Legs: keylog.LegProxyOutbound, RingCapacity: 16}); err != nil {
		t.Fatal(err)
	}
	w := newHub.Keylog.ConnWriter(keylog.LegProxyOutbound, keylog.ConnMeta{Host: "restarted.example"})
	for i := range 2 {
		cr := fmt.Sprintf("%064x", i+1)
		_, _ = w.Write([]byte("CLIENT_RANDOM " + cr + " aabb\n"))
	}

	for _, oldSeq := range []uint64{50, 2} {
		ctx, cancel := context.WithCancel(t.Context())
		ch, err := newHub.SubscribeKeylog(ctx, api.KeylogStreamRequest{Backfill: new(false)}, keylog.FormatCursor(oldHub.Keylog.Epoch(), oldSeq))
		if err != nil {
			cancel()
			t.Fatalf("SubscribeKeylog oldSeq=%d: %v", oldSeq, err)
		}
		stEv := <-ch
		if stEv.Type != "keylog_status" || stEv.Epoch != newHub.Keylog.Epoch() {
			cancel()
			t.Fatalf("oldSeq=%d: unexpected status: %+v", oldSeq, stEv)
		}
		dropEv := <-ch
		if dropEv.Type != "dropped" || dropEv.Reason != "epoch_mismatch" || dropEv.Dropped == 0 {
			cancel()
			t.Fatalf("oldSeq=%d: expected epoch_mismatch drop notice, got %+v", oldSeq, dropEv)
		}
		ev1, ev2 := <-ch, <-ch
		cancel()
		for range ch {
		}
		if ev1.Type != "keylog" || ev1.Seq != 1 || ev2.Type != "keylog" || ev2.Seq != 2 {
			t.Fatalf("oldSeq=%d: expected full replay [1,2], got %+v, %+v", oldSeq, ev1, ev2)
		}
	}

	// #6: Concurrent auto-enable leases + independent admin UpdateKeylog edits preserved.
	hub := NewObserveHub(ObserveHubOptions{})
	defer hub.Close()
	if err := hub.Keylog.Configure(keylog.Config{Enabled: false, Legs: keylog.LegProxyOutbound, RingCapacity: 16}); err != nil {
		t.Fatal(err)
	}

	ctxA, cancelA := context.WithCancel(t.Context())
	chA, err := hub.SubscribeKeylog(ctxA, api.KeylogStreamRequest{
		Legs:       []string{"dns_upstream"},
		AutoEnable: true,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	<-chA // initial status

	ctxB, cancelB := context.WithCancel(t.Context())
	chB, err := hub.SubscribeKeylog(ctxB, api.KeylogStreamRequest{
		Legs:       []string{"dns_upstream"},
		AutoEnable: true,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	<-chB // initial status

	// Admin updates legs only (without setting Enabled) during active leases.
	stAdmin, err := hub.UpdateKeylog(t.Context(), api.KeylogUpdateRequest{
		Legs: []string{"mitm_downstream"},
	})
	if err != nil {
		t.Fatalf("UpdateKeylog during lease: %v", err)
	}
	if !stAdmin.Enabled || stAdmin.ActiveLeases != 2 {
		t.Fatalf("status after admin leg edit during leases: %+v", stAdmin)
	}

	// Client A exits -> B must keep receiving new dns_upstream records!
	cancelA()
	for range chA {
	}
	rLive := strings.Repeat("d", 64)
	_, _ = hub.Keylog.ConnWriter(keylog.LegDNSUpstream, keylog.ConnMeta{Host: "still-live.example"}).Write([]byte("CLIENT_RANDOM " + rLive + " ffff\n"))
	var gotLive bool
	deadline := time.After(time.Second)
	for !gotLive {
		select {
		case ev := <-chB:
			if ev.Type == "keylog" && bytes.Contains(ev.Line, []byte(rLive)) {
				gotLive = true
			}
		case <-deadline:
			t.Fatal("Client B stopped receiving records after Client A disconnected")
		}
	}

	// Client B exits -> restores base disabled state while preserving admin's mitm_downstream leg edit!
	cancelB()
	for range chB {
	}
	stFinal, err := hub.KeylogStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if stFinal.Enabled || stFinal.ActiveLeases != 0 || !slices.Equal(stFinal.Legs, []string{"mitm_downstream"}) {
		t.Fatalf("final status after all leases exited = %+v, want enabled=false leases=0 legs=[mitm_downstream]", stFinal)
	}
}

// Rev2 #7: Flow batch coalescing preserves terminal state (closed) over stale active rate-expiry updates.
func TestRev2BatchPreservesTerminalStateOverStaleActive(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 16})
	defer h.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ch, err := h.Subscribe(ctx, api.ObserveStreamRequest{
		Channels: []string{"flows"},
		BatchMS:  50,
	}, "")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	closedFlow := &api.FlowRecord{
		ID: "77", FlowID: 77, State: "closed", Verdict: "proxy", Datapath: "userspace",
		Protocol: "tcp", SourceIP: "10.0.0.2", DestIP: "1.1.1.1", DestPort: 443,
		StartedAt: now.Add(-2 * time.Second), UpdatedAt: now, ClosedAt: now, CloseReason: "fin",
	}
	staleEqual := &api.FlowRecord{
		ID: "77", FlowID: 77, State: "active", Verdict: "proxy", Datapath: "userspace",
		Protocol: "tcp", SourceIP: "10.0.0.2", DestIP: "1.1.1.1", DestPort: 443,
		StartedAt: now.Add(-2 * time.Second), UpdatedAt: now,
	}
	staleOlder := *staleEqual
	staleOlder.UpdatedAt = now.Add(-time.Second)

	// Publish closed FIRST, then stale active updates (both equal UpdatedAt and older UpdatedAt).
	h.publishFlowEvent("flow_close", closedFlow)
	h.publishFlowEvent("flow_update", staleEqual)
	h.publishFlowEvent("flow_update", &staleOlder)

	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-ch:
			if ev.Type != "flow_batch" {
				continue
			}
			for _, f := range ev.Flows {
				if f.FlowID == 77 {
					if f.State != "closed" {
						t.Fatalf("flow_batch regressed flow 77 to %q, want closed", f.State)
					}
					return
				}
			}
		case <-deadline:
			t.Fatal("timed out waiting for flow_batch")
		}
	}
}

// Rev2 #12: Failed flows started before window and closed inside window are counted once in both global and filtered series.
func TestRev2FailedFlowBucketedByCloseTimeGlobalAndFiltered(t *testing.T) {
	agg := NewObserveStatsAggregator(nil)
	now := time.Now().UTC().Truncate(api.TrafficHistoryInterval).Add(2 * time.Second)
	windowStart := now.Add(-time.Minute)
	failAt := now.Add(-10 * time.Second)
	failBucket := failAt.Truncate(api.TrafficHistoryInterval)

	// Build a synthetic 1m global series grid matching api.TrafficHistoryInterval (5s).
	gridStart := windowStart.Truncate(api.TrafficHistoryInterval)
	var basePoints []api.TrafficSeriesPoint
	for ts := gridStart; !ts.After(now.Truncate(api.TrafficHistoryInterval)); ts = ts.Add(api.TrafficHistoryInterval) {
		basePoints = append(basePoints, api.TrafficSeriesPoint{Timestamp: ts})
	}
	agg.trafficSeriesFn = func(window string, _ time.Time) (api.TrafficSeriesResponse, error) {
		return api.TrafficSeriesResponse{
			Window:      window,
			StepSeconds: int(api.TrafficHistoryInterval / time.Second),
			Series:      basePoints,
		}, nil
	}

	flow := &api.FlowRecord{
		ID: "901", FlowID: 901, State: "closed", Verdict: "proxy", Datapath: "userspace",
		Protocol: "tcp", MAC: "aa:bb:cc:dd:ee:01", SourceIP: "10.0.0.10", DestIP: "1.1.1.1", DestPort: 443,
		StartedAt:   now.Add(-2 * time.Minute), // started BEFORE the 1m window
		UpdatedAt:   failAt,
		ClosedAt:    failAt, // failed INSIDE the 1m window
		CloseReason: "error",
		Error:       "dial timeout",
	}
	opened := *flow
	opened.State, opened.ClosedAt, opened.CloseReason, opened.Error = "active", time.Time{}, "", ""
	agg.RecordFlowOpen(&opened)
	agg.RecordFlowClose(flow, 0, 0)

	globalResp, err := agg.BuildStats(api.ObserveStatsRequest{Window: "1m"}, nil, []*api.FlowRecord{flow}, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildStats global: %v", err)
	}
	filteredResp, err := agg.BuildStats(api.ObserveStatsRequest{
		Window: "1m",
		Filter: api.FlowFilter{MACs: []string{"aa:bb:cc:dd:ee:01"}},
	}, nil, []*api.FlowRecord{flow}, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildStats filtered: %v", err)
	}

	countErrors := func(series []api.ObserveSeriesPoint) (total uint64, atBucket uint64) {
		for _, pt := range series {
			total += pt.ErrorFlows
			if pt.Timestamp.Equal(failBucket) {
				atBucket += pt.ErrorFlows
			}
		}
		return total, atBucket
	}
	gTotal, gBucket := countErrors(globalResp.Series)
	fTotal, fBucket := countErrors(filteredResp.Series)
	if gTotal != 1 || gBucket != 1 {
		t.Fatalf("global series error counts: total=%d atCloseBucket=%d, want 1/1", gTotal, gBucket)
	}
	if fTotal != 1 || fBucket != 1 {
		t.Fatalf("filtered series error counts: total=%d atCloseBucket=%d, want 1/1", fTotal, fBucket)
	}
}

// Rev2 #15: Idle window=all topology emits updated outbound node probe health with zero new flow traffic.
func TestRev2IdleTopologyEmitsOutboundHealthChange(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 16})
	defer h.Close()

	var healthState atomic.Pointer[ObserveNodeHealth]
	healthState.Store(&ObserveNodeHealth{Health: "healthy", LatencyMS: 20})

	h.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation: 1,
		NodeHealth: func() map[string]ObserveNodeHealth {
			return map[string]ObserveNodeHealth{
				"out:node:hk-1": *healthState.Load(),
			}
		},
	})

	// Record a single historical (closed) flow so there are zero active flows.
	now := time.Now().UTC()
	fid := h.OpenUserspaceFlow(api.FlowRecord{
		State: "active", Verdict: "proxy", Datapath: "userspace",
		Protocol: "tcp", SourceIP: "10.0.0.5", DestIP: "93.184.216.34", DestPort: 443,
		Outbound: "proxy", NodeID: "hk-1", NodeName: "HK-1", StartedAt: now.Add(-time.Second),
	})
	h.CloseUserspaceFlow(fid, 100, 200, "fin")

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ch, err := h.Subscribe(ctx, api.ObserveStreamRequest{
		Channels:   []string{"topology"},
		Window:     "all",
		ThrottleMS: 250,
	}, "")
	if err != nil {
		t.Fatal(err)
	}

	findNodeHealth := func(topo *api.TopologyResponse, id string) string {
		for _, n := range topo.Nodes {
			if n.ID == id {
				return n.Health
			}
		}
		return ""
	}

	// Receive initial topology with healthy status.
	var firstTopo *api.TopologyResponse
	select {
	case ev := <-ch:
		if ev.Type != "topology" || ev.Topology == nil {
			t.Fatalf("expected initial topology event, got %+v", ev)
		}
		firstTopo = ev.Topology
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial topology")
	}
	if got := findNodeHealth(firstTopo, "out:node:hk-1"); got != "healthy" {
		t.Fatalf("initial out:node:hk-1 health = %q, want healthy", got)
	}

	for _, probe := range []ObserveNodeHealth{{Health: "healthy", LatencyMS: 100}, {Health: "degraded", LatencyMS: 100}} {
		healthState.Store(&probe)
		deadline := time.After(3 * time.Second)
	waitProbe:
		for {
			select {
			case ev := <-ch:
				if ev.Topology != nil && findNodeHealth(ev.Topology, "out:node:hk-1") == probe.Health &&
					slices.ContainsFunc(ev.Topology.Edges, func(e api.TopologyEdge) bool {
						return (e.Target == "out:node:hk-1" || e.Source == "out:node:hk-1") && e.LatencyMS == probe.LatencyMS
					}) {
					break waitProbe
				}
			case <-deadline:
				t.Fatalf("idle topology did not emit updated probe %+v", probe)
			}
		}
	}
}
