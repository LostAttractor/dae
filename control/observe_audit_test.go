// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"compress/gzip"
	"context"
	json "encoding/json/v2"
	"errors"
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

// Audit #1: ExportL7 restricts export strictly to explicit exchange_ids.
func TestAuditExportL7ExplicitExchangeIDs(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{
		FlowHistorySize: 64,
		L7Store:         NewObserveL7Store(ObserveL7StoreConfig{MaxExchanges: 64}),
	})
	defer h.Close()

	now := time.Now().UTC()
	// Two devices hitting same host, plus two HTTP/2 exchanges sharing one flow.
	h.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				ID: "ex-1", FlowID: 100, ConnectionID: "h2-dev1", StartedAt: now, Scheme: "https", Protocol: "HTTP/2.0",
				Kind: "http", Method: "GET", URL: "https://api.example.com/a", Host: "api.example.com", Path: "/a",
				Status: 200, Outcome: "ok", HasResponseBody: true,
				Client: &api.L7ClientInfo{SourceIP: "10.0.0.1", MAC: "aa:bb:cc:dd:ee:01"},
			},
		},
		ResponseBody: &ObserveL7BodyInput{Data: []byte("body-1"), ContentType: "text/plain", RawBytes: 6},
	})
	h.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				ID: "ex-2", FlowID: 100, ConnectionID: "h2-dev1", StartedAt: now, Scheme: "https", Protocol: "HTTP/2.0",
				Kind: "http", Method: "GET", URL: "https://api.example.com/b", Host: "api.example.com", Path: "/b",
				Status: 200, Outcome: "ok", HasResponseBody: true,
				Client: &api.L7ClientInfo{SourceIP: "10.0.0.1", MAC: "aa:bb:cc:dd:ee:01"},
			},
		},
		ResponseBody: &ObserveL7BodyInput{Data: []byte("body-2"), ContentType: "text/plain", RawBytes: 6},
	})
	h.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				ID: "ex-3", FlowID: 200, ConnectionID: "h2-dev2", StartedAt: now, Scheme: "https", Protocol: "HTTP/2.0",
				Kind: "http", Method: "GET", URL: "https://api.example.com/c", Host: "api.example.com", Path: "/c",
				Status: 200, Outcome: "ok", HasResponseBody: true,
				Client: &api.L7ClientInfo{SourceIP: "10.0.0.2", MAC: "aa:bb:cc:dd:ee:02"},
			},
		},
		ResponseBody: &ObserveL7BodyInput{Data: []byte("body-3"), ContentType: "text/plain", RawBytes: 6},
	})

	// Export ONLY ex-2 (single exchange from shared HTTP/2 connection & shared host).
	harData, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{
		ExchangeIDs:   []string{"ex-2"},
		IncludeBodies: true,
		Format:        "har",
	})
	if err != nil {
		t.Fatalf("ExportL7 HAR: %v", err)
	}
	var har struct {
		Log struct {
			Entries []struct {
				Request struct {
					URL string `json:"url"`
				} `json:"request"`
				Response struct {
					Content struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"response"`
				Dae struct {
					ID string `json:"id"`
				} `json:"_dae"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(harData, &har); err != nil {
		t.Fatalf("decode HAR: %v", err)
	}
	if len(har.Log.Entries) != 1 || har.Log.Entries[0].Dae.ID != "ex-2" || har.Log.Entries[0].Response.Content.Text != "body-2" {
		t.Fatalf("unexpected HAR entries: %+v", har.Log.Entries)
	}

	// JSONL with explicit 2 IDs.
	ndjson, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{
		ExchangeIDs:   []string{"ex-1", "ex-2"},
		IncludeBodies: true,
		Format:        "jsonl",
	})
	if err != nil {
		t.Fatalf("ExportL7 JSONL: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(ndjson)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "body-1") || !strings.Contains(lines[1], "body-2") {
		t.Fatalf("unexpected JSONL export: %q", string(ndjson))
	}

	for _, format := range []string{"har", "jsonl"} {
		data, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{Format: format, ExchangeIDs: []string{"ex-1", "expired"}})
		if !errors.Is(err, ErrObserveConflict) || len(data) != 0 {
			t.Fatalf("%s partially retained selection: data=%q err=%v", format, data, err)
		}
	}
	data, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{ExchangeIDs: []string{}})
	if err != nil || !bytes.Contains(data, []byte(`"entries":[]`)) {
		t.Fatalf("empty HAR selection: data=%q err=%v", data, err)
	}
	_, _, _, err = h.ExportL7(t.Context(), api.L7ExportRequest{ExchangeIDs: make([]string, maxL7ExportLimit+1)})
	if !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("oversize selection: %v", err)
	}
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

// Audit #7: Enforced decoded-body & total output byte budgets for HAR & JSONL.
func TestAuditExportL7EnforcesDecodedAndOutputBudgets(t *testing.T) {
	prevBodyBudget := exportL7MaxDecodedBodyBytes
	prevOutBudget := exportL7MaxOutputBytes
	t.Cleanup(func() {
		exportL7MaxDecodedBodyBytes = prevBodyBudget
		exportL7MaxOutputBytes = prevOutBudget
	})

	h := NewObserveHub(ObserveHubOptions{
		FlowHistorySize: 64,
		L7Store:         NewObserveL7Store(ObserveL7StoreConfig{MaxExchanges: 32}),
	})
	defer h.Close()

	// 4 compressed responses that expand to 4 KiB each (16 KiB total decoded).
	rawPayload := bytes.Repeat([]byte("A"), 4096)
	gzPayload := gzipBytes(t, rawPayload)
	now := time.Now().UTC()
	for i := range 4 {
		h.RecordL7Exchange(ObserveL7RecordInput{
			Detail: api.L7ExchangeDetail{
				Exchange: api.L7Exchange{
					FlowID: uint64(i + 1), StartedAt: now, Scheme: "https", Protocol: "HTTP/1.1",
					Kind: "http", Method: "GET", URL: fmt.Sprintf("https://zip.example.com/%d", i),
					Host: "zip.example.com", Path: fmt.Sprintf("/%d", i),
					Status: 200, Outcome: "ok", ContentType: "text/plain", HasResponseBody: true,
				},
			},
			ResponseBody: &ObserveL7BodyInput{
				Data:            gzPayload,
				ContentType:     "text/plain",
				ContentEncoding: "gzip",
				RawBytes:        int64(len(gzPayload)),
			},
		})
	}

	// Within budget -> succeeds for both HAR and JSONL.
	exportL7MaxDecodedBodyBytes = 32 * 1024
	exportL7MaxOutputBytes = 64 * 1024
	if _, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{Format: "har", IncludeBodies: true}); err != nil {
		t.Fatalf("HAR within budget failed: %v", err)
	}
	if _, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{Format: "jsonl", IncludeBodies: true}); err != nil {
		t.Fatalf("JSONL within budget failed: %v", err)
	}

	// Exceeding decoded-body budget (10 KiB < 16 KiB) -> explicit ErrObserveInvalid for both HAR and JSONL.
	exportL7MaxDecodedBodyBytes = 10 * 1024
	if _, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{Format: "har", IncludeBodies: true}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("HAR over decoded budget err = %v, want ErrObserveInvalid", err)
	}
	if _, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{Format: "jsonl", IncludeBodies: true}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("JSONL over decoded budget err = %v, want ErrObserveInvalid", err)
	}

	// Exceeding total output budget -> explicit ErrObserveInvalid for both HAR and JSONL.
	exportL7MaxDecodedBodyBytes = 64 * 1024
	exportL7MaxOutputBytes = 1024
	if _, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{Format: "har", IncludeBodies: true}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("HAR over output budget err = %v, want ErrObserveInvalid", err)
	}
	if _, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{Format: "jsonl", IncludeBodies: true}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("JSONL over output budget err = %v, want ErrObserveInvalid", err)
	}
}

// Audit #23: ExportL7 retrieves >1000 records up to declared 2048 cap.
func TestAuditExportL7CapMatches2048(t *testing.T) {
	const count = 1200
	h := NewObserveHub(ObserveHubOptions{
		FlowHistorySize: 64,
		L7Store:         NewObserveL7Store(ObserveL7StoreConfig{MaxExchanges: 2048}),
	})
	defer h.Close()

	now := time.Now().UTC()
	for i := range count {
		h.RecordL7Exchange(ObserveL7RecordInput{
			Detail: api.L7ExchangeDetail{
				Exchange: api.L7Exchange{
					FlowID: uint64(i + 1), StartedAt: now, Scheme: "https", Protocol: "HTTP/2.0",
					Kind: "http", Method: "GET", URL: "https://cap.example.com/", Host: "cap.example.com", Path: "/",
					Status: 200, Outcome: "ok",
				},
			},
		})
	}

	ndjson, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{Format: "jsonl", Limit: 2048})
	if err != nil {
		t.Fatalf("ExportL7(2048): %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(ndjson)), "\n")
	if len(lines) != count {
		t.Fatalf("ExportL7 returned %d lines, want %d (>1000 query cap)", len(lines), count)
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

// Rev2 #8: gRPC body export propagates decoded-body budget errors on subsequent frames after frame 1 succeeded.
func TestRev2GRPCExportPropagatesSubsequentFrameBudgetError(t *testing.T) {
	prevBudget := exportL7MaxDecodedBodyBytes
	exportL7MaxDecodedBodyBytes = 80 // covers frame 1 (40B), exceeded by frame 2 (120B)
	t.Cleanup(func() { exportL7MaxDecodedBodyBytes = prevBudget })

	l7 := NewObserveL7Store(ObserveL7StoreConfig{MaxExchanges: 8, MaxBodyBudget: 1 << 20})
	h := NewObserveHub(ObserveHubOptions{L7Store: l7})
	defer h.Close()

	makeGRPCFrame := func(payload []byte) []byte {
		frame := make([]byte, 5+len(payload))
		frame[0] = 0 // uncompressed
		frame[1] = byte(len(payload) >> 24)
		frame[2] = byte(len(payload) >> 16)
		frame[3] = byte(len(payload) >> 8)
		frame[4] = byte(len(payload))
		copy(frame[5:], payload)
		return frame
	}
	raw := append(makeGRPCFrame(bytes.Repeat([]byte("A"), 40)), makeGRPCFrame(bytes.Repeat([]byte("B"), 120))...)

	l7.Record(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				ID:              "grpc-budget-1",
				FlowID:          501,
				StartedAt:       time.Now().UTC(),
				Kind:            "grpc",
				Protocol:        "HTTP/2.0",
				Method:          "POST",
				Host:            "rpc.example",
				Path:            "/pkg.Svc/Call",
				URL:             "https://rpc.example/pkg.Svc/Call",
				Status:          200,
				Outcome:         "ok",
				HasResponseBody: true,
			},
		},
		ResponseBody: &ObserveL7BodyInput{
			Data:        raw,
			ContentType: "application/grpc",
			RawBytes:    int64(len(raw)),
		},
	})

	_, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{
		Format:        "jsonl",
		IncludeBodies: true,
	})
	if !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("ExportL7 gRPC budget overflow err = %v, want ErrObserveInvalid", err)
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

func TestL7JSONLWebSocketPreviewsRequireIncludeBodies(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{L7Store: NewObserveL7Store(ObserveL7StoreConfig{})})
	defer h.Close()
	frame := api.L7WSFrame{Direction: "rx", Opcode: "text", PayloadLen: 7, Preview: "message", Encoding: "utf8"}
	h.L7Store.Record(ObserveL7RecordInput{Detail: api.L7ExchangeDetail{
		Exchange: api.L7Exchange{ID: "ws", Kind: "websocket", StartedAt: time.Now()},
		WSFrames: []api.L7WSFrame{frame},
	}})
	for _, include := range []bool{false, true} {
		data, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{Format: "jsonl", IncludeBodies: include})
		if err != nil {
			t.Fatal(err)
		}
		var detail api.L7ExchangeDetail
		if include {
			var line struct {
				Detail api.L7ExchangeDetail `json:"detail"`
			}
			err = json.Unmarshal(data, &line)
			detail = line.Detail
		} else {
			err = json.Unmarshal(data, &detail)
		}
		want := frame
		if !include {
			want.Preview, want.Encoding = "", ""
		}
		if err != nil || len(detail.WSFrames) != 1 || detail.WSFrames[0] != want {
			t.Fatalf("include_bodies=%v: frames=%+v, error=%v", include, detail.WSFrames, err)
		}
	}
}

// Rev2 #18: L7 JSONL export with include_bodies=true emits uniform {detail, body?} per line even for bodyless 204.
func TestRev2L7JSONLExportUniformShapeWithIncludeBodies(t *testing.T) {
	l7 := NewObserveL7Store(ObserveL7StoreConfig{MaxExchanges: 8, MaxBodyBudget: 1 << 20})
	h := NewObserveHub(ObserveHubOptions{L7Store: l7})
	defer h.Close()

	now := time.Now().UTC()
	l7.Record(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				ID: "l7-200", FlowID: 1, StartedAt: now, Kind: "http", Protocol: "HTTP/1.1",
				Method: "GET", Host: "api.example", Path: "/ok", URL: "https://api.example/ok",
				Status: 200, Outcome: "ok", HasResponseBody: true,
			},
		},
		ResponseBody: &ObserveL7BodyInput{
			Data: []byte(`{"ok":true}`), ContentType: "application/json", RawBytes: 11,
		},
	})
	l7.Record(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				ID: "l7-204", FlowID: 2, StartedAt: now.Add(time.Millisecond), Kind: "http", Protocol: "HTTP/1.1",
				Method: "DELETE", Host: "api.example", Path: "/item", URL: "https://api.example/item",
				Status: 204, Outcome: "ok", HasRequestBody: false, HasResponseBody: false,
			},
		},
	})

	data, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{
		Format:        "jsonl",
		IncludeBodies: true,
	})
	if err != nil {
		t.Fatalf("ExportL7 jsonl: %v", err)
	}

	type uniformLine struct {
		Detail api.L7ExchangeDetail `json:"detail"`
		Body   *api.L7BodyResponse  `json:"body,omitempty"`
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL lines, got %d:\n%s", len(lines), string(data))
	}
	var saw200, saw204 bool
	for _, line := range lines {
		var rec uniformLine
		if err := json.Unmarshal([]byte(line), &rec, json.RejectUnknownMembers(true)); err != nil {
			t.Fatalf("failed strict uniform decode of line %s: %v", line, err)
		}
		switch rec.Detail.Exchange.Status {
		case 200:
			if rec.Body == nil || rec.Body.Response == nil || rec.Body.Response.Data != `{"ok":true}` {
				t.Fatalf("200 line missing body: %+v", rec)
			}
			saw200 = true
		case 204:
			if rec.Body != nil {
				t.Fatalf("204 line expected nil body, got %+v", rec.Body)
			}
			saw204 = true
		default:
			t.Fatalf("unexpected status %d in line %s", rec.Detail.Exchange.Status, line)
		}
	}
	if !saw200 || !saw204 {
		t.Fatalf("saw200=%v saw204=%v", saw200, saw204)
	}
}

// Phase C: Interface zoning, Linux bridge ports, inbound topology/stats/filters/probes & Prometheus reuse.
func TestPhaseCInterfaceZoningBridgePortsInboundAndProbes(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer h.Close()

	var probeSyn atomic.Uint64
	probeSyn.Store(17)
	h.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation: 2,
		InterfaceSnapshot: func() []api.TopologyInterface {
			return []api.TopologyInterface{
				{IfIndex: 10, Name: "br-lan", Kind: "bridge", Role: "lan", BridgePorts: []uint32{11, 12}, Up: true},
				{IfIndex: 11, Name: "lan1", Kind: "ethernet", Role: "lan", MasterIfIndex: 10, MasterName: "br-lan", Up: true},
				{IfIndex: 12, Name: "wlan0", Kind: "wifi", Role: "lan", MasterIfIndex: 10, MasterName: "br-lan", Up: true},
				{IfIndex: 20, Name: "pppoe-wan", Kind: "ppp", Role: "wan", Up: true},
			}
		},
		InboundProbes: func() api.InboundProbeSummary {
			syn := probeSyn.Load()
			return api.InboundProbeSummary{
				TCPSYNNoLocalListener: syn,
				UDPNoLocalListener:    4,
				BudgetDropped:         1,
				ByInterface:           map[string]uint64{"pppoe-wan": syn + 4},
			}
		},
	})

	now := time.Now().UTC()
	outID := h.OpenUserspaceFlow(api.FlowRecord{
		State:             "active",
		Direction:         "outbound",
		Verdict:           "direct",
		Datapath:          "kernel",
		Protocol:          "tcp",
		Origin:            "lan",
		SourceIP:          "192.168.1.50",
		SourcePort:        51234,
		DestIP:            "1.1.1.1",
		DestPort:          443,
		MAC:               "aa:bb:cc:dd:ee:01",
		Hostname:          "laptop",
		IngressInterface:  "br-lan",
		IngressIfIndex:    10,
		BridgePort:        "wlan0",
		BridgePortIfIndex: 12,
		BridgeVLAN:        100,
		EgressInterface:   "pppoe-wan",
		EgressIfIndex:     20,
		UploadBytes:       1000,
		DownloadBytes:     5000,
		StartedAt:         now,
	})
	inLocalID := h.OpenUserspaceFlow(api.FlowRecord{
		State:            "active",
		Direction:        "inbound",
		Verdict:          "direct",
		Datapath:         "kernel",
		Protocol:         "tcp",
		Origin:           "wan",
		SourceIP:         "203.0.113.10",
		SourcePort:       44123,
		DestIP:           "198.51.100.1",
		DestPort:         22,
		ProcessName:      "sshd",
		IngressInterface: "pppoe-wan",
		IngressIfIndex:   20,
		UploadBytes:      300,
		DownloadBytes:    900,
		StartedAt:        now,
	})
	inDNATID := h.OpenUserspaceFlow(api.FlowRecord{
		State:             "active",
		Direction:         "inbound",
		Verdict:           "direct",
		Datapath:          "kernel",
		Protocol:          "tcp",
		Origin:            "wan",
		SourceIP:          "203.0.113.20",
		SourcePort:        55123,
		DestIP:            "192.168.1.20",
		DestPort:          8443,
		NATDestIP:         "198.51.100.1",
		NATDestPort:       443,
		MAC:               "aa:bb:cc:dd:ee:02",
		Hostname:          "nas",
		IngressInterface:  "pppoe-wan",
		IngressIfIndex:    20,
		EgressInterface:   "br-lan",
		EgressIfIndex:     10,
		BridgePort:        "lan1",
		BridgePortIfIndex: 11,
		UploadBytes:       200,
		DownloadBytes:     800,
		StartedAt:         now,
	})
	_ = inLocalID

	// 1. Structured filters + excludes + DSL predicates.
	qInbound, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{
		Filter: api.FlowFilter{Directions: []string{"inbound"}},
	})
	if err != nil || len(qInbound.Flows) != 2 {
		t.Fatalf("QueryFlows inbound = (%d, %v), want 2", len(qInbound.Flows), err)
	}
	qSearch, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{
		Filter: api.FlowFilter{Search: "inbound"},
	})
	if err != nil || len(qSearch.Flows) != 2 {
		t.Fatalf("QueryFlows search inbound = (%d, %v), want 2", len(qSearch.Flows), err)
	}
	qBridgePort, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{
		Filter: api.FlowFilter{BridgePorts: []string{"wlan0"}},
	})
	if err != nil || len(qBridgePort.Flows) != 1 || qBridgePort.Flows[0].FlowID != outID {
		t.Fatalf("QueryFlows bridge_port=wlan0 = (%+v, %v)", qBridgePort.Flows, err)
	}
	qDSL, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{
		Filter: api.FlowFilter{Expr: `direction(inbound) && ingress_interface(pppoe-wan) && bridge_port(lan1) && egress_interface(br-lan)`},
	})
	if err != nil || len(qDSL.Flows) != 1 || qDSL.Flows[0].FlowID != inDNATID {
		t.Fatalf("QueryFlows DSL inbound DNAT = (%+v, %v)", qDSL.Flows, err)
	}
	qExcl, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{
		Filter: api.FlowFilter{Exclude: &api.FlowFilterExclude{Directions: []string{"inbound"}}},
	})
	if err != nil || len(qExcl.Flows) != 1 || qExcl.Flows[0].FlowID != outID {
		t.Fatalf("QueryFlows exclude inbound = (%+v, %v)", qExcl.Flows, err)
	}

	// 2. Flow detail NetworkContext carries bridge port, VLAN, egress, direction, and NAT target.
	detail, err := h.Flow(t.Context(), fmt.Sprintf("%d", inDNATID))
	if err != nil || detail.Network == nil {
		t.Fatalf("Flow(%d) = (%+v, %v)", inDNATID, detail, err)
	}
	if detail.Network.Direction != "inbound" || detail.Network.InInterface != "pppoe-wan" ||
		detail.Network.EgressInterface != "br-lan" || detail.Network.BridgePort != "lan1" ||
		detail.Network.NATDestIP != "198.51.100.1" || detail.Network.NATDestPort != 443 {
		t.Fatalf("unexpected DNAT FlowNetworkContext: %+v", detail.Network)
	}

	// 3. TopologyResponse carries interface hierarchy totals, inbound nodes/edges, and probes.
	topo, err := h.Topology(t.Context(), api.TopologyRequest{Window: "all"})
	if err != nil {
		t.Fatalf("Topology: %v", err)
	}
	if topo.InboundProbes == nil || topo.InboundProbes.TCPSYNNoLocalListener != 17 || topo.InboundProbes.UDPNoLocalListener != 4 || topo.InboundProbes.BudgetDropped != 1 {
		t.Fatalf("unexpected Topology.InboundProbes: %+v", topo.InboundProbes)
	}
	ifByName := make(map[string]api.TopologyInterface, len(topo.Interfaces))
	for _, iface := range topo.Interfaces {
		ifByName[iface.Name] = iface
	}
	if br := ifByName["br-lan"]; br.Kind != "bridge" || br.Role != "lan" || br.TotalFlows != 2 || br.InboundFlows != 1 {
		t.Fatalf("unexpected br-lan TopologyInterface: %+v", br)
	}
	if wlan := ifByName["wlan0"]; wlan.MasterName != "br-lan" || wlan.TotalFlows != 1 {
		t.Fatalf("unexpected wlan0 TopologyInterface: %+v", wlan)
	}
	if lan1 := ifByName["lan1"]; lan1.MasterName != "br-lan" || lan1.TotalFlows != 1 || lan1.InboundFlows != 1 {
		t.Fatalf("unexpected lan1 TopologyInterface: %+v", lan1)
	}
	if wan := ifByName["pppoe-wan"]; wan.Role != "wan" || wan.TotalFlows != 3 || wan.InboundFlows != 2 {
		t.Fatalf("unexpected pppoe-wan TopologyInterface: %+v", wan)
	}
	nodeByID := make(map[string]api.TopologyNode, len(topo.Nodes))
	for _, n := range topo.Nodes {
		nodeByID[n.ID] = n
	}
	for id := range nodeByID {
		if strings.HasPrefix(id, "pol:inbound:") || strings.HasPrefix(id, "out:inbound:") ||
			strings.HasPrefix(id, "dst:lan:") || strings.HasPrefix(id, "dst:local:") {
			t.Fatalf("unexpected legacy artificial/duplicate inbound node %q in %+v", id, topo.Nodes)
		}
	}
	if n, ok := nodeByID["in:wan:pppoe-wan/203.0.113.20"]; !ok || n.Kind != "inbound" || n.Origin != "wan" || n.Direction != "inbound" || n.Interface != "pppoe-wan" {
		t.Fatalf("missing/invalid inbound WAN peer node for DNAT: %+v (ok=%v)", n, ok)
	}
	if n, ok := nodeByID["src:dev:aa:bb:cc:dd:ee:02"]; !ok || n.Origin != "lan" || n.Interface != "br-lan" || n.BridgePort != "lan1" {
		t.Fatalf("missing/invalid canonical LAN target node for inbound DNAT: %+v (ok=%v)", n, ok)
	}
	if n, ok := nodeByID["src:proc:sshd"]; !ok || n.Kind != "process" || n.Origin != "local" || n.Direction != "inbound" {
		t.Fatalf("missing/invalid canonical local process target node for inbound sshd: %+v (ok=%v)", n, ok)
	}
	if n, ok := nodeByID["src:dev:aa:bb:cc:dd:ee:01"]; !ok || n.Interface != "br-lan" || n.BridgePort != "wlan0" || n.BridgeVLAN != 100 {
		t.Fatalf("missing/invalid outbound LAN device bridge metadata: %+v (ok=%v)", n, ok)
	}
	for _, edgeSet := range [][]api.TopologyEdge{topo.Edges, topo.ContractedEdges} {
		foundDNAT := false
		foundLocal := false
		for _, e := range edgeSet {
			if e.Source == "in:wan:pppoe-wan/203.0.113.20" && e.Target == "src:dev:aa:bb:cc:dd:ee:02" &&
				e.Direction == "inbound" && e.Interface == "pppoe-wan" && e.EgressInterface == "br-lan" && e.BridgePort == "lan1" {
				foundDNAT = true
			}
			if e.Source == "in:wan:pppoe-wan/203.0.113.10" && e.Target == "src:proc:sshd" &&
				e.Direction == "inbound" && e.Interface == "pppoe-wan" {
				foundLocal = true
			}
		}
		if !foundDNAT || !foundLocal {
			t.Fatalf("missing direct inbound WAN->internal edge(s) (dnat=%v local=%v) in %+v", foundDNAT, foundLocal, edgeSet)
		}
	}

	// 3b. Verify outbound + inbound on the SAME LAN device merge into ONE canonical node with direction=mixed (zero duplicates!).
	_ = h.OpenUserspaceFlow(api.FlowRecord{
		State:             "active",
		Direction:         "outbound",
		Verdict:           "direct",
		Datapath:          "kernel",
		Protocol:          "tcp",
		Origin:            "lan",
		SourceIP:          "192.168.1.20",
		DestIP:            "1.1.1.1",
		DestPort:          443,
		Domain:            "cloudflare.com",
		MAC:               "aa:bb:cc:dd:ee:02",
		Hostname:          "nas",
		IngressInterface:  "br-lan",
		IngressIfIndex:    10,
		BridgePort:        "lan1",
		BridgePortIfIndex: 11,
		EgressInterface:   "pppoe-wan",
		EgressIfIndex:     20,
		UploadBytes:       400,
		DownloadBytes:     600,
		StartedAt:         now,
	})
	topoMixed, err := h.Topology(t.Context(), api.TopologyRequest{Window: "all"})
	if err != nil {
		t.Fatalf("Topology(mixed): %v", err)
	}
	var nasCount int
	var nasNode api.TopologyNode
	for _, n := range topoMixed.Nodes {
		if n.ID == "src:dev:aa:bb:cc:dd:ee:02" || n.Label == "nas" {
			nasCount++
			nasNode = n
		}
	}
	if nasCount != 1 || nasNode.ID != "src:dev:aa:bb:cc:dd:ee:02" || nasNode.Direction != "mixed" ||
		nasNode.TotalFlows != 2 || nasNode.Interface != "br-lan" || nasNode.BridgePort != "lan1" {
		t.Fatalf("expected single unified mixed NAS node, got count=%d node=%+v", nasCount, nasNode)
	}

	// 4. Stats summary carries inbound counters and InboundProbes.
	st, err := h.Stats(t.Context(), api.ObserveStatsRequest{Window: "all"})
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if st.Summary.InboundFlows != 2 || st.Summary.InboundActiveFlows != 2 ||
		st.Summary.InboundUploadBytes != 500 || st.Summary.InboundDownloadBytes != 1700 {
		t.Fatalf("unexpected inbound stats summary: %+v", st.Summary)
	}
	if st.InboundProbes == nil || st.InboundProbes.TCPSYNNoLocalListener != 17 {
		t.Fatalf("unexpected stats InboundProbes: %+v", st.InboundProbes)
	}

	// 5. CSV export includes directional & bridge/NAT columns.
	csvBytes, _, _, err := h.ExportFlows(t.Context(), api.FlowExportRequest{Format: "csv"})
	if err != nil {
		t.Fatalf("ExportFlows csv: %v", err)
	}
	csvText := string(csvBytes)
	for _, want := range []string{"direction", "ingress_interface", "bridge_port", "egress_interface", "nat_dest_ip", "pppoe-wan", "wlan0", "198.51.100.1"} {
		if !strings.Contains(csvText, want) {
			t.Fatalf("CSV export missing %q:\n%s", want, csvText)
		}
	}
}

func TestFlowCountsRetainLateEventsInsideWindow(t *testing.T) {
	ring := newFlowCountRing(5*time.Second, 3)
	at := time.Now().Add(-time.Minute).Truncate(5 * time.Second)
	ring.recordFlowEvent(at, false, false)
	ring.recordFlowEvent(at.Add(-10*time.Second), true, false)
	// A late event outside the window must not replace the current slot.
	ring.recordFlowEvent(at.Add(-15*time.Second), true, true)
	slots := ring.countsBySlot(at)
	if len(slots) != 2 || slots[at.Unix()].newFlows != 1 || slots[at.Unix()].blockedFlows != 0 ||
		slots[at.Add(-10*time.Second).Unix()].blockedFlows != 1 {
		t.Fatalf("late event displaced or disappeared from the window: %+v", slots)
	}
	// The wall clock moves back with a future bucket occupying this slot.
	ring.recordFlowEvent(at.Add(24*time.Hour), false, false)
	ring.recordFlowEvent(at, true, false)
	if got := ring.countsBySlot(at)[at.Unix()]; got.newFlows != 1 || got.blockedFlows != 1 {
		t.Fatalf("flow count after rollback: %+v", got)
	}
}
