// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/common/stats"
	"github.com/daeuniverse/dae/config"
)

func TestObserveInboundGeoRetryUsesRemotePeer(t *testing.T) {
	dir := t.TempDir()
	writeObserveTestMMDB(t, dir, "GeoLite2-City.mmdb", "GeoLite2-City",
		[]string{"192.0.2.0/24"},
		[][]byte{obsMMDBMap("country", obsMMDBMap("iso_code", obsMMDBStr("US")))},
	)
	geo, err := NewObserveGeoManager(config.ObservabilityGeoIP{AutoDiscover: true}, assets.NewLocationFinder([]string{dir}))
	if err != nil {
		t.Fatal(err)
	}
	hub := NewObserveHub(ObserveHubOptions{Geo: geo, FlowHistorySize: 1})
	t.Cleanup(func() { _ = hub.Close() })
	flow := api.FlowRecord{FlowID: 1<<63 | 42, Protocol: "tcp", Origin: "wan", SourceIP: "198.51.100.1", DestIP: "192.0.2.1"}
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowOpen, Flow: flow})
	flow.UploadBytes = 1
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowUpdate, Flow: flow})
	record, ok, err := hub.findFlowByID(strconv.FormatUint(flow.FlowID, 10))
	if err != nil || !ok || record.DestGeo != nil {
		t.Fatalf("an inbound flow with no peer GeoIP must stay unlocated: geo=%+v found=%v err=%v", record.DestGeo, ok, err)
	}
}

func TestObserveHubFlowLifecycleRingEvictionAndQuery(t *testing.T) {
	dir := t.TempDir()
	writeObserveTestMMDB(t, dir, "GeoLite2-City.mmdb", "GeoLite2-City",
		[]string{"192.0.2.0/24"},
		[][]byte{obsMMDBMap("country", obsMMDBMap("iso_code", obsMMDBStr("US")), "city", obsMMDBMap("names", obsMMDBMap("en", obsMMDBStr("New York"))))},
	)
	geoMgr, err := NewObserveGeoManager(config.ObservabilityGeoIP{AutoDiscover: true}, assets.NewLocationFinder([]string{dir}))
	if err != nil {
		t.Fatal(err)
	}
	hub := NewObserveHub(ObserveHubOptions{
		Geo:             geoMgr,
		MaxActiveFlows:  2,
		FlowHistorySize: 3,
	})
	defer hub.Close()

	// Open 3 active flows with MaxActiveFlows=2 -> flow 1 LRU-evicted into history.
	id1 := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "proxy", SourceIP: "192.168.1.10", DestIP: "192.0.2.1", DestPort: 443,
		Domain: "a.example.com", Outbound: "proxy",
	})
	id2 := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "direct", SourceIP: "192.168.1.10", DestIP: "192.0.2.2", DestPort: 443,
		Domain: "b.example.com", Outbound: "direct",
	})
	id3 := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "udp", Verdict: "proxy", SourceIP: "192.168.1.11", DestIP: "192.0.2.3", DestPort: 443,
		Domain: "c.example.com", Outbound: "proxy",
	})

	// Update flow 2 and close flow 3.
	hub.UpdateUserspaceFlow(id2, 500, 1500, func(f *api.FlowRecord) { f.SNI = "b.example.com" })
	hub.CloseUserspaceFlow(id3, 200, 800, "fin")

	// Kernel block event + kernel open/close.
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{
		Type: ObserveKernelFlowBlock,
		Flow: api.FlowRecord{FlowID: 9001, Protocol: "tcp", SourceIP: "192.168.1.20", DestIP: "192.0.2.9", DestPort: 80},
	})

	// Verify Flow 1 was evicted with DestGeo populated.
	f1Detail, err := hub.Flow(t.Context(), fmt.Sprintf("%d", id1))
	if err != nil {
		t.Fatalf("Flow(%d) error: %v", id1, err)
	}
	if f1Detail.Flow.State != "closed" || f1Detail.Flow.CloseReason != "evicted" || f1Detail.Flow.DestGeo == nil || f1Detail.Flow.DestGeo.CountryCode != "US" {
		t.Fatalf("unexpected evicted flow 1: %+v", f1Detail.Flow)
	}

	// Query with filter + sorting + pagination.
	q, err := hub.QueryFlows(t.Context(), api.FlowQueryRequest{
		Filter: api.FlowFilter{Countries: []string{"US"}},
		SortBy: "bytes",
		Order:  "desc",
		Limit:  2,
	})
	if err != nil {
		t.Fatalf("QueryFlows failed: %v", err)
	}
	if q.Total != 4 || q.Active != 1 || len(q.Flows) != 2 || q.NextCursor == "" {
		t.Fatalf("unexpected QueryFlows page 1: total=%d active=%d len=%d cursor=%q", q.Total, q.Active, len(q.Flows), q.NextCursor)
	}
	if q.Flows[0].FlowID != id2 || q.Flows[0].DownloadBytes != 1500 {
		t.Fatalf("expected highest-byte flow %d first, got %+v", id2, q.Flows[0])
	}
	q2, err := hub.QueryFlows(t.Context(), api.FlowQueryRequest{
		Filter: api.FlowFilter{Countries: []string{"US"}},
		SortBy: "bytes",
		Order:  "desc",
		Cursor: q.NextCursor,
		Limit:  2,
	})
	if err != nil || len(q2.Flows) != 2 || q2.NextCursor != "" {
		t.Fatalf("unexpected QueryFlows page 2: len=%d cursor=%q err=%v", len(q2.Flows), q2.NextCursor, err)
	}

	// Non-existent flow returns ErrObserveNotFound.
	if _, err := hub.Flow(t.Context(), "999999"); !errors.Is(err, ErrObserveNotFound) {
		t.Fatalf("missing flow err = %v, want ErrObserveNotFound", err)
	}
}

func TestObserveHubSubscribeFilterBackpressureReloadAndKernelToggle(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()

	var kernelEnabled atomic.Bool
	var kernelCalls atomic.Int32
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation:                1,
		KernelFlowEventsSupported: true,
		MITMEnabled:               true,
		SetKernelFlowEvents: func(enabled bool, _ *time.Time) error {
			kernelEnabled.Store(enabled)
			kernelCalls.Add(1)
			return nil
		},
	})
	assertCoverage := func(enabled bool) {
		t.Helper()
		stats, err := hub.Stats(t.Context(), api.ObserveStatsRequest{})
		if err != nil || !stats.KernelFlowEventsSince.IsZero() != enabled {
			t.Fatalf("kernel coverage start = %v, enabled = %t, err = %v", stats.KernelFlowEventsSince, enabled, err)
		}
	}
	assertCoverage(false)
	if kernelEnabled.Load() {
		t.Fatal("kernel flow events should start disabled when idle")
	}

	subCtx, cancel := context.WithCancel(t.Context())
	ch, err := hub.Subscribe(subCtx, api.ObserveStreamRequest{
		Channels:   []string{"flows", "stats", "topology", "l7"},
		Filter:     api.FlowFilter{Expr: `verdict(proxy)`},
		Window:     "1m",
		ThrottleMS: 250,
		Snapshot:   true,
	}, "")
	if err != nil {
		t.Fatalf("Subscribe failed: %v", err)
	}
	if kernelEnabled.Load() {
		t.Fatal("flow subscriber enabled kernel flow capture")
	}

	if _, err := hub.UpdateSettings(t.Context(), api.ObserveSettingsRequest{KernelFlowEvents: new(true)}); err != nil {
		t.Fatal(err)
	}
	assertCoverage(true)

	// Open one direct (filtered out) and one proxy (delivered) flow, plus L7 and reload.
	hub.OpenUserspaceFlow(api.FlowRecord{Verdict: "direct", DestIP: "1.1.1.1"})
	fid := hub.OpenUserspaceFlow(api.FlowRecord{Verdict: "proxy", DestIP: "8.8.8.8", Domain: "dns.google"})
	hub.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{ID: "l7-1", FlowID: fid, Kind: "http", Method: "GET", Host: "dns.google", Status: 200},
		},
	})
	hub.EmitReload(2)

	seenTypes := map[string]bool{}
	deadline := time.After(3 * time.Second)
	for !(seenTypes["flow_snapshot"] && seenTypes["flow_open"] && seenTypes["l7"] && seenTypes["reload"] && seenTypes["stats"] && seenTypes["topology"]) {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("stream closed early; seen=%v", seenTypes)
			}
			if ev.Type == "flow_open" && ev.Flow != nil && ev.Flow.Verdict != "proxy" {
				t.Fatalf("filter leaked non-proxy flow: %+v", ev.Flow)
			}
			seenTypes[ev.Type] = true
		case <-deadline:
			t.Fatalf("timed out waiting for SSE events; seen=%v", seenTypes)
		}
	}

	// Explicit capture continues after the subscriber disconnects.
	cancel()
	for range ch {
	}
	if !kernelEnabled.Load() {
		t.Fatal("subscriber disconnect shut off explicitly enabled kernel flow events")
	}

	if _, err := hub.UpdateSettings(t.Context(), api.ObserveSettingsRequest{KernelFlowEvents: new(false)}); err != nil {
		t.Fatal(err)
	}
	assertCoverage(false)

	// Backpressure: flood a slow subscriber (>defaultObserveSubBuffer events) without blocking caller.
	slowCtx, slowCancel := context.WithCancel(t.Context())
	defer slowCancel()
	slowCh, err := hub.Subscribe(slowCtx, api.ObserveStreamRequest{Channels: []string{"flows"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	for i := range defaultObserveSubBuffer + 200 {
		hub.OpenUserspaceFlow(api.FlowRecord{Verdict: "proxy", DestIP: fmt.Sprintf("10.0.%d.%d", i>>8, i&255)})
	}
	// Drain and ensure dropped notice or capped buffer didn't block.
	gotCount := 0
	drainDeadline := time.After(500 * time.Millisecond)
drain:
	for {
		select {
		case _, ok := <-slowCh:
			if !ok {
				break drain
			}
			gotCount++
		case <-drainDeadline:
			break drain
		}
	}
	if gotCount == 0 {
		t.Fatal("expected buffered events from slow subscriber")
	}
}

func TestKeylogStatusStreamLeavesCaptureIdle(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{})
	defer hub.Close()
	ch, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"keylog_status"}, ThrottleMS: 250}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true, false} {
		if _, err := hub.UpdateKeylog(t.Context(), api.KeylogUpdateRequest{Enabled: &enabled}); err != nil {
			t.Fatal(err)
		}
		deadline := time.After(2 * time.Second)
	next:
		for {
			select {
			case event := <-ch:
				if event.Type == "keylog_status" && event.KeylogStatus != nil && event.KeylogStatus.Enabled == enabled {
					if event.KeylogStatus.LinesTotal != 0 || hub.flowSession.Load() != nil {
						t.Fatal("status subscription enabled collection")
					}
					break next
				}
			case <-deadline:
				t.Fatalf("missing status enabled=%t", enabled)
			}
		}
	}
}

func TestObserveHubExplainDriftL7CorrelationAndKeylog(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()

	// Enable keylog and record a valid NSS keylog line for flow 1.
	enabled := true
	if _, err := hub.UpdateKeylog(t.Context(), api.KeylogUpdateRequest{
		Enabled: &enabled,
		Legs:    []string{"mitm_downstream", "proxy_outbound"},
	}); err != nil {
		t.Fatalf("UpdateKeylog failed: %v", err)
	}

	var capturedReq api.ExplainRequest
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation:  5,
		MITMEnabled: true,
		Explain: func(_ context.Context, req api.ExplainRequest) (api.ExplainResponse, error) {
			capturedReq = req
			return api.ExplainResponse{
				Schema:     api.DiagnosticsSchemaVersion,
				Generation: 5,
				Current: api.ExplainResult{
					Decision: api.ExplainDecision{Complete: true, Verdict: "userspace", Outbound: "proxy"},
				},
			}, nil
		},
		InspectStatus: func(context.Context) (api.InspectStatus, error) {
			return api.InspectStatus{MITMEnabled: true, Active: true, Config: api.InspectConfig{Enabled: true}}, nil
		},
		UpdateInspect: func(_ context.Context, cfg api.InspectUpdateRequest) (api.InspectStatus, error) {
			return api.InspectStatus{MITMEnabled: true, Active: *cfg.Enabled, Config: cfg.Apply(api.InspectConfig{})}, nil
		},
	})

	fid := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "proxy", SourceIP: "192.168.1.50", SourcePort: 41000,
		DestIP: "93.184.216.34", DestPort: 443, Domain: "example.com", SNI: "example.com",
		MAC: "aa:bb:cc:dd:ee:01", ProcessName: "curl", Outbound: "proxy",
		Rule: &api.FlowRuleAttribution{Generation: 4, Policy: "default", RuleID: "r-7", Expression: "domain(example.com) -> proxy"},
	})

	// Write a valid NSS TLS keylog line tied to fid.
	cr := strings.Repeat("ab", 32)
	sec := strings.Repeat("cd", 32)
	w := hub.Keylog.ConnWriter(keylog.LegMITMDownstream, keylog.ConnMeta{FlowID: fid, ConnID: "conn-1", Host: "example.com"})
	if _, err := w.Write([]byte("CLIENT_HANDSHAKE_TRAFFIC_SECRET " + cr + " " + sec + "\n")); err != nil {
		t.Fatalf("keylog write failed: %v", err)
	}

	hub.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange:    api.L7Exchange{ID: "ex-explain", FlowID: fid, Kind: "http", Method: "GET", Host: "example.com", Status: 200},
			PluginSteps: []api.L7PluginStep{{InstanceID: "p1", Type: "surge", Action: "rewrite"}},
		},
	})

	// ExplainFlow must detect generation drift (4 != 5), replay flow tuple, and include L7PluginSteps.
	exp, err := hub.ExplainFlow(t.Context(), fmt.Sprintf("%d", fid), api.FlowExplainRequest{Detail: "predicates"})
	if err != nil {
		t.Fatalf("ExplainFlow failed: %v", err)
	}
	if !exp.Drifted || exp.OriginalGeneration != 4 || exp.CurrentGeneration != 5 {
		t.Fatalf("unexpected drift metadata: drifted=%v orig=%d cur=%d", exp.Drifted, exp.OriginalGeneration, exp.CurrentGeneration)
	}
	if exp.Flow.L7Count != 1 || !exp.Flow.HasKeylog || len(exp.L7PluginSteps) != 1 {
		t.Fatalf("expected correlated L7/keylog on flow: l7=%d keylog=%v steps=%d", exp.Flow.L7Count, exp.Flow.HasKeylog, len(exp.L7PluginSteps))
	}
	if capturedReq.Flow.Destination.Domain != "example.com" || capturedReq.Context.MAC != "aa:bb:cc:dd:ee:01" || capturedReq.Detail != "predicates" {
		t.Fatalf("unexpected ExplainRequest replay: %+v", capturedReq)
	}

	// ExportKeylog returns the captured line; ClearKeylog purges it.
	exported, err := hub.ExportKeylog(t.Context(), api.KeylogExportRequest{FlowID: fid})
	if err != nil || !bytes.Contains(exported, []byte(cr)) {
		t.Fatalf("ExportKeylog failed: err=%v out=%q", err, string(exported))
	}
	if _, err := hub.UpdateKeylog(t.Context(), api.KeylogUpdateRequest{Legs: []string{}}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("empty leg selection: %v", err)
	}
	klSt, err := hub.ClearKeylog(t.Context())
	if err != nil || klSt.RingUsed != 0 {
		t.Fatalf("ClearKeylog = %+v, err=%v", klSt, err)
	}

	// Inspect status & update reflect L7Store counters.
	insSt, err := hub.UpdateInspect(t.Context(), api.InspectUpdateRequest{Enabled: new(true), Hosts: []string{"example.com"}})
	if err != nil || !insSt.Active || insSt.CapturedCount != 1 {
		t.Fatalf("UpdateInspect = %+v, err=%v", insSt, err)
	}

	// Capabilities reflects active MITM/Inspect/Keylog/History.
	caps, err := hub.Capabilities(t.Context())
	if err != nil || !caps.MITMEnabled || !caps.InspectEnabled || !caps.KeylogEnabled || len(caps.Windows) != 5 {
		t.Fatalf("Capabilities = %+v, err=%v", caps, err)
	}
}

func TestObserveHubKernelUpdateNoOpZeroFlowIDEvictedCloseAndL7Filter(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{MaxActiveFlows: 1, FlowHistorySize: 8})
	defer hub.Close()

	// 1. UpdateSettings must propagate SetKernelFlowEvents errors and roll back config state.
	hookErr := errors.New("bpf map update failed")
	var failSet atomic.Bool
	failSet.Store(true)
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation:                1,
		KernelFlowEventsSupported: true,
		SetKernelFlowEvents: func(enabled bool, _ *time.Time) error {
			if failSet.Load() && enabled {
				return hookErr
			}
			return nil
		},
	})
	wantOn := true
	if _, err := hub.UpdateSettings(t.Context(), api.ObserveSettingsRequest{KernelFlowEvents: &wantOn}); !errors.Is(err, hookErr) {
		t.Fatalf("UpdateSettings err = %v, want %v", err, hookErr)
	}
	if hub.KernelObserveActive() {
		t.Fatal("kernelEventsCfg was not rolled back on SetKernelFlowEvents error")
	}
	failSet.Store(false)

	// 2. Kernel OPEN with FlowID == 0 must be ignored (no phantom active flow).
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{
		Type: ObserveKernelFlowOpen,
		Flow: api.FlowRecord{FlowID: 0, Protocol: "tcp", DestIP: "198.51.100.1"},
	})
	q0, err := hub.QueryFlows(t.Context(), api.FlowQueryRequest{})
	if err != nil || q0.Total != 0 {
		t.Fatalf("FlowID==0 OPEN should be ignored, got total=%d err=%v", q0.Total, err)
	}

	// 3. Zero-delta kernel UPDATE must not bump UpdatedAt or flood SSE subscribers.
	subCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evCh, err := hub.Subscribe(subCtx, api.ObserveStreamRequest{Channels: []string{"flows", "l7"}}, "")
	if err != nil {
		t.Fatal(err)
	}

	const kfid uint64 = (uint64(1) << 63) | 10
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{
		Type: ObserveKernelFlowOpen,
		Flow: api.FlowRecord{FlowID: kfid, Protocol: "tcp", DestIP: "198.51.100.2", DestPort: 443, UploadBytes: 100, DownloadBytes: 200},
	})
	select {
	case ev := <-evCh:
		if ev.Type != "flow_open" {
			t.Fatalf("expected flow_open, got %s", ev.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for flow_open")
	}
	before, err := hub.Flow(t.Context(), fmt.Sprintf("%d", kfid))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{
		Type: ObserveKernelFlowUpdate,
		Flow: api.FlowRecord{FlowID: kfid, UploadBytes: 100, DownloadBytes: 200},
	})
	after, err := hub.Flow(t.Context(), fmt.Sprintf("%d", kfid))
	if err != nil {
		t.Fatal(err)
	}
	if !after.Flow.UpdatedAt.Equal(before.Flow.UpdatedAt) {
		t.Fatalf("0-delta UPDATE bumped UpdatedAt: %v -> %v", before.Flow.UpdatedAt, after.Flow.UpdatedAt)
	}
	select {
	case unexpected := <-evCh:
		t.Fatalf("0-delta UPDATE unexpectedly emitted SSE event: %+v", unexpected)
	default:
	}

	// 4. Evict kfid (MaxActiveFlows=1), then deliver late kernel CLOSE:
	// history must be reconciled in-place with no duplicate history records.
	fid2 := hub.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp", Verdict: "mitm", DestIP: "198.51.100.3", DestPort: 443})
	// Drain flow_close (evicted) + flow_open (fid2).
	for range 2 {
		<-evCh
	}
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{
		Type: ObserveKernelFlowClose,
		Flow: api.FlowRecord{FlowID: kfid, Protocol: "tcp", DestIP: "198.51.100.2", UploadBytes: 250, DownloadBytes: 500, CloseReason: "fin"},
	})
	<-evCh
	reconciled, err := hub.Flow(t.Context(), fmt.Sprintf("%d", kfid))
	if err != nil {
		t.Fatal(err)
	}
	if reconciled.Flow.UploadBytes != 250 || reconciled.Flow.DownloadBytes != 500 || reconciled.Flow.CloseReason != "fin" {
		t.Fatalf("evicted flow CLOSE reconciliation mismatch: %+v", reconciled.Flow)
	}

	// 5. RecordL7Exchange with empty ID broadcasts persisted generated ID & QueryFlows supports status()/method() DSL.
	hub.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{FlowID: fid2, Kind: "http", Method: "POST", Host: "api.example.com", Status: 502},
		},
	})
	select {
	case ev := <-evCh:
		if ev.Type != "flow_update" || ev.Flow == nil || ev.Flow.FlowID != fid2 || ev.Flow.L7Count != 1 {
			t.Fatalf("expected updated parent flow, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for parent flow update")
	}
	select {
	case ev := <-evCh:
		if ev.Type != "l7" || ev.L7 == nil || !strings.HasPrefix(ev.L7.ID, "l7-") {
			t.Fatalf("expected l7 event with generated ID, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for l7 event")
	}

	l7Query, err := hub.QueryFlows(t.Context(), api.FlowQueryRequest{
		Filter: api.FlowFilter{Expr: "status(500-599) && method(POST)"},
	})
	if err != nil {
		t.Fatalf("QueryFlows with status/method DSL failed: %v", err)
	}
	if l7Query.Total != 1 || l7Query.Flows[0].FlowID != fid2 {
		t.Fatalf("QueryFlows status/method result = %+v, want only fid2=%d", l7Query.Flows, fid2)
	}

	// Close must join subscriber & poller goroutines cleanly without data races.
	if err := hub.Close(); err != nil {
		t.Fatalf("hub.Close: %v", err)
	}
}

func TestObserveDirectionalInterfacesAndInboundReplay(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		InterfaceName: func(index uint32) string { return fmt.Sprintf("if%d", index) },
		Explain: func(context.Context, api.ExplainRequest) (api.ExplainResponse, error) {
			t.Fatal("captured WAN flow reached the outbound explain engine")
			return api.ExplainResponse{}, nil
		},
	})
	for _, flow := range []api.FlowRecord{
		{Origin: "wan", ProcessName: "sshd", DestPort: 22},
		{Direction: "inbound", NATDestIP: "198.51.100.1", NATDestPort: 443, DestPort: 8443},
	} {
		id := fmt.Sprint(hub.OpenUserspaceFlow(flow))
		if _, err := hub.ExplainFlow(t.Context(), id, api.FlowExplainRequest{}); !errors.Is(err, ErrObserveInvalid) {
			t.Fatalf("ExplainFlow(%s) = %v, want invalid inbound replay", id, err)
		}
	}
	for _, origin := range []string{"local", "daemon", "lan"} {
		flow := api.FlowRecord{Origin: origin, Interface: "old", IfIndex: 17}
		if origin == "lan" {
			flow.IngressIfIndex = 18
		}
		id := fmt.Sprint(hub.OpenUserspaceFlow(flow))
		detail, err := hub.Flow(t.Context(), id)
		if err != nil || detail.Network == nil {
			t.Fatalf("Flow(%s) network = %+v, %v", origin, detail.Network, err)
		}
		n := detail.Network
		if origin == "lan" {
			if n.InInterface != "if18" || n.IfIndex != 18 {
				t.Fatalf("LAN explicit ingress = %+v", n)
			}
		} else if n.InInterface != "" || n.IfIndex != 0 || n.EgressInterface != "old" || n.EgressIfIndex != 17 {
			t.Fatalf("%s legacy egress = %+v", origin, n)
		}
	}
}

func TestObserveHubExplainFlowSanitizationAndErrorMapping(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()

	var captured api.ExplainRequest
	var returnErr error
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation: 10,
		HasPolicy:  func(name string) bool { return name == "active_policy" },
		Explain: func(_ context.Context, req api.ExplainRequest) (api.ExplainResponse, error) {
			captured = req
			if returnErr != nil {
				return api.ExplainResponse{}, returnErr
			}
			return api.ExplainResponse{}, nil
		},
	})

	// LAN flow with Mark, ProcessName, IfIndex+Interface, and unknown policy:
	// Mark, ProcessName (LAN), Interface (IfIndex set), and unknown Policy must be omitted.
	fidLAN := hub.OpenUserspaceFlow(api.FlowRecord{
		Origin: "lan", Protocol: "udp", SourceIP: "192.168.1.50", SourcePort: 55555,
		DestIP: "198.51.100.9", DestPort: 443, Domain: "quic.example.com",
		MAC: "aa:bb:cc:dd:ee:01", IfIndex: 7, Interface: "br-lan",
		ProcessName: "rogue-proc", Mark: 0x80000000,
		Rule: &api.FlowRuleAttribution{Generation: 10, Policy: "deleted_policy"},
	})
	if _, err := hub.ExplainFlow(t.Context(), fmt.Sprintf("%d", fidLAN), api.FlowExplainRequest{}); err != nil {
		t.Fatalf("ExplainFlow(LAN) failed: %v", err)
	}
	if captured.Context.Mark != nil {
		t.Fatalf("Mark must never be forwarded to Explain, got %v", *captured.Context.Mark)
	}
	if captured.Context.ProcessName != nil {
		t.Fatalf("LAN flow must not forward ProcessName, got %q", *captured.Context.ProcessName)
	}
	if captured.Context.Interface != "" || captured.Context.IfIndex == nil || *captured.Context.IfIndex != 7 {
		t.Fatalf("expected only IfIndex=7 without Interface, got iface=%q ifindex=%v", captured.Context.Interface, captured.Context.IfIndex)
	}
	if captured.Context.Policy != "" {
		t.Fatalf("unknown policy must be omitted, got %q", captured.Context.Policy)
	}
	if captured.Flow.SNI == nil || *captured.Flow.SNI != "quic.example.com" {
		t.Fatalf("expected QUIC/UDP SNI fallback to domain, got %v", captured.Flow.SNI)
	}

	// Local flow with active policy and correlated plain HTTP L7 exchange -> replays Policy + HTTP URL.
	fidHTTP := hub.OpenUserspaceFlow(api.FlowRecord{
		Origin: "local", Protocol: "tcp", SourceIP: "127.0.0.1", SourcePort: 40000,
		DestIP: "198.51.100.10", DestPort: 80, Domain: "plain.example.com",
		ProcessName: "curl",
		Rule:        &api.FlowRuleAttribution{Generation: 10, Policy: "active_policy"},
	})
	hub.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{ID: "ex-http", FlowID: fidHTTP, Kind: "http", Method: "GET", Host: "plain.example.com", URL: "http://plain.example.com/health"},
		},
	})
	if _, err := hub.ExplainFlow(t.Context(), fmt.Sprintf("%d", fidHTTP), api.FlowExplainRequest{}); err != nil {
		t.Fatalf("ExplainFlow(HTTP) failed: %v", err)
	}
	if captured.Context.ProcessName == nil || *captured.Context.ProcessName != "curl" {
		t.Fatalf("local flow should preserve ProcessName, got %v", captured.Context.ProcessName)
	}
	if captured.Context.Policy != "active_policy" {
		t.Fatalf("active policy should be preserved, got %q", captured.Context.Policy)
	}
	if captured.Flow.HTTP == nil || captured.Flow.HTTP.URL != "http://plain.example.com/health" {
		t.Fatalf("expected HTTP replay from correlated L7 exchange, got %+v", captured.Flow.HTTP)
	}

	// Non-context Explain errors must be wrapped with ErrObserveInvalid (HTTP 400).
	returnErr = errors.New("invalid diagnostic context")
	if _, err := hub.ExplainFlow(t.Context(), fmt.Sprintf("%d", fidHTTP), api.FlowExplainRequest{}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("ExplainFlow error = %v, want wrapped ErrObserveInvalid", err)
	}
}

func TestObserveHubFlowFilterExcludeAndHasDomain(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()

	// Seed 4 flows: NAS proxy, laptop direct, laptop proxy US with domain, laptop proxy US domainless.
	fidNAS := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "proxy", SourceIP: "192.168.1.20", DestIP: "198.51.100.1", DestPort: 443,
		MAC: "bc:24:11:22:33:44", Hostname: "nas", Domain: "backup.example.com",
		Outbound: "proxy", NodeID: "node-hk-01", NodeName: "hk-01",
		DestGeo: &api.GeoLocation{CountryCode: "US"},
	})
	fidDirect := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "direct", SourceIP: "192.168.1.30", DestIP: "223.5.5.5", DestPort: 443,
		MAC: "aa:bb:cc:dd:ee:01", Hostname: "laptop", Domain: "alidns.com",
		Outbound: "direct",
		DestGeo:  &api.GeoLocation{CountryCode: "CN"},
	})
	fidUSDomain := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "proxy", SourceIP: "192.168.1.30", DestIP: "198.51.100.2", DestPort: 443,
		MAC: "aa:bb:cc:dd:ee:01", Hostname: "laptop", Domain: "api.example.com",
		Outbound: "proxy", NodeID: "node-sg-01", NodeName: "sg-01",
		DestGeo: &api.GeoLocation{CountryCode: "US"},
	})
	fidUSBare := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "udp", Verdict: "proxy", SourceIP: "192.168.1.30", DestIP: "198.51.100.3", DestPort: 443,
		MAC: "aa:bb:cc:dd:ee:01", Hostname: "laptop",
		Outbound: "proxy", NodeID: "node-sg-01", NodeName: "sg-01",
		DestGeo: &api.GeoLocation{CountryCode: "US"},
	})

	// 1. QueryFlows with Exclude union (NAS MAC + direct outbound) keeps only laptop proxy flows.
	excludeFilter := api.FlowFilter{
		Exclude: &api.FlowFilterExclude{
			MACs:      []string{"BC-24-11-22-33-44"},
			Outbounds: []string{"direct"},
		},
	}
	q, err := hub.QueryFlows(t.Context(), api.FlowQueryRequest{Filter: excludeFilter})
	if err != nil {
		t.Fatalf("QueryFlows(exclude) failed: %v", err)
	}
	if q.Total != 2 || len(q.Flows) != 2 {
		t.Fatalf("QueryFlows(exclude) total=%d len=%d, want 2: %+v", q.Total, len(q.Flows), q.Flows)
	}
	for _, f := range q.Flows {
		if f.FlowID == fidNAS || f.FlowID == fidDirect {
			t.Fatalf("excluded flow leaked into QueryFlows: %+v", f)
		}
	}

	// 2. QueryFlows with Countries=["US"] + HasDomain=false matches ONLY domainless US flow (dst:country:US parity).
	noDomain := false
	qBare, err := hub.QueryFlows(t.Context(), api.FlowQueryRequest{
		Filter: api.FlowFilter{
			Countries: []string{"US"},
			HasDomain: &noDomain,
		},
	})
	if err != nil {
		t.Fatalf("QueryFlows(has_domain=false) failed: %v", err)
	}
	if qBare.Total != 1 || qBare.Flows[0].FlowID != fidUSBare {
		t.Fatalf("QueryFlows(has_domain=false) = %+v, want only fidUSBare=%d (not fidUSDomain=%d)", qBare.Flows, fidUSBare, fidUSDomain)
	}

	// 3. Topology and Stats honor Filter.Exclude.
	topo, err := hub.Topology(t.Context(), api.TopologyRequest{Window: "1m", Filter: excludeFilter})
	if err != nil {
		t.Fatalf("Topology(exclude) failed: %v", err)
	}
	for _, n := range topo.Nodes {
		if n.ID == "src:dev:bc:24:11:22:33:44" || n.Kind == "direct" {
			t.Fatalf("excluded node leaked into Topology: %+v", n)
		}
	}
	st, err := hub.Stats(t.Context(), api.ObserveStatsRequest{Window: "1m", Filter: excludeFilter})
	if err != nil {
		t.Fatalf("Stats(exclude) failed: %v", err)
	}
	if st.Summary.TotalFlows != 2 || st.Summary.DirectFlows != 0 {
		t.Fatalf("Stats(exclude) summary = %+v, want TotalFlows=2 DirectFlows=0", st.Summary)
	}

	// 4. Subscribe SSE stream honors Filter.Exclude on both snapshot and live events.
	subCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ch, err := hub.Subscribe(subCtx, api.ObserveStreamRequest{
		Channels: []string{"flows"},
		Filter:   excludeFilter,
		Snapshot: true,
	}, "")
	if err != nil {
		t.Fatalf("Subscribe(exclude) failed: %v", err)
	}

	// Open an excluded flow (direct) followed by a matching flow (proxy on laptop).
	hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "direct", SourceIP: "192.168.1.30", DestIP: "223.6.6.6", DestPort: 443,
		MAC: "aa:bb:cc:dd:ee:01", Outbound: "direct",
	})
	fidLive := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "proxy", SourceIP: "192.168.1.30", DestIP: "198.51.100.9", DestPort: 443,
		MAC: "aa:bb:cc:dd:ee:01", Outbound: "proxy", NodeID: "node-sg-01", NodeName: "sg-01",
	})

	sawSnapshot := false
	sawLive := false
	deadline := time.After(2 * time.Second)
	for !(sawSnapshot && sawLive) {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("stream closed early (snapshot=%v live=%v)", sawSnapshot, sawLive)
			}
			switch ev.Type {
			case "flow_snapshot":
				sawSnapshot = true
				for _, f := range ev.Flows {
					if f.FlowID == fidNAS || f.FlowID == fidDirect {
						t.Fatalf("excluded flow leaked into flow_snapshot: %+v", f)
					}
				}
			case "flow_open":
				if ev.Flow != nil && strings.EqualFold(ev.Flow.Outbound, "direct") {
					t.Fatalf("excluded direct flow leaked into SSE stream: %+v", ev.Flow)
				}
				if ev.Flow != nil && ev.Flow.FlowID == fidLive {
					sawLive = true
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for filtered SSE events (snapshot=%v live=%v)", sawSnapshot, sawLive)
		}
	}
}

func TestObserveMACLookupDoesNotWaitForNeighborQuery(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()
	release := make(chan struct{})
	defer close(release)
	started := make(chan struct{})
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		ResolveClientMAC: func(string) string {
			close(started)
			<-release
			return "02:00:00:00:00:01"
		},
	})
	opened := make(chan uint64, 1)
	go func() {
		opened <- hub.OpenUserspaceFlow(api.FlowRecord{Origin: "lan", Protocol: "udp", SourceIP: "192.0.2.1"})
	}()
	deadline := time.After(time.Second)
	select {
	case <-started:
	case <-deadline:
		t.Fatal("no background neighbor query")
	}
	var id uint64
	select {
	case id = <-opened:
		if id == 0 {
			t.Fatal("flow was not recorded")
		}
	case <-deadline:
		t.Fatal("flow admission was blocked by a neighbor query")
	}
	historical := hub.OpenUserspaceFlow(api.FlowRecord{Origin: "lan", Protocol: "udp", SourceIP: "192.0.2.1"})
	hub.CloseUserspaceFlow(historical, 1, 0, "udp_timeout")
	release <- struct{}{}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		active, found, err := hub.findFlowByID(fmt.Sprint(id))
		if err != nil || !found {
			t.Fatalf("active flow disappeared: %v", err)
		}
		if active.MAC == "02:00:00:00:00:01" {
			break
		}
		select {
		case <-tick.C:
		case <-deadline:
			t.Fatal("single-packet flow did not receive resolved identity")
		}
	}
	closed, found, err := hub.findFlowByID(fmt.Sprint(historical))
	if err != nil || !found || closed.MAC != "" {
		t.Fatalf("background lookup modified completed flow: %+v, %v", closed, err)
	}
}

func TestObserveHubOrphanCloseMACBackfillAndExclude(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()

	var resolveCalls atomic.Int32
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation: 1,
		ResolveClientMAC: func(ip string) string {
			resolveCalls.Add(1)
			if ip == "192.168.1.99" {
				return "de:ad:be:ef:00:99"
			}
			return ""
		},
	})

	// 1. Learn NAS IP -> MAC from an observed DNS query (also covers flows & L7).
	hub.RecordDNSQuery(api.DNSQueryRecord{
		Protocol:  "udp",
		QName:     "backup.example.com",
		QType:     "A",
		RCode:     "NOERROR",
		ClientIP:  "192.168.1.20",
		ClientMAC: "BC:24:11:22:33:44",
	}, nil)

	excludeFilter := api.FlowFilter{
		Exclude: &api.FlowFilterExclude{
			MACs: []string{"bc:24:11:22:33:44", "de:ad:be:ef:00:99"},
		},
	}
	subCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evCh, err := hub.Subscribe(subCtx, api.ObserveStreamRequest{
		Channels: []string{"flows"},
		Filter:   excludeFilter,
	}, "")
	if err != nil {
		t.Fatal(err)
	}

	// 2. Orphan kernel CLOSE for NAS arrives with empty/zero MAC; ipToMAC must backfill MAC before storing/publishing.
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{
		Type: ObserveKernelFlowClose,
		Flow: api.FlowRecord{
			FlowID: 5001, Protocol: "udp", Verdict: "direct", Origin: "lan",
			SourceIP: "192.168.1.20", SourcePort: 53000, DestIP: "198.51.100.1", DestPort: 443,
			MAC: "00:00:00:00:00:00", Hostname: "NAS.home.lostattractor.net.",
			UploadBytes: 512, DownloadBytes: 1024, CloseReason: "udp_timeout",
		},
	})
	// 3. An uncached IP schedules one async lookup; later events use its result.
	if mac := hub.lookupIPMAC("192.168.1.99", time.Time{}); mac != "" {
		t.Fatalf("cold lookup unexpectedly returned %q", mac)
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for hub.lookupIPMAC("192.168.1.99", time.Time{}) == "" {
		select {
		case <-tick.C:
		case <-timer.C:
			t.Fatal("timed out waiting for asynchronous MAC lookup")
		}
	}
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{
		Type: ObserveKernelFlowClose,
		Flow: api.FlowRecord{
			FlowID: 5002, Protocol: "tcp", Verdict: "direct", Origin: "lan",
			SourceIP: "192.168.1.99", SourcePort: 54000, DestIP: "198.51.100.2", DestPort: 443,
			MAC: "", UploadBytes: 256, DownloadBytes: 512, CloseReason: "fin",
		},
	})
	// 4. Allowed non-excluded flow must pass through SSE and queries.
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{
		Type: ObserveKernelFlowClose,
		Flow: api.FlowRecord{
			FlowID: 5003, Protocol: "tcp", Verdict: "direct", Origin: "lan",
			SourceIP: "192.168.1.30", SourcePort: 55000, DestIP: "198.51.100.3", DestPort: 443,
			MAC: "aa:bb:cc:dd:ee:01", UploadBytes: 100, DownloadBytes: 200, CloseReason: "fin",
		},
	})

	// Verify backfilled MACs are persisted on the stored records.
	d1, err := hub.Flow(t.Context(), "5001")
	if err != nil || d1.Flow.MAC != "bc:24:11:22:33:44" {
		t.Fatalf("orphan NAS flow MAC = %q, want bc:24:11:22:33:44 (err=%v)", d1.Flow.MAC, err)
	}
	d2, err := hub.Flow(t.Context(), "5002")
	if err != nil || d2.Flow.MAC != "de:ad:be:ef:00:99" {
		t.Fatalf("orphan cold-IP flow MAC = %q, want de:ad:be:ef:00:99 (err=%v)", d2.Flow.MAC, err)
	}
	if resolveCalls.Load() != 1 {
		t.Fatalf("ResolveClientMAC calls = %d, want 1", resolveCalls.Load())
	}

	// Verify exclude.macs blocks BOTH orphan CLOSE flows across QueryFlows, Stats, Topology, and SSE.
	q, err := hub.QueryFlows(t.Context(), api.FlowQueryRequest{Filter: excludeFilter})
	if err != nil || q.Total != 1 || q.Flows[0].FlowID != 5003 {
		t.Fatalf("QueryFlows(exclude.macs) leaked orphan close: total=%d flows=%+v err=%v", q.Total, q.Flows, err)
	}
	st, err := hub.Stats(t.Context(), api.ObserveStatsRequest{Window: "1m", Filter: excludeFilter})
	if err != nil || st.Summary.TotalFlows != 1 {
		t.Fatalf("Stats(exclude.macs) leaked orphan close: summary=%+v err=%v", st.Summary, err)
	}
	select {
	case ev := <-evCh:
		if ev.Flow == nil || ev.Flow.FlowID != 5003 {
			t.Fatalf("SSE(exclude.macs) leaked excluded orphan close: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for non-excluded flow on SSE")
	}

	// Verify ipToMAC cache stays bounded <= 4096 entries.
	for i := range observeIPToMACMaxEntries + 500 {
		hub.recordIPMAC(fmt.Sprintf("10.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255), "aa:bb:cc:dd:ee:ff", time.Now())
	}
	hub.ipToMACMu.RLock()
	cacheLen := len(hub.ipToMAC)
	hub.ipToMACMu.RUnlock()
	if cacheLen != observeIPToMACMaxEntries {
		t.Fatalf("ipToMAC cache after overflow: got %d want %d", cacheLen, observeIPToMACMaxEntries)
	}
}

func TestObserveHubLogTrimDomainSuffixesAndReload(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()

	plane := &ControlPlane{ctx: t.Context()}
	plane.SetRouteLogNames(true, []string{"home.lostattractor.net"})
	defer plane.SetRouteLogNames(false, nil)

	// Wire the exact ControlPlane trim/lookup hooks onto ObserveHub.
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation: 1,
		ResolveClientHostname: func(rawIP string) string {
			if rawIP == "192.168.1.20" {
				return plane.trimObserveHostname("NAS.home.lostattractor.net.")
			}
			return ""
		},
		TrimHostname: plane.trimObserveHostname,
	})

	// 1. FlowRecord.Hostname, DNSQueryRecord.Hostname, and L7ClientInfo.Hostname trim configured suffix & trailing dot.
	fid := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "proxy", Origin: "lan",
		SourceIP: "192.168.1.20", DestIP: "198.51.100.1", DestPort: 443,
		MAC: "bc:24:11:22:33:44", Hostname: "NAS.home.lostattractor.net.",
	})
	fd, err := hub.Flow(t.Context(), fmt.Sprintf("%d", fid))
	if err != nil || fd.Flow.Hostname != "NAS" {
		t.Fatalf("Flow.Hostname = %q, want NAS (err=%v)", fd.Flow.Hostname, err)
	}

	dnsRec := hub.RecordDNSQuery(api.DNSQueryRecord{
		Protocol: "udp", QName: "example.com", QType: "A", RCode: "NOERROR",
		ClientIP: "192.168.1.20", ClientMAC: "bc:24:11:22:33:44",
		Hostname: "nas.HOME.lostattractor.net.",
	}, nil)
	if dnsRec.Hostname != "nas" {
		t.Fatalf("DNS.Hostname = %q, want nas", dnsRec.Hostname)
	}

	hub.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				ID: "l7-trim", FlowID: fid, Kind: "http", Method: "GET", Host: "example.com", Status: 200,
				Client: &api.L7ClientInfo{
					SourceIP: "192.168.1.20",
					MAC:      "bc:24:11:22:33:44",
					Hostname: "NAS.home.lostattractor.net.",
				},
			},
		},
	})
	l7Detail, err := hub.L7Exchange(t.Context(), "l7-trim")
	if err != nil || l7Detail.Exchange.Client == nil || l7Detail.Exchange.Client.Hostname != "NAS" {
		t.Fatalf("L7ClientInfo.Hostname = %+v, err=%v", l7Detail.Exchange.Client, err)
	}

	// Non-matching suffix still strips trailing FQDN dot.
	otherFID := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "direct", Origin: "lan",
		SourceIP: "192.168.1.21", DestIP: "198.51.100.2", DestPort: 443,
		Hostname: "printer.other.local.",
	})
	otherFD, err := hub.Flow(t.Context(), fmt.Sprintf("%d", otherFID))
	if err != nil || otherFD.Flow.Hostname != "printer.other.local" {
		t.Fatalf("non-matching suffix Hostname = %q, want printer.other.local", otherFD.Flow.Hostname)
	}

	// 2. Config reload updates log_trim_domain_suffixes live.
	plane.SetRouteLogNames(true, []string{"lab.internal"})
	reloadedFID := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "direct", Origin: "lan",
		SourceIP: "192.168.1.22", DestIP: "198.51.100.3", DestPort: 443,
		Hostname: "worker.lab.internal.",
	})
	reloadedFD, err := hub.Flow(t.Context(), fmt.Sprintf("%d", reloadedFID))
	if err != nil || reloadedFD.Flow.Hostname != "worker" {
		t.Fatalf("post-reload Hostname = %q, want worker", reloadedFD.Flow.Hostname)
	}
}

func TestObserveHubSSEPreservesTopologyColumnLimitsAndRejectsInvalidWindow(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()

	// Invalid rolling windows must return ErrObserveInvalid across all endpoints.
	if _, err := hub.QueryFlows(t.Context(), api.FlowQueryRequest{Filter: api.FlowFilter{Window: "5m"}}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("QueryFlows invalid window err = %v, want ErrObserveInvalid", err)
	}
	if _, err := hub.QueryL7(t.Context(), api.L7QueryRequest{Filter: api.L7Filter{Window: "5m"}}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("QueryL7 invalid window err = %v, want ErrObserveInvalid", err)
	}
	if _, err := hub.QueryDNS(t.Context(), api.DNSQueryRequest{Filter: api.DNSFilter{Window: "5m"}}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("QueryDNS invalid window err = %v, want ErrObserveInvalid", err)
	}
	if _, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}, Filter: api.FlowFilter{Window: "5m"}}, ""); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("Subscribe invalid filter.window err = %v, want ErrObserveInvalid", err)
	}

	// Open 10 distinct destinations so TopologyMaxNodes=16 (default 4/col) would collapse unless TopologyColumnLimits is honored!
	for i := range 10 {
		hub.OpenUserspaceFlow(api.FlowRecord{
			Protocol: "tcp", Verdict: "proxy", SourceIP: "192.168.1.5", MAC: "aa:bb:cc:dd:ee:10",
			DestIP: fmt.Sprintf("198.51.100.%d", i+1), DestPort: 443,
			Domain: fmt.Sprintf("svc-%d.example.com", i), Outbound: "proxy", NodeID: "n1", NodeName: "sg-01",
		})
	}

	subCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ch, err := hub.Subscribe(subCtx, api.ObserveStreamRequest{
		Channels:             []string{"topology"},
		Window:               "all",
		ThrottleMS:           250,
		TopologyMaxNodes:     16,
		TopologyColumnLimits: map[string]int{"destination": 12},
	}, "")
	if err != nil {
		t.Fatalf("Subscribe(topology column_limits) failed: %v", err)
	}

	// The initial graph and the next changed graph must both honor the expanded column.
	topoEvents := 0
	deadline := time.After(2 * time.Second)
	for topoEvents < 2 {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("stream closed after %d topology events", topoEvents)
			}
			if ev.Type != "topology" || ev.Topology == nil {
				continue
			}
			topoEvents++
			dstCount := 0
			for _, n := range ev.Topology.Nodes {
				if n.Column == "destination" {
					dstCount++
					if n.Kind == "collapsed" {
						t.Fatalf("SSE topology tick #%d collapsed destination despite TopologyColumnLimits: %+v", topoEvents, n)
					}
				}
			}
			if want := 9 + topoEvents; dstCount != want || ev.Topology.Window != "all" {
				t.Fatalf("SSE topology event %d dst=%d win=%q, want %d/all", topoEvents, dstCount, ev.Topology.Window, want)
			}
			if topoEvents == 1 {
				hub.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp", Verdict: "proxy", SourceIP: "192.168.1.5", DestIP: "198.51.100.11", Domain: "new.example.com", DestPort: 443, Outbound: "proxy"})
			}
		case <-deadline:
			t.Fatalf("timed out waiting for 2 SSE topology ticks (got %d)", topoEvents)
		}
	}
}

func TestActiveOnlyStreamRefreshesAfterClose(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()
	id := hub.OpenUserspaceFlow(api.FlowRecord{Verdict: "proxy"})
	events, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{Snapshot: true, Filter: api.FlowFilter{ActiveOnly: true}, ThrottleMS: 250}, "")
	if err != nil {
		t.Fatal(err)
	}
	if ev := <-events; ev.Type != "flow_snapshot" || len(ev.Flows) != 1 {
		t.Fatalf("initial snapshot: %+v", ev)
	}
	hub.CloseUserspaceFlow(id, 0, 0, "complete")
	select {
	case ev := <-events:
		if ev.Type != "flow_snapshot" || len(ev.Flows) != 0 {
			t.Fatalf("closed flow retained: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing empty snapshot")
	}
}

func TestObserveHubRecordL7ExchangeBackfillsMITMUpstream(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()

	subCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evCh, err := hub.Subscribe(subCtx, api.ObserveStreamRequest{
		Channels: []string{"flows", "l7"},
	}, "")
	if err != nil {
		t.Fatalf("Subscribe failed: %v", err)
	}

	nextEvent := func(wantType string) api.ObserveStreamEvent {
		t.Helper()
		select {
		case ev, ok := <-evCh:
			if !ok {
				t.Fatalf("stream closed waiting for %s", wantType)
			}
			if ev.Type != wantType {
				t.Fatalf("got event type %q, want %q: %+v", ev.Type, wantType, ev)
			}
			return ev
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for %s", wantType)
			return api.ObserveStreamEvent{}
		}
	}

	// 1. Open MITM flow with empty Outbound/NodeName, then record L7 exchange with Upstream.
	fid := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp",
		Verdict:  "mitm",
		Datapath: "mitm",
		SourceIP: "192.168.1.50",
		DestIP:   "93.184.216.34",
		DestPort: 443,
		Domain:   "api.example.com",
	})
	nextEvent("flow_open")

	hub.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				ID:     "l7-mitm-1",
				FlowID: fid,
				Kind:   "http",
				Method: "GET",
				Host:   "api.example.com",
				Status: 200,
				Upstream: &api.L7Upstream{
					Outbound:         "proxy_group",
					OriginalOutbound: "primary_group",
					Dialer:           "sg-01",
					Target:           "93.184.216.34:443",
				},
			},
		},
	})
	upd := nextEvent("flow_update")
	if upd.Flow == nil || upd.Flow.Outbound != "proxy_group" || upd.Flow.OriginalOutbound != "primary_group" || upd.Flow.NodeName != "sg-01" || upd.Flow.L7Count != 1 {
		t.Fatalf("unexpected flow_update after L7 backfill: %+v", upd.Flow)
	}
	nextEvent("l7")

	detail, err := hub.Flow(t.Context(), fmt.Sprintf("%d", fid))
	if err != nil {
		t.Fatalf("Flow(%d) failed: %v", fid, err)
	}
	if detail.Flow.Outbound != "proxy_group" || detail.Flow.OriginalOutbound != "primary_group" || detail.Flow.NodeName != "sg-01" {
		t.Fatalf("persisted flow upstream mismatch: %+v", detail.Flow)
	}
	if detail.Network == nil || detail.Network.DialTarget != "93.184.216.34:443" {
		t.Fatalf("persisted dial target mismatch: %+v", detail.Network)
	}

	// 2. Subsequent exchanges advance the public count and preserve existing attribution.
	hub.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				ID:     "l7-mitm-2",
				FlowID: fid,
				Kind:   "http",
				Method: "POST",
				Host:   "api.example.com",
				Status: 201,
				Upstream: &api.L7Upstream{
					Outbound:         "other_group",
					OriginalOutbound: "other_orig",
					Dialer:           "jp-02",
					Target:           "1.2.3.4:443",
				},
			},
		},
	})
	if upd := nextEvent("flow_update"); upd.Flow == nil || upd.Flow.FlowID != fid || upd.Flow.L7Count != 2 {
		t.Fatalf("missing parent count update: %+v", upd.Flow)
	}
	nextEvent("l7")
	detail2, err := hub.Flow(t.Context(), fmt.Sprintf("%d", fid))
	if err != nil {
		t.Fatalf("Flow(%d) second lookup failed: %v", fid, err)
	}
	if detail2.Flow.Outbound != "proxy_group" || detail2.Flow.OriginalOutbound != "primary_group" || detail2.Flow.NodeName != "sg-01" || detail2.Flow.L7Count != 2 {
		t.Fatalf("second L7 exchange overwrote parent flow fields: %+v", detail2.Flow)
	}
	if detail2.Network == nil || detail2.Network.DialTarget != "93.184.216.34:443" {
		t.Fatalf("second L7 exchange overwrote dial target: %+v", detail2.Network)
	}

	// 3. Direct upstream (Outbound == "", Direct == true) backfills Outbound = "direct" and emits flow_update.
	fidDirect := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp",
		Verdict:  "mitm",
		Datapath: "mitm",
		SourceIP: "192.168.1.50",
		DestIP:   "198.51.100.10",
		DestPort: 443,
	})
	nextEvent("flow_open")
	hub.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				ID:       "l7-mitm-direct",
				FlowID:   fidDirect,
				Kind:     "http",
				Method:   "GET",
				Host:     "direct.example.com",
				Status:   200,
				Upstream: &api.L7Upstream{Direct: true},
			},
		},
	})
	updDirect := nextEvent("flow_update")
	if updDirect.Flow == nil || updDirect.Flow.Outbound != "direct" {
		t.Fatalf("expected direct outbound backfill, got %+v", updDirect.Flow)
	}
	nextEvent("l7")

	// 4. LocalResponse increments the count without supplying an upstream.
	fidLocal := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp",
		Verdict:  "mitm",
		Datapath: "mitm",
		SourceIP: "192.168.1.50",
		DestIP:   "198.51.100.11",
		DestPort: 443,
	})
	nextEvent("flow_open")
	hub.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				ID:            "l7-mitm-local",
				FlowID:        fidLocal,
				Kind:          "http",
				Method:        "GET",
				Host:          "blocked.example.com",
				Status:        403,
				LocalResponse: true,
			},
		},
	})
	if upd := nextEvent("flow_update"); upd.Flow == nil || upd.Flow.FlowID != fidLocal || upd.Flow.L7Count != 1 {
		t.Fatalf("missing local response update: %+v", upd.Flow)
	}
	nextEvent("l7")
	detailLocal, err := hub.Flow(t.Context(), fmt.Sprintf("%d", fidLocal))
	if err != nil {
		t.Fatalf("Flow(%d) failed: %v", fidLocal, err)
	}
	if detailLocal.Flow.Outbound != "" || detailLocal.Flow.NodeName != "" {
		t.Fatalf("local response should leave parent Outbound/NodeName empty, got %+v", detailLocal.Flow)
	}
}

func TestObserveHubDefaultHistorySizeAndZeroHistoryLiveStreamMode(t *testing.T) {
	// Without explicit retention, the hub starts idle.
	defaultHub := NewObserveHub(ObserveHubOptions{})
	defer defaultHub.Close()
	caps, err := defaultHub.Capabilities(t.Context())
	if err != nil {
		t.Fatalf("Capabilities failed: %v", err)
	}
	if caps.FlowHistorySize != 0 {
		t.Fatalf("default FlowHistorySize = %d, want 0", caps.FlowHistorySize)
	}

	// During a zero-history subscription the hub
	// keeps active flows, stores zero completed history, emits live SSE flow_open/flow_close,
	// never panics on queries/snapshots/evictions/resizes, and skips idle close enrichment.
	hub := NewObserveHub(ObserveHubOptions{
		MaxActiveFlows: 2,
	})
	defer hub.Close()

	var macLookups atomic.Int32
	var hostLookups atomic.Int32
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation: 1,
		ResolveClientMAC: func(ip string) string {
			macLookups.Add(1)
			return "aa:bb:cc:dd:ee:ff"
		},
		ResolveClientHostname: func(ip string) string {
			hostLookups.Add(1)
			return "client.lan"
		},
	})

	caps0, err := hub.Capabilities(t.Context())
	if err != nil || caps0.FlowHistorySize != 0 {
		t.Fatalf("zero-history Capabilities = %+v, err=%v", caps0, err)
	}

	// With histCap == 0 and ZERO SSE subscribers, orphan kernel CLOSE and blocked flows
	// skip MAC/hostname/GeoIP/DNS enrichment and store nothing in history.
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{
		Type: ObserveKernelFlowClose,
		Flow: api.FlowRecord{
			FlowID: 8001, Protocol: "udp", Verdict: "direct", Origin: "lan",
			SourceIP: "192.168.1.77", DestIP: "198.51.100.1", DestPort: 443,
			UploadBytes: 64, DownloadBytes: 128, CloseReason: "udp_timeout",
		},
	})
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{
		Type: ObserveKernelFlowBlock,
		Flow: api.FlowRecord{
			FlowID: 8002, Protocol: "tcp", Origin: "lan",
			SourceIP: "192.168.1.78", DestIP: "198.51.100.2", DestPort: 80,
		},
	})
	hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "block", Origin: "lan",
		SourceIP: "192.168.1.79", DestIP: "198.51.100.3", DestPort: 443,
	})
	if macLookups.Load() != 0 || hostLookups.Load() != 0 {
		t.Fatalf("expected zero-subscriber histCap=0 close/block to skip enrichment hooks, got mac=%d host=%d", macLookups.Load(), hostLookups.Load())
	}
	if q, err := hub.QueryFlows(t.Context(), api.FlowQueryRequest{}); err != nil || q.Total != 0 || q.Active != 0 {
		t.Fatalf("expected 0 stored flows after closed/blocked events with histCap=0, got total=%d active=%d err=%v", q.Total, q.Active, err)
	}

	// Attach a live SSE subscriber and verify flow_open + flow_close + eviction still stream live
	// while zero completed history is retained.
	subCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evCh, err := hub.Subscribe(subCtx, api.ObserveStreamRequest{
		Channels: []string{"flows"},
		Snapshot: true,
	}, "")
	if err != nil {
		t.Fatalf("Subscribe failed: %v", err)
	}
	expectEvent := func(wantType string, wantFlowID uint64) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case ev, ok := <-evCh:
				if !ok {
					t.Fatalf("stream closed waiting for %s (flow=%d)", wantType, wantFlowID)
				}
				if ev.Type == "flow_snapshot" {
					continue
				}
				if ev.Type != wantType {
					t.Fatalf("got SSE event %q (flow=%+v), want %q (flow=%d)", ev.Type, ev.Flow, wantType, wantFlowID)
				}
				if wantFlowID != 0 && (ev.Flow == nil || ev.Flow.FlowID != wantFlowID) {
					t.Fatalf("got SSE %s flow=%+v, want FlowID=%d", wantType, ev.Flow, wantFlowID)
				}
				return
			case <-deadline:
				t.Fatalf("timed out waiting for SSE %s (flow=%d)", wantType, wantFlowID)
			}
		}
	}

	// Open 3 flows with MaxActiveFlows=2 -> id1 is LRU-evicted (emits flow_close, NOT retained in history).
	// Supply the observed MAC so async enrichment cannot interleave a metadata update.
	id1 := hub.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp", Verdict: "proxy", SourceIP: "192.168.1.10", MAC: "aa:bb:cc:dd:ee:ff", DestIP: "198.51.100.10", DestPort: 443, Outbound: "proxy"})
	hub.SetFlowDialTarget(id1, "198.51.100.10:443")
	expectEvent("flow_open", id1)

	id2 := hub.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp", Verdict: "direct", SourceIP: "192.168.1.10", MAC: "aa:bb:cc:dd:ee:ff", DestIP: "198.51.100.11", DestPort: 443, Outbound: "direct"})
	hub.SetFlowDialTarget(id2, "198.51.100.11:443")
	expectEvent("flow_open", id2)

	id3 := hub.OpenUserspaceFlow(api.FlowRecord{Protocol: "udp", Verdict: "proxy", SourceIP: "192.168.1.10", MAC: "aa:bb:cc:dd:ee:ff", DestIP: "198.51.100.12", DestPort: 443, Outbound: "proxy"})
	expectEvent("flow_close", id1)
	expectEvent("flow_open", id3)

	// Explicitly close id2 -> emits flow_close, immediately absent from history & dialTargets.
	hub.CloseUserspaceFlow(id2, 100, 200, "fin")
	expectEvent("flow_close", id2)

	// Only active flow id3 remains queryable.
	q, err := hub.QueryFlows(t.Context(), api.FlowQueryRequest{})
	if err != nil {
		t.Fatalf("QueryFlows failed: %v", err)
	}
	if q.Total != 1 || q.Active != 1 || len(q.Flows) != 1 || q.Flows[0].FlowID != id3 {
		t.Fatalf("QueryFlows with histCap=0 = total=%d active=%d flows=%+v, want only active id3=%d", q.Total, q.Active, q.Flows, id3)
	}
	if _, err := hub.Flow(t.Context(), fmt.Sprintf("%d", id1)); !errors.Is(err, ErrObserveNotFound) {
		t.Fatalf("evicted flow lookup err = %v, want ErrObserveNotFound", err)
	}
	if _, err := hub.Flow(t.Context(), fmt.Sprintf("%d", id2)); !errors.Is(err, ErrObserveNotFound) {
		t.Fatalf("closed flow lookup err = %v, want ErrObserveNotFound", err)
	}
	if d3, err := hub.Flow(t.Context(), fmt.Sprintf("%d", id3)); err != nil || d3.Flow.FlowID != id3 {
		t.Fatalf("active flow lookup failed: detail=%+v err=%v", d3, err)
	}
	hub.flowsMu.RLock()
	_, hasDial1 := hub.dialTargets[id1]
	_, hasDial2 := hub.dialTargets[id2]
	hub.flowsMu.RUnlock()
	if hasDial1 || hasDial2 {
		t.Fatalf("expected evicted/closed dialTargets cleaned up when histCap=0 (id1=%v id2=%v)", hasDial1, hasDial2)
	}

	// Topology & Stats work cleanly with histCap=0.
	if _, err := hub.Topology(t.Context(), api.TopologyRequest{Window: "1m"}); err != nil {
		t.Fatalf("Topology with histCap=0 failed: %v", err)
	}
	if _, err := hub.Stats(t.Context(), api.ObserveStatsRequest{Window: "1m"}); err != nil {
		t.Fatalf("Stats with histCap=0 failed: %v", err)
	}

	// 3. Dynamic ConfigureHistorySize transitions (0 -> 4 -> 0 -> 2) must not divide-by-zero or retain stale entries.
	hub.ConfigureHistorySize(4)
	id4 := hub.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp", Verdict: "direct", DestIP: "198.51.100.14", DestPort: 443})
	hub.CloseUserspaceFlow(id4, 10, 20, "fin")
	if _, err := hub.Flow(t.Context(), fmt.Sprintf("%d", id4)); err != nil {
		t.Fatalf("expected closed flow id4 in history after resize 0->4, err=%v", err)
	}
	hub.ConfigureHistorySize(0)
	if _, err := hub.Flow(t.Context(), fmt.Sprintf("%d", id4)); !errors.Is(err, ErrObserveNotFound) {
		t.Fatalf("expected history purged after resize 4->0, err=%v", err)
	}
	hub.ConfigureHistorySize(2)
	if c, err := hub.Capabilities(t.Context()); err != nil || c.FlowHistorySize != 2 {
		t.Fatalf("Capabilities after resize 0->2 = %+v, err=%v", c, err)
	}
}

func TestObserveHubStatsReportsDiscardedFlowHistory(t *testing.T) {
	for _, capacity := range []int{0, 1024} {
		t.Run(fmt.Sprint(capacity), func(t *testing.T) {
			hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: capacity})
			t.Cleanup(func() { _ = hub.Close() })
			if capacity == 0 {
				if _, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"stats"}}, ""); err != nil {
					t.Fatal(err)
				}
			}
			for range capacity + 1 {
				id := hub.OpenUserspaceFlow(api.FlowRecord{Domain: "example.org", Verdict: "proxy"})
				hub.CloseUserspaceFlow(id, 1, 0, "completed")
			}
			resp, err := hub.Stats(t.Context(), api.ObserveStatsRequest{
				Window: "1m",
				Filter: api.FlowFilter{Domains: []string{"example.org"}},
			})
			if err != nil || resp.Summary.UploadBytes != uint64(capacity) || !resp.WindowBytesIncomplete {
				t.Fatalf("got bytes=%d incomplete=%v err=%v, want %d and incomplete", resp.Summary.UploadBytes, resp.WindowBytesIncomplete, err, capacity)
			}
			if resp.GlobalBytes != nil {
				t.Fatal("filtered stats returned unfiltered Store totals")
			}
			all, err := hub.Stats(t.Context(), api.ObserveStatsRequest{Window: "all"})
			if err != nil || !all.WindowBytesIncomplete || all.GlobalBytes == nil || all.GlobalBytes.Incomplete {
				t.Fatalf("flow history loss must be independent from lifetime Store totals: %+v err=%v", all, err)
			}
			want, err := stats.DefaultStore.GlobalTrafficBytes("all", all.ObservedAt)
			if err != nil || *all.GlobalBytes != *want {
				t.Fatalf("Observe lifetime bytes %+v differ from the Store's %+v err=%v", all.GlobalBytes, want, err)
			}
		})
	}
}

func TestObserveHubSettlesLateKernelCloseWithHistoryDisabled(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{})
	t.Cleanup(func() { _ = hub.Close() })
	if _, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}}, ""); err != nil {
		t.Fatal(err)
	}
	flow := api.FlowRecord{
		FlowID: 8001, Datapath: "kernel", Verdict: "direct", Protocol: "tcp",
		SourceIP: "192.0.2.1", SourcePort: 49152, DestIP: "198.51.100.1", DestPort: 443,
	}
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowOpen, Flow: flow})
	hub.pollKernelFlows(func(lookup kernelFlowLookup) (kernelFlowState, error) {
		return kernelFlowState{uploadBytes: 40, downloadBytes: 60}, nil
	}, 0)
	flow.UploadBytes, flow.DownloadBytes = 100, 120
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowClose, Flow: flow})

	aggregator := hub.Aggregator
	var upload, download, opens uint64
	for _, delta := range aggregator.deltas {
		upload += delta.up
		download += delta.down
	}
	for _, bucket := range aggregator.ring1mFlow.countsBySlot(time.Now()) {
		opens += bucket.newFlows
	}
	if upload != 100 || download != 120 || opens != 1 {
		t.Fatalf("settled upload=%d download=%d opens=%d, want 100/120/1", upload, download, opens)
	}
	resp, err := hub.QueryFlows(t.Context(), api.FlowQueryRequest{})
	if err != nil || resp.Total != 0 {
		t.Fatalf("zero-history mode retained flows: %+v err=%v", resp, err)
	}
}

func TestObserveHubSharesEquivalentTopologySnapshots(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{})
	t.Cleanup(func() { _ = hub.Close() })
	req := api.ObserveStreamRequest{Channels: []string{"topology"}, Window: "all", ThrottleMS: 250}
	a, err := hub.Subscribe(t.Context(), req, "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := hub.Subscribe(t.Context(), req, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	read := func(ch <-chan api.ObserveStreamEvent) *api.TopologyResponse {
		t.Helper()
		select {
		case event := <-ch:
			if event.Topology == nil {
				t.Fatalf("missing topology in %+v", event)
			}
			return event.Topology
		case <-ctx.Done():
			t.Fatal("timed out waiting for topology snapshot")
			return nil
		}
	}
	first := read(a)
	if read(b) != first {
		t.Fatal("initial snapshot was rebuilt for an equivalent subscription")
	}
	hub.OpenUserspaceFlow(api.FlowRecord{Verdict: "direct", SourceIP: "192.0.2.1", DestIP: "198.51.100.1"})
	second := read(a)
	if second == first || len(second.Nodes) == 0 || read(b) != second {
		t.Fatal("changed snapshot was not shared across subscribers")
	}
}

func TestObserveHubSnapshotReportsActiveTruncation(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	t.Cleanup(func() { _ = hub.Close() })
	for range maxObserveFlowQueryLimit + 1 {
		hub.OpenUserspaceFlow(api.FlowRecord{Verdict: "direct"})
	}
	ch, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{Snapshot: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case event := <-ch:
		if event.Type != "flow_snapshot" || event.ActiveComplete || len(event.Flows) != maxObserveFlowQueryLimit {
			t.Fatalf("unexpected snapshot type=%s active_complete=%v flows=%d", event.Type, event.ActiveComplete, len(event.Flows))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for flow snapshot")
	}
}

func TestDelayedKernelCloseSurvivesSlotReuse(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{MaxActiveFlows: 2, FlowHistorySize: 1})
	defer h.Close()
	remember := func(id uint64) {
		h.rememberKernelCloseLocked(&api.FlowRecord{FlowID: id, Datapath: "kernel", UploadBytes: 9})
	}
	remember(1)
	h.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowClose, Flow: api.FlowRecord{FlowID: 1}})
	remember(1)
	remember(2)
	if got := h.pendingKernelCloses[1].UploadBytes; got != 9 {
		t.Fatalf("lost pending close: %d", got)
	}
}
