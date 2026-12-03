// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/config"
)

func TestObserveFlowQueryCursorSizeLimit(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{})
	defer h.Close()
	wire, err := json.Marshal(flowQueryCursor{ObservedAt: time.Now(), SortBy: "updated_at", Order: "desc", Position: flowQueryPosition{ID: 1}})
	if err != nil {
		t.Fatal(err)
	}
	// Whitespace keeps both inputs valid JSON so only their size differs.
	wire = append(wire, strings.Repeat(" ", base64.RawURLEncoding.DecodedLen(maxFlowQueryCursorBytes)-len(wire))...)
	req := api.FlowQueryRequest{Cursor: base64.RawURLEncoding.EncodeToString(wire)}
	if _, err := h.QueryFlows(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	req.Cursor = base64.RawURLEncoding.EncodeToString(append(wire, ' '))
	if _, err := h.QueryFlows(t.Context(), req); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("oversized cursor: %v", err)
	}
}

func TestObserveCombinedFilterRegexpLimits(t *testing.T) {
	flow := api.FlowFilter{
		Domains:      slices.Repeat([]string{"regexp:a"}, maxFilterRegexps-3),
		Exclude:      &api.FlowFilterExclude{Domains: []string{"regex:b"}},
		ExcludePaths: []api.FlowFilterExclude{{Domains: []string{"regexp:c"}}},
		Expr:         "sni(regexp:d)",
	}
	if _, err := CompileFlowFilter(flow); err != nil {
		t.Fatal(err)
	}
	h := NewObserveHub(ObserveHubOptions{})
	defer h.Close()
	for _, req := range []api.ObserveStreamRequest{
		{Filter: flow, L7Filter: &api.L7Filter{Hosts: []string{"regex:e"}}},
		{Filter: flow, DNSFilter: &api.DNSFilter{QName: "regex:e"}},
	} {
		if _, err := h.Subscribe(t.Context(), req, ""); !errors.Is(err, ErrObserveInvalid) {
			t.Fatalf("stream exceeded shared regexp count: %v", err)
		}
	}
	pattern := strings.Repeat("a", maxFilterRegexpBytes)
	flow = api.FlowFilter{Domains: []string{"regex:" + pattern, "full:example.test"}}
	if _, err := CompileFlowFilter(flow); err != nil {
		t.Fatal(err)
	}
	flow.Expressions = []string{"domain(regex:b)"}
	if _, err := CompileFlowFilter(flow); err == nil {
		t.Fatal("expected aggregate regexp byte limit")
	}
}

func TestObserveDelayedUpdateCannotReopenFlow(t *testing.T) {
	geo, err := NewObserveGeoManager(config.ObservabilityGeoIP{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := NewObserveHub(ObserveHubOptions{Geo: geo})
	defer h.Close()
	stream, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}, Window: "all"}, "")
	if err != nil {
		t.Fatal(err)
	}
	id := h.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp"})
	if event := <-stream; event.Type != "flow_open" {
		t.Fatalf("unexpected open event %q", event.Type)
	}
	// Hold the node lookup after the update has changed the active row.
	geo.mu.Lock()
	mutated, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		h.UpdateUserspaceFlow(id, 1, 0, func(f *api.FlowRecord) {
			f.NodeID = "fixture"
			close(mutated)
		})
	}()
	<-mutated
	h.CloseUserspaceFlow(id, 1, 0, "eof")
	geo.mu.Unlock()
	<-done
	if event := <-stream; event.Type != "flow_close" || event.Flow.State != "closed" {
		t.Fatalf("unexpected terminal event %+v", event)
	}
	select {
	case event := <-stream:
		t.Fatalf("unexpected event after close: %+v", event)
	default:
	}
}

func TestObserveBatchRematchingFlowAppearsOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{})
		defer h.Close()
		stream, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{
			Channels: []string{"flows"}, Window: "all", BatchMS: 500, Filter: api.FlowFilter{Verdicts: []string{"direct"}},
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		id := h.OpenUserspaceFlow(api.FlowRecord{Verdict: "direct"})
		h.UpdateUserspaceFlow(id, 1, 0, func(f *api.FlowRecord) { f.Verdict = "proxy" })
		h.UpdateUserspaceFlow(id, 2, 0, func(f *api.FlowRecord) { f.Verdict = "direct" })
		event := <-stream
		if event.Type != "flow_batch" || len(event.Flows) != 1 || event.Flows[0].FlowID != id || event.Flows[0].UploadBytes != 2 || len(event.RemovedFlowIDs) != 0 {
			t.Fatalf("unexpected batch after rematch: %+v", event)
		}
	})
}

func TestObserveTopologyStreamExpiresHistoryAndRefreshesInterfaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 8})
		defer h.Close()
		var up bool
		h.SetControlPlaneHooks(&ObserveControlPlaneHooks{
			InterfaceSnapshot: func() []api.TopologyInterface {
				return []api.TopologyInterface{{IfIndex: 2, Name: "br-lan", Kind: "bridge", Up: up}}
			},
		})
		id := h.OpenUserspaceFlow(api.FlowRecord{SourceIP: "192.0.2.1", DestIP: "198.51.100.2", Protocol: "tcp"})
		h.CloseUserspaceFlow(id, 0, 0, "eof")
		stream := new(observeTopologyStream)
		first := h.topologyForStream(stream, nil)
		if len(first.Nodes) == 0 || first.Window != api.TrafficWindow1m {
			t.Fatalf("expected the default window with a recent flow, got %+v", first)
		}
		time.Sleep(time.Minute + time.Second)
		if current := h.topologyForStream(stream, nil); len(current.Nodes) != 0 {
			t.Fatalf("idle topology kept %d expired nodes", len(current.Nodes))
		}
		up = true
		time.Sleep(observeTopologyRefreshInterval)
		if current := h.topologyForStream(stream, nil); len(current.Interfaces) != 1 || !current.Interfaces[0].Up {
			t.Fatalf("idle topology missed interface state change: %+v", current.Interfaces)
		}
	})
}

func TestObserveTopologyStreamReranksClosedFlows(t *testing.T) {
	for _, window := range []string{"all", "fixed"} {
		t.Run(window, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 8})
				defer h.Close()
				now := time.Now()
				var closed []*api.FlowRecord
				for i, item := range []struct {
					domain string
					size   uint64
					age    time.Duration
				}{
					{"large-a", 1 << 25, 0},
					{"large-b", 1 << 25, 0},
					{"recent", 1 << 10, 0},
					{"old", 1 << 20, 250 * time.Second},
					{"tiny", 1, 400 * time.Second},
				} {
					ts := now.Add(-item.age)
					closed = append(closed, &api.FlowRecord{
						FlowID: uint64(i + 1), State: "closed", Verdict: "direct", Protocol: "tcp",
						SourceIP: "192.0.2.1", DestIP: "198.51.100.1", Domain: item.domain + ".example",
						StartedAt: ts, ClosedAt: ts, DownloadBytes: item.size,
					})
				}
				request := api.TopologyRequest{MaxNodes: 16}
				if window == "fixed" {
					request.Filter = api.FlowFilter{Since: now.Add(-time.Hour), Until: now}
				} else {
					request.Window = window
				}
				filter, err := CompileFlowFilter(request.Filter)
				if err != nil {
					t.Fatal(err)
				}
				stream := &observeTopologyStream{request: request, filter: filter, key: request.Window + "/ranking"}
				snapshot := func() ([]*api.FlowRecord, []*api.FlowRecord) { return nil, closed }
				check := func(topology *api.TopologyResponse, domain string) {
					t.Helper()
					if !slices.ContainsFunc(topology.Nodes, func(n api.TopologyNode) bool { return n.ID == "dst:domain:"+domain+".example" }) {
						t.Fatalf("window %q missing visible %s: %+v", request.Window, domain, topology.Nodes)
					}
				}
				check(h.topologyForStream(stream, snapshot), "recent")
				request.MaxNodes = 96
				full := &observeTopologyStream{request: request, filter: filter, key: window + "/full"}
				uncollapsed := h.topologyForStream(full, snapshot)
				time.Sleep(2 * time.Minute)
				if h.topologyForStream(full, snapshot) != uncollapsed {
					t.Fatal("uncollapsed idle history was rebuilt")
				}
				check(h.topologyForStream(stream, snapshot), "old")
				time.Sleep(24 * time.Hour)
				stable := h.topologyForStream(stream, snapshot)
				time.Sleep(api.TrafficHistoryInterval)
				if next := h.topologyForStream(stream, snapshot); next != stable {
					t.Fatal("stable closed history was rebuilt")
				}
			})
		})
	}
}

func TestObserveFlowStreamTimeMakesIdleConnectionMatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{})
		defer h.Close()
		stream, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{
			Channels: []string{"flows"}, Snapshot: true, Filter: api.FlowFilter{MinDurationMS: 1000},
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		if initial := <-stream; initial.Type != "flow_snapshot" || len(initial.Flows) != 0 {
			t.Fatalf("unexpected initial snapshot: %+v", initial)
		}
		id := h.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp"})
		time.Sleep(api.TrafficHistoryInterval + time.Second)
		select {
		case event := <-stream:
			if event.Type != "flow_snapshot" || len(event.Flows) != 1 || event.Flows[0].FlowID != id {
				t.Fatalf("expected an idle flow in the refreshed snapshot, got %+v", event)
			}
		default:
			t.Fatal("no refreshed snapshot after the idle connection passed the duration threshold")
		}
	})
}

func TestObserveFlowStreamRepairsBatchOverflow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 1})
		defer h.Close()
		stream, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{
			Channels: []string{"flows"}, Window: "all", BatchMS: 500, ThrottleMS: 1000,
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		for range maxObserveBatchFlows {
			h.OpenUserspaceFlow(api.FlowRecord{Verdict: "block"})
		}
		id := h.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp"})
		time.Sleep(2 * time.Second)
		synctest.Wait()
		var dropped bool
		for len(stream) > 0 {
			event := <-stream
			switch event.Type {
			case "dropped":
				dropped = event.Dropped > 0
			case "flow_snapshot":
				if dropped && event.ActiveComplete && len(event.Flows) > 0 && event.Flows[0].FlowID == id {
					return
				}
			}
		}
		t.Fatalf("missing recovery snapshot for flow %d after batch overflow (dropped=%v)", id, dropped)
	})
}

func TestObserveFlowStreamRetriesInterruptedOverflowRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{})
		defer h.Close()
		var churn atomic.Bool
		var peerID atomic.Uint64
		h.SetControlPlaneHooks(&ObserveControlPlaneHooks{
			NodeHealth: func() map[string]ObserveNodeHealth {
				if churn.Swap(false) {
					h.UpdateUserspaceFlow(peerID.Load(), 64, 0, nil)
				}
				return nil
			},
		})
		stream, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{
			Channels: []string{"flows", "topology"}, Window: "all", BatchMS: 1000, ThrottleMS: 1000,
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		lostClose := h.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp"})
		peerID.Store(h.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp"}))
		time.Sleep(time.Second)
		synctest.Wait()
		for len(stream) > 0 {
			<-stream
		}
		for range maxObserveBatchFlows {
			h.OpenUserspaceFlow(api.FlowRecord{Verdict: "block"})
		}
		h.CloseUserspaceFlow(lostClose, 0, 0, "fin")
		churn.Store(true)
		time.Sleep(time.Second)
		synctest.Wait()
		var dropped, interrupted bool
		for len(stream) > 0 {
			event := <-stream
			dropped = dropped || event.Type == "dropped" && event.Dropped > 0
			interrupted = interrupted || event.Type == "flow_snapshot" && !event.ActiveComplete
		}
		if !dropped || !interrupted || churn.Load() {
			t.Fatalf("expected an interrupted recovery after losing the close: dropped=%t interrupted=%t", dropped, interrupted)
		}
		time.Sleep(api.TrafficHistoryInterval + time.Second)
		synctest.Wait()
		for len(stream) > 0 {
			event := <-stream
			if event.Type == "flow_snapshot" && event.ActiveComplete && len(event.Flows) == 1 && event.Flows[0].FlowID == peerID.Load() {
				return
			}
		}
		t.Fatal("unfinished active-flow recovery was not retried")
	})
}

type pausedKeylogSubscribeContext struct {
	context.Context
	calls   atomic.Int32
	entered chan struct{}
	resume  chan struct{}
}

func (ctx *pausedKeylogSubscribeContext) Err() error {
	if ctx.calls.Add(1) == 2 {
		close(ctx.entered)
		<-ctx.resume
	}
	return ctx.Context.Err()
}

func TestObserveCloseWaitsForOpeningKeylogSubscription(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := keylog.New()
		defer mgr.Close()
		h := NewObserveHub(ObserveHubOptions{Keylog: mgr})
		h.borrowKeylog = true
		ctx := &pausedKeylogSubscribeContext{Context: t.Context(), entered: make(chan struct{}), resume: make(chan struct{})}
		subscribed := make(chan error, 1)
		go func() {
			_, err := h.SubscribeKeylog(ctx, api.KeylogStreamRequest{AutoEnable: true}, "")
			subscribed <- err
		}()
		<-ctx.entered
		closed := make(chan error, 1)
		go func() { closed <- h.Close() }()
		<-h.closeCh
		synctest.Wait()
		var endedEarly bool
		select {
		case <-closed:
			endedEarly = true
		default:
		}
		close(ctx.resume)
		if endedEarly {
			t.Fatal("hub closed while an admitted keylog subscription was still opening")
		}
		if err := <-subscribed; !errors.Is(err, ErrObserveUnavailable) {
			t.Fatalf("subscription completing during shutdown returned %v", err)
		}
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		if mgr.Enabled() || mgr.ActiveStreams() != 0 {
			t.Fatal("closing the hub left a keylog lease or stream on the borrowed manager")
		}
	})
}

func TestObserveFlowSnapshotsKeepMetadataIsolated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
		defer h.Close()
		input := api.FlowRecord{
			ClientSets: []string{"original"},
			Rule:       &api.FlowRuleAttribution{Sources: []api.DiagnosticSource{{Line: 5}}},
			DestGeo:    &api.GeoLocation{CountryCode: "JP"},
		}
		id := h.OpenUserspaceFlow(input)
		active, _ := h.snapshotFlows()

		events, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{
			Channels: []string{"flows"}, Snapshot: true,
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		ev := <-events
		if ev.Type != "flow_snapshot" || len(ev.Flows) != 1 {
			t.Fatalf("unexpected snapshot: %+v", ev)
		}
		ev.Flows[0].Rule.Sources[0].Line = 1
		ev.Flows[0].DestGeo.CountryCode = "CA"
		input.ClientSets[0] = "external"
		updatedSets := []string{"updated"}
		h.UpdateUserspaceFlow(id, 32, 0, func(flow *api.FlowRecord) {
			flow.ClientSets = updatedSets
			flow.Rule.Sources[0].Line = 10
			flow.DestGeo.CountryCode = "US"
		})
		updatedSets[0] = "external"
		old := active[0]
		if old.UploadBytes != 0 || old.ClientSets[0] != "original" || old.Rule.Sources[0].Line != 5 || old.DestGeo.CountryCode != "JP" {
			t.Fatalf("old snapshot was modified: %+v", old)
		}

		h.CloseUserspaceFlow(id, 64, 0, "fin")
		result, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{})
		if err != nil || len(result.Flows) != 1 {
			t.Fatalf("query returned %+v, %v", result, err)
		}
		row := result.Flows[0]
		if row.UploadBytes != 64 || row.ClientSets[0] != "updated" || row.Rule.Sources[0].Line != 10 || row.DestGeo.CountryCode != "US" {
			t.Fatalf("query returned unexpected flow: %+v", row)
		}
		row.ClientSets[0] = "external"
		_, completed := h.snapshotFlows()
		if completed[0].ClientSets[0] != "updated" {
			t.Fatal("query response aliased retained flow metadata")
		}
	})
}

func TestObserveKernelPollingResumesAndWrapsByFlowID(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer h.Close()
	const kernelFlows = 1030
	for i := range kernelFlows {
		id := uint64((i*3)%kernelFlows + 1)
		h.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowOpen, Flow: api.FlowRecord{
			FlowID: id, SourceIP: "192.0.2.1", SourcePort: 12345,
			DestIP: "192.0.2.2", DestPort: 443, Protocol: "tcp", Verdict: "direct",
		}})
	}
	h.OpenUserspaceFlow(api.FlowRecord{FlowID: kernelFlows + 1})
	after := uint64(kernelFlows - 3)
	for range 2 {
		want := after
		count := 0
		after = h.pollKernelFlows(func(flow kernelFlowLookup) (kernelFlowState, error) {
			want = want%kernelFlows + 1
			if flow.id != want {
				t.Fatalf("lookup %d used flow ID %d, want %d", count, flow.id, want)
			}
			count++
			return kernelFlowState{active: true}, nil
		}, after)
		if count != 1024 || after != want {
			t.Fatalf("poll looked up %d flows and returned %d, want 1024 and %d", count, after, want)
		}
	}
}

func TestObserveKernelPollingDoesNotAllocateForUserspaceOnly(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer h.Close()
	for range 128 {
		h.OpenUserspaceFlow(api.FlowRecord{Datapath: "userspace", Verdict: "proxy"})
	}
	const after = 42
	lookup := func(kernelFlowLookup) (kernelFlowState, error) {
		t.Fatal("polled a userspace flow in the kernel")
		return kernelFlowState{}, nil
	}
	if allocs := testing.AllocsPerRun(20, func() {
		if got := h.pollKernelFlows(lookup, after); got != after {
			t.Fatalf("empty poll moved the cursor to %d", got)
		}
	}); allocs != 0 {
		t.Fatalf("poll with userspace flows allocated %g times", allocs)
	}
}

func TestObserveMixedDeviceIDsAndDestinationPort(t *testing.T) {
	macFlow := api.FlowRecord{MAC: "aa:bb:cc:dd:ee:ff", SourceIP: "192.0.2.2", DestPort: 443, Verdict: "proxy"}
	ipFlow := api.FlowRecord{SourceIP: "2001:db8::1", DestPort: 443, Verdict: "proxy"}
	wrongPort := api.FlowRecord{SourceIP: "2001:db8::1", SourcePort: 443, DestPort: 80, Verdict: "proxy"}
	other := api.FlowRecord{MAC: "aa:bb:cc:dd:ee:02", SourceIP: "192.0.2.3", DestPort: 443, Verdict: "proxy"}

	devices := []string{"AA-BB-CC-DD-EE-FF", "2001:db8:0:0:0:0:0:1"}
	filter, err := CompileFlowFilter(api.FlowFilter{DeviceIDs: devices, DestPorts: []int{443}})
	if err != nil {
		t.Fatal(err)
	}
	if !filter.Match(&macFlow) || !filter.Match(&ipFlow) || filter.Match(&wrongPort) || filter.Match(&other) {
		t.Fatal("device filter must match either MAC or IP with the destination port")
	}
	filter, err = CompileFlowFilter(api.FlowFilter{ExcludePaths: []api.FlowFilterExclude{
		{DeviceIDs: devices, DestPorts: []int{443}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if filter.Match(&macFlow) || filter.Match(&ipFlow) || !filter.Match(&wrongPort) || !filter.Match(&other) {
		t.Fatal("path exclusion must reject either device only on the specified destination port")
	}
	_, err = CompileFlowFilter(api.FlowFilter{DeviceIDs: []string{"not-an-address"}})
	if err == nil {
		t.Fatal("invalid device ID accepted")
	}

	wrongPort.Rule = &api.FlowRuleAttribution{RuleID: "route-42"}
	for _, q := range []string{"443", "80", "route-42"} {
		filter, err := CompileFlowFilter(api.FlowFilter{Search: q})
		if err != nil || !filter.Match(&wrongPort) {
			t.Errorf("free-text search did not match %q: %v", q, err)
		}
	}
}

func TestObserveUnrelatedUpdatesDoNotRebuildFilteredSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
		defer h.Close()
		hidden := h.OpenUserspaceFlow(api.FlowRecord{Verdict: "direct"})
		shown := h.OpenUserspaceFlow(api.FlowRecord{Verdict: "proxy"})
		events, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{
			Channels: []string{"flows"}, ThrottleMS: 250, Snapshot: true,
			Filter: api.FlowFilter{Verdicts: []string{"proxy"}},
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		if ev := <-events; len(ev.Flows) != 1 || ev.Flows[0].FlowID != shown {
			t.Fatalf("initial snapshot = %+v", ev)
		}
		h.UpdateUserspaceFlow(hidden, 32, 0, nil)
		time.Sleep(250 * time.Millisecond)
		synctest.Wait()
		if len(events) != 0 {
			t.Fatalf("unrelated update emitted %s", (<-events).Type)
		}
		h.UpdateUserspaceFlow(shown, 32, 0, func(flow *api.FlowRecord) { flow.Verdict = "direct" })
		time.Sleep(250 * time.Millisecond)
		synctest.Wait()
		if len(events) != 1 {
			t.Fatalf("visible flow exiting filter generated %d events", len(events))
		}
		if ev := <-events; ev.Type != "flow_snapshot" || !ev.ActiveComplete || len(ev.Flows) != 0 {
			t.Fatalf("correction snapshot = %+v", ev)
		}
	})
}

func TestObserveFlowBatchIncludesL7CountForAttributedParent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 8})
		defer h.Close()
		h.SetInspectActive(true)
		events, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}, Window: "all", BatchMS: 100}, "")
		if err != nil {
			t.Fatal(err)
		}
		id := h.OpenUserspaceFlow(api.FlowRecord{Verdict: "mitm", Outbound: "direct"})
		if e := <-events; e.Type != "flow_batch" || len(e.Flows) != 1 || e.Flows[0].L7Count != 0 {
			t.Fatalf("unexpected opening batch %+v", e)
		}
		h.RecordL7Exchange(ObserveL7RecordInput{Detail: api.L7ExchangeDetail{Exchange: api.L7Exchange{FlowID: id, Kind: "http", Status: 200}}})
		select {
		case e := <-events:
			if e.Type != "flow_batch" || len(e.Flows) != 1 || e.Flows[0].FlowID != id || e.Flows[0].L7Count != 1 {
				t.Fatalf("unexpected L7 update %+v", e)
			}
		case <-time.After(time.Second):
			t.Fatal("parent flow update missing from flows-only subscription")
		}
	})
}

func TestObserveL7ProtocolAndStatusUpdateParentFlow(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer h.Close()
	filter := api.FlowFilter{Expr: "l7(h2) && status(500)"}
	events, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{Filter: filter, Snapshot: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	<-events
	id := h.OpenUserspaceFlow(api.FlowRecord{Verdict: "mitm", Outbound: "direct"})
	h.RecordL7Exchange(ObserveL7RecordInput{Detail: api.L7ExchangeDetail{Exchange: api.L7Exchange{
		FlowID: id, Kind: "grpc", Protocol: "h2", Status: 500,
	}}})

	select {
	case ev := <-events:
		if ev.Type != "flow_update" || ev.Flow == nil || ev.Flow.FlowID != id {
			t.Fatalf("expected matching flow_update, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("no flow update after matching L7 exchange")
	}
	for _, f := range []api.FlowFilter{
		{Expr: "l7(h2)"}, {L7Protocols: []string{"h2"}}, filter,
	} {
		result, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{Filter: f})
		if err != nil || result.Total != 1 {
			t.Fatalf("filter %+v matched %d flows: %v", f, result.Total, err)
		}
	}
}

func TestObserveStreamWindowDefaultsAcrossChannels(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer h.Close()
	const oldAge = -10 * time.Minute
	now := time.Now()
	h.OpenUserspaceFlow(api.FlowRecord{Verdict: "block", StartedAt: now.Add(oldAge), UpdatedAt: now.Add(oldAge)})
	snapshot := func(override bool) <-chan api.ObserveStreamEvent {
		t.Helper()
		req := api.ObserveStreamRequest{Channels: []string{"flows", "dns", "l7"}, Window: "1m", Snapshot: true}
		if override {
			req.Filter.Window = "15m"
			req.DNSFilter = &api.DNSFilter{Window: "15m"}
			req.L7Filter = &api.L7Filter{Since: now.Add(time.Hour)}
		}
		events, err := h.Subscribe(t.Context(), req, "")
		if err != nil {
			t.Fatal(err)
		}
		return events
	}
	defaults := snapshot(false)
	overrides := snapshot(true)
	if ev := <-defaults; ev.Type != "flow_snapshot" || len(ev.Flows) != 0 {
		t.Fatalf("default window snapshot = %+v", ev)
	}
	if ev := <-overrides; ev.Type != "flow_snapshot" || len(ev.Flows) != 1 {
		t.Fatalf("explicit flow window snapshot = %+v", ev)
	}
	for _, ts := range []time.Time{now.Add(oldAge), now} {
		h.RecordDNSQuery(api.DNSQueryRecord{Timestamp: ts, QName: "example.com"}, nil)
		h.RecordL7Exchange(ObserveL7RecordInput{Detail: api.L7ExchangeDetail{Exchange: api.L7Exchange{StartedAt: ts}}})
	}
	if len(defaults) != 2 || len(overrides) != 2 {
		t.Fatalf("defaults/overrides have %d/%d events, want 2/2", len(defaults), len(overrides))
	}
	if a, b := <-defaults, <-defaults; a.Type != "dns" || !a.DNS.Timestamp.Equal(now) || b.Type != "l7" || !b.L7.StartedAt.Equal(now) {
		t.Fatalf("default window events = %+v %+v", a, b)
	}
	if a, b := <-overrides, <-overrides; a.Type != "dns" || !a.DNS.Timestamp.Equal(now.Add(oldAge)) || b.Type != "dns" {
		t.Fatalf("explicit DNS window / L7 range events = %+v %+v", a, b)
	}
}

func TestObserveKeylogAvailabilityFollowsRing(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer h.Close()
	if err := h.Keylog.Configure(keylog.Config{Enabled: true, Legs: keylog.LegMITMDownstream, RingCapacity: 1}); err != nil {
		t.Fatal(err)
	}
	flow := h.OpenUserspaceFlow(api.FlowRecord{Verdict: "mitm", Outbound: "direct"})
	random := strings.Repeat("ab", 32)
	writer := h.Keylog.ConnWriter(keylog.LegMITMDownstream, keylog.ConnMeta{FlowID: flow})
	if _, err := writer.Write([]byte("CLIENT_HANDSHAKE_TRAFFIC_SECRET " + random + " " + strings.Repeat("cd", 32) + "\n")); err != nil {
		t.Fatal(err)
	}
	h.RecordL7Exchange(ObserveL7RecordInput{Detail: api.L7ExchangeDetail{Exchange: api.L7Exchange{
		ID: "tls-exchange", FlowID: flow, TLSClientRandom: random,
	}}})
	h.CloseUserspaceFlow(flow, 1, 1, "fin")

	assertAvailability := func(want bool) {
		t.Helper()
		result, err := h.Flow(t.Context(), strconv.FormatUint(flow, 10))
		if err != nil || result.Flow.HasKeylog != want || result.Keylog.Available != want ||
			(result.L7Exchanges[0].TLSClientRandom != "") != want {
			t.Fatalf("flow availability want %v, got %+v: %v", want, result, err)
		}
		page, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{Limit: 1})
		if err != nil || len(page.Flows) != 1 || page.Flows[0].HasKeylog != want {
			t.Fatalf("page availability want %v, got %+v: %v", want, page, err)
		}
		detail, err := h.L7Exchange(t.Context(), "tls-exchange")
		if err != nil || (detail.Exchange.TLSClientRandom != "") != want {
			t.Fatalf("exchange availability want %v, got %q: %v", want, detail.Exchange.TLSClientRandom, err)
		}
	}
	assertAvailability(true)
	if _, err := h.ClearKeylog(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertAvailability(false)
	status, err := h.KeylogStatus(t.Context())
	if err != nil || status.HandshakesTotal != 1 || status.RingUsed != 0 {
		t.Fatalf("post-clear keylog status = %+v, %v", status, err)
	}
}

func TestObserveKeylogFilteredStreamFollowsRing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 8})
		defer h.Close()
		if err := h.Keylog.Configure(keylog.Config{Enabled: true, Legs: keylog.LegMITMDownstream, RingCapacity: 1}); err != nil {
			t.Fatal(err)
		}
		open := h.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp"})
		closed := h.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp"})
		h.CloseUserspaceFlow(closed, 0, 0, "eof")
		events, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{
			Channels: []string{"flows"}, Window: "all", ThrottleMS: 200, Snapshot: true,
			Filter: api.FlowFilter{HasKeylog: new(true)},
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		if ev := <-events; ev.Type != "flow_snapshot" || len(ev.Flows) != 0 {
			t.Fatalf("initial snapshot = %+v", ev)
		}
		write := func(id uint64, ch string) {
			t.Helper()
			w := h.Keylog.ConnWriter(keylog.LegMITMDownstream, keylog.ConnMeta{FlowID: id})
			if _, err := w.Write([]byte("CLIENT_RANDOM " + strings.Repeat(ch, 64) + " " + strings.Repeat("cd", 48) + "\n")); err != nil {
				t.Fatal(err)
			}
		}
		await := func(want map[uint64]string) {
			t.Helper()
			deadline := time.After(3 * time.Second)
			for len(want) > 0 {
				select {
				case ev := <-events:
					id := uint64(0)
					switch ev.Type {
					case "flow_update":
						if ev.Flow.HasKeylog {
							id = ev.Flow.FlowID
						}
					case "flow_remove":
						id, _ = parseFlowIDParam(ev.FlowID)
					}
					if want[id] != ev.Type {
						t.Fatalf("unexpected event %+v, waiting for %v", ev, want)
					}
					delete(want, id)
				case <-deadline:
					t.Fatalf("still waiting for %v", want)
				}
			}
		}
		write(open, "1")
		await(map[uint64]string{open: "flow_update"})
		write(closed, "2")
		await(map[uint64]string{open: "flow_remove", closed: "flow_update"})
		h.Keylog.Clear()
		await(map[uint64]string{closed: "flow_remove"})
		// A live byte update can expose a short-lived key between two ticks.
		write(open, "3")
		h.UpdateUserspaceFlow(open, 1, 0, nil)
		await(map[uint64]string{open: "flow_update"})
		h.Keylog.Clear()
		await(map[uint64]string{open: "flow_remove"})
	})
}

func TestObserveExplainReplaysHTTPSRequestAndSNI(t *testing.T) {
	flow := api.FlowRecord{Protocol: "tcp", SNI: "handshake.example", DestPort: 443}
	ex := api.L7Exchange{Scheme: "https", Host: "request.example", URL: "https://request.example/path", Method: "POST"}
	req := buildExplainRequestFromFlow(&flow, api.FlowExplainRequest{}, true, &ex)
	if err := prepareDiagnosticRequest(&req); err != nil {
		t.Fatal(err)
	}
	if req.Flow.SNI == nil || *req.Flow.SNI != flow.SNI || req.Flow.HTTP == nil ||
		req.Flow.HTTP.URL != ex.URL || req.Flow.HTTP.Method != ex.Method || req.Flow.HTTP.Host != ex.Host {
		t.Fatalf("HTTPS replay = %+v", req.Flow)
	}
}

func TestObserveGlobalThroughputDoesNotDependOnChartWindow(t *testing.T) {
	a := NewObserveStatsAggregator(nil)
	now := time.Now()
	a.trafficSeriesFn = func(window string, _ time.Time) (api.TrafficSeriesResponse, error) {
		rate := uint64(1_000)
		if window == "1m" {
			rate = 0
		}
		return api.TrafficSeriesResponse{Series: []api.TrafficSeriesPoint{{Timestamp: now, DownloadBPS: rate}}}, nil
	}
	result, err := a.BuildStats(api.ObserveStatsRequest{Window: "24h"}, nil, nil, nil, 0, now)
	if err != nil || result.Summary.DownloadRateBPS != 0 || len(result.Series) != 1 || result.Series[0].DownloadBPS != 1_000 {
		t.Fatalf("24h stats = %+v: %v", result, err)
	}
}

func TestObserveFlowQueryUsesSnapshotDurationAcrossPages(t *testing.T) {
	for _, minDuration := range []int64{0, 1000} {
		t.Run(strconv.FormatInt(minDuration, 10), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
				defer h.Close()
				now := time.Now()
				long := h.OpenUserspaceFlow(api.FlowRecord{StartedAt: now.Add(-3 * time.Minute)})
				next := h.OpenUserspaceFlow(api.FlowRecord{StartedAt: now.Add(-3*time.Minute + time.Second)})
				short := h.OpenUserspaceFlow(api.FlowRecord{StartedAt: now.Add(-time.Second)})
				h.CloseUserspaceFlow(short, 0, 0, "fin")
				req := api.FlowQueryRequest{Limit: 1, SortBy: "duration_ms", Order: "desc", Filter: api.FlowFilter{MinDurationMS: minDuration}}
				for i, want := range []struct {
					id       uint64
					duration int64
				}{{long, 180000}, {next, 179000}, {short, 1000}} {
					page, err := h.QueryFlows(t.Context(), req)
					if err != nil || page.Total != 3 || len(page.Flows) != 1 || page.Flows[0].FlowID != want.id || page.Flows[0].DurationMS != want.duration || !page.ObservedAt.Equal(now) {
						t.Fatalf("page for flow %d (%d ms) = %+v, error=%v", want.id, want.duration, page, err)
					}
					req.Cursor = page.NextCursor
					time.Sleep(2 * time.Second)
					if i == 0 {
						h.CloseUserspaceFlow(next, 0, 0, "fin")
						late := h.OpenUserspaceFlow(api.FlowRecord{})
						time.Sleep(2 * time.Second)
						h.CloseUserspaceFlow(late, 0, 0, "fin")
					}
				}
				if req.Cursor != "" {
					t.Fatalf("unexpected continuation %q", req.Cursor)
				}
			})
		})
	}
}

func TestObserveFlowStreamAndDetailUseFrameDuration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 8})
		defer h.Close()
		start := time.Now().Add(-3 * time.Minute)
		flow := api.FlowRecord{StartedAt: start, SourceIP: "192.0.2.1", Domain: "example.com"}
		id := h.OpenUserspaceFlow(flow)
		for _, batchMS := range []int{0, 100} {
			events, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{
				Channels: []string{"flows"}, Snapshot: true, BatchMS: batchMS, Filter: api.FlowFilter{MinDurationMS: 60000},
			}, "")
			if err != nil {
				t.Fatal(err)
			}
			initial := <-events
			if len(initial.Flows) == 0 || initial.Flows[0].DurationMS != initial.Timestamp.Sub(start).Milliseconds() {
				t.Fatalf("idle snapshot duration: %+v", initial)
			}
			opened := h.OpenUserspaceFlow(flow)
			event := <-events
			row := event.Flow
			if batchMS > 0 && len(event.Flows) == 1 {
				row = &event.Flows[0]
			}
			if row == nil || row.FlowID != opened || row.DurationMS != event.Timestamp.Sub(start).Milliseconds() {
				t.Fatalf("opened flow in %q at %s: %+v", event.Type, event.Timestamp, row)
			}
		}
		detail, err := h.Flow(t.Context(), strconv.FormatUint(id, 10))
		want := detail.ObservedAt.Sub(start).Milliseconds()
		if err != nil || detail.Flow.DurationMS != want || len(detail.RelatedFlows) == 0 || detail.RelatedFlows[0].DurationMS != want {
			t.Fatalf("flow detail age: %+v, error=%v", detail, err)
		}
		h.SetControlPlaneHooks(&ObserveControlPlaneHooks{Explain: func(context.Context, api.ExplainRequest) (api.ExplainResponse, error) {
			return api.ExplainResponse{}, nil
		}})
		explain, err := h.ExplainFlow(t.Context(), detail.Flow.ID, api.FlowExplainRequest{})
		if err != nil || explain.Flow.DurationMS != want {
			t.Fatalf("explained flow duration = %d, want %d, error=%v", explain.Flow.DurationMS, want, err)
		}
	})
}

func TestObserveFlowQueryPaginatesImmutableRecords(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer h.Close()
	for _, uploaded := range []uint64{32, 16, 48} {
		id := h.OpenUserspaceFlow(api.FlowRecord{Rule: &api.FlowRuleAttribution{Sources: []api.DiagnosticSource{{File: "test.dae"}}}})
		h.CloseUserspaceFlow(id, uploaded, 0, "fin")
	}
	query := api.FlowQueryRequest{Limit: 1, SortBy: "upload_bytes", Order: "asc"}
	var sizes []uint64
	for {
		page, err := h.QueryFlows(t.Context(), query)
		if err != nil || page.Total != 3 || len(page.Flows) != 1 {
			t.Fatalf("query page = %+v: %v", page, err)
		}
		sizes = append(sizes, page.Flows[0].UploadBytes)
		page.Flows[0].Rule.Sources[0].File = "mutated.dae"
		if page.NextCursor == "" {
			break
		}
		query.Cursor = page.NextCursor
	}
	if !slices.Equal(sizes, []uint64{16, 32, 48}) {
		t.Fatalf("paged sizes = %v", sizes)
	}
	page, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{Limit: 1})
	if err != nil || page.Flows[0].Rule.Sources[0].File != "test.dae" {
		t.Fatalf("query mutated retained flow: %+v: %v", page, err)
	}
}

func TestObserveFlowQueryContinuesAfterCursorEviction(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 3})
	defer h.Close()
	add := func(bytes uint64) uint64 {
		id := h.OpenUserspaceFlow(api.FlowRecord{})
		h.CloseUserspaceFlow(id, bytes, 0, "fin")
		return id
	}
	first := add(10)
	boundary := add(10) // The flow ID breaks ties in the sort key.
	after := add(20)
	query := api.FlowQueryRequest{Limit: 2, SortBy: "upload_bytes", Order: "asc"}
	page, err := h.QueryFlows(t.Context(), query)
	if err != nil || len(page.Flows) != 2 || page.Flows[0].FlowID != first || page.Flows[1].FlowID != boundary || page.NextCursor == "" {
		t.Fatalf("first page = %+v, err=%v", page, err)
	}

	add(5) // The two writes evict the first page, while leaving a match on either side of the cursor.
	last := add(30)
	query.Cursor = page.NextCursor
	page, err = h.QueryFlows(t.Context(), query)
	if err != nil || len(page.Flows) != 2 || page.Flows[0].FlowID != after || page.Flows[1].FlowID != last || page.NextCursor != "" {
		t.Fatalf("second page after eviction = %+v, err=%v", page, err)
	}
}
