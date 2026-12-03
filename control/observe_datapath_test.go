// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/stats"
	"golang.org/x/sys/unix"
)

func TestObserveUDPAccountsForEachDestination(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	t.Cleanup(func() { _ = hub.Close() })
	first := netip.MustParseAddrPort("192.0.2.1:443")
	second := netip.MustParseAddrPort("[2001:db8::1]:8443")
	endpoint := &UdpEndpoint{firstDst: first}
	endpoint.startObserveFlow(hub, hub.currentFlowSession(), api.FlowRecord{
		Datapath: "mitm", Verdict: "mitm", Protocol: "udp", MITM: true, IPVersion: 4,
		DestIP: first.Addr().String(), DestPort: int(first.Port()), Domain: "first.example", L7Protocol: "h3",
	}, &DialOption{Direct: true})
	endpoint.observe.Load().record(first, 11, 1)
	endpoint.observe.Load().record(second, 22, 0)
	endpoint.observe.Load().record(second, 0, 33)
	endpoint.closeTrafficAccounting()
	endpoint.observe.Load().record(second, 999, 0)

	active, recent := hub.snapshotFlows()
	if len(active) != 0 || len(recent) != 2 {
		t.Fatalf("got %d active and %d closed flows", len(active), len(recent))
	}
	for _, flow := range recent {
		switch flow.DestIP {
		case first.Addr().String():
			if flow.UploadBytes != 11 || flow.DownloadBytes != 1 || !flow.MITM || flow.Domain != "first.example" {
				t.Fatalf("wrong first destination: %+v", flow)
			}
		case second.Addr().String():
			if flow.UploadBytes != 22 || flow.DownloadBytes != 33 || flow.MITM || flow.Domain != "" || flow.IPVersion != 6 || flow.Verdict != "direct" {
				t.Fatalf("wrong second destination: %+v", flow)
			}
		default:
			t.Fatalf("unexpected flow: %+v", flow)
		}
	}
}

func TestObserveUDPExistingAssociationJoinsEachSubscription(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{})
	defer hub.Close()
	runtime := NewRuntime()
	runtime.observeHub.Store(hub)
	plane := &ControlPlane{routingGeneration: 7, udpEndpoints: runtime.udpEndpoints}
	runtime.current = plane
	conn := newTestPacketConn(false)
	defer conn.Close()
	src := netip.MustParseAddrPort("192.0.2.1:1234")
	first := netip.MustParseAddrPort("192.0.2.2:443")
	other := netip.MustParseAddrPort("[2001:db8::1]:8443")
	endpoint := &UdpEndpoint{conn: conn, firstDst: first, generation: 6, NatTimeout: time.Hour,
		domain: "first.example", isQUIC: true, routeMark: 5,
		destinationParam: RouteParam{routingResult: &routingResult{bpfRoutingResult: bpfRoutingResult{RuleId: 8}}},
		statsPath:        stats.Path{Outbound: "proxy", Dialer: "node-a"}, replies: UdpHandler(func([]byte, netip.AddrPort) error { return nil }),
	}
	defer endpoint.retire()
	write := func(dst netip.AddrPort) {
		t.Helper()
		if err := plane.writeUDP(t.Context(), endpoint, src, dst, []byte("out")); err != nil {
			t.Fatal(err)
		}
	}
	subscribe := func() func() {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		ch, err := hub.Subscribe(ctx, api.ObserveStreamRequest{Channels: []string{"flows"}}, "")
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		return func() {
			cancel()
			for range ch {
			}
		}
	}
	write(first)
	if endpoint.observe.Load() != nil {
		t.Fatal("socket allocated accounting with no subscriber")
	}
	leave := subscribe()
	if done, err := endpoint.deliver(runtime.udpEndpoints, src, conn, nil, []byte("reply"), other, true); done || err != nil {
		t.Fatalf("delivering first observed reply: done=%v err=%v", done, err)
	}
	active, _ := hub.snapshotFlows()
	if len(active) != 1 || active[0].DestIP != other.Addr().String() || active[0].DownloadBytes != 5 ||
		active[0].Domain != "" || active[0].IPVersion != 6 || active[0].Rule == nil || active[0].Rule.Generation != 6 || active[0].Rule.RuleID != "8" {
		t.Fatalf("first observed reply has incorrect attribution: %+v", active)
	}
	old := endpoint.observe.Load()
	leave()
	write(other)
	end := subscribe()
	defer end()
	old.record(other, 100, 100)
	write(first)
	active, _ = hub.snapshotFlows()
	if len(active) != 1 || active[0].UploadBytes != 3 || active[0].DownloadBytes != 0 || active[0].Domain != "first.example" ||
		active[0].SNI != "first.example" || active[0].NodeName != "node-a" || active[0].Mark != 5 {
		t.Fatalf("new subscription inherited bytes or lost the socket decision: %+v", active)
	}
}

func TestObserveUDPQuietBytesReachPollAndEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 2, MaxActiveFlows: 1})
		defer h.Close()
		h.SetControlPlaneHooks(&ObserveControlPlaneHooks{})
		dst := netip.MustParseAddrPort("192.0.2.1:443")
		ue := &UdpEndpoint{firstDst: dst}
		defer ue.closeTrafficAccounting()
		id := ue.startObserveFlow(h, h.currentFlowSession(), api.FlowRecord{Protocol: "udp"}, nil)
		state := ue.observe.Load()
		state.record(dst, 11, 0)
		state.record(dst, 0, 13)
		synctest.Wait()
		time.Sleep(directTCPPollInterval)
		synctest.Wait()
		active, _ := h.snapshotFlows()
		if len(active) != 1 || active[0].UploadBytes != 11 || active[0].DownloadBytes != 13 {
			t.Fatalf("quiet UDP counters after poll: %+v", active)
		}
		state.record(dst, 5, 7)
		h.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp"})
		_, recent := h.snapshotFlows()
		if len(recent) != 1 || recent[0].FlowID != id || recent[0].UploadBytes != 16 || recent[0].DownloadBytes != 20 {
			t.Fatalf("evicted UDP counters: %+v", recent)
		}
		var up, down uint64
		for _, delta := range h.Aggregator.deltas {
			if delta.id == id {
				up += delta.up
				down += delta.down
			}
		}
		if up != 16 || down != 20 {
			t.Fatalf("polled and evicted UDP deltas: got %d/%d, want 16/20", up, down)
		}
	})
}

func TestObserveUDPResumesAfterActiveFlowEviction(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 4, MaxActiveFlows: 1})
	t.Cleanup(func() { _ = hub.Close() })
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	endpoint := &UdpEndpoint{firstDst: dst}
	t.Cleanup(endpoint.closeTrafficAccounting)

	state := endpoint.joinObserveSession(hub, hub.currentFlowSession(), api.FlowRecord{Protocol: "udp"}, true)
	udpID := state.record(dst, 5, 0)
	otherID := hub.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp", DestIP: "192.0.2.2"})
	hub.CloseUserspaceFlow(otherID, 0, 0, "fin")

	id := state.record(dst, 0, 11)
	if id == 0 || id == udpID {
		t.Fatalf("first reply after eviction reused UDP flow %d, got %d", udpID, id)
	}
	endpoint.closeTrafficAccounting()
	_, recent := hub.snapshotFlows()
	if len(recent) != 3 || recent[0].FlowID != id || recent[0].UploadBytes != 0 || recent[0].DownloadBytes != 11 ||
		recent[2].FlowID != udpID || recent[2].UploadBytes != 5 || recent[2].DownloadBytes != 0 {
		t.Fatalf("UDP counters after eviction and immediate close: %+v", recent)
	}
}

func TestObserveUDPRecyclesLeastRecentDestination(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()
	ip := netip.MustParseAddr("192.0.2.1")
	first := netip.AddrPortFrom(ip, 1000)
	endpoint := &UdpEndpoint{firstDst: first, mitm: true}
	id := endpoint.startObserveFlow(hub, hub.currentFlowSession(), api.FlowRecord{Protocol: "udp", DestIP: ip.String(), DestPort: int(first.Port()), MITM: true}, nil)
	oldest := netip.AddrPortFrom(ip, 1001)
	for i := 1; i <= maxUDPDestinationsPerSource; i++ {
		endpoint.observe.Load().record(netip.AddrPortFrom(ip, uint16(1000+i)), 1, 0)
	}
	latest := netip.AddrPortFrom(ip, 1000+maxUDPDestinationsPerSource)
	if len(endpoint.observe.Load().flows) != maxUDPDestinationsPerSource || endpoint.observe.Load().flows[latest] == nil || endpoint.observe.Load().flows[oldest] != nil {
		t.Fatal("observed destinations did not make room for newest")
	}
	if flow := endpoint.observe.Load().flows[first]; flow == nil || flow.id != id {
		t.Fatal("live MITM parent was evicted")
	}
	_, completed := hub.snapshotFlows()
	if len(completed) != 1 || completed[0].DestPort != int(oldest.Port()) || completed[0].UploadBytes != 1 {
		t.Fatalf("missing accounting for evicted destination: %+v", completed)
	}
}

func TestObserveKernelFlowUsesEventClock(t *testing.T) {
	now := time.Now()
	clock := domainDirectClock{at: now.Add(-time.Minute), ns: int64(time.Minute)}
	timestamp := uint64(90 * time.Second)
	occurred := clock.anchored(now).eventTime(timestamp)
	ev := KernelFlowEvent{TimestampNS: timestamp, EventType: FlowEventClose, DurationMS: 2000}
	event := new(ControlPlane).convertKernelFlowEvent(ev, nil, nil, occurred)
	if !event.Flow.ClosedAt.Equal(now.Add(-30*time.Second)) || !event.Flow.StartedAt.Equal(now.Add(-32*time.Second)) {
		t.Fatalf("close event chronology uses consumption time: %+v", event.Flow)
	}
}

func TestObserveKernelSNIUpdatesRetainedFlow(t *testing.T) {
	const id = uint64(1)<<63 | 9
	const generation = 257
	for _, state := range []string{"active", "closed"} {
		t.Run(state, func(t *testing.T) {
			hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 2})
			t.Cleanup(func() { _ = hub.Close() })
			plane := &ControlPlane{routingGeneration: generation}
			plane.attachObserveHub(hub, false)
			sink := *plane.flowEventSink.Load()
			now := time.Now()
			flow := api.FlowRecord{
				FlowID: id, Protocol: "tcp", SourceIP: "192.0.2.1", SourcePort: 40000, DestIP: "192.0.2.2", DestPort: 443,
				Domain: "shared-hint.example", Rule: &api.FlowRuleAttribution{Generation: generation},
				UpdatedAt: now, StartedAt: now.Add(-time.Second), UploadBytes: 123, DownloadBytes: 321,
				UploadRateBPS: 23, DownloadRateBPS: 21,
			}
			hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowOpen, Flow: flow})
			if state == "closed" {
				flow.ClosedAt = now
				flow.UploadBytes += 10
				flow.DownloadBytes += 20
				hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowClose, Flow: flow})
			}
			active, recent := hub.snapshotFlows()
			old := append(active, recent...)[0]
			want := *old
			want.Domain, want.SNI = "actual.example", "actual.example"
			filter := api.FlowFilter{Domains: []string{"full:actual.example"}}
			events, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}, Filter: filter}, "")
			if err != nil {
				t.Fatal(err)
			}
			oldFilter := api.FlowFilter{Expr: "domain(full:shared-hint.example)"}
			oldEvents, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}, Filter: oldFilter, Snapshot: true}, "")
			if err != nil {
				t.Fatal(err)
			}
			if event := <-oldEvents; event.Type != "flow_snapshot" || len(event.Flows) != 1 {
				t.Fatalf("old subscription did not display the DNS hint: %+v", event)
			}
			unrelated, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}, Filter: api.FlowFilter{Ports: []int{80}}}, "")
			if err != nil {
				t.Fatal(err)
			}
			revision := hub.flowRevision.Load()
			sni := KernelFlowEvent{EventType: FlowEventSNI, FlowID: id, Generation: generation}
			sink(sni, "actual.example")
			sink(sni, "conflicting.example")
			if got := hub.flowRevision.Load(); got != revision+1 {
				t.Fatalf("metadata produced %d revisions, want one", got-revision)
			}
			select {
			case event := <-events:
				if state == "active" {
					want.DurationMS = event.Timestamp.Sub(want.StartedAt).Milliseconds()
				}
				if event.Type != "flow_update" || !reflect.DeepEqual(event.Flow, &want) {
					t.Fatalf("unexpected metadata event %+v, flow %+v", event, event.Flow)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("no SNI update for matching subscriber")
			}
			select {
			case event := <-oldEvents:
				if event.Type != "flow_remove" || event.FlowID != want.ID || event.Flow != nil {
					t.Fatalf("old filter did not receive an ID-only removal: %+v", event)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("stale flow remains in the old subscription")
			}
			select {
			case event := <-unrelated:
				t.Fatalf("name change reached an unrelated subscription: %+v", event)
			default:
			}
			if old.Domain != "shared-hint.example" || old.SNI != "" {
				t.Fatalf("metadata mutated an older snapshot: %+v", old)
			}
			rows, err := hub.QueryFlows(t.Context(), api.FlowQueryRequest{Filter: filter})
			if state == "active" {
				want.DurationMS = rows.ObservedAt.Sub(want.StartedAt).Milliseconds()
			}
			if err != nil || rows.Total != 1 || !reflect.DeepEqual(rows.Flows[0], want) {
				t.Fatalf("new-name query got %+v, err=%v", rows, err)
			}
			rows, err = hub.QueryFlows(t.Context(), api.FlowQueryRequest{Filter: api.FlowFilter{Domains: []string{"full:shared-hint.example"}}})
			if err != nil || rows.Total != 0 {
				t.Fatalf("stale DNS hint still matches: %+v, err=%v", rows, err)
			}
			topology, err := hub.Topology(t.Context(), api.TopologyRequest{Window: "all"})
			if err != nil || !slices.ContainsFunc(topology.Nodes, func(n api.TopologyNode) bool {
				return n.ID == "dst:domain:actual.example" && n.TotalFlows == 1 && n.UploadBytes == want.UploadBytes && n.DownloadBytes == want.DownloadBytes
			}) {
				t.Fatalf("topology failed to reattribute the connection: %+v, err=%v", topology.Nodes, err)
			}
			var opens uint64
			for _, bucket := range hub.Aggregator.ring1mFlow.countsBySlot(now) {
				opens += bucket.newFlows
			}
			if opens != 1 {
				t.Fatalf("metadata changed the number of flow opens to %d", opens)
			}
		})
	}
}

func TestObserveKernelSNIRejectsStaleIdentity(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 1})
	t.Cleanup(func() { _ = hub.Close() })
	const id = uint64(1)<<63 | 1
	flow := api.FlowRecord{FlowID: id, Protocol: "tcp", Rule: &api.FlowRuleAttribution{Generation: 1}}
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowOpen, Flow: flow})
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowClose, Flow: flow})
	flow.Rule = &api.FlowRuleAttribution{Generation: 257}
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowOpen, Flow: flow})
	hub.recordKernelFlowSNI(id, 1, "old.example")
	hub.recordKernelFlowSNI(0, 257, "zero.example")
	hub.recordKernelFlowSNI(id+1, 257, "unseen.example")
	active, recent := hub.snapshotFlows()
	if len(active) != 1 || len(recent) != 1 || active[0].SNI != "" || recent[0].SNI != "" {
		t.Fatalf("stale or unknown cookie changed the retained flows: %v/%v", active, recent)
	}
	hub.recordKernelFlowSNI(id, 257, "current.example")
	active, recent = hub.snapshotFlows()
	if active[0].SNI != "current.example" || recent[0].SNI != "" {
		t.Fatal("current generation did not update exactly its own connection")
	}
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowClose, Flow: flow})
	hub.ConfigureHistorySize(0)
	hub.recordKernelFlowSNI(id, 257, "too-late.example")
	active, recent = hub.snapshotFlows()
	if len(active)+len(recent) != 0 {
		t.Fatal("late metadata recreated a discarded connection")
	}
}

func TestObserveKernelSNIRepairsDroppedRemoval(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 1})
	t.Cleanup(func() { _ = hub.Close() })
	flow := api.FlowRecord{FlowID: 1<<63 | 42, Protocol: "tcp", Domain: "hint.example"}
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowOpen, Flow: flow})
	hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowClose, Flow: flow})
	const matches = maxObserveFlowQueryLimit + 1
	for range matches {
		hub.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp", Domain: flow.Domain})
	}
	events, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{
		Channels: []string{"flows"}, Filter: api.FlowFilter{Domains: []string{flow.Domain}},
		Window: "all", Snapshot: true, ThrottleMS: 100,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if event := <-events; event.Type != "flow_snapshot" || event.ActiveComplete || len(event.Flows) != maxObserveFlowQueryLimit {
		t.Fatal("expected a truncated initial snapshot")
	}
	sub := (*hub.subsSnapshot.Load())[0]
	for sub.trySendExact(api.ObserveStreamEvent{Type: "heartbeat"}) {
	}
	hub.recordKernelFlowSNI(flow.FlowID, 0, "hello.example")
	timeout := time.After(2 * time.Second)
	for {
		select {
		case event := <-events:
			if event.Type == "flow_remove" {
				if event.FlowID != strconv.FormatUint(flow.FlowID, 10) {
					t.Fatalf("removed unrelated flow %q", event.FlowID)
				}
				return
			}
		case <-timeout:
			t.Fatal("slow subscriber missed the specific removal")
		}
	}
}

func TestObserveKernelSNIRepairsDroppedBatchRemoval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 1})
		t.Cleanup(func() { _ = hub.Close() })
		flow := api.FlowRecord{FlowID: 1<<63 | 42, Protocol: "tcp", Domain: "hint.example"}
		hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowOpen, Flow: flow})
		hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowClose, Flow: flow})
		events, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{
			Channels: []string{"flows"}, Filter: api.FlowFilter{Domains: []string{flow.Domain}},
			Window: "all", Snapshot: true, ThrottleMS: 1000, BatchMS: 100,
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		if ev := <-events; ev.Type != "flow_snapshot" || len(ev.Flows) != 1 || ev.Flows[0].State != "closed" {
			t.Fatalf("expected a retained closed flow: %+v", ev)
		}
		sub := (*hub.subsSnapshot.Load())[0]
		for sub.trySendExact(api.ObserveStreamEvent{Type: "heartbeat"}) {
		}
		hub.recordKernelFlowSNI(flow.FlowID, 0, "actual.example")
		time.Sleep(sub.batchDur)
		synctest.Wait()
		for range cap(sub.ch) {
			<-events
		}
		time.Sleep(sub.batchDur)
		synctest.Wait()
		select {
		case ev := <-events:
			if ev.Type != "flow_batch" || !slices.Equal(ev.RemovedFlowIDs, []string{strconv.FormatUint(flow.FlowID, 10)}) {
				t.Fatalf("expected a retry of the closed flow removal: %+v", ev)
			}
		default:
			t.Fatal("dropped batch never retried the closed flow removal")
		}
	})
}

func TestObserveStatsCompletionBoundary(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{})
	t.Cleanup(func() { _ = h.Close() })
	events, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}, Window: "all"}, "")
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now().Add(-time.Minute)
	flow := api.FlowRecord{FlowID: 42, Protocol: "tcp", Domain: "example.test", StartedAt: started, UploadBytes: 100}
	h.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowOpen, Flow: flow})
	// Deliver a delayed kernel CLOSE while Stats is building its response from the copied active rows.
	afterSnapshot := sync.OnceFunc(func() {
		flow.ClosedAt = started.Add(time.Second)
		h.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowClose, Flow: flow})
	})
	h.Aggregator.trafficSeriesFn = func(window string, now time.Time) (api.TrafficSeriesResponse, error) {
		afterSnapshot()
		return h.Aggregator.store.TrafficSeries(window, now)
	}
	st, err := h.Stats(t.Context(), api.ObserveStatsRequest{Window: "all"})
	if err != nil || st.CompletedThrough == nil || st.Summary.TotalFlows != 1 || st.Summary.UploadBytes != 100 {
		t.Fatalf("first snapshot: %+v, %v", st.Summary, err)
	}
	var completion uint64
	timeout := time.After(2 * time.Second)
	for completion == 0 {
		select {
		case ev := <-events:
			if ev.Type == "flow_close" {
				completion = ev.Flow.CompletionSeq
				if completion <= *st.CompletedThrough || !ev.Flow.ClosedAt.Before(st.ObservedAt) {
					t.Fatal("delayed close was eligible to be added to stats which already contain this flow")
				}
			}
		case <-timeout:
			t.Fatal("missing completion event")
		}
	}
	stream, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"stats"}, Window: "all"}, "")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-stream:
		if ev.Stats == nil || ev.Stats.CompletedThrough == nil || *ev.Stats.CompletedThrough < completion || ev.Stats.Summary.TotalFlows != 0 {
			t.Fatal("next streamed snapshot must exclude the closed flow and allow its tab record")
		}
	case <-timeout:
		t.Fatal("missing stats event")
	}
	h.ConfigureHistorySize(4)
	if st, err = h.Stats(t.Context(), api.ObserveStatsRequest{Window: "all"}); err != nil || st.CompletedThrough != nil {
		t.Fatal("a retaining router must not request tab completions")
	}
}

func TestObserveIdleFlowRateExpires(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	t.Cleanup(func() { _ = hub.Close() })
	now := time.Now()
	expired := make(map[uint64]bool)
	for range 2 {
		id := hub.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp", UpdatedAt: now.Add(-10 * time.Second), UploadRateBPS: 123, UploadBytes: 456})
		expired[id] = true
	}
	hub.OpenUserspaceFlow(api.FlowRecord{Protocol: "udp", UpdatedAt: now, DownloadRateBPS: 321})
	stream, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}, Window: "all"}, "")
	if err != nil {
		t.Fatal(err)
	}
	hub.expireFlowRates(now)
	timeout := time.After(2 * time.Second)
	for len(expired) != 0 {
		select {
		case event := <-stream:
			if event.Type != "flow_update" || event.Flow == nil || !expired[event.Flow.FlowID] || event.Flow.UploadRateBPS != 0 || event.Flow.UploadBytes != 456 {
				t.Fatalf("expired flow update: %+v", event.Flow)
			}
			delete(expired, event.Flow.FlowID)
		case <-timeout:
			t.Fatal("missing idle rate update")
		}
	}
	active, _ := hub.snapshotFlows()
	for _, flow := range active {
		switch flow.Protocol {
		case "tcp":
			if flow.UploadRateBPS != 0 || flow.UploadBytes != 456 || !flow.UpdatedAt.Equal(now.Add(-10*time.Second)) {
				t.Fatalf("expired rate lost flow history: %+v", flow)
			}
		case "udp":
			if flow.DownloadRateBPS != 321 {
				t.Fatalf("current rate expired early: %+v", flow)
			}
		}
	}
}

func TestObserveKernelFlowsReconcileWithoutSubscriber(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	t.Cleanup(func() { _ = hub.Close() })
	const udpID, tcpID, uncertainID = uint64(1)<<63 | 1, uint64(1)<<63 | 2, uint64(1)<<63 | 3
	for i, protocol := range []string{"udp", "tcp", "tcp"} {
		hub.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowOpen, Flow: api.FlowRecord{
			FlowID: udpID + uint64(i), Protocol: protocol,
			SourceIP: "192.0.2.1", SourcePort: 9000 + i, DestIP: "192.0.2.2", DestPort: 443,
		}})
	}
	if hub.KernelObserveActive() {
		t.Fatal("fixture should have no active capture request")
	}
	hub.pollKernelFlows(func(flow kernelFlowLookup) (kernelFlowState, error) {
		switch flow.id {
		case udpID:
			if flow.key != tuplesKey(netip.MustParseAddrPort("192.0.2.1:9000"), netip.MustParseAddrPort("192.0.2.2:443"), unix.IPPROTO_UDP) {
				t.Fatalf("unexpected UDP lookup key %+v", flow.key)
			}
			return kernelFlowState{}, ebpf.ErrKeyNotExist
		case tcpID:
			return kernelFlowState{active: true, uploadBytes: 268}, nil
		default:
			return kernelFlowState{}, unix.EBADF
		}
	}, 0)
	active, recent := hub.snapshotFlows()
	if len(active) != 2 || len(recent) != 1 || recent[0].FlowID != udpID || recent[0].CloseReason != "state_lost" {
		t.Fatalf("unexpected flow lifetimes: %v active, %v recent", active, recent)
	}
	for _, flow := range active {
		if flow.FlowID == tcpID && flow.UploadBytes != 268 || flow.FlowID == uncertainID && flow.State != "active" {
			t.Fatalf("wrong active flow after reconciliation: %+v", flow)
		}
	}
}
