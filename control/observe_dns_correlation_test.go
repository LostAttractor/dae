// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/plugin"
	dns "github.com/miekg/dns"
)

func TestObserveDNSStoreCorrelationRanking(t *testing.T) {
	store := NewObserveDNSStore(ObserveDNSStoreConfig{MaxRecords: 16})
	flowStart := time.Date(2026, 11, 23, 12, 0, 10, 0, time.UTC)

	address := "198.51.100.10"
	base := api.DNSQueryRecord{Timestamp: flowStart.Add(-3 * time.Second), QName: "api.example.com", QType: "A", RCode: "NOERROR", AnswerIPs: []string{address}, Answers: []api.DNSAnswerRecord{{Type: "A", Value: address, TTL: 60}}, ClientIP: "192.0.2.10", ClientMAC: "aa:bb:cc:dd:ee:ff", Upstream: "udp://1.1.1.1:53"}
	ips := map[netip.Addr]uint32{netip.MustParseAddr(address): 60}
	ipAndClient := store.Record(base, ips)
	for _, change := range []func(*api.DNSQueryRecord){
		func(r *api.DNSQueryRecord) { r.ClientMAC = "11:22:33:44:55:66" },
		func(r *api.DNSQueryRecord) { r.DurationMS = 4000 },
		func(r *api.DNSQueryRecord) { r.Timestamp = flowStart.Add(time.Second) },
		func(r *api.DNSQueryRecord) { r.Timestamp = flowStart.Add(-61 * time.Second) },
		func(r *api.DNSQueryRecord) { r.RCode = "NXDOMAIN"; r.Answers = nil },
		func(r *api.DNSQueryRecord) { r.AnswerIPs = []string{"198.51.100.99"} },
	} {
		r := base
		change(&r)
		var evidence map[netip.Addr]uint32
		if r.RCode == "NOERROR" && slices.Contains(r.AnswerIPs, address) {
			evidence = ips
		}
		store.Record(r, evidence)
	}

	flow := api.FlowRecord{
		StartedAt: flowStart,
		SourceIP:  "192.0.2.10",
		MAC:       "AA-BB-CC-DD-EE-FF",
		DestIP:    "198.51.100.10",
		Domain:    "api.example.com",
	}
	got := store.CorrelateFlow(flow, 10)
	wantIDs := []string{ipAndClient.ID}
	gotIDs := make([]string, len(got))
	for i, r := range got {
		gotIDs[i] = r.ID
	}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("CorrelateFlow ranking = %v, want %v", gotIDs, wantIDs)
	}

	cnt, up, rcode, _ := store.SummarizeFlow(flow)
	if cnt != 1 || up != "udp://1.1.1.1:53" || rcode != "NOERROR" {
		t.Fatalf("SummarizeFlow = (%d, %q, %q), want (1, udp://1.1.1.1:53, NOERROR)", cnt, up, rcode)
	}
}

func TestDNSCorrelationClientFallbackAcrossEviction(t *testing.T) {
	store := NewObserveDNSStore(ObserveDNSStoreConfig{MaxRecords: 3})
	now := time.Now()
	answer := netip.MustParseAddr("198.51.100.2")
	ttls := map[netip.Addr]uint32{answer: 60}
	record := func(ip, mac string) {
		store.Record(api.DNSQueryRecord{Timestamp: now, RCode: "NOERROR", ClientIP: ip, ClientMAC: mac, AnswerIPs: []string{answer.String()}}, ttls)
	}
	const src, mac = "192.0.2.1", "02:00:00:00:00:01"
	record("192.0.2.2", mac)
	record(src, "")
	record(src, "02:00:00:00:00:02")
	check := func(flowMAC string, want int) {
		t.Helper()
		flow := api.FlowRecord{StartedAt: now, DestIP: answer.String(), SourceIP: src, MAC: flowMAC}
		if count, _, _, _ := store.SummarizeFlow(flow); count != want {
			t.Fatalf("MAC %q: got %d correlated records, want %d", flowMAC, count, want)
		}
	}
	check(mac, 2)
	check("", 2)
	record(src, mac) // evict the old MAC match, keep the new record once per lookup
	check(mac, 2)
	check("", 3)
	record("", "") // evict the MAC-less fallback
	check(mac, 1)
	check("", 2)
	record(src, mac)
	record(src, mac)
	answer = netip.MustParseAddr("198.51.100.3")
	ttls[answer] = 60
	record(src, "02:00:00:00:00:03")
	// The rare answer shares the source IP, but belongs to another MAC.
	check(mac, 0)
	check("", 1)
}

func TestObserveLiveDNSAndL7WithoutHistory(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{})
	defer h.Close()
	obs := h.MITMObserver()
	dnsRecord := api.DNSQueryRecord{QName: "service.example.", QType: "A"}
	metadata := &mitm.HTTPExchangeEvent{MetadataSession: new(time.Now()), Host: "service.example", Method: "GET", Status: 200}
	if obs.Active() || obs.MetadataSession() != nil || h.dnsSession.Load() != nil {
		t.Fatal("idle hub is collecting observations")
	}
	h.RecordDNSQuery(dnsRecord, nil)
	obs.ObserveHTTP(metadata)
	subCtx, cancel := context.WithCancel(t.Context())
	events, err := h.Subscribe(subCtx, api.ObserveStreamRequest{Channels: []string{"dns", "l7"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if obs.Active() || obs.MetadataSession() == nil || h.dnsSession.Load() == nil {
		t.Fatal("subscription did not activate metadata alone")
	}
	h.RecordDNSQuery(dnsRecord, nil)
	metadata.MetadataSession = obs.MetadataSession()
	obs.ObserveHTTP(metadata)
	if event := <-events; event.Type != "dns" || event.DNS.QName != "service.example" || event.DNS.ID != "dns-1" || event.DNS.Timestamp.IsZero() {
		t.Fatalf("missing live DNS identity or fields: %+v", event)
	}
	if event := <-events; event.Type != "l7" || event.L7.ID != "l7-1" || event.L7.Host != metadata.Host || event.L7.HasResponseBody {
		t.Fatalf("missing live L7 identity or fields: %+v", event)
	}
	cancel()
	for range events {
	}
	dnsPage, err := h.QueryDNS(t.Context(), api.DNSQueryRequest{})
	if err != nil || dnsPage.Total != 0 || h.DNSStore.ring != nil || h.DNSStore.byAnswerIP != nil || h.DNSStore.byClient != nil {
		t.Fatal("live DNS records allocated an index or remained available after leaving the stream")
	}
	l7Page, err := h.QueryL7(t.Context(), api.L7QueryRequest{})
	if err != nil || l7Page.Total != 0 || h.L7Store.ring != nil || h.L7Store.byFlow != nil || h.L7Store.byID != nil {
		t.Fatal("live L7 records allocated an index or remained available after leaving the stream")
	}
	if obs.Active() || obs.MetadataSession() != nil || h.dnsSession.Load() != nil {
		t.Fatal("last subscriber did not stop collection")
	}
}

func TestObserveHistoryAndManualInspectionRetainIndependently(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 2})
	defer h.Close()
	obs := h.MITMObserver()
	h.SetInspectActive(true)
	obs.ObserveHTTP(&mitm.HTTPExchangeEvent{
		ID: "manual", ResponseBody: &mitm.CapturedBody{Data: []byte("body"), ContentType: "text/plain"},
	})
	obs.ObserveHTTP(&mitm.HTTPExchangeEvent{ID: "metadata", MetadataSession: obs.MetadataSession()})
	h.RecordDNSQuery(api.DNSQueryRecord{QName: "history.example"}, nil)
	if h.DNSStore.Len() != 1 || h.L7Store.Len() != 2 {
		t.Fatal("explicit history did not capture both event types")
	}
	h.ConfigureHistorySize(0)
	if h.L7Store.Len() != 1 || h.DNSStore.Len() != 0 {
		t.Fatal("dropping history must leave only the explicit diagnostic")
	}
	if _, ok := h.L7Store.Get("metadata"); ok {
		t.Fatal("uninspected metadata survived a history reset")
	}
	body, ok, err := h.L7Store.GetBody(t.Context(), "manual")
	if err != nil || !ok || body.Response == nil || body.Response.Data != "body" {
		t.Fatalf("explicit captured body unavailable: %+v %v", body, err)
	}
	h.SetInspectActive(false)
	if h.L7Store.Len() != 0 || h.L7Store.ring != nil {
		t.Fatal("diagnostic store retained data after capture stopped in zero-history mode")
	}
}

func TestObserveDNSCompletionRespectsItsSubscription(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{})
	defer h.Close()
	c := &ControlPlane{observeHubOverride: h}
	ctx, cancel := context.WithCancel(t.Context())
	req := api.ObserveStreamRequest{Channels: []string{"dns"}}
	first, err := h.Subscribe(ctx, req, "")
	if err != nil {
		t.Fatal(err)
	}
	query := new(dns.Msg).SetQuestion("service.example.", dns.TypeA)
	exchange := plugin.NewDNSExchange(plugin.DNSRequest{DNSPacket: plugin.DNSMessage(query)}, plugin.DNSExchangeOptions{})
	entered, resume, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- c.processDNS(t.Context(), exchange, routingResult{}, true, func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) {
			close(entered)
			<-resume
			return &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(new(dns.Msg).SetReply(query))}, nil
		}, func([]byte) error { return nil })
	}()
	<-entered
	cancel()
	for range first {
	}
	second, err := h.Subscribe(t.Context(), req, "")
	if err != nil {
		t.Fatal(err)
	}
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	h.RecordDNSQuery(api.DNSQueryRecord{QName: "current.example"}, nil)
	if event := <-second; event.DNS == nil || event.DNS.QName != "current.example" {
		t.Fatalf("previous DNS query crossed the subscription boundary: %+v", event)
	}
}

func TestObserveInspectCompletionRespectsCurrentPolicy(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{})
	defer h.Close()
	disabled, resume := make(chan struct{}), make(chan struct{})
	h.SetControlPlaneHooks(&ObserveControlPlaneHooks{MITMEnabled: true, UpdateInspect: func(_ context.Context, cfg api.InspectUpdateRequest) (api.InspectStatus, error) {
		h.SetInspectActive(*cfg.Enabled)
		if !*cfg.Enabled {
			close(disabled)
			<-resume
		}
		return api.InspectStatus{Active: *cfg.Enabled}, nil
	}})
	h.SetInspectActive(true)
	done := make(chan error, 1)
	go func() {
		_, err := h.UpdateInspect(t.Context(), api.InspectUpdateRequest{Enabled: new(false)})
		done <- err
	}()
	<-disabled
	if _, err := h.UpdateInspect(t.Context(), api.InspectUpdateRequest{Enabled: new(true)}); err != nil {
		t.Fatal(err)
	}
	h.RecordL7Exchange(ObserveL7RecordInput{Detail: api.L7ExchangeDetail{Exchange: api.L7Exchange{
		Client: &api.L7ClientInfo{SourceIP: "192.0.2.3", MAC: "02:00:00:00:01:03"},
	}}})
	close(resume)
	if err := <-done; err != nil || !h.inspectActive.Load() || h.L7Store.Len() != 1 {
		t.Fatalf("older reply overwrote the current policy: %v", err)
	}
	h.SetInspectActive(false)
	if _, ok := h.ipToMAC["192.0.2.3"]; ok {
		t.Fatal("client identity survived the final diagnostic session")
	}
}

func TestObserveLiveL7SummaryPreservesUTF8Bound(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{})
	defer h.Close()
	stream, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"l7"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	path := "/" + strings.Repeat("a", l7SummaryTextLimit-2)
	h.RecordL7Exchange(ObserveL7RecordInput{metadataOnly: true, Detail: api.L7ExchangeDetail{Exchange: api.L7Exchange{Path: path + "界"}}})
	ev := <-stream
	if ev.L7.Path != path {
		t.Fatal("an incomplete character survived the bound")
	}
	if _, err := json.Marshal(ev); err != nil {
		t.Fatal(err)
	}
}

func TestObserveLiveFlowFilterUsesTransientL7Metadata(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{})
	defer h.Close()
	req := api.ObserveStreamRequest{
		Channels: []string{"flows"}, Filter: api.FlowFilter{Expr: "method(POST) && status(201)"},
	}
	events, err := h.Subscribe(t.Context(), req, "")
	if err != nil {
		t.Fatal(err)
	}
	id := h.OpenUserspaceFlow(api.FlowRecord{Datapath: "mitm", Protocol: "tcp", SourceIP: "192.0.2.1", DestIP: "198.51.100.2", DestPort: 443})
	h.MITMObserver().ObserveHTTP(&mitm.HTTPExchangeEvent{
		MetadataSession: h.MITMObserver().MetadataSession(), FlowID: id, Method: "POST", Status: 201, Host: "service.example",
	})
	next := func(ch <-chan api.ObserveStreamEvent) api.ObserveStreamEvent {
		t.Helper()
		select {
		case ev := <-ch:
			return ev
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for filtered flow event")
			return api.ObserveStreamEvent{}
		}
	}
	if event := next(events); event.Type != "flow_update" || event.Flow.FlowID != id || event.Flow.L7Count != 1 {
		t.Fatalf("unexpected live predicate match: %+v", event)
	}
	h.MITMObserver().ObserveHTTP(&mitm.HTTPExchangeEvent{
		MetadataSession: h.MITMObserver().MetadataSession(), FlowID: id, Method: "GET", Status: 200, Host: "other.example",
	})
	if event := next(events); event.Type != "flow_update" || event.Flow.FlowID != id || event.Flow.L7Count != 2 {
		t.Fatalf("an unrelated exchange removed the prior match: %+v", event)
	}
	h.UpdateUserspaceFlow(id, 24, 48, nil)
	if event := next(events); event.Type != "flow_update" || event.Flow.UploadBytes != 24 {
		t.Fatal("filtered stream lost byte updates")
	}
	page, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{Filter: api.FlowFilter{Expr: "method(POST) && status(200)"}})
	if err != nil || page.Total != 0 {
		t.Fatalf("separate exchange facts jointly matched: %+v, %v", page, err)
	}
	stats, err := h.Stats(t.Context(), api.ObserveStatsRequest{Filter: req.Filter})
	if err != nil || stats.Summary.TotalFlows != 1 {
		t.Fatalf("active-flow stats lost the match: %+v, %v", stats.Summary, err)
	}
	topology, err := h.Topology(t.Context(), api.TopologyRequest{Filter: req.Filter})
	if err != nil || len(topology.Edges) == 0 {
		t.Fatalf("active topology lost the match: %+v, %v", topology, err)
	}
	resumed, err := h.Subscribe(t.Context(), req, "1")
	if err != nil {
		t.Fatal(err)
	}
	if event := next(resumed); event.Type != "flow_snapshot" || len(event.Flows) != 1 || event.Flows[0].FlowID != id {
		t.Fatalf("reconnected snapshot omitted the active flow: %+v", event)
	}
	h.CloseUserspaceFlow(id, 24, 48, "fin")
	for _, ch := range []<-chan api.ObserveStreamEvent{events, resumed} {
		if event := next(ch); event.Type != "flow_close" || event.Flow.FlowID != id || event.Flow.State != "closed" {
			t.Fatalf("missing filtered close: %+v", event)
		}
	}
	if h.L7Store.Len() != 0 || h.L7Store.ring != nil {
		t.Fatal("evaluating a live predicate allocated history")
	}
	if len(h.L7Store.filterEvidence(id, nil)) != 0 {
		t.Fatal("closed flow retained live filter evidence")
	}
}

func TestObserveLiveL7PredicateEvidenceBounds(t *testing.T) {
	store := NewObserveL7Store(ObserveL7StoreConfig{})
	first := flowL7Evidence{Method: "GET", Status: 200}
	store.rememberLiveEvidence(1, first)
	snapshot := store.rememberLiveEvidence(1, first)
	for i := range maxLiveL7Tuples {
		store.rememberLiveEvidence(1, flowL7Evidence{Method: "POST", Status: 201 + i})
	}
	current := store.filterEvidence(1, nil)
	if !slices.Equal(snapshot, []flowL7Evidence{first}) || len(current) != maxLiveL7Tuples || slices.Contains(current, first) {
		t.Fatal("duplicate or superseded tuples changed a snapshot or exceeded the per-flow bound")
	}
	large := flowL7Evidence{Method: strings.Repeat("A", maxLiveL7TupleBytes)}
	if got := store.rememberLiveEvidence(1, large); !slices.Equal(got, []flowL7Evidence{large}) {
		t.Fatal("predicate text budget did not supersede older evidence")
	}
	oversized := flowL7Evidence{Method: large.Method + "A"}
	live := store.rememberLiveEvidence(1, oversized)
	if !slices.Contains(live, oversized) || slices.Contains(store.takeLiveEvidence(1), oversized) {
		t.Fatal("oversized tuple must only match the current event")
	}
}

func TestObserveDNSStoreEvictionAndQueryPagination(t *testing.T) {
	store := NewObserveDNSStore(ObserveDNSStoreConfig{MaxRecords: 3})
	base := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)

	r1 := store.Record(api.DNSQueryRecord{
		Timestamp: base,
		Protocol:  "udp",
		QName:     "old.example.com",
		QType:     "A",
		RCode:     "NOERROR",
		AnswerIPs: []string{"198.51.100.1"},
		ClientMAC: "aa:bb:cc:dd:ee:01",
		Upstream:  "udp://1.1.1.1:53",
	}, map[netip.Addr]uint32{netip.MustParseAddr("198.51.100.1"): 60})
	r2 := store.Record(api.DNSQueryRecord{
		Timestamp: base.Add(time.Second),
		Protocol:  "doh",
		QName:     "api.github.com",
		QType:     "A",
		RCode:     "NOERROR",
		AnswerIPs: []string{"198.51.100.2"},
		ClientIP:  "192.0.2.20",
		ClientMAC: "aa:bb:cc:dd:ee:02",
		Upstream:  "https://dns.google/dns-query",
		Outbound:  "proxy",
	}, nil)
	r3 := store.Record(api.DNSQueryRecord{
		Timestamp: base.Add(2 * time.Second),
		Protocol:  "plugin",
		QName:     "ads.github.com",
		QType:     "AAAA",
		RCode:     "NXDOMAIN",
		ClientIP:  "192.0.2.20",
		ClientMAC: "aa:bb:cc:dd:ee:02",
		Upstream:  "dns-router:reject",
	}, nil)
	r4 := store.Record(api.DNSQueryRecord{
		Timestamp: base.Add(3 * time.Second),
		Protocol:  "doh",
		QName:     "raw.github.com",
		QType:     "A",
		RCode:     "NOERROR",
		AnswerIPs: []string{"198.51.100.4"},
		ClientIP:  "192.0.2.20",
		ClientMAC: "aa:bb:cc:dd:ee:02",
		Upstream:  "https://dns.google/dns-query",
		Outbound:  "proxy",
	}, nil)

	if store.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", store.Len())
	}
	// Evicted r1 must be removed from all indexes.
	if res := store.CorrelateFlow(api.FlowRecord{DestIP: "198.51.100.1", Domain: "old.example.com", MAC: "aa:bb:cc:dd:ee:01", StartedAt: base.Add(4 * time.Second)}, 5); len(res) != 0 {
		t.Fatalf("evicted record %s still correlated: %+v", r1.ID, res)
	}

	// Cursor pagination newest-first across all 3 github records.
	p1, err := store.Query(api.DNSQueryRequest{
		Filter: api.DNSFilter{QName: "github.com", MAC: "AA-BB-CC-DD-EE-02"},
		Limit:  2,
	}, base.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if p1.Total != 3 || len(p1.Queries) != 2 || p1.Queries[0].ID != r4.ID || p1.Queries[1].ID != r3.ID || p1.NextCursor == "" {
		t.Fatalf("page 1 = %+v", p1)
	}
	p2, err := store.Query(api.DNSQueryRequest{
		Filter: api.DNSFilter{QName: "github.com", MAC: "AA-BB-CC-DD-EE-02"},
		Cursor: p1.NextCursor,
		Limit:  2,
	}, base.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if p2.Total != 3 || len(p2.Queries) != 1 || p2.Queries[0].ID != r2.ID || p2.NextCursor != "" {
		t.Fatalf("page 2 = %+v", p2)
	}

	// Filter by CIDR, rcode, qtype, upstream, outbound, search.
	filtered, err := store.Query(api.DNSQueryRequest{
		Filter: api.DNSFilter{
			IP:       "198.51.100.0/24",
			RCode:    "noerror",
			QType:    "a",
			Upstream: "dns.google",
			Outbound: "proxy",
			Search:   "raw.github",
		},
	}, base.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered.Queries) != 1 || filtered.Queries[0].ID != r4.ID {
		t.Fatalf("filtered query = %+v, want only %s", filtered.Queries, r4.ID)
	}
}

func TestDomainRegistryEvidenceForIP(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	reg, _ := newTestRegistry(16, 60*time.Second)
	sharedIP := netip.MustParseAddr("104.16.132.229")

	reg.ObserveDNS([]domainObservation{
		{name: "stale.cdn.example.", ips: []netip.Addr{sharedIP}, ttl: 10},
		{name: "app.cdn.example.", ips: []netip.Addr{sharedIP}, bitmap: testBitmap(0), ttl: 120},
		{name: "static.cdn.example.", ips: []netip.Addr{sharedIP}, ttl: 180},
	}, now)

	// Query at now + 90s: stale.cdn.example (retainUntil = now+60s) is stale; other two are active.
	ev := reg.EvidenceForIP(sharedIP, now.Add(90*time.Second))
	if len(ev) != 3 {
		t.Fatalf("EvidenceForIP returned %d entries, want 3: %+v", len(ev), ev)
	}
	// Active entries sorted before stale entries, then alphabetical when lastSeen matches.
	if ev[0].Domain != "app.cdn.example" || ev[0].Stale || ev[0].TTLSeconds != 30 {
		t.Fatalf("ev[0] = %+v", ev[0])
	}
	if !slices.Contains(ev[0].Sources, "dns") || !slices.Contains(ev[0].Sources, "routing_rule") || !slices.Contains(ev[0].Sources, "kernel") {
		t.Fatalf("ev[0].Sources = %v, want dns, kernel, routing_rule", ev[0].Sources)
	}
	if ev[1].Domain != "static.cdn.example" || ev[1].Stale || ev[1].TTLSeconds != 90 {
		t.Fatalf("ev[1] = %+v", ev[1])
	}
	if ev[2].Domain != "stale.cdn.example" || !ev[2].Stale || ev[2].TTLSeconds != 0 {
		t.Fatalf("ev[2] = %+v", ev[2])
	}
}

func TestObserveHubFlowDetailRichCorrelationAndLiveDNSStream(t *testing.T) {
	kl, err := keylog.NewManager(keylog.Config{RingCapacity: keylog.DefaultRingCapacity, Enabled: true, Legs: keylog.AllLegs})
	if err != nil {
		t.Fatal(err)
	}
	defer kl.Close()

	hub := NewObserveHub(ObserveHubOptions{Keylog: kl, FlowHistorySize: 32})
	defer hub.Close()

	var lookupCalls atomic.Int32
	hub.ifNameLookup = func(idx int) (*net.Interface, error) {
		lookupCalls.Add(1)
		switch idx {
		case 7:
			return &net.Interface{Index: 7, Name: "br-lan"}, nil
		case 8:
			return &net.Interface{Index: 8, Name: "eth0"}, nil
		default:
			return nil, errors.New("no such interface")
		}
	}

	sharedIP := netip.MustParseAddr("104.16.132.229")
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation: 4,
		DomainEvidence: func(ip netip.Addr) []api.DomainEvidenceRecord {
			if ip == sharedIP {
				return []api.DomainEvidenceRecord{
					{Domain: "app.example.com", IP: ip.String(), LastSeen: time.Now(), TTLSeconds: 45, Sources: []string{"dns", "kernel"}},
					{Domain: "cdn.example.com", IP: ip.String(), LastSeen: time.Now(), TTLSeconds: 30, Sources: []string{"dns"}},
				}
			}
			return nil
		},
	})

	// Subscribe to live "dns" SSE channel with filter.
	dnsStream, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{
		Channels:  []string{"dns"},
		DNSFilter: &api.DNSFilter{QName: "example.com"},
	}, "")
	if err != nil {
		t.Fatal(err)
	}

	// Record one unrelated and one matching DNS query.
	hub.RecordDNSQuery(api.DNSQueryRecord{
		Protocol:  "udp",
		QName:     "ignored.other.org",
		QType:     "A",
		RCode:     "NOERROR",
		AnswerIPs: []string{"198.51.100.55"},
		Upstream:  "udp://8.8.8.8:53",
	}, nil)
	matchedDNS := hub.RecordDNSQuery(api.DNSQueryRecord{
		Protocol:  "doh",
		QName:     "app.example.com",
		QType:     "A",
		RCode:     "NOERROR",
		CNAMEs:    []string{"edge.example.net"},
		Answers:   []api.DNSAnswerRecord{{Type: "CNAME", Value: "edge.example.net", TTL: 60}, {Type: "A", Value: sharedIP.String(), TTL: 60}},
		AnswerIPs: []string{sharedIP.String()},
		Upstream:  "https://1.1.1.1/dns-query",
		Outbound:  "proxy",
		ClientIP:  "192.0.2.10",
		ClientMAC: "aa:bb:cc:dd:ee:ff",
		Hostname:  "laptop",
	}, map[netip.Addr]uint32{sharedIP: 60})

	select {
	case ev := <-dnsStream:
		if ev.Type != "dns" || ev.DNS == nil || ev.DNS.ID != matchedDNS.ID {
			t.Fatalf("unexpected dns stream event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for live dns stream event")
	}

	// Open main flow (auto-enriched with DNS summary on ingest).
	fid := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol:         "tcp",
		IPVersion:        4,
		SourceIP:         "192.0.2.10",
		SourcePort:       51000,
		DestIP:           sharedIP.String(),
		DestPort:         443,
		Domain:           "app.example.com",
		Origin:           "lan",
		MAC:              "aa:bb:cc:dd:ee:ff",
		IfIndex:          7,
		PhysicalIfIndex:  8,
		Mark:             0x42,
		DSCP:             46,
		Outbound:         "backup-proxy",
		OriginalOutbound: "primary-proxy",
	})
	hub.SetFlowDialTarget(fid, "app.example.com:443")

	// Write two TLS keylog legs for this flow.
	secretHex := strings.Repeat("ab", 32)
	cr1 := strings.Repeat("11", 32)
	cr2 := strings.Repeat("22", 32)
	_, _ = kl.ConnWriter(keylog.LegMITMDownstream, keylog.ConnMeta{FlowID: fid}).Write([]byte("CLIENT_TRAFFIC_SECRET_0 " + cr1 + " " + secretHex + "\n"))
	_, _ = kl.ConnWriter(keylog.LegMITMUpstream, keylog.ConnMeta{FlowID: fid}).Write([]byte("CLIENT_TRAFFIC_SECRET_0 " + cr2 + " " + secretHex + "\n"))

	// Open 10 sibling flows (same client + same dest) and 1 unrelated client flow.
	for i := range 10 {
		hub.OpenUserspaceFlow(api.FlowRecord{
			Protocol:   "tcp",
			IPVersion:  4,
			SourceIP:   "192.0.2.10",
			SourcePort: 52000 + i,
			DestIP:     sharedIP.String(),
			DestPort:   443,
			Domain:     "app.example.com",
			MAC:        "aa:bb:cc:dd:ee:ff",
		})
	}
	hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol:   "tcp",
		IPVersion:  4,
		SourceIP:   "192.0.2.99",
		SourcePort: 53000,
		DestIP:     sharedIP.String(),
		DestPort:   443,
		Domain:     "app.example.com",
		MAC:        "00:11:22:33:44:55",
	})

	detail, err := hub.Flow(t.Context(), "flow-"+string(rune('0'+fid)))
	if err != nil {
		t.Fatal(err)
	}
	if detail.Flow.DNSCount != 1 || detail.Flow.DNSUpstream != "https://1.1.1.1/dns-query" || detail.Flow.DNSRCode != "NOERROR" {
		t.Fatalf("flow DNS summary = (%d, %q, %q)", detail.Flow.DNSCount, detail.Flow.DNSUpstream, detail.Flow.DNSRCode)
	}
	if len(detail.DNSQueries) != 1 || detail.DNSQueries[0].ID != matchedDNS.ID {
		t.Fatalf("DNSQueries = %+v", detail.DNSQueries)
	}
	if len(detail.DomainEvidence) != 2 {
		t.Fatalf("DomainEvidence = %+v", detail.DomainEvidence)
	}
	if detail.Network == nil || detail.Network.InInterface != "br-lan" || detail.Network.PhysInInterface != "eth0" ||
		detail.Network.IfIndex != 7 || detail.Network.PhysInIf != 8 || detail.Network.Mark != 0x42 ||
		detail.Network.DSCP != 46 || detail.Network.DialTarget != "app.example.com:443" || !detail.Network.Failover {
		t.Fatalf("Network = %+v", detail.Network)
	}
	// Second Flow call hits the interface name cache (no extra lookup calls).
	callsBefore := lookupCalls.Load()
	if _, err := hub.Flow(t.Context(), detail.Flow.ID); err != nil {
		t.Fatal(err)
	}
	if lookupCalls.Load() != callsBefore {
		t.Fatalf("interface lookup was not cached: before=%d after=%d", callsBefore, lookupCalls.Load())
	}

	if detail.Keylog == nil || !detail.Keylog.Available || detail.Keylog.HandshakeCount != 2 ||
		!slices.Equal(detail.Keylog.Legs, []string{"mitm_downstream", "mitm_upstream"}) ||
		len(detail.Keylog.ClientRandoms) != 2 {
		t.Fatalf("Keylog = %+v", detail.Keylog)
	}
	if len(detail.RelatedFlows) != 8 {
		t.Fatalf("RelatedFlows len = %d, want 8", len(detail.RelatedFlows))
	}
	for _, rf := range detail.RelatedFlows {
		if rf.FlowID == fid || rf.MAC != "aa:bb:cc:dd:ee:ff" {
			t.Fatalf("unexpected related flow: %+v", rf)
		}
	}
}

func TestProcessDNSCapturesObservedDNS(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()
	plane := &ControlPlane{observeHubOverride: hub}

	qMsg := new(dns.Msg)
	qMsg.SetQuestion("cdn.example.com.", dns.TypeA)
	qWire, err := qMsg.Pack()
	if err != nil {
		t.Fatal(err)
	}

	replyMsg := new(dns.Msg)
	replyMsg.SetReply(qMsg)
	replyMsg.Answer = []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: "cdn.example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 120}, Target: "edge.example.net."},
		&dns.A{Hdr: dns.RR_Header{Name: "edge.example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(198, 51, 100, 7)},
	}

	req := plugin.NewDNSExchange(plugin.DNSRequest{
		DNSPacket:    plugin.DNSWire(qWire),
		Network:      "udp",
		Source:       netip.MustParseAddrPort("192.0.2.15:54321"),
		Destination:  netip.MustParseAddrPort("1.1.1.1:53"),
		SourceMAC:    [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01},
		SourceOrigin: plugin.SourceLAN,
		Egress:       "direct/0",
	}, plugin.DNSExchangeOptions{})

	// 1) Bypass path with DoH plugin origin & cache hit.
	err = plane.processDNS(t.Context(), req, routingResult{}, true, func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) {
		return &plugin.DNSResponse{
			DNSPacket: plugin.DNSMessage(replyMsg),
			Cached:    true,
			Origin:    "h3://resolver.example/opaque-path?token=opaque-query",
		}, nil
	}, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}

	// 2) Error path records RCode == ERROR and Error message.
	err = plane.processDNS(t.Context(), req, routingResult{}, true, func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) {
		return nil, &url.Error{Op: "Get", URL: "https://resolver.example/opaque-path?token=opaque-query", Err: errors.New("upstream timeout")}
	}, func([]byte) error { return nil })
	if err == nil {
		t.Fatal("expected error from failing terminal")
	}

	resp, err := hub.QueryDNS(t.Context(), api.DNSQueryRequest{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Total != 2 || len(resp.Queries) != 2 {
		t.Fatalf("QueryDNS = %+v", resp)
	}
	// Newest first: error query first, successful DoH cached query second.
	errRec := resp.Queries[0]
	if errRec.RCode != "ERROR" || !strings.Contains(errRec.Error, "upstream timeout") ||
		strings.Contains(errRec.Error, "opaque-") || errRec.QName != "cdn.example.com" {
		t.Fatalf("errRec = %+v", errRec)
	}
	okRec := resp.Queries[1]
	if okRec.Protocol != "doh" || okRec.Upstream != "h3://resolver.example" || !okRec.CacheHit || okRec.RCode != "NOERROR" ||
		!slices.Equal(okRec.CNAMEs, []string{"edge.example.net"}) ||
		!slices.Equal(okRec.AnswerIPs, []string{"198.51.100.7"}) ||
		len(okRec.Answers) != 2 || okRec.ClientMAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("okRec = %+v", okRec)
	}

	// 3) Closed hub does not record anything.
	_ = hub.Close()
	if err := plane.processDNS(t.Context(), req, routingResult{}, true, func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) {
		return &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(replyMsg), Origin: "relay"}, nil
	}, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if hub.DNSStore.Len() != 0 {
		t.Fatalf("closed hub recorded unexpected DNS query: len=%d", hub.DNSStore.Len())
	}
}

func TestObservedDNSCorrelatesOnlyValidatedAnswers(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()
	plane := &ControlPlane{}
	now := time.Now()
	src := netip.MustParseAddrPort("192.0.2.10:53000")
	query := new(dns.Msg).SetQuestion("app.example.", dns.TypeA)
	req := plugin.NewDNSExchange(plugin.DNSRequest{DNSPacket: plugin.DNSMessage(query), Source: src}, plugin.DNSExchangeOptions{})
	reply := new(dns.Msg).SetReply(query)
	reply.Answer = []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: "app.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 30}, Target: "edge.example."},
		&dns.CNAME{Hdr: dns.RR_Header{Name: "unrelated.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "other.example."},
	}
	for i, name := range []string{"edge.example.", "edge.example.", "other.example."} {
		reply.Answer = append(reply.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: []uint32{1, 60, 60}[i]},
			A:   net.IPv4(198, 51, 100, byte(i+1)),
		})
	}
	plane.recordObservedDNS(hub, hub.dnsSession.Load(), req, &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(reply)}, routingResult{RuleId: RouteRuleNone}, now, now, nil)
	for _, tc := range []struct {
		ip  string
		age time.Duration
		ok  bool
	}{
		{"198.51.100.1", 0, true},
		{"198.51.100.1", time.Second, false},
		{"198.51.100.2", 2 * time.Second, true},
		{"198.51.100.2", 30 * time.Second, false},
		{"198.51.100.3", time.Second, false},
	} {
		got := hub.DNSStore.CorrelateFlow(api.FlowRecord{SourceIP: src.Addr().String(), DestIP: tc.ip, StartedAt: now.Add(tc.age)}, 1)
		if (len(got) != 0) != tc.ok {
			t.Errorf("correlation for %s at %s: %+v", tc.ip, tc.age, got)
		}
	}
	result, err := hub.QueryDNS(t.Context(), api.DNSQueryRequest{})
	if err != nil || len(result.Queries) != 1 || len(result.Queries[0].Answers) != len(reply.Answer) {
		t.Fatalf("display should retain all answer records: %+v, %v", result, err)
	}
	want := map[string]uint32{"198.51.100.1": 1, "198.51.100.2": 30}
	if !maps.Equal(result.Queries[0].CorrelationTTLs, want) {
		t.Fatalf("retained address lifetimes = %v, want %v", result.Queries[0].CorrelationTTLs, want)
	}

	hub.ConfigureHistorySize(0)
	stream, err := hub.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"dns"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	checkLive := func(want map[string]uint32) {
		t.Helper()
		plane.recordObservedDNS(hub, hub.dnsSession.Load(), req, &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(reply)}, routingResult{RuleId: RouteRuleNone}, now, now, nil)
		select {
		case event := <-stream:
			if event.DNS == nil || !maps.Equal(event.DNS.CorrelationTTLs, want) || len(event.DNS.Answers) != len(reply.Answer) {
				t.Fatalf("live DNS event = %+v, want address lifetimes %v with all display answers", event.DNS, want)
			}
		case <-time.After(time.Second):
			t.Fatal("missing live DNS event")
		}
	}
	checkLive(want)
	reply.Truncated = true
	checkLive(nil)
	if q, err := hub.QueryDNS(t.Context(), api.DNSQueryRequest{}); err != nil || q.Total > 0 {
		t.Fatalf("live DNS correlation retained queries = %d, err = %v", q.Total, err)
	}

}

func TestObservedDNSBoundsWireEvidenceAndServerCorrelation(t *testing.T) {
	store := NewObserveDNSStore(ObserveDNSStoreConfig{})
	now := time.Now()
	rec := api.DNSQueryRecord{Timestamp: now, ClientIP: "192.0.2.9", RCode: "NOERROR", QName: "many.example"}
	valid := make(map[netip.Addr]uint32)
	for i := range maxDNSAnswers + 2 {
		ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
		rec.AnswerIPs = append(rec.AnswerIPs, ip.String())
		valid[ip] = uint32(i)
	}
	wire := store.Record(rec, valid)
	last := rec.AnswerIPs[len(rec.AnswerIPs)-1]
	if !wire.AnswersTruncated || len(wire.AnswerIPs) != maxDNSAnswers || len(store.byAnswerIP) != maxDNSAnswers-1 || len(wire.CorrelationTTLs) != maxDNSAnswers-1 || wire.CorrelationTTLs[last] != 0 || wire.CorrelationTTLs[rec.AnswerIPs[1]] != 1 {
		t.Fatalf("unexpected bounded evidence: %v", wire.CorrelationTTLs)
	}
	records := store.CorrelateFlow(api.FlowRecord{StartedAt: now, SourceIP: rec.ClientIP, DestIP: last}, 1)
	if len(records) != 0 {
		t.Fatal("server correlated an omitted address")
	}
}

func TestObserveTopologySplitsKernelUserspaceAndMITMDirectOutbound(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	flows := []*api.FlowRecord{
		{
			ID: "1", FlowID: 1, State: "active", Datapath: "kernel", Verdict: "direct",
			Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now,
			SourceIP: "192.0.2.10", DestIP: "198.51.100.1", DestPort: 443,
			Outbound: "direct", UploadBytes: 100, DownloadBytes: 200,
		},
		{
			ID: "2", FlowID: 2, State: "active", Datapath: "mitm", Verdict: "mitm",
			Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now,
			SourceIP: "192.0.2.10", DestIP: "198.51.100.2", DestPort: 443,
			Outbound: "direct", MITM: true, UploadBytes: 300, DownloadBytes: 400,
		},
		{
			ID: "3", FlowID: 3, State: "active", Datapath: "userspace", Verdict: "direct",
			Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now,
			SourceIP: "192.0.2.10", DestIP: "198.51.100.3", DestPort: 443,
			Outbound: "direct", UploadBytes: 500, DownloadBytes: 600,
		},
	}

	topo, err := BuildObserveTopology(api.TopologyRequest{Window: "1m"}, flows, nil, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	nodeByID := make(map[string]api.TopologyNode, len(topo.Nodes))
	var directNodes []api.TopologyNode
	for _, n := range topo.Nodes {
		nodeByID[n.ID] = n
		if n.Column == "outbound" {
			directNodes = append(directNodes, n)
		}
	}
	if len(directNodes) != 3 {
		t.Fatalf("expected kernel, userspace and MITM direct nodes, got %d: %+v", len(directNodes), directNodes)
	}
	kernelNode, ok := nodeByID["out:direct:kernel"]
	if !ok || kernelNode.Kind != "direct" || kernelNode.Label != "direct (kernel)" || kernelNode.Sublabel != "eBPF fast path" ||
		kernelNode.TotalFlows != 1 || kernelNode.MITMFlows != 0 || kernelNode.UploadBytes != 100 || kernelNode.DownloadBytes != 200 {
		t.Fatalf("unexpected kernel direct node: %+v", kernelNode)
	}
	userspaceNode, ok := nodeByID["out:direct:userspace"]
	if !ok || userspaceNode.Kind != "direct" || userspaceNode.Label != "direct (userspace)" || userspaceNode.Sublabel != "userspace" ||
		userspaceNode.TotalFlows != 1 || userspaceNode.MITMFlows != 0 || userspaceNode.UploadBytes != 500 || userspaceNode.DownloadBytes != 600 {
		t.Fatalf("unexpected userspace direct node: %+v", userspaceNode)
	}
	mitmDirect, ok := nodeByID["out:direct:mitm"]
	if !ok || mitmDirect.Kind != "direct" || mitmDirect.TotalFlows != 1 || mitmDirect.MITMFlows != 1 ||
		mitmDirect.UploadBytes != 300 || mitmDirect.DownloadBytes != 400 {
		t.Fatalf("unexpected MITM direct node: %+v", mitmDirect)
	}
	mitmNode, ok := nodeByID["mitm:gateway"]
	if !ok || mitmNode.Column != "mitm" || mitmNode.Kind != "mitm" || mitmNode.TotalFlows != 1 || mitmNode.MITMFlows != 1 {
		t.Fatalf("expected mitm:gateway for MITM direct flow, got: %+v", mitmNode)
	}
}
