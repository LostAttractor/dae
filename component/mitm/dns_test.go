// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
	dns "github.com/miekg/dns"
)

type blockingDNSObserver struct {
	entered, release chan struct{}
	closed           atomic.Bool
}

func (p *blockingDNSObserver) Close() error { p.closed.Store(true); return nil }
func (p *blockingDNSObserver) ObserveDNS(_ context.Context, request *plugin.DNSExchange, response *plugin.DNSResponse) {
	close(p.entered)
	<-p.release
	query, message := request.MessageCopy(), response.MessageCopy()
	query.Question[0].Name = "mutated.example."
	message.Id++
	request.DNSPacket, response.DNSPacket = plugin.DNSMessage(query), plugin.DNSMessage(message)
}

func TestDNSObserversHoldHostAdmission(t *testing.T) {
	p := &blockingDNSObserver{entered: make(chan struct{}), release: make(chan struct{})}
	h := testHost(t, Options{DisableHTTP: true, DrainTimeout: time.Second}, Instance{ID: "observer", Plugin: p})
	request := plugin.NewDNSExchange(plugin.DNSRequest{DNSPacket: plugin.DNSMessage(new(dns.Msg).SetQuestion("original.example.", dns.TypeA))}, plugin.DNSExchangeOptions{})
	response := &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(new(dns.Msg).SetReply(request.MessageCopy()))}
	done := make(chan error, 1)
	go func() {
		_, err := h.HandleDNS(t.Context(), request, func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) { return response, nil }, func(r *plugin.DNSResponse) error { h.ObserveDNS(t.Context(), request, r); return nil })
		done <- err
	}()
	<-p.entered
	closed := make(chan error, 1)
	go func() { closed <- h.Close() }()
	select {
	case <-closed:
		t.Fatal("host closed while observer was active")
	case <-time.After(20 * time.Millisecond):
	}
	if p.closed.Load() {
		t.Fatal("plugin resources closed before observer returned")
	}
	close(p.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if !p.closed.Load() || request.MessageCopy().Question[0].Name != "original.example." || response.MessageCopy().Id != request.MessageCopy().Id {
		t.Fatal("observer ownership or close order violated")
	}
}

type scopedDNSCache struct{ lookups, records, stores int }

func (c *scopedDNSCache) LookupDNSUpstream(request *plugin.DNSExchange) *plugin.DNSResponse {
	c.lookups++
	return &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(new(dns.Msg).SetReply(request.MessageCopy())), Cached: true}
}
func (c *scopedDNSCache) RecordDNSUpstream(_ *plugin.DNSExchange, hit bool) {
	if hit {
		c.records++
	}
}
func (c *scopedDNSCache) StoreDNSUpstream(_ *plugin.DNSExchange, response *plugin.DNSResponse) *plugin.DNSResponse {
	c.stores++
	return response
}

func TestDNSUpstreamCacheHonorsScope(t *testing.T) {
	cache := new(scopedDNSCache)
	plan := plugin.Plan{DNS: []plugin.DNSScope{{Names: []string{"cached.example"}, Types: []uint16{dns.TypeA}}}}
	h := testHost(t, Options{DisableHTTP: true}, Instance{ID: "cache", Plugin: cache, Plan: plan})
	for _, test := range []struct {
		name string
		kind uint16
		hit  bool
	}{
		{"other.example.", dns.TypeA, false},
		{"cached.example.", dns.TypeAAAA, false},
		{"cached.example.", dns.TypeA, true},
	} {
		request := plugin.NewDNSExchange(
			plugin.DNSRequest{DNSPacket: plugin.DNSMessage(new(dns.Msg).SetQuestion(test.name, test.kind))},
			plugin.DNSExchangeOptions{SelectCaches: h.selectDNSCaches},
		)
		response, err := request.ExchangeUpstream(t.Context(), plugin.DNSUpstream{}, func(_ context.Context, query *plugin.DNSExchange) (*plugin.DNSResponse, error) {
			return &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(new(dns.Msg).SetReply(query.MessageCopy()))}, nil
		})
		if err != nil || response.Cached != test.hit {
			t.Fatalf("scope mismatch for %s/%d: %+v, %v", test.name, test.kind, response, err)
		}
	}
	if cache.lookups != 1 || cache.records != 1 || cache.stores != 0 {
		t.Fatalf("cache paths disagree on scopes: lookups=%d records=%d stores=%d", cache.lookups, cache.records, cache.stores)
	}
}

type dummyDNSResolver struct{}

func (*dummyDNSResolver) ResolveDNS(context.Context, *plugin.DNSExchange, []string) (*plugin.DNSResponse, error) {
	return nil, nil
}

func TestNewRejectsDuplicateDNSResolvers(t *testing.T) {
	_, err := New(Options{DisableHTTP: true},
		Instance{ID: "r1", Plugin: &dummyDNSResolver{}},
		Instance{ID: "r2", Plugin: &dummyDNSResolver{}},
	)
	if err == nil {
		t.Fatal("accepted duplicate DNSResolver plugins")
	}
}

type recordingDNSResolver struct {
	calls atomic.Int32
}

func (r *recordingDNSResolver) ResolveDNS(_ context.Context, req *plugin.DNSExchange, _ []string) (*plugin.DNSResponse, error) {
	r.calls.Add(1)
	return &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(new(dns.Msg).SetReply(req.MessageCopy()))}, nil
}

type dnsHookInspector struct {
	mwCalled, obsCalled           bool
	mwHasResolver, obsHasResolver bool
	mwChain, obsChain             uint64
	obsOrigDst                    netip.AddrPort
	obsQuestion                   string
	obsResolveErr                 error
	obsCacheHit                   bool
}

func (p *dnsHookInspector) WrapDNS(next plugin.DNSHandler) plugin.DNSHandler {
	return func(ctx context.Context, req *plugin.DNSExchange) (*plugin.DNSResponse, error) {
		p.mwCalled = true
		p.mwHasResolver = req.HasResolver()
		p.mwChain = req.Chain
		// Mutate the middleware copy to ensure ObserveDNS still sees original query metadata.
		mutated := req.Copy()
		q := mutated.MessageCopy()
		q.Question[0].Name = "rewritten.example."
		mutated.DNSPacket = plugin.DNSMessage(q)
		mutated.Destination = netip.MustParseAddrPort("203.0.113.53:53")
		return next(ctx, mutated)
	}
}

func (p *dnsHookInspector) ObserveDNS(ctx context.Context, req *plugin.DNSExchange, _ *plugin.DNSResponse) {
	p.obsCalled = true
	p.obsHasResolver = req.HasResolver()
	p.obsChain = req.Chain
	p.obsOrigDst = req.OriginalDestination
	if q, ok := req.Question(); ok {
		p.obsQuestion = q.Name
	}
	_, p.obsResolveErr = req.Resolve(ctx, []string{"192.0.2.53:53"})
	upstream := req.UpstreamQuery()
	if prepared, err := upstream.Prepare(ctx, plugin.DNSUpstream{Network: "udp", Address: req.Destination}); err == nil {
		resp := prepared.Lookup()
		p.obsCacheHit = resp != nil && resp.Cached
		upstream.Finish(resp)
	}
}

func TestObserveDNSBindsHostHooksAndPreservesOriginalRequest(t *testing.T) {
	resolver := new(recordingDNSResolver)
	cache := new(scopedDNSCache)
	inspector := new(dnsHookInspector)
	plan := plugin.Plan{DNS: []plugin.DNSScope{{Names: []string{"original.example"}, Types: []uint16{dns.TypeA}}}}
	h := testHost(t, Options{DisableHTTP: true},
		Instance{ID: "resolver", Plugin: resolver},
		Instance{ID: "cache", Plugin: cache, Plan: plan},
		Instance{ID: "inspector", Plugin: inspector, Plan: plan},
	)

	origDst := netip.MustParseAddrPort("192.0.2.53:53")
	dst := netip.MustParseAddrPort("198.51.100.53:1053")
	request := plugin.NewDNSExchange(plugin.DNSRequest{
		DNSPacket:           plugin.DNSMessage(new(dns.Msg).SetQuestion("original.example.", dns.TypeA)),
		Network:             "udp",
		OriginalDestination: origDst,
		Destination:         dst,
		Chain:               99,
	}, plugin.DNSExchangeOptions{})

	_, err := h.HandleDNS(t.Context(), request, func(_ context.Context, q *plugin.DNSExchange) (*plugin.DNSResponse, error) {
		return &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(new(dns.Msg).SetReply(request.MessageCopy()))}, nil
	}, func(resp *plugin.DNSResponse) error {
		h.ObserveDNS(t.Context(), request, resp)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !inspector.mwCalled || !inspector.obsCalled {
		t.Fatalf("middleware=%v observer=%v, want both called", inspector.mwCalled, inspector.obsCalled)
	}
	if !inspector.mwHasResolver || !inspector.obsHasResolver {
		t.Fatalf("HasResolver middleware=%v observer=%v, want both true", inspector.mwHasResolver, inspector.obsHasResolver)
	}
	if inspector.mwChain == 0 || inspector.mwChain != inspector.obsChain {
		t.Fatalf("Chain middleware=%d observer=%d, want equal nonzero chains", inspector.mwChain, inspector.obsChain)
	}
	if inspector.obsOrigDst != origDst || inspector.obsQuestion != "original.example." {
		t.Fatalf("observer lost original metadata: origDst=%v question=%q", inspector.obsOrigDst, inspector.obsQuestion)
	}
	if inspector.obsResolveErr != nil || resolver.calls.Load() != 1 {
		t.Fatalf("observer Resolve failed: err=%v calls=%d", inspector.obsResolveErr, resolver.calls.Load())
	}
	if !inspector.obsCacheHit || cache.lookups != 1 {
		t.Fatalf("observer did not receive cache selector hook: hit=%v lookups=%d", inspector.obsCacheHit, cache.lookups)
	}
	// Caller's original request must remain unmutated.
	q, ok := request.Question()
	if request.HasResolver() || request.Chain != 99 || request.OriginalDestination != origDst || request.Destination != dst || !ok || q.Name != "original.example." || request.Egress != "" || request.Upstream != "" {
		t.Fatalf("host mutated caller request: %+v hasResolver=%v", request.DNSRequest, request.HasResolver())
	}
}
