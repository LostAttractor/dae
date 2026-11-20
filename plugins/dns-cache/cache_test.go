// SPDX-License-Identifier: AGPL-3.0-only

package dnscache

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/config_parser"
	dns "github.com/miekg/dns"
)

func testCache(t *testing.T, body string) *Cache {
	t.Helper()
	sections, err := config_parser.Parse("cache {" + body + "}")
	if err != nil {
		t.Fatal(err)
	}
	configured, err := Configure(plugin.Spec{Config: sections[0]})
	if err != nil {
		t.Fatal(err)
	}
	p, err := configured.Build(t.Context(), plugin.RuntimeServices{})
	if err != nil {
		t.Fatal(err)
	}
	return p.(*Cache)
}
func testRequest() *plugin.DNSExchange {
	m := new(dns.Msg).SetQuestion("test.example.", dns.TypeA)
	m.SetEdns0(1232, true)
	return plugin.NewDNSExchange(plugin.DNSRequest{
		DNSPacket:   plugin.DNSMessage(m),
		Network:     "udp",
		Upstream:    "dns://192.0.2.53:53",
		Egress:      "direct/0",
		Destination: netip.MustParseAddrPort("192.0.2.53:53"),
	}, plugin.DNSExchangeOptions{})
}

// throughCache runs one upstream query through c as the host's boundary does.
func throughCache(c *Cache, transport plugin.DNSHandler) plugin.DNSHandler {
	return func(ctx context.Context, request *plugin.DNSExchange) (*plugin.DNSResponse, error) {
		r := request.WithHostHooks(request.Chain, nil, func(plugin.DNSPacket) []plugin.DNSUpstreamCache { return []plugin.DNSUpstreamCache{c} })
		return r.ExchangeUpstream(ctx, plugin.DNSUpstream{Network: r.Network, Address: r.Destination, Endpoint: r.Upstream}, transport)
	}
}
func testResponse(r *plugin.DNSExchange) *plugin.DNSResponse {
	m := new(dns.Msg).SetReply(r.MessageCopy())
	m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("198.51.100.1")}}
	return &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(m), ReceivedAt: time.Now().Add(-3 * time.Second), Origin: "udp://192.0.2.53:53"}
}

func TestUpstreamResponseReplayAndIsolation(t *testing.T) {
	c := testCache(t, "")
	request := testRequest()
	response := testResponse(request)
	c.StoreDNSUpstream(request, response)
	query := request.MessageCopy()
	query.Id++
	query.Question[0].Name = "TeSt.Example."
	request.DNSPacket = plugin.DNSMessage(query)
	hit, err := throughCache(c, func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) {
		t.Fatal("cache miss")
		return nil, nil
	})(t.Context(), request)
	if err != nil || hit == nil {
		t.Fatalf("cache replay: %v, %v", hit, err)
	}
	message := hit.MessageCopy()
	if !hit.Cached || message.Id != query.Id || message.Question[0].Name != query.Question[0].Name || message.Answer[0].Header().Ttl > 57 || !hit.ReceivedAt.Equal(response.ReceivedAt) {
		t.Fatalf("replay lost identity/age: %+v %v", hit, err)
	}
	if response.MessageCopy().Answer[0].Header().Ttl != 60 {
		t.Fatal("cache mutated source")
	}
	for _, change := range []func(*plugin.DNSExchange, *dns.Msg){
		func(r *plugin.DNSExchange, _ *dns.Msg) { r.Upstream = "https://dns.example/dns-query?view=other" },
		func(r *plugin.DNSExchange, _ *dns.Msg) { r.Egress = "path/proxy" },
		func(r *plugin.DNSExchange, _ *dns.Msg) { r.Egress = "direct/1" },
		func(r *plugin.DNSExchange, _ *dns.Msg) { r.Egress = "" },
		func(_ *plugin.DNSExchange, m *dns.Msg) { m.CheckingDisabled = true }, func(_ *plugin.DNSExchange, m *dns.Msg) { m.RecursionDesired = false }, func(_ *plugin.DNSExchange, m *dns.Msg) { m.IsEdns0().SetDo(false) },
	} {
		r := request.Copy()
		message := r.MessageCopy()
		change(r, message)
		r.DNSPacket = plugin.DNSMessage(message)
		called := false
		_, err := throughCache(c, func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) {
			called = true
			return nil, nil
		})(t.Context(), r)
		if err != nil || !called {
			t.Fatal("cache crossed query/egress boundary")
		}
	}
	// The resolver identity covers every address and plain-DNS transport.
	shared := request.Copy()
	shared.Network, shared.Destination = "tcp", netip.MustParseAddrPort("[2001:db8::53]:53")
	if hit, err := throughCache(c, func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) {
		t.Fatal("transport or address split the resolver's answers")
		return nil, nil
	})(t.Context(), shared); err != nil || !hit.Cached {
		t.Fatalf("shared replay: %+v, %v", hit, err)
	}
}

func TestNegativeExpirySignaturesAndCapacity(t *testing.T) {
	c := testCache(t, "size:1")
	request := testRequest()
	response := testResponse(request)
	message := response.MessageCopy()
	message.Answer = nil
	message.Rcode = dns.RcodeNameError
	message.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Ns: "ns.example.", Mbox: "hostmaster.example.", Minttl: 5}}
	response.DNSPacket = plugin.DNSMessage(message)
	c.StoreDNSUpstream(request, response)
	if c.store.Snapshot().Entries != 1 {
		t.Fatal("negative answer not cached")
	}
	storedKey, _ := cacheKey(request)
	if entry, ok := c.store.Peek(storedKey); !ok || !entry.Expires.Equal(response.ReceivedAt.Add(5*time.Second)) {
		t.Fatal("SOA minimum ignored")
	}
	next := request.Copy()
	query := next.MessageCopy()
	query.Question[0].Name = "next.example."
	next.DNSPacket = plugin.DNSMessage(query)
	positive := testResponse(next)
	c.StoreDNSUpstream(next, positive)
	if c.store.Snapshot().Entries != 1 || c.store.Snapshot().Bytes > c.store.Snapshot().MemoryLimit {
		t.Fatal("capacity not bounded")
	}
	key, _ := cacheKey(request)
	if _, ok := c.store.Peek(key); ok {
		t.Fatal("LRU entry not evicted")
	}
	message = positive.MessageCopy()
	message.Answer = append(message.Answer, &dns.RRSIG{Hdr: dns.RR_Header{Name: "next.example.", Rrtype: dns.TypeRRSIG, Ttl: 60}})
	positive.DNSPacket = plugin.DNSMessage(message)
	c2 := testCache(t, "")
	c2.StoreDNSUpstream(next, positive)
	if c2.store.Snapshot().Entries != 0 {
		t.Fatal("signed response cached")
	}
	response.ReceivedAt = time.Now().Add(-time.Minute)
	c2.StoreDNSUpstream(request, response)
	if c2.store.Snapshot().Entries != 0 {
		t.Fatal("expired negative answer renewed")
	}
}

func TestFixedTTLAndMalformedPassthrough(t *testing.T) {
	c := testCache(t, "fixed_domain_ttl { test.example: 0 }")
	request := testRequest()
	response := testResponse(request)
	got, err := throughCache(c, func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) { return response, nil })(t.Context(), request)
	if err != nil || got.MessageCopy().Answer[0].Header().Ttl != 0 {
		t.Fatalf("TTL override: %+v %v", got, err)
	}
	c.StoreDNSUpstream(request, got)
	if c.store.Snapshot().Entries != 0 {
		t.Fatal("TTL zero was cached")
	}
	query := request.MessageCopy()
	query.Question = nil
	request.DNSPacket = plugin.DNSMessage(query)
	if _, err := throughCache(c, func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) { return response, nil })(t.Context(), request); err != nil {
		t.Fatal(err)
	}
}

func TestCNAMEOnlyNODATAUsesSOAMinimum(t *testing.T) {
	c := testCache(t, "")
	request := testRequest()
	response := testResponse(request)
	message := response.MessageCopy()
	message.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: "test.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "missing.example."}}
	message.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Ns: "ns.example.", Mbox: "hostmaster.example.", Minttl: 5}}
	response.DNSPacket = plugin.DNSMessage(message)
	c.StoreDNSUpstream(request, response)
	k, _ := cacheKey(request)
	if entry, ok := c.store.Peek(k); !ok || !entry.Expires.Equal(response.ReceivedAt.Add(5*time.Second)) {
		t.Fatal("CNAME-only NODATA ignored SOA minimum")
	}
	c2 := testCache(t, "")
	message.Ns = nil
	response.DNSPacket = plugin.DNSMessage(message)
	c2.StoreDNSUpstream(request, response)
	if c2.store.Snapshot().Entries != 0 {
		t.Fatal("cached negative alias without authority SOA")
	}
}

func TestFixedZeroDisablesNegativeCaching(t *testing.T) {
	c := testCache(t, "fixed_domain_ttl { test.example: 0 }")
	request := testRequest()
	response := testResponse(request)
	message := response.MessageCopy()
	message.Answer = nil
	message.Rcode = dns.RcodeNameError
	message.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Ns: "ns.example.", Mbox: "hostmaster.example.", Minttl: 30}}
	response.DNSPacket = plugin.DNSMessage(message)
	c.StoreDNSUpstream(request, response)
	if c.store.Snapshot().Entries != 0 {
		t.Fatal("fixed TTL zero cached a negative response")
	}
}

func TestTransactionEDNSResponseIsNotCached(t *testing.T) {
	for _, option := range []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0011223344556677"}, &dns.EDNS0_TCP_KEEPALIVE{Code: dns.EDNS0TCPKEEPALIVE, Timeout: 100}} {
		c := testCache(t, "")
		request := testRequest()
		response := testResponse(request)
		message := response.MessageCopy()
		message.SetEdns0(1232, false)
		message.IsEdns0().Option = []dns.EDNS0{option}
		response.DNSPacket = plugin.DNSMessage(message)
		c.StoreDNSUpstream(request, response)
		if c.store.Snapshot().Entries != 0 {
			t.Fatalf("cached transaction-specific EDNS %T", option)
		}
	}
}
