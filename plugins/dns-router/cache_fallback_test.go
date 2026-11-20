// SPDX-License-Identifier: AGPL-3.0-only

package dnsrouter

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/daeuniverse/dae/common/netutils"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/config_parser"
	cache "github.com/daeuniverse/dae/plugins/dns-cache"
	policy "github.com/daeuniverse/dae/plugins/dns-router/policy"
	dns "github.com/miekg/dns"
)

func TestCachedTCPFallbackRespectsRouting(t *testing.T) {
	for _, test := range []struct {
		name                                               string
		differentPolicy, udpRecovered, blockTCP, newPolicy bool
		wantCached, wantError                              bool
		wantUDP, wantTCP                                   int
		wantAnswer                                         string
	}{
		{name: "dead UDP", wantCached: true, wantUDP: 1, wantTCP: 1, wantAnswer: "198.51.100.1"},
		{name: "recovered UDP", udpRecovered: true, wantCached: true, wantUDP: 1, wantTCP: 1, wantAnswer: "198.51.100.1"},
		{name: "different protocol policy", differentPolicy: true, udpRecovered: true, wantUDP: 2, wantTCP: 1, wantAnswer: "198.51.100.2"},
		// UDP may still reach the resolver through the route TCP used.
		{name: "blocked TCP", blockTCP: true, wantCached: true, wantUDP: 1, wantTCP: 1, wantAnswer: "198.51.100.1"},
		{name: "changed policy", newPolicy: true, wantUDP: 2, wantTCP: 2, wantAnswer: "198.51.100.1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			sections, err := config_parser.Parse("cache {}")
			if err != nil {
				t.Fatal(err)
			}
			configured, err := cache.Configure(plugin.Spec{Config: sections[0]})
			if err != nil {
				t.Fatal(err)
			}
			p, err := configured.Build(t.Context(), plugin.RuntimeServices{})
			if err != nil {
				t.Fatal(err)
			}
			c := p.(*cache.Cache)
			warm := false
			preparations := make(map[string]int)
			udp, tcp := 0, 0
			request := plugin.NewDNSExchange(safetyRequest(dns.TypeA).DNSRequest, plugin.DNSExchangeOptions{
				SelectCaches: func(plugin.DNSPacket) []plugin.DNSUpstreamCache { return []plugin.DNSUpstreamCache{c} },
				RouteUpstream: func(_ context.Context, r *plugin.DNSExchange, upstream plugin.DNSUpstream) (*plugin.DNSExchange, error) {
					preparations[upstream.Network]++
					if warm && test.blockTCP && upstream.Network == "tcp" {
						return nil, errors.New("TCP blocked by policy")
					}
					r.Egress = "direct/0"
					if test.differentPolicy && upstream.Network == "tcp" {
						r.Egress = "path/proxy"
					}
					if warm && test.newPolicy {
						r.Egress = "path/other"
					}
					return r, nil
				},
				DialContext: func(ctx context.Context, network, target, hostname string) (net.Conn, error) {
					answer := "198.51.100.1"
					if network == "udp" {
						udp++
						if !warm || !test.udpRecovered {
							<-ctx.Done()
							return nil, ctx.Err()
						}
						answer = "198.51.100.2"
					} else {
						tcp++
					}
					conn, peer := net.Pipe()
					go func() {
						defer peer.Close()
						var wire []byte
						var err error
						if network == "tcp" {
							wire, err = netutils.ReadDNSFrame(peer)
						} else {
							wire = make([]byte, 4096)
							var n int
							n, err = peer.Read(wire)
							wire = wire[:n]
						}
						query := new(dns.Msg)
						if err != nil || query.Unpack(wire) != nil {
							return
						}
						message := new(dns.Msg).SetReply(query)
						message.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(answer)}}
						wire, _ = message.Pack()
						if network == "tcp" {
							_ = netutils.WriteDNSFrame(peer, wire)
						} else {
							_, _ = peer.Write(wire)
						}
					}()
					return conn, nil
				},
			})
			upstream := &policy.Upstream{Scheme: policy.UpstreamScheme_TCP_UDP, Hostname: "192.0.2.53", Port: 53, Ip46: &netutils.Ip46{Ip4: netip.MustParseAddr("192.0.2.53")}}
			ask := func() (*plugin.DNSResponse, error) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				return exchangeForTest(ctx, request, upstream)
			}
			if response, err := ask(); err != nil || response.Cached {
				t.Fatalf("warm cache: %+v, %v", response, err)
			}
			if preparations["udp"] != 1 || preparations["tcp"] != 1 {
				t.Fatalf("each transport is prepared once, after the previous transport's I/O: %v", preparations)
			}
			warm = true
			started := time.Now()
			response, err := ask()
			t.Logf("warm request: %s, UDP dials=%d TCP dials=%d", time.Since(started), udp, tcp)
			if (err != nil) != test.wantError {
				t.Fatalf("unexpected result: %+v, %v", response, err)
			}
			if err == nil && (response.Cached != test.wantCached || response.MessageCopy().Answer[0].(*dns.A).A.String() != test.wantAnswer) {
				t.Fatalf("wrong cached policy answer: %+v", response)
			}
			if udp != test.wantUDP || tcp != test.wantTCP {
				t.Fatalf("dials: UDP=%d TCP=%d, want UDP=%d TCP=%d", udp, tcp, test.wantUDP, test.wantTCP)
			}
			stats := c.Report().(cache.Report)
			if test.wantCached && (stats.Hits != 1 || stats.Misses != 1) {
				t.Fatalf("each upstream query counts one lookup: %+v", stats)
			}
		})
	}
}

func TestFallbackRechecksPolicyAfterTransport(t *testing.T) {
	blocked := false
	denied := errors.New("TCP denied by updated routing policy")
	tcpChecks, dials := 0, 0
	request := plugin.NewDNSExchange(safetyRequest(dns.TypeA).DNSRequest, plugin.DNSExchangeOptions{
		SelectCaches: func(plugin.DNSPacket) []plugin.DNSUpstreamCache { return nil },
		RouteUpstream: func(_ context.Context, r *plugin.DNSExchange, upstream plugin.DNSUpstream) (*plugin.DNSExchange, error) {
			if upstream.Network == "tcp" {
				tcpChecks++
				if blocked {
					return nil, denied
				}
			}
			return r, nil
		},
		DialContext: func(_ context.Context, network, _, _ string) (net.Conn, error) {
			dials++
			if network != "udp" {
				t.Fatal("fallback used the policy from before the UDP attempt")
			}
			blocked = true
			return nil, net.ErrClosed
		},
	})
	upstream := &policy.Upstream{Scheme: policy.UpstreamScheme_TCP_UDP, Hostname: "192.0.2.53", Port: 53, Ip46: &netutils.Ip46{Ip4: netip.MustParseAddr("192.0.2.53")}}
	if _, err := exchangeForTest(t.Context(), request, upstream); !errors.Is(err, denied) || tcpChecks != 1 || dials != 1 {
		t.Fatalf("stale fallback decision: TCP checks=%d, dials=%d, err=%v", tcpChecks, dials, err)
	}
}

// Racing a hostname upstream's addresses is one upstream query: each cache
// records a single outcome, whichever address answers.
func TestRacedAddressesCountOneLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sections, err := config_parser.Parse("cache {}")
		if err != nil {
			t.Fatal(err)
		}
		configured, err := cache.Configure(plugin.Spec{Config: sections[0]})
		if err != nil {
			t.Fatal(err)
		}
		p, err := configured.Build(t.Context(), plugin.RuntimeServices{})
		if err != nil {
			t.Fatal(err)
		}
		c := p.(*cache.Cache)
		request := safetyRequest(dns.TypeA).WithHostHooks(0, nil, func(plugin.DNSPacket) []plugin.DNSUpstreamCache { return []plugin.DNSUpstreamCache{c} })
		var mu sync.Mutex
		dialed := make(map[string]int)
		request.DialContext = func(ctx context.Context, network, target, hostname string) (net.Conn, error) {
			mu.Lock()
			dialed[target]++
			mu.Unlock()
			// The first address never answers, so the race reaches the other.
			if target == "[2001:db8::53]:53" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			conn, peer := net.Pipe()
			go func() {
				defer peer.Close()
				wire := make([]byte, 4096)
				n, err := peer.Read(wire)
				query := new(dns.Msg)
				if err != nil || query.Unpack(wire[:n]) != nil {
					return
				}
				message := new(dns.Msg).SetReply(query)
				message.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("198.51.100.1")}}
				wire, _ = message.Pack()
				_, _ = peer.Write(wire)
			}()
			return conn, nil
		}
		upstream := &policy.Upstream{Scheme: policy.UpstreamScheme_UDP, Hostname: "dns.example", Port: 53,
			Ip46: &netutils.Ip46{Ip4: netip.MustParseAddr("192.0.2.53"), Ip6: netip.MustParseAddr("2001:db8::53")}}
		for i, wantCached := range []bool{false, true} {
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			response, err := exchangeForTest(ctx, request, upstream)
			cancel()
			if err != nil || response.Cached != wantCached {
				t.Fatalf("query %d: %+v, %v", i, response, err)
			}
			mu.Lock()
			raced := dialed["192.0.2.53:53"] != 0 && dialed["[2001:db8::53]:53"] != 0
			mu.Unlock()
			if i == 0 && !raced {
				t.Fatal("the first query did not race both addresses")
			}
		}
		if stats := c.Report().(cache.Report); stats.Hits != 1 || stats.Misses != 1 {
			t.Fatalf("raced addresses counted %+v, want one miss and one hit", stats)
		}
	})
}
