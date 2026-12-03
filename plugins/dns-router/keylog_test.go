// SPDX-License-Identifier: AGPL-3.0-only

package dnsrouter

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/common/netutils"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/config_parser"
	policy "github.com/daeuniverse/dae/plugins/dns-router/policy"
	dns "github.com/miekg/dns"
)

func TestBuildRouterStoresTLSKeyLogService(t *testing.T) {
	mgr := keylog.New()
	defer mgr.Close()

	conf := policy.Config{}
	conf.Routing.Request.Fallback = &config_parser.Function{Name: "asis"}
	conf.Routing.Response.Fallback = &config_parser.Function{Name: "accept"}

	built, err := buildRouter(conf, 0, plugin.RuntimeServices{
		TLSKeyLog: mgr.PluginKeyLogFunc(),
	})
	if err != nil {
		t.Fatalf("buildRouter: %v", err)
	}
	router, ok := built.(*Router)
	if !ok {
		t.Fatalf("unexpected plugin type %T", built)
	}
	defer router.Close()
	upstream := &policy.Upstream{Scheme: policy.UpstreamScheme_TLS, Hostname: "dns.example"}
	if router.keyLogWriter(upstream) != nil {
		t.Fatal("expected nil keylog writer when keylog is disabled")
	}
	if err := mgr.Configure(keylog.Config{RingCapacity: keylog.DefaultRingCapacity, Enabled: true, Legs: keylog.LegProxyOutbound}); err != nil {
		t.Fatalf("configure unrelated leg: %v", err)
	}
	if router.keyLogWriter(upstream) != nil {
		t.Fatal("expected nil keylog writer when dns_upstream leg is disabled")
	}
	if err := mgr.Configure(keylog.Config{RingCapacity: keylog.DefaultRingCapacity, Enabled: true, Legs: keylog.LegDNSUpstream}); err != nil {
		t.Fatalf("configure dns_upstream leg: %v", err)
	}
	if router.keyLogWriter(upstream) == nil {
		t.Fatal("expected non-nil keylog writer from RuntimeServices.TLSKeyLog when dns_upstream is enabled")
	}
}

func TestDNSRouterEncryptedTransportsEmitKeyLog(t *testing.T) {
	for _, scheme := range []policy.UpstreamScheme{"tls", "https", "quic", "h3"} {
		t.Run(string(scheme), func(t *testing.T) {
			mgr, err := keylog.NewManager(keylog.Config{RingCapacity: keylog.DefaultRingCapacity,
				Enabled: true,
				Legs:    keylog.LegDNSUpstream,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer mgr.Close()

			answer := func(query *dns.Msg) *dns.Msg {
				response := new(dns.Msg).SetReply(query)
				rr, _ := dns.NewRR(query.Question[0].Name + " 60 IN A 192.0.2.17")
				response.Answer = []dns.RR{rr}
				return response
			}
			address := exchangeServer(t, scheme, answer)
			upstream := &policy.Upstream{
				Scheme:   scheme,
				Hostname: "example.com",
				Port:     address.Port(),
				Path:     "/dns-query",
				Ip46:     &netutils.Ip46{Ip4: address.Addr()},
			}

			request := safetyRequest(dns.TypeA)
			request.DialContext = func(ctx context.Context, network, target, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, target)
			}
			request.ListenPacket = func(ctx context.Context, _, _ string) (net.PacketConn, error) {
				return (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
			}

			r := &Router{tlsKeyLog: mgr.PluginKeyLogFunc()}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			filter := keylog.StreamFilter{Leg: keylog.LegDNSUpstream, Hosts: []string{"example.com"}}
			live, err := mgr.Subscribe(ctx, filter)
			if err != nil {
				t.Fatal(err)
			}
			defer live.Close()

			resp, err := r.exchange(ctx, request, upstream, "", "")
			if err != nil || resp == nil {
				t.Fatalf("exchange(%s) failed: %v", scheme, err)
			}

			filter.Backfill = true
			replay, err := mgr.Subscribe(ctx, filter)
			if err != nil {
				t.Fatal(err)
			}
			defer replay.Close()
			for _, subscription := range []*keylog.Subscription{live, replay} {
				event := nextDNSKeylogLine(t, ctx, subscription.Events())
				if event.Meta.Host != "example.com" || event.Leg != keylog.LegDNSUpstream {
					t.Fatalf("wrong DNS %s keylog metadata: host=%q leg=%s", scheme, event.Meta.Host, event.Leg)
				}
				if !strings.HasPrefix(string(event.Line), "CLIENT_HANDSHAKE_TRAFFIC_SECRET ") &&
					!strings.HasPrefix(string(event.Line), "CLIENT_RANDOM ") {
					t.Fatalf("DNS %s exchange did not record the first client keylog line", scheme)
				}
			}
		})
	}
}

func nextDNSKeylogLine(t *testing.T, ctx context.Context, events <-chan keylog.StreamEvent) keylog.StreamEvent {
	t.Helper()
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatal("keylog stream closed before a line arrived")
			}
			if ev.Type == keylog.StreamEventLine {
				return ev
			}
		case <-ctx.Done():
			t.Fatal("no matching DNS keylog line")
		}
	}
}
