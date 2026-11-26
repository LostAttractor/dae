// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

func TestHTTPPolicyOverridesRetainedOutbound(t *testing.T) {
	var directDials, proxyDials atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	defer server.Close()
	dial := func(ctx context.Context, _, address string) (net.Conn, error) {
		if address != "192.0.2.20:80" {
			t.Errorf("original target lost: %s", address)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	plane, _, param := newHTTPRequestRouteTest(t, "sip(192.0.2.10) -> proxy(mark:91)", mitmRoutingPlugin("original.example"), dial)
	plane.outbounds[0] = downloadTestGroup(t, "direct", func(ctx context.Context, network, address string) (net.Conn, error) {
		directDials.Add(1)
		return dial(ctx, network, address)
	})
	plane.outbounds[2] = downloadTestGroup(t, "proxy", func(ctx context.Context, network, address string) (net.Conn, error) {
		proxyDials.Add(1)
		return dial(ctx, network, address)
	})
	// Avoid real marked sockets in the test while retaining mark in the plan.
	plane.soMarkFromDae = 91
	retained, err := plane.selectRoutedAddress(t.Context(), "tcp", param.Src, *param.routingResult, param.Domain, param.Dest)
	if err != nil {
		t.Fatal(err)
	}
	before := *param.routingResult
	planner := &httpRoutePlanner{plane: plane, network: "tcp", original: httpTarget{host: param.Domain, port: 80},
		source: param.Src, destination: param.Dest, identity: before, retained: retained}
	client, closeClient := mitm.NewRoutedHTTPClient(planner.plan)
	defer closeClient()
	for _, policy := range []string{"", "DIRECT", "proxy", "DIRECT", "missing", "REJECT"} {
		ctx := plugin.WithHTTPPolicy(t.Context(), policy)
		option, err := planner.originalRoute(ctx)
		if policy == "missing" {
			if err == nil {
				t.Fatal("unknown policy selected an outbound")
			}
			continue
		}
		if policy == "REJECT" {
			if _, blocked := errors.AsType[*routeBlocked](err); !blocked {
				t.Fatalf("REJECT policy selected an outbound: %+v %v", option, err)
			}
		} else if err != nil || option.Mark != 91 || option.DialTarget != "192.0.2.20:80" {
			t.Fatalf("policy=%s changed address or mark: %+v %v", policy, option, err)
		}
		request, _ := http.NewRequestWithContext(t.Context(), "GET", "http://original.example/", nil)
		var response *http.Response
		if policy == "" {
			response, err = client.Do(request)
		} else {
			response, err = client.Transport.(plugin.PolicyTransport).RoundTripPolicy(request, policy)
		}
		if policy == "REJECT" {
			if err == nil {
				t.Fatal("REJECT policy dialed upstream")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	if directDials.Load() != 1 || proxyDials.Load() != 1 || *param.routingResult != before || retained.Outbound.Name != "proxy" {
		t.Fatalf("policy pool or ingress changed: direct=%d proxy=%d retained=%s", directDials.Load(), proxyDials.Load(), retained.Outbound.Name)
	}
}

func TestHTTPPolicyKeepsDestinationPredicates(t *testing.T) {
	unused := downloadTestDialer(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed })
	plane, _, param := newHTTPRequestRouteTest(t, "", mitmRoutingPlugin("original.example"), unused)
	prepared := prepareFlowRulesForTest(t, "sip(192.0.2.10) && dip(192.0.2.20) && dport(80) -> dnat(198.51.100.9)", "dip(198.51.100.9) -> proxy(mark:91)")
	plane.routingMatcher, _ = routingMatcherForTest(t, prepared)
	plane.soMarkFromDae = 91
	ctx := plugin.WithHTTPPolicy(t.Context(), "DIRECT")
	for _, test := range []struct {
		source, destination, want string
		mark                      uint32
	}{
		{"192.0.2.10:5000", "192.0.2.20:80", "198.51.100.9:80", 91},
		{"192.0.2.11:5000", "192.0.2.20:80", "192.0.2.20:80", 0},
		{"192.0.2.10:5000", "192.0.2.20:443", "192.0.2.20:443", 0},
	} {
		option, err := plane.selectHTTPAddress(ctx, "tcp", netip.MustParseAddrPort(test.source), *param.routingResult, param.Domain, netip.MustParseAddrPort(test.destination))
		if err != nil || option.DialTarget != test.want || option.Mark != test.mark || !option.Direct {
			t.Fatalf("policy changed destination filtering: %+v, %v", option, err)
		}
	}
}

func TestHTTPPolicyDoesNotFallBackFromUnavailableGroup(t *testing.T) {
	unused := downloadTestDialer(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed })
	plane, _, param := newHTTPRequestRouteTest(t, "", mitmRoutingPlugin("original.example"), unused)
	options := &dialer.GlobalOption{}
	d := dialer.NewDialer(netproxy.NewRuntime(netproxy.Layer{Data: unused}), options, &dialer.Property{Name: "unavailable"}, true, "")
	group := outbound.NewDialerGroup(options, "unavailable", outbound.GroupKindSelector,
		[]*dialer.Dialer{d}, []*dialer.Annotation{{}}, dialer.DialerSelectionPolicy{})
	t.Cleanup(func() { _ = group.Close() })
	plane.outbounds[2] = group
	ctx := plugin.WithHTTPPolicy(t.Context(), "unavailable")
	option, err := plane.selectHTTPAddress(ctx, "tcp", param.Src, *param.routingResult, param.Domain, param.Dest)
	if !errors.Is(err, outbound.ErrNoAliveDialer) || option != nil {
		t.Fatalf("unavailable policy fell back to another outbound: %+v, %v", option, err)
	}
}

func TestWorkerTransportInsecureAndPolicyComposition(t *testing.T) {
	newDial := func(outbound string) func(context.Context, string, string) (net.Conn, error) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, outbound+":"+r.URL.Path)
		}))
		t.Cleanup(server.Close)
		return func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		}
	}
	dial, proxyDial := newDial("direct"), newDial("proxy")
	var proxyDials atomic.Int32
	plane, _, _ := newHTTPRequestRouteTest(t, "", mitmRoutingPlugin("untrusted.example"), dial)
	plane.outbounds[0] = downloadTestGroup(t, "direct", dial)
	plane.outbounds[2] = downloadTestGroup(t, "proxy", func(ctx context.Context, network, address string) (net.Conn, error) {
		proxyDials.Add(1)
		return proxyDial(ctx, network, address)
	})

	rt := NewRuntime()
	t.Cleanup(func() { _ = rt.Close() })
	rt.mu.Lock()
	rt.current = plane
	rt.mu.Unlock()

	client, closeClient := rt.NewWorkerClient()
	defer closeClient()

	newReq := func(path string) *http.Request {
		req, err := http.NewRequestWithContext(t.Context(), "GET", "https://192.0.2.20"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}

	// Verified request must fail against self-signed TLS server, even if ctx
	// carries raw WithHTTPInsecure(ctx, true) without InsecureRoundTripper.
	if resp, err := client.Do(newReq("/verified-1")); err == nil {
		resp.Body.Close()
		t.Fatal("verified worker request succeeded against untrusted certificate")
	}
	rawInsecureReq := newReq("/verified-ctx-insecure")
	rawInsecureReq = rawInsecureReq.WithContext(plugin.WithHTTPInsecure(rawInsecureReq.Context(), true))
	if resp, err := client.Do(rawInsecureReq); err == nil {
		resp.Body.Close()
		t.Fatal("worker RoundTrip honored raw WithHTTPInsecure context")
	}
	if resp, err := plugin.PolicyRoundTripper(client.Transport, "proxy").RoundTrip(rawInsecureReq); err == nil {
		resp.Body.Close()
		t.Fatal("worker PolicyRoundTripper without InsecureRoundTripper honored raw WithHTTPInsecure context")
	}

	// Insecure + policy (both orders) must succeed via the selected policy.
	composedA, err := plugin.InsecureRoundTripper(plugin.PolicyRoundTripper(client.Transport, "proxy"))
	if err != nil {
		t.Fatalf("Insecure(Policy): %v", err)
	}
	resp, err := composedA.RoundTrip(newReq("/a"))
	if err != nil {
		t.Fatalf("Insecure(Policy).RoundTrip: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "proxy:/a" {
		t.Fatalf("Insecure(Policy) body = %q, err = %v", body, err)
	}

	insecureRT, err := plugin.InsecureRoundTripper(client.Transport)
	if err != nil {
		t.Fatalf("InsecureRoundTripper: %v", err)
	}
	resp, err = plugin.PolicyRoundTripper(insecureRT, "proxy").RoundTrip(newReq("/b"))
	if err != nil {
		t.Fatalf("Policy(Insecure).RoundTrip: %v", err)
	}
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "proxy:/b" {
		t.Fatalf("Policy(Insecure) body = %q, err = %v", body, err)
	}

	// The same proxy policy must use a verified connection after warming the insecure pool.
	before := proxyDials.Load()
	if resp, err := plugin.PolicyRoundTripper(client.Transport, "proxy").RoundTrip(newReq("/verified-2")); err == nil {
		resp.Body.Close()
		t.Fatal("verified worker request reused insecure pool")
	}
	if proxyDials.Load() <= before {
		t.Fatal("verified worker request did not dial the proxy")
	}
}
