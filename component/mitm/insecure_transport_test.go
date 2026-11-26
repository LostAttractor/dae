// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	localca "github.com/daeuniverse/dae/component/ca"
	"github.com/daeuniverse/dae/component/plugin"
)

func TestPlannedTransportInsecurePoolIsolation(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok:"+r.URL.Path)
	}))
	defer upstream.Close()

	var dials atomic.Int32
	var seenPolicies []string
	sharedTLS := &tls.Config{}
	host := testHost(t, Options{UpstreamTLSConfig: sharedTLS})
	transport := host.plannedTransport(func(r *http.Request) (UpstreamPlan, error) {
		seenPolicies = append(seenPolicies, plugin.HTTPPolicy(r.Context()))
		return UpstreamPlan{
			Key: "shared-route",
			Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				dials.Add(1)
				return (&net.Dialer{}).DialContext(ctx, "tcp", upstream.Listener.Addr().String())
			},
		}, nil
	}, false)
	defer transport.close()

	newReq := func(path string) *http.Request {
		req, err := http.NewRequestWithContext(t.Context(), "GET", "https://untrusted.example"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}

	// 1. Verified request must fail against untrusted certificate, even when
	// the request context carries WithHTTPInsecure(ctx, true).
	if resp, err := transport.RoundTrip(newReq("/verified-1")); err == nil {
		resp.Body.Close()
		t.Fatal("verified request unexpectedly succeeded against untrusted certificate")
	}
	ctxInsecureReq := newReq("/ctx-insecure-1")
	ctxInsecureReq = ctxInsecureReq.WithContext(plugin.WithHTTPInsecure(ctxInsecureReq.Context(), true))
	if resp, err := transport.RoundTrip(ctxInsecureReq); err == nil {
		resp.Body.Close()
		t.Fatal("RoundTrip honored raw WithHTTPInsecure context without InsecureRoundTripper")
	}
	if resp, err := plugin.PolicyRoundTripper(transport, "proxy-strict").RoundTrip(ctxInsecureReq); err == nil {
		resp.Body.Close()
		t.Fatal("PolicyRoundTripper without InsecureRoundTripper honored raw WithHTTPInsecure context")
	}

	// 2. Insecure request succeeds and warms the insecure pool.
	insecureRT, err := plugin.InsecureRoundTripper(transport)
	if err != nil {
		t.Fatalf("InsecureRoundTripper: %v", err)
	}
	resp, err := insecureRT.RoundTrip(newReq("/insecure-1"))
	if err != nil {
		t.Fatalf("insecure request 1 failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok:/insecure-1" {
		t.Fatalf("insecure body = %q", body)
	}
	dialsAfterFirstInsecure := dials.Load()

	// 3. Second insecure request reuses the keep-alive socket in the insecure pool.
	resp, err = insecureRT.RoundTrip(newReq("/insecure-2"))
	if err != nil {
		t.Fatalf("insecure request 2 failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok:/insecure-2" {
		t.Fatalf("insecure body 2 = %q", body)
	}
	if dials.Load() != dialsAfterFirstInsecure {
		t.Fatalf("insecure pool did not reuse keep-alive connection: dials %d -> %d", dialsAfterFirstInsecure, dials.Load())
	}

	// 4. Subsequent verified request for the exact same route key MUST STILL FAIL
	// and never reuse the insecure keep-alive connection (even with WithHTTPInsecure on ctx).
	if resp, err := transport.RoundTrip(newReq("/verified-2")); err == nil {
		resp.Body.Close()
		t.Fatal("verified request reused insecure connection pool")
	}
	ctxInsecureAfter := newReq("/ctx-insecure-2")
	ctxInsecureAfter = ctxInsecureAfter.WithContext(plugin.WithHTTPInsecure(ctxInsecureAfter.Context(), true))
	if resp, err := transport.RoundTrip(ctxInsecureAfter); err == nil {
		resp.Body.Close()
		t.Fatal("RoundTrip with raw WithHTTPInsecure reused insecure connection pool")
	}
	if sharedTLS.InsecureSkipVerify {
		t.Fatal("shared UpstreamTLSConfig was mutated to InsecureSkipVerify=true")
	}

	// 5. Verify both composition orders with PolicyRoundTripper work end-to-end.
	seenPolicies = nil
	composedA, err := plugin.InsecureRoundTripper(plugin.PolicyRoundTripper(transport, "proxy-a"))
	if err != nil {
		t.Fatalf("Insecure(Policy): %v", err)
	}
	resp, err = composedA.RoundTrip(newReq("/composed-a"))
	if err != nil {
		t.Fatalf("Insecure(Policy).RoundTrip: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	composedB := plugin.PolicyRoundTripper(insecureRT, "proxy-b")
	resp, err = composedB.RoundTrip(newReq("/composed-b"))
	if err != nil {
		t.Fatalf("Policy(Insecure).RoundTrip: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	if len(seenPolicies) != 2 || seenPolicies[0] != "proxy-a" || seenPolicies[1] != "proxy-b" {
		t.Fatalf("composed policies = %v, want [proxy-a proxy-b]", seenPolicies)
	}
}

func TestMITMForwardingIgnoresRequestContextHTTPInsecure(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		fmt.Fprint(w, "upstream:"+r.URL.Path)
	}))
	defer upstream.Close()

	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", upstream.Listener.Addr().String())
	}
	var auxStrictErr, auxInsecureErr error
	var auxInsecureBody string
	nativePlugin := &testPlugin{
		plan: plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: testScope("untrusted.example")}}},
		wrap: func(_ plugin.Flow, next plugin.Handler) plugin.Handler {
			return func(e *plugin.Exchange) (*plugin.Response, error) {
				switch e.Request.Head.URL.Path {
				case "/mitm-with-insecure-ctx":
					// A native Go plugin attaching WithHTTPInsecure(ctx, true) to the
					// business request MUST NOT disable upstream TLS verification.
					e.Request.WithContext(plugin.WithHTTPInsecure(e.Request.Head.Context(), true))
					return next(e)
				case "/aux-client":
					// (1) Auxiliary client without InsecureRoundTripper still rejects untrusted cert
					// even when context carries WithHTTPInsecure(ctx, true).
					strictReq, _ := http.NewRequestWithContext(plugin.WithHTTPInsecure(e.Request.Head.Context(), true), "GET", "https://untrusted.example/aux-strict", nil)
					if resp, err := e.Client.Do(strictReq); err == nil {
						resp.Body.Close()
					} else {
						auxStrictErr = err
					}
					// (2) Explicit InsecureRoundTripper succeeds.
					irt, err := plugin.InsecureRoundTripper(e.Client.Transport)
					if err != nil {
						auxInsecureErr = err
						return e.NewResponse(response("err")), nil
					}
					insecReq, _ := http.NewRequestWithContext(e.Request.Head.Context(), "GET", "https://untrusted.example/aux-insecure", nil)
					resp, err := irt.RoundTrip(insecReq)
					if err != nil {
						auxInsecureErr = err
						return e.NewResponse(response("err")), nil
					}
					data, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					auxInsecureBody = string(data)
					return e.NewResponse(response("aux-done")), nil
				default:
					return next(e)
				}
			}
		},
	}

	host := testHost(t, Options{Authority: &localca.Authority{}}, Instance{ID: "native", Type: "test", Plugin: nativePlugin, Plan: nativePlugin.plan})
	handler, closeHandler := host.Handler("https", "untrusted.example", 443, testUpstream(dial))
	defer closeHandler()

	// (a) Normal MITM forwarding with WithHTTPInsecure(ctx, true) rejects untrusted upstream cert.
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "https://untrusted.example/mitm-with-insecure-ctx", nil))
	if w.Code != http.StatusBadGateway || upstreamHits.Load() != 0 {
		t.Fatalf("MITM request with WithHTTPInsecure succeeded: status=%d hits=%d", w.Code, upstreamHits.Load())
	}

	// (b) Explicit InsecureRoundTripper on auxiliary client succeeds while raw ctx fails.
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "https://untrusted.example/aux-client", nil))
	if w.Code != http.StatusOK || auxStrictErr == nil || auxInsecureErr != nil || auxInsecureBody != "upstream:/aux-insecure" {
		t.Fatalf("aux client: status=%d strictErr=%v insecureErr=%v body=%q", w.Code, auxStrictErr, auxInsecureErr, auxInsecureBody)
	}
	hitsAfterAux := upstreamHits.Load()

	// (d) After auxiliary insecure pool is warm, normal MITM forwarding STILL rejects untrusted cert.
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "https://untrusted.example/mitm-with-insecure-ctx", nil))
	if w.Code != http.StatusBadGateway || upstreamHits.Load() != hitsAfterAux {
		t.Fatalf("MITM request after aux insecure succeeded: status=%d hits=%d->%d", w.Code, hitsAfterAux, upstreamHits.Load())
	}
}

type addrConn struct {
	net.Conn
	local, remote net.Addr
}

func (c addrConn) LocalAddr() net.Addr  { return c.local }
func (c addrConn) RemoteAddr() net.Addr { return c.remote }

func TestTCPServeConnPopulatesAndUnmapsFlowAddresses(t *testing.T) {
	mappedSrc := netip.MustParseAddrPort("[::ffff:192.0.2.10]:50000")
	mappedDst := netip.MustParseAddrPort("[::ffff:198.51.100.20]:80")
	wantSrc := netip.MustParseAddrPort("192.0.2.10:50000")
	wantDst := netip.MustParseAddrPort("198.51.100.20:80")

	for _, tc := range []struct {
		name string
		flow plugin.Flow
	}{
		{
			name: "prepopulated_mapped",
			flow: plugin.Flow{Host: "example.test", Port: 80, Source: mappedSrc, Destination: mappedDst},
		},
		{
			name: "fallback_conn_addrs",
			flow: plugin.Flow{Host: "example.test", Port: 80},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotCh := make(chan plugin.Flow, 1)
			capture := &testPlugin{
				plan: plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: plugin.Scope{{Host: "example.test", Ports: []uint16{80}}}}}},
				wrap: func(flow plugin.Flow, _ plugin.Handler) plugin.Handler {
					return func(e *plugin.Exchange) (*plugin.Response, error) {
						gotCh <- flow
						return e.NewResponse(response("ok")), nil
					}
				},
			}
			host := testHost(t, Options{Authority: &localca.Authority{}}, Instance{ID: "capture", Type: "test", Plugin: capture, Plan: capture.plan})
			serverSide, clientSide := net.Pipe()
			wrapped := addrConn{
				Conn:   serverSide,
				remote: net.TCPAddrFromAddrPort(mappedSrc),
				local:  net.TCPAddrFromAddrPort(mappedDst),
			}
			done := make(chan error, 1)
			go func() {
				done <- host.ServeConn(wrapped, tc.flow, nil)
			}()
			_, err := io.WriteString(clientSide, "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(clientSide), nil)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			clientSide.Close()
			if err := <-done; err != nil {
				t.Fatalf("ServeConn: %v", err)
			}
			got := <-gotCh
			if got.Source != wantSrc || got.Destination != wantDst {
				t.Fatalf("flow addresses = (%v, %v), want (%v, %v)", got.Source, got.Destination, wantSrc, wantDst)
			}
		})
	}
}
