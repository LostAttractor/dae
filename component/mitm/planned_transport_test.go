// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/component/plugin"
)

func TestPlannedTransportKeylogUsesTLSUpstreamTarget(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(upstream.Close)
	cfg := keylog.Config{Legs: keylog.LegMITMUpstream, RingCapacity: 8}
	manager, err := keylog.NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	host := testHost(t, Options{KeyLog: manager, UpstreamTLSConfig: &tls.Config{InsecureSkipVerify: true}})
	plan := testUpstream(func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
	})
	forward := host.connectionTransportWithKeyLog("https", plugin.Flow{Host: "original.test", Port: 443}, plan, false, keylog.ConnMeta{
		FlowID: 42, ConnID: "intercepted", Host: "original.test", Peer: "192.0.2.1:443",
	})
	defer forward.close()
	auxiliary, closeAuxiliary := host.RoutedHTTPClient(plan)
	defer closeAuxiliary()
	send := func(t *testing.T, ctx context.Context, name string, request func(*http.Request) (*http.Response, error)) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+name+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = "business.test"
		resp, err := request(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	configure := func(enabled bool) {
		t.Helper()
		cfg.Enabled = enabled
		if err := manager.Configure(cfg); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"original.test", "rewritten.test"} {
		send(t, t.Context(), name, forward.RoundTrip)
		send(t, t.Context(), name, auxiliary.Do)
	}
	for _, transport := range []*plannedTransport{forward, auxiliary.Transport.(*plannedTransport)} {
		if len(transport.pools) != 1 {
			t.Fatal("disabled keylog split the upstream route pool by target")
		}
		for _, pool := range transport.pools {
			if pool.transport.(*http.Transport).TLSClientConfig.KeyLogWriter != nil {
				t.Fatal("disabled upstream pool installed a keylog writer")
			}
		}
	}
	configure(true)

	for _, tc := range []struct {
		name string
		send func(*http.Request) (*http.Response, error)
		meta keylog.ConnMeta
	}{
		{"original.test", forward.RoundTrip, keylog.ConnMeta{Host: "original.test", Peer: "192.0.2.1:443", FlowID: 42, ConnID: "intercepted"}},
		{"rewritten.test", forward.RoundTrip, keylog.ConnMeta{Host: "rewritten.test", FlowID: 42, ConnID: "intercepted"}},
		{"auxiliary.test", auxiliary.Do, keylog.ConnMeta{Host: "auxiliary.test"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			send(t, ctx, tc.name, tc.send)
			sub, err := manager.Subscribe(ctx, keylog.StreamFilter{Hosts: []string{tc.name}, Backfill: true})
			if err != nil {
				t.Fatal(err)
			}
			defer sub.Close()
			for {
				select {
				case event, ok := <-sub.Events():
					if !ok {
						t.Fatal("keylog stream closed before a matching entry")
					}
					if event.Type == keylog.StreamEventLine {
						if event.Meta != tc.meta {
							t.Fatalf("upstream entry metadata = %+v, want %+v", event.Meta, tc.meta)
						}
						return
					}
				case <-ctx.Done():
					t.Fatal("no keylog entry matched the upstream TLS host")
				}
			}
		})
	}
	configure(false)
	send(t, t.Context(), "rewritten.test", forward.RoundTrip)
	if got := manager.Status().Handshakes; got != 3 {
		t.Fatalf("disabled request changed the handshake count to %d", got)
	}
	for _, pool := range forward.pools {
		pool.transport.(*http.Transport).CloseIdleConnections()
	}
	configure(true)
	send(t, t.Context(), "rewritten.test", forward.RoundTrip)
	if got := manager.Status().Handshakes; got != 4 {
		t.Fatalf("re-enabled pool did not record its next handshake: count %d", got)
	}
}

func TestPlannedTransportClosesUnsentBody(t *testing.T) {
	for _, tc := range []struct {
		name   string
		plan   UpstreamPlanner
		closed bool
	}{
		{name: "missing planner"},
		{name: "planner failure", plan: func(*http.Request) (UpstreamPlan, error) {
			return UpstreamPlan{}, errors.New("no outbound available")
		}},
		{name: "incomplete plan", plan: func(*http.Request) (UpstreamPlan, error) {
			return UpstreamPlan{Key: "route"}, nil
		}},
		{name: "closed", plan: testUpstream((&net.Dialer{}).DialContext), closed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testHost(t, Options{}).plannedTransport(tc.plan, false)
			defer p.close()
			if tc.closed {
				p.close()
			}
			body := &replayCountedBody{Reader: strings.NewReader("upload")}
			r, _ := http.NewRequest("POST", "https://example.com/", body)
			if _, err := p.RoundTrip(r); err == nil {
				t.Fatal("forwarded without an available upstream plan")
			}
			if body.reads != 0 || body.closes != 1 {
				t.Fatalf("unsent body: read=%d closed=%d", body.reads, body.closes)
			}
		})
	}
}

func TestPlannedTransportConcurrentResponseCleanup(t *testing.T) {
	for _, evicted := range []bool{false, true} {
		t.Run(fmt.Sprintf("evicted=%t", evicted), func(t *testing.T) {
			for range 100 {
				var closes atomic.Int32
				pool := &routePool{refs: 2, used: 1} // Cache and an active response.
				p := &plannedTransport{
					pools: map[routePoolKey]*routePool{{key: "active"}: pool},
					owned: map[*routePool]func(){pool: func() { closes.Add(1) }},
				}
				if evicted {
					delete(p.pools, routePoolKey{key: "active"})
					if closePool := p.releaseLocked(pool); closePool != nil {
						t.Fatal("eviction closed an active response")
					}
				}
				// net/http permits Body.Close concurrently with Body.Read. An
				// empty body lets both reach the pool release at the same time.
				body := &plannedResponseBody{ReadCloser: http.NoBody, transport: p, pool: pool}
				start := make(chan struct{})
				var done sync.WaitGroup
				for _, finish := range []func(){p.close, p.close, func() { _, _ = body.Read(make([]byte, 1)) }, func() { _ = body.Close() }} {
					done.Go(func() { <-start; finish() })
				}
				close(start)
				done.Wait()
				if got := closes.Load(); got != 1 {
					t.Fatalf("pool closed %d times", got)
				}
			}
		})
	}
}

func TestHTTP3PoolEvictionPreservesActiveResponses(t *testing.T) {
	authority, roots := http3TestAuthority(t)
	finish := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(finish) }) }
	defer release()
	upstream := http3TestUpstream(t, authority.TLSConfig("example.com"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/active" {
			fmt.Fprint(w, "before ")
			_ = http.NewResponseController(w).Flush()
			select {
			case <-finish:
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprint(w, "after")
	}))
	host := testHost(t, Options{UpstreamTLSConfig: &tls.Config{RootCAs: roots}})
	transport := host.plannedTransport(func(r *http.Request) (UpstreamPlan, error) {
		return UpstreamPlan{Key: r.URL.Path, DialPacket: func(ctx context.Context, _ string) (net.PacketConn, net.Addr, error) {
			conn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
			return conn, upstream, err
		}}, nil
	}, true)
	defer transport.close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	request := func(path string) *http.Response {
		t.Helper()
		r, _ := http.NewRequestWithContext(ctx, "GET", "https://example.com/"+path, nil)
		response, err := transport.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	active := request("active")
	defer active.Body.Close()
	// Each new route uses its own pool; the original active pool is retired.
	for i := range 33 {
		response := request(fmt.Sprint(i))
		_, err := io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	release()
	body, err := io.ReadAll(active.Body)
	if err != nil || string(body) != "before after" {
		t.Fatalf("eviction aborted an active stream: %q, %v", body, err)
	}
}

func TestPlannedTransportPreservesUpgradeBody(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buffer, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = buffer.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
		_ = buffer.Flush()
		_, _ = io.Copy(conn, conn)
	})}
	defer server.Close()
	go server.Serve(listener)
	host := testHost(t, Options{})
	transport := host.plannedTransport(testUpstream((&net.Dialer{}).DialContext), false)
	defer transport.close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	request, _ := http.NewRequestWithContext(ctx, "GET", "http://"+listener.Addr().String(), nil)
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "test")
	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, ok := response.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatal("upgrade body lost write access")
	}
	if _, err := io.Copy(body, strings.NewReader("echo")); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 4)
	if _, err := io.ReadFull(body, data); err != nil || string(data) != "echo" {
		t.Fatalf("upgrade echo=%q, %v", data, err)
	}
}

func TestUpgradeReadEOFRetainsPool(t *testing.T) {
	releases := 0
	pool := &routePool{refs: 1}
	p := &plannedTransport{owned: map[*routePool]func(){pool: func() { releases++ }}}
	body := &plannedReadWriteBody{plannedResponseBody: &plannedResponseBody{ReadCloser: io.NopCloser(strings.NewReader("tail")), transport: p, pool: pool}, Writer: io.Discard}
	data, err := io.ReadAll(body)
	if err != nil || string(data) != "tail" || releases != 0 {
		t.Fatalf("read=%q err=%v releases=%d", data, err, releases)
	}
	if err := body.CloseWrite(); err != errors.ErrUnsupported {
		t.Fatalf("unsupported CloseWrite=%v", err)
	}
	if releases != 0 {
		t.Fatal("half-close released active upgrade")
	}
	body.Close()
	if releases != 1 {
		t.Fatalf("closed upgrade releases=%d", releases)
	}
}

func TestHTTP3RouteRaceWaitsForHandshakeAndSendsOnce(t *testing.T) {
	authority, roots := http3TestAuthority(t)
	var requests atomic.Int32
	upstream := http3TestUpstream(t, authority.TLSConfig("example.com"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "once" {
			t.Errorf("body=%q err=%v", body, err)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	blackhole := http3TestPacketConn(t)
	var dials atomic.Int32
	plan := func(key string, peer net.Addr) UpstreamPlan {
		return UpstreamPlan{Key: key, DialPacket: func(ctx context.Context, _ string) (net.PacketConn, net.Addr, error) {
			dials.Add(1)
			conn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
			return conn, peer, err
		}}
	}
	host := testHost(t, Options{UpstreamTLSConfig: &tls.Config{RootCAs: roots}})
	transport := host.plannedTransport(func(*http.Request) (UpstreamPlan, error) {
		first := plan("IPv6", blackhole.LocalAddr())
		first.Next = func(context.Context) (UpstreamPlan, error) { return plan("IPv4", upstream), nil }
		return first, nil
	}, true)
	defer transport.close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	body := &replayCountedBody{Reader: strings.NewReader("once")}
	request, _ := http.NewRequestWithContext(ctx, "POST", "https://example.com/", body)
	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if requests.Load() != 1 || dials.Load() != 2 || body.closes != 1 {
		t.Fatalf("requests=%d packet dials=%d body closes=%d", requests.Load(), dials.Load(), body.closes)
	}
	var clients sync.WaitGroup
	for range 4 {
		clients.Go(func() {
			request, _ := http.NewRequestWithContext(ctx, "POST", "https://example.com/", strings.NewReader("once"))
			response, err := transport.RoundTrip(request)
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
		})
	}
	clients.Wait()
	if requests.Load() != 5 {
		t.Fatalf("concurrent POST requests=%d, want 5", requests.Load())
	}
}
