// SPDX-License-Identifier: AGPL-3.0-only

// Package mitmtest provides local HTTPS fixtures for MITM integration tests.
package mitmtest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	localca "github.com/daeuniverse/dae/component/ca"
	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/internal/testutil"
	"github.com/daeuniverse/dae/internal/testutil/https"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

// HTTP describes a local upstream and the origin visible to the client and
// plugin. Custom upstream planners can use Upstream as their wire destination.
type HTTP struct {
	Authority *localca.Authority
	Roots     *x509.CertPool
	Upstream  net.Addr
	URL       string
	name      string
	major     int
}

// NewHTTP starts a TLS upstream that checks the protocol used by each request.
// name is the hostname that the MITM host will serve, with the HTTPS default port.
func NewHTTP(t testing.TB, major int, name string, originIP netip.Addr, handler http.Handler) *HTTP {
	t.Helper()
	if major < 1 || major > 3 {
		t.Fatalf("unsupported HTTP protocol version %d", major)
	}
	authority, roots := https.NewTLSAuthority(t)
	fixture := &HTTP{Authority: authority, Roots: roots, URL: "https://" + name, name: name, major: major}
	checked := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := fixture.checkProtocol(r.TLS, r.ProtoMajor, r.ProtoMinor); err != nil {
			t.Errorf("upstream: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		handler.ServeHTTP(w, r)
	})
	cfg := authority.TLSConfig(name)
	bind := netip.AddrPortFrom(originIP, 0).String()
	if major == 3 {
		fixture.Upstream = https.NewHTTP3Upstream(t, bind, cfg, checked)
	} else {
		listener, err := net.Listen("tcp", bind)
		if err != nil {
			t.Fatal(err)
		}
		upstream := &httptest.Server{Listener: listener, Config: &http.Server{Handler: checked}, TLS: cfg, EnableHTTP2: major == 2}
		if major == 2 {
			cfg.NextProtos = []string{"h2", "http/1.1"}
		}
		upstream.StartTLS()
		t.Cleanup(upstream.Close)
		fixture.Upstream = upstream.Listener.Addr()
	}
	return fixture
}

// CheckResponse confirms HTTPS and the selected application protocol on the
// downstream leg. The fixture checks the upstream leg in its HTTP handler.
func (f *HTTP) CheckResponse(resp *http.Response) error {
	return f.checkProtocol(resp.TLS, resp.ProtoMajor, resp.ProtoMinor)
}

func (f *HTTP) checkProtocol(state *tls.ConnectionState, major, minor int) error {
	if state == nil || major != f.major || major == 1 && minor != 1 {
		return fmt.Errorf("expected HTTPS with HTTP major version %d, got HTTP/%d.%d (TLS=%t)", f.major, major, minor, state != nil)
	}
	return nil
}

// Client attaches a real HTTPS client to host. The selected outbound dials the
// local fixture origin. A nil outbound connects to the origin directly.
func (f *HTTP) Client(t testing.TB, host *mitm.Host, via netproxy.Dialer) *http.Client {
	t.Helper()
	flow := plugin.Flow{Host: f.name, Port: 443}
	origin := net.JoinHostPort(f.name, "443")
	plan := mitm.UpstreamPlan{Key: "benchmark"}
	plan.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if f.major == 3 || address != origin {
			return nil, fmt.Errorf("unexpected TCP upstream %q", address)
		}
		if via != nil {
			return via.DialContext(ctx, network, f.Upstream.String())
		}
		return (&net.Dialer{}).DialContext(ctx, network, f.Upstream.String())
	}
	planner := func(*http.Request) (mitm.UpstreamPlan, error) { return plan, nil }
	if f.major != 3 {
		client := NewTCPClient(t, f.Roots, host, flow, planner, f.major == 2)
		transport := client.Transport.(*http.Transport)
		transport.MaxIdleConnsPerHost = 64
		if f.major == 2 {
			transport.MaxConnsPerHost = 1
		}
		return client
	}
	plan.DialPacket = func(ctx context.Context, address string) (net.PacketConn, net.Addr, error) {
		if address != origin {
			return nil, nil, fmt.Errorf("unexpected QUIC upstream %q", address)
		}
		if via != nil {
			conn, err := via.ListenPacket(ctx, f.Upstream.String())
			return conn, f.Upstream, err
		}
		addr := f.Upstream.(*net.UDPAddr)
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP, Zone: addr.Zone})
		return conn, f.Upstream, err
	}
	intercepted := https.ListenUDP(t, "127.0.0.1:0")
	transport, source := https.NewHTTP3Transport(t, f.Roots, intercepted.LocalAddr())
	transport.DisableCompression = true
	flow.Source = source
	flow.Destination = intercepted.LocalAddr().(*net.UDPAddr).AddrPort()
	done := make(chan error, 1)
	go func() { done <- host.ServePacketConn(intercepted, flow, planner, planner) }()
	t.Cleanup(func() {
		_ = transport.Close()
		_ = intercepted.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("intercepted HTTP/3 connection did not stop")
		}
	})
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

// NewTCPClient opens a TLS connection to an existing MITM test host.
func NewTCPClient(t testing.TB, roots *x509.CertPool, host *mitm.Host, flow plugin.Flow, plan mitm.UpstreamPlanner, http2 bool) *http.Client {
	t.Helper()
	address := testutil.ServeTCP(t, "127.0.0.1", func(c net.Conn) { _ = host.ServeConn(c, flow, plan) })
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2: http2, DisableCompression: true,
	}
	if !http2 {
		transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}
