// SPDX-License-Identifier: AGPL-3.0-only

package https

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
)

func ListenUDP(t testing.TB, address string) net.PacketConn {
	t.Helper()
	conn, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func NewHTTP3Upstream(t testing.TB, address string, cfg *tls.Config, handler http.Handler) net.Addr {
	t.Helper()
	conn := ListenUDP(t, address)
	server := &http3.Server{TLSConfig: cfg, Handler: handler, QUICConfig: &quic.Config{Allow0RTT: false}}
	done := make(chan error, 1)
	go func() { done <- server.Serve(conn) }()
	t.Cleanup(func() {
		_ = server.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("upstream HTTP/3 server did not stop")
		}
	})
	return conn.LocalAddr()
}

// NewHTTP3Transport ties one client socket to the intercepted association.
func NewHTTP3Transport(t testing.TB, roots *x509.CertPool, peer net.Addr) (*http3.Transport, netip.AddrPort) {
	t.Helper()
	conn := ListenUDP(t, "127.0.0.1:0")
	client := &quic.Transport{Conn: conn}
	t.Cleanup(func() { _ = client.Close() })
	transport := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		Dial: func(ctx context.Context, _ string, cfg *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
			return client.Dial(ctx, peer, cfg, quicConfig)
		},
	}
	t.Cleanup(func() { _ = transport.Close() })
	return transport, conn.LocalAddr().(*net.UDPAddr).AddrPort()
}
