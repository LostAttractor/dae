// SPDX-License-Identifier: AGPL-3.0-only

package anytls

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/pkg/outbound/dialer"
	_ "github.com/daeuniverse/dae/pkg/outbound/protocol/anytls"
)

type anytlsKeyLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *anytlsKeyLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *anytlsKeyLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type anytlsLoopbackParent struct{}

func (anytlsLoopbackParent) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func (anytlsLoopbackParent) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func TestAnytlsKeyLogPropagation(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	defer certServer.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		srv := tls.Server(conn, &tls.Config{
			Certificates: certServer.TLS.Certificates,
			MinVersion:   tls.VersionTLS13,
		})
		if err := srv.Handshake(); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, srv)
	}()

	var keylogBuf anytlsKeyLogBuf
	node := &Anytls{
		Auth:     "password",
		Host:     ln.Addr().String(),
		Sni:      "localhost",
		Insecure: true,
	}
	layer, err := node.Build(&dialer.ExtraOption{KeyLogWriter: &keylogBuf}, dialer.NewUpstream(anytlsLoopbackParent{}))
	if err != nil {
		t.Fatal(err)
	}
	defer layer.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_ = layer.Sessions[0].Connect(ctx)

	out := keylogBuf.String()
	if !strings.Contains(out, "CLIENT_TRAFFIC_SECRET_0 ") {
		t.Fatalf("anytls handshake did not emit TLS keylog lines:\n%s", out)
	}
}
