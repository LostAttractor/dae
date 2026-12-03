// SPDX-License-Identifier: AGPL-3.0-only

package tls

import (
	"bytes"
	"context"
	cryptotls "crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/pkg/outbound/dialer"
)

type dialFuncParent func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialFuncParent) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

func (dialFuncParent) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func TestTLSAndUTLSKeyLogWriter(t *testing.T) {
	for _, impl := range []string{"tls", "utls"} {
		t.Run(impl, func(t *testing.T) {
			certServer := httptest.NewTLSServer(nil)
			defer certServer.Close()

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			serverErr := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					serverErr <- err
					return
				}
				defer conn.Close()
				srv := cryptotls.Server(conn, &cryptotls.Config{
					Certificates: certServer.TLS.Certificates,
					MinVersion:   cryptotls.VersionTLS13,
				})
				if err := srv.Handshake(); err != nil {
					serverErr <- err
					return
				}
				_, _ = io.Copy(io.Discard, srv)
				serverErr <- nil
			}()

			manager := keylog.New()
			defer manager.Close()
			filter := keylog.StreamFilter{Hosts: []string{"example.com"}, Leg: keylog.LegProxyOutbound}
			layer, err := (&TLSConfig{
				Host:          ln.Addr().String(),
				Sni:           "example.com",
				AllowInsecure: true,
			}).Build(&dialer.ExtraOption{
				TlsImplementation: impl,
				UtlsImitate:       "chrome",
				KeyLogWriter:      manager.ProxyWriter("proxy"),
			}, dialer.NewUpstream(dialFuncParent((&net.Dialer{}).DialContext)))
			if err != nil {
				t.Fatalf("Build(%s): %v", impl, err)
			}
			defer layer.Close()

			if err := manager.Configure(keylog.Config{Enabled: true, Legs: keylog.LegProxyOutbound, RingCapacity: 1}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			live, err := manager.Subscribe(ctx, filter)
			if err != nil {
				t.Fatal(err)
			}
			defer live.Close()
			conn, err := layer.Data.DialContext(ctx, "tcp", "unused:443")
			if err != nil {
				t.Fatalf("DialContext(%s): %v", impl, err)
			}
			_ = conn.Close()
			if err := <-serverErr; err != nil {
				t.Fatalf("server handshake(%s): %v", impl, err)
			}

			filter.Backfill = true
			replay, err := manager.Subscribe(ctx, filter)
			if err != nil {
				t.Fatal(err)
			}
			defer replay.Close()
			for _, sub := range []*keylog.Subscription{live, replay} {
				for ev := range sub.Events() {
					if ev.Type == keylog.StreamEventLine {
						if ev.Meta.Host != "example.com" || ev.Meta.Outbound != "proxy" {
							t.Fatalf("keylog metadata: host=%q outbound=%q", ev.Meta.Host, ev.Meta.Outbound)
						}
						break
					}
				}
				if err := ctx.Err(); err != nil {
					t.Fatal("no keylog line for negotiated server name")
				}
			}
			out := string(manager.Export(keylog.ExportFilter{Leg: keylog.LegProxyOutbound}))
			if !strings.Contains(out, "CLIENT_TRAFFIC_SECRET_0 ") || !strings.Contains(out, "SERVER_TRAFFIC_SECRET_0 ") {
				t.Fatalf("%s handshake did not emit TLS 1.3 keylog lines", impl)
			}
		})
	}
}

func TestRealitySetKeyLogWriter(t *testing.T) {
	r, err := NewReality("reality://example.com:443?sni=example.com&fp=chrome&sid=01020304&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	r.SetKeyLogWriter(&buf)
	if r.infoWriter != &buf {
		t.Fatal("SetKeyLogWriter did not assign infoWriter")
	}
}
