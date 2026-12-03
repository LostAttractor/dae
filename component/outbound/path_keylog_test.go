// SPDX-License-Identifier: AGPL-3.0-only

package outbound

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	outboundcommon "github.com/daeuniverse/dae/pkg/outbound/common"
	D "github.com/daeuniverse/dae/pkg/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	transportTls "github.com/daeuniverse/dae/pkg/outbound/transport/tls"
)

func TestPathKeyExcludesKeyLogAndBuildPathWiresDynamicKeyLog(t *testing.T) {
	mgr := keylog.New()
	defer mgr.Close()

	certServer := httptest.NewTLSServer(nil)
	defer certServer.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				srv := tls.Server(c, &tls.Config{
					Certificates: certServer.TLS.Certificates,
					MinVersion:   tls.VersionTLS13,
				})
				if err := srv.Handshake(); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, srv)
			}(conn)
		}
	}()

	spec := &PathSpec{
		Nodes: []*NodeInfo{
			{
				Property: &dialer.Property{
					Name:     "tls-node",
					Protocol: "tls",
					Address:  ln.Addr().String(),
					Link:     "tls://" + ln.Addr().String(),
				},
				Dialers: []D.Builder{
					&transportTls.TLSConfig{
						Host:          ln.Addr().String(),
						Sni:           "example.com",
						AllowInsecure: true,
					},
				},
			},
		},
	}

	optWithout := &dialer.GlobalOption{
		ExtraOption:      D.ExtraOption{TlsImplementation: "tls", AllowInsecure: true},
		CheckInterval:    time.Minute,
		CheckIntervalMax: time.Minute,
	}
	optWith := &dialer.GlobalOption{
		ExtraOption:      D.ExtraOption{TlsImplementation: "tls", AllowInsecure: true},
		CheckInterval:    time.Minute,
		CheckIntervalMax: time.Minute,
		KeyLog:           mgr,
	}

	if runtimePathKey(spec, optWithout) != runtimePathKey(spec, optWith) {
		t.Fatal("runtimePathKey must exclude KeyLog so toggling does not invalidate paths")
	}
	if sharedPathKey(spec, optWithout) != sharedPathKey(spec, optWith) {
		t.Fatal("sharedPathKey must exclude KeyLog so toggling does not rebuild dialers")
	}

	set := &DialerSet{}
	built, err := set.BuildPath(spec, optWith, "test")
	if err != nil {
		t.Fatalf("BuildPath: %v", err)
	}
	defer built.Close()

	selectConfig := outboundcommon.HandshakeTLSConfig(&tls.Config{KeyLogWriter: mgr.ProxyWriter("tls-node")})
	if selectConfig().KeyLogWriter != nil {
		t.Fatal("disabled outbound must pass a nil writer to TLS")
	}
	// 1. Handshake while disabled records nothing.
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	c1, err := built.DialContext(ctx, "tcp", "unused:443")
	if err != nil {
		t.Fatalf("first DialContext: %v", err)
	}
	_ = c1.Close()
	if st := mgr.Status(); st.Handshakes != 0 {
		t.Fatalf("disabled keylog recorded %d handshakes", st.Handshakes)
	}

	// 2. Toggle keylog ON without rebuilding the dialer; next handshake records keys.
	if err := mgr.Configure(keylog.Config{Enabled: true, Legs: keylog.LegProxyOutbound, RingCapacity: keylog.DefaultRingCapacity}); err != nil {
		t.Fatal(err)
	}
	if selectConfig().KeyLogWriter == nil {
		t.Fatal("next handshake must see the enabled writer")
	}
	c2, err := built.DialContext(ctx, "tcp", "unused:443")
	if err != nil {
		t.Fatalf("second DialContext: %v", err)
	}
	_ = c2.Close()

	exported := string(mgr.Export(keylog.ExportFilter{Leg: keylog.LegProxyOutbound}))
	if !strings.Contains(exported, "CLIENT_TRAFFIC_SECRET_0 ") {
		t.Fatalf("toggling keylog ON did not capture outbound TLS handshake:\n%s", exported)
	}

	// Keep netproxy referenced cleanly if needed.
	var _ netproxy.Dialer = built
}
