// SPDX-License-Identifier: AGPL-3.0-only

package v2ray

import (
	"bytes"
	"context"
	"net"
	"testing"

	"github.com/daeuniverse/dae/pkg/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/outbound/transport/grpc"
	"github.com/daeuniverse/dae/pkg/outbound/transport/tls"
)

type noopKeyLogParent struct{}

func (noopKeyLogParent) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (noopKeyLogParent) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func TestV2RayTransportsWireKeyLogWriter(t *testing.T) {
	var buf bytes.Buffer
	opt := &dialer.ExtraOption{
		TlsImplementation: "tls",
		KeyLogWriter:      &buf,
	}

	t.Run("grpc", func(t *testing.T) {
		v := &V2Ray{
			Protocol: "vless",
			Add:      "example.com",
			Port:     "443",
			ID:       "00000000-0000-0000-0000-000000000000",
			Net:      "grpc",
			TLS:      "tls",
			SNI:      "example.com",
			Path:     "svc",
		}
		layer, err := v.Build(opt, dialer.NewUpstream(noopKeyLogParent{}))
		if err != nil {
			t.Fatal(err)
		}
		defer layer.Close()
		var found bool
		for _, s := range layer.Sessions {
			if g, ok := s.(*grpc.Dialer); ok {
				if g.TLSConfig == nil || g.TLSConfig.KeyLogWriter != &buf {
					t.Fatal("v2ray grpc TLSConfig missing KeyLogWriter")
				}
				found = true
			}
		}
		if !found {
			t.Fatal("grpc.Dialer session not found")
		}
	})

	t.Run("reality", func(t *testing.T) {
		v := &V2Ray{
			Protocol:    "vless",
			Add:         "example.com",
			Port:        "443",
			ID:          "00000000-0000-0000-0000-000000000000",
			Net:         "tcp",
			TLS:         "reality",
			SNI:         "example.com",
			Fingerprint: "chrome",
			ShortId:     "01020304",
			PublicKey:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		}
		layer, err := v.Build(opt, dialer.NewUpstream(noopKeyLogParent{}))
		if err != nil {
			t.Fatal(err)
		}
		defer layer.Close()
		var found bool
		for _, r := range layer.Resources {
			if _, ok := r.(*tls.Reality); ok {
				found = true
			}
		}
		if !found {
			t.Fatal("reality resource not found")
		}
	})

	t.Run("meek", func(t *testing.T) {
		v := &V2Ray{
			Protocol: "vless",
			Add:      "example.com",
			Port:     "443",
			ID:       "00000000-0000-0000-0000-000000000000",
			Net:      "meek",
			TLS:      "tls",
			SNI:      "example.com",
			Path:     "https://example.com/meek",
		}
		layer, err := v.Build(opt, dialer.NewUpstream(noopKeyLogParent{}))
		if err != nil {
			t.Fatal(err)
		}
		_ = layer.Close()
	})

	t.Run("httpupgrade", func(t *testing.T) {
		v := &V2Ray{
			Protocol: "vless",
			Add:      "example.com",
			Port:     "443",
			ID:       "00000000-0000-0000-0000-000000000000",
			Net:      "httpupgrade",
			TLS:      "tls",
			SNI:      "example.com",
			Path:     "/upgrade",
		}
		layer, err := v.Build(opt, dialer.NewUpstream(noopKeyLogParent{}))
		if err != nil {
			t.Fatal(err)
		}
		_ = layer.Close()
	})
}
