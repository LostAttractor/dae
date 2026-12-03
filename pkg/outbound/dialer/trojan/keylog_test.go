// SPDX-License-Identifier: AGPL-3.0-only

package trojan

import (
	"bytes"
	"testing"

	"github.com/daeuniverse/dae/pkg/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/outbound/transport/grpc"
)

func TestTrojanGRPCKeyLogWriter(t *testing.T) {
	var buf bytes.Buffer
	tr := &Trojan{
		Server:      "example.com",
		Port:        443,
		Password:    "secret",
		Sni:         "example.com",
		Type:        "grpc",
		ServiceName: "svc",
	}
	layer, err := tr.Build(&dialer.ExtraOption{
		KeyLogWriter: &buf,
	}, dialer.NewUpstream(testParentDialer{}))
	if err != nil {
		t.Fatalf("Trojan.Build: %v", err)
	}
	defer layer.Close()

	var found bool
	for _, s := range layer.Sessions {
		if g, ok := s.(*grpc.Dialer); ok {
			if g.TLSConfig == nil || g.TLSConfig.KeyLogWriter != &buf {
				t.Fatal("trojan grpc TLSConfig missing KeyLogWriter")
			}
			found = true
		}
	}
	if !found {
		t.Fatal("grpc.Dialer session not found")
	}
}
