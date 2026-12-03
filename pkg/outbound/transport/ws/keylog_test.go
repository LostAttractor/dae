// SPDX-License-Identifier: AGPL-3.0-only

package ws

import (
	"bytes"
	"testing"

	"github.com/daeuniverse/dae/pkg/outbound/dialer"
)

func TestWsBuildWiresKeyLogWriter(t *testing.T) {
	var buf bytes.Buffer
	layer, err := (&WsConfig{
		Scheme:        "wss",
		Host:          "example.com:443",
		Sni:           "example.com",
		AllowInsecure: true,
	}).Build(&dialer.ExtraOption{
		KeyLogWriter: &buf,
	}, dialer.NewUpstream(nil))
	if err != nil {
		t.Fatalf("WsConfig.Build: %v", err)
	}
	w, ok := layer.Data.(*Ws)
	if !ok {
		t.Fatalf("unexpected layer type %T", layer.Data)
	}
	if w.tlsClientConfig == nil || w.tlsClientConfig.KeyLogWriter != &buf {
		t.Fatal("WsConfig.Build did not wire KeyLogWriter into tlsClientConfig")
	}
}
