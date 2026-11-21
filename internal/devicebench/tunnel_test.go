// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
)

func TestVisionFixtureRequiresCompletePadding(t *testing.T) {
	// First record with one content byte and two padding bytes.
	wire := make([]byte, 21+1+2)
	binary.BigEndian.PutUint16(wire[17:], 1)
	binary.BigEndian.PutUint16(wire[19:], 2)
	if err := checkVisionRecord(wire, 1); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{20, len(wire) - 1} {
		if err := checkVisionRecord(wire[:size], 1); err == nil {
			t.Fatalf("accepted truncated %d-byte Vision fixture", size)
		}
	}
}

func TestTunnelFlow(t *testing.T) {
	for _, profile := range []string{"anytls", "vless-encryption", "vless-vision"} {
		for _, direction := range []string{"upload", "download"} {
			t.Run(profile+"/"+direction, func(t *testing.T) {
				run, closeFlow, err := NewTunnelFlow(profile, direction == "download")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(closeFlow)
				for range 3 {
					if n, err := run(t.Context()); err != nil || n != tunnelPayloadSize {
						t.Fatalf("processed %d bytes, %v", n, err)
					}
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if _, err := run(ctx); !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled operation: %v", err)
				}
				closeFlow()
				if _, err := run(t.Context()); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("operation after close: %v", err)
				}
			})
		}
	}
}
