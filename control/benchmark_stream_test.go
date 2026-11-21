// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestBenchmarkStream(t *testing.T) {
	for _, mode := range []struct {
		name      string
		encrypted bool
		download  bool
	}{{"relay", false, false}, {"encrypt", true, false}, {"decrypt", true, true}} {
		t.Run(mode.name, func(t *testing.T) {
			run, closeStream, err := NewBenchmarkStream(t.Context(), mode.encrypted, mode.download)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(closeStream)

			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			if n, err := run(canceled); n != 0 || !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled operation copied %d bytes, %v", n, err)
			}
			for range 3 {
				if n, err := run(t.Context()); err != nil || n != benchmarkStreamBlockSize {
					t.Fatalf("operation copied %d bytes, %v", n, err)
				}
			}
			closeStream()
			if n, err := run(t.Context()); n != 0 || !errors.Is(err, net.ErrClosed) {
				t.Fatalf("closed benchmark copied %d bytes, %v", n, err)
			}
		})
	}
}
