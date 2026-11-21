// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"testing"
)

func TestDeviceDatagramCodecs(t *testing.T) {
	payload := make([]byte, datagramPayloadSize)
	for i := range payload {
		payload[i] = byte((i/13)*7 + i)
	}
	for _, test := range []struct {
		profile string
		frames  int
	}{
		{"hysteria2", 4}, {"tuic", 4}, {"juicity", 1},
	} {
		t.Run(test.profile, func(t *testing.T) {
			codec, err := codecForDatagramProfile(test.profile)
			if err != nil {
				t.Fatal(err)
			}
			var wire bytes.Buffer
			frames, err := codec.append(&wire, payload, datagramTarget, datagramWireLimit)
			if err != nil || len(frames) != test.frames {
				t.Fatalf("encoded frames = %d, err = %v", len(frames), err)
			}
			if test.frames > 1 {
				for _, frame := range frames {
					if len(frame) > datagramWireLimit {
						t.Fatalf("wire frame = %d bytes, limit = %d", len(frame), datagramWireLimit)
					}
				}
				if _, _, err := codec.decode(make([]byte, len(payload)), frames[:len(frames)-1]); !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("missing fragment: got %v, want unexpected EOF", err)
				}
				slices.Reverse(frames)
			}
			decoded := make([]byte, len(payload))
			for range 3 {
				n, addr, err := codec.decode(decoded, frames)
				if err != nil || n != len(payload) || !bytes.Equal(decoded, payload) ||
					addr == nil || addr.String() != datagramTarget {
					t.Fatalf("round trip got %d bytes, address %v, err = %v", n, addr, err)
				}
			}
			n, _, err := codec.decode(decoded[:len(payload)-1], frames)
			if n != len(payload)-1 || !errors.Is(err, io.ErrShortBuffer) {
				t.Fatalf("short receive buffer got %d bytes, err = %v", n, err)
			}
			frames[len(frames)-1] = frames[len(frames)-1][:3]
			if _, _, err := codec.decode(decoded, frames); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("truncated frame: got %v, want unexpected EOF", err)
			}
		})
	}
}

func TestDeviceDatagramFlow(t *testing.T) {
	if _, _, err := NewDatagramFlow("unknown", false); err == nil {
		t.Fatal("unknown datagram profile accepted")
	}
	for _, profile := range []string{"hysteria2", "tuic", "juicity"} {
		t.Run(profile, func(t *testing.T) {
			for _, download := range []bool{false, true} {
				run, closeFlow, err := NewDatagramFlow(profile, download)
				if err != nil {
					t.Fatal(err)
				}
				defer closeFlow()
				for range 3 {
					n, err := run(t.Context())
					if n != datagramPayloadSize || err != nil {
						t.Fatalf("decode=%t reported %d payload bytes, err = %v", download, n, err)
					}
				}
				canceled, cancel := context.WithCancel(t.Context())
				cancel()
				if n, err := run(canceled); n != 0 || !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled decode=%t reported %d payload bytes, err = %v", download, n, err)
				}
			}
		})
	}
}
