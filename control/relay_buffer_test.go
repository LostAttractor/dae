// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"errors"
	"io"
	"math"
	"testing"

	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

type relayReadFunc func([]byte) (int, error)

func (f relayReadFunc) Read(p []byte) (int, error) { return f(p) }

type relayWriteFunc func([]byte) (int, error)

func (f relayWriteFunc) Write(p []byte) (int, error) { return f(p) }

func TestCopyRelayAdaptsToTraffic(t *testing.T) {
	bulk := bytes.Repeat([]byte("bulk"), 64<<10)
	chunks := append([][]byte{bulk}, bytes.Split(bytes.Repeat([]byte("small,"), 20), []byte(","))...)
	var got, want bytes.Buffer
	for _, chunk := range chunks {
		want.Write(chunk)
	}
	var initial, largest, last int
	err := copyRelay(relayBufferLarge, &got, relayReadFunc(func(p []byte) (int, error) {
		if initial == 0 {
			initial = len(p)
		}
		largest = max(largest, len(p))
		last = len(p)
		for len(chunks) > 0 && len(chunks[0]) == 0 {
			chunks = chunks[1:]
		}
		if len(chunks) == 0 {
			return 0, io.EOF
		}
		n := copy(p, chunks[0])
		chunks[0] = chunks[0][n:]
		return n, nil
	}), nil)
	if err != nil || !bytes.Equal(got.Bytes(), want.Bytes()) {
		t.Fatalf("relay changed payload: error=%v, got %d bytes, want %d", err, got.Len(), want.Len())
	}
	if initial != 8<<10 || largest != 32<<10 || last != initial {
		t.Fatalf("buffer sizes: initial=%d, bulk=%d, after small reads=%d", initial, largest, last)
	}
}

type relaySizedConn struct {
	*relayTestConn
	size int
}

func (c *relaySizedConn) PreferredWriteSize() int { return c.size }

func TestRelayBulkSizeThroughTracking(t *testing.T) {
	for _, test := range []struct {
		name       string
		hint, want int
	}{
		{"smux payload", relayBufferLarge - 8, relayBufferLarge - 8},
		{"no hint", 0, relayBufferLarge},
		{"negative hint", -1, relayBufferLarge},
		{"undersized hint", relayBufferSmall - 1, relayBufferLarge},
		{"oversized hint", math.MaxInt, relayBufferLarge},
	} {
		t.Run(test.name, func(t *testing.T) {
			src := relayTestNewConn()
			reads := 0
			src.read = func(p []byte) (int, error) {
				reads++
				if reads <= 2 {
					if len(p) != relayBufferSmall {
						t.Fatalf("initial buffer = %d, want %d", len(p), relayBufferSmall)
					}
					return len(p), nil
				}
				if len(p) != test.want {
					t.Fatalf("bulk buffer = %d, want %d", len(p), test.want)
				}
				return 0, io.EOF
			}
			dst := netproxy.TrackConn(&relaySizedConn{relayTestNewConn(), test.hint}, func() {})
			defer dst.Close()
			var counted uint64
			err := relayEndpointDirection(&relayEndpoint{conn: dst}, &relayEndpoint{conn: src}, func(n uint64) { counted += n })
			if err != nil || counted != 2*relayBufferSmall {
				t.Fatalf("counted %d bytes, error %v", counted, err)
			}
		})
	}
}

func TestCopyRelayIOResults(t *testing.T) {
	failure := errors.New("connection failed")
	for _, test := range []struct {
		name     string
		readErr  error
		written  int
		writeErr error
		want     error
		bytes    uint64
	}{
		{"EOF with data", io.EOF, 3, nil, nil, 3},
		{"read error with data", failure, 3, nil, failure, 3},
		{"short write", io.EOF, 2, nil, io.ErrShortWrite, 2},
		{"write error", io.EOF, 2, failure, failure, 2},
		{"write error before read error", io.ErrUnexpectedEOF, 0, failure, failure, 0},
		{"out-of-range write", io.EOF, 4, failure, failure, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			reads := 0
			var counted uint64
			err := copyRelay(relayBufferLarge, relayWriteFunc(func(p []byte) (int, error) {
				if string(p) != "abc" {
					t.Fatalf("forwarded %q, want abc", p)
				}
				return test.written, test.writeErr
			}), relayReadFunc(func(p []byte) (int, error) {
				reads++
				if reads > 1 {
					t.Fatal("read again after EOF or error")
				}
				return copy(p, "abc"), test.readErr
			}), func(n uint64) { counted += n })
			if !errors.Is(err, test.want) {
				t.Fatalf("error=%v, want %v", err, test.want)
			}
			if counted != test.bytes {
				t.Fatalf("counted %d bytes, want %d", counted, test.bytes)
			}
		})
	}
}
