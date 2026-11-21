// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/daeuniverse/dae/pkg/outbound/protocol/shadowsocks_2022"
)

const benchmarkStreamBlockSize = 1 << 20

// BenchmarkCopy forwards a finite input through the production userspace relay
// and returns the payload bytes accepted by the supplied writer.
func BenchmarkCopy(dst io.Writer, src io.Reader) (int64, error) {
	var transferred int64
	sink := &trafficWriter{Writer: dst, add: func(n uint64) { transferred += int64(n) }}
	err := copyRelay(relayBufferLarge, sink, src)
	return transferred, err
}

// NewBenchmarkStream measures the userspace relay or established SS2022 record
// processing with in-memory I/O. Each call copies and counts one payload block.
// Close releases any reader buffer after an in-progress block completes.
func NewBenchmarkStream(ctx context.Context, encrypted, download bool) (func(context.Context) (int64, error), func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	payload := make([]byte, benchmarkStreamBlockSize)
	rand.Read(payload)

	var input bytes.Reader
	reset := func() io.Reader {
		input.Reset(payload)
		return &input
	}
	var output io.Writer = io.Discard
	var release func()
	if encrypted && download {
		var err error
		reset, release, err = shadowsocks_2022.NewBenchmarkRecordReader(payload, relayBufferLarge)
		if err != nil {
			return nil, nil, err
		}
		// Check the replay before timing. Timed reads still authenticate every record.
		var decoded bytes.Buffer
		decoded.Grow(len(payload))
		if err := copyRelay(relayBufferLarge, &decoded, reset()); err != nil {
			release()
			return nil, nil, err
		}
		if !bytes.Equal(decoded.Bytes(), payload) {
			release()
			return nil, nil, fmt.Errorf("SS2022 benchmark decoded different payload")
		}
	} else if encrypted {
		var err error
		output, err = shadowsocks_2022.NewBenchmarkRecordWriter()
		if err != nil {
			return nil, nil, err
		}
	}

	var mu sync.Mutex
	closed := false
	run := func(operation context.Context) (int64, error) {
		mu.Lock()
		defer mu.Unlock()
		if err := cmp.Or(operation.Err(), ctx.Err()); err != nil {
			return 0, err
		}
		if closed {
			return 0, net.ErrClosed
		}
		transferred, err := BenchmarkCopy(output, reset())
		if err != nil {
			return 0, err
		}
		if transferred != benchmarkStreamBlockSize {
			return 0, fmt.Errorf("benchmark copied %d of %d bytes", transferred, benchmarkStreamBlockSize)
		}
		if err := cmp.Or(operation.Err(), ctx.Err()); err != nil {
			return 0, err
		}
		return transferred, nil
	}
	closeStream := func() {
		mu.Lock()
		defer mu.Unlock()
		if !closed && release != nil {
			release()
		}
		closed = true
	}
	return run, closeStream, nil
}
