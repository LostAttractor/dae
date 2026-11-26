// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/shadowsocks_2022"
)

const (
	relayPayloadSize = 1 << 20
	ss2022RecordSize = 32 << 10
)

// NewRelayStream measures plain relay or established SS2022 records.
// Close waits for an in-progress block before releasing its reader buffer.
func NewRelayStream(ctx context.Context, encrypted, download bool) (Operation, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	payload := make([]byte, relayPayloadSize)
	rand.Read(payload)

	var input bytes.Reader
	reset := func() io.Reader {
		input.Reset(payload)
		return &input
	}
	var output io.Writer = io.Discard
	var release func()
	switch {
	case encrypted && download:
		var err error
		reset, release, err = shadowsocks_2022.NewBenchmarkRecordReader(payload, ss2022RecordSize)
		if err != nil {
			return nil, nil, err
		}
		// Check the replay before timing. Timed reads still authenticate every record.
		check := payloadCheck{expected: payload}
		_, err = control.BenchmarkCopy(&check, reset())
		if err == nil {
			err = check.complete()
		}
		if err != nil {
			release()
			return nil, nil, err
		}
	case encrypted:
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
		transferred, err := control.BenchmarkCopy(output, reset())
		if err != nil {
			return 0, err
		}
		if transferred != relayPayloadSize {
			return 0, fmt.Errorf("benchmark copied %d of %d bytes", transferred, relayPayloadSize)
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
