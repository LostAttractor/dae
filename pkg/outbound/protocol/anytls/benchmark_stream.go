// SPDX-License-Identifier: AGPL-3.0-only

package anytls

import (
	"bytes"
	"context"
	"io"
	"net"
)

// BenchmarkStream processes established AnyTLS data frames over an in-memory
// carrier. Its operations and Close are serialized by the benchmark caller.
type BenchmarkStream struct {
	stream *stream
	header [headerOverHeadSize]byte
	body   bytes.Buffer
}

func NewBenchmarkStream(carrier net.Conn) (*BenchmarkStream, error) {
	session := newSession(carrier, nil, nil)
	session.sendPadding = false
	stream, err := session.newStreamContext(context.Background(), "bench.test:443")
	if err != nil {
		_ = session.Close()
		return nil, err
	}
	return &BenchmarkStream{stream: stream}, nil
}

func (b *BenchmarkStream) Write(p []byte) (int, error) { return b.stream.Write(p) }

// ReadFrame runs the same parse and dispatch as the session's reader loop,
// then drains the frame through the normal stream Read.
func (b *BenchmarkStream) ReadFrame(p []byte) (int, error) {
	if err := b.stream.session.readFrame(&b.header, &b.body); err != nil {
		return 0, err
	}
	// No receive worker runs here. A frame that produced no payload would block Read.
	if received := b.stream.received; received == nil || received.Len() != len(p) {
		return 0, io.ErrUnexpectedEOF
	}
	return io.ReadFull(b.stream, p)
}

func (b *BenchmarkStream) Close() {
	_ = b.stream.Close()
	_ = b.stream.session.Close()
	<-b.stream.writeDone
}
