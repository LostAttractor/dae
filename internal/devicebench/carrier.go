// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// memoryConn supplies ready input and accepts output without opening a socket.
type memoryConn struct {
	io.Reader
	io.Writer
}

func (*memoryConn) Close() error                     { return nil }
func (*memoryConn) LocalAddr() net.Addr              { return nil }
func (*memoryConn) RemoteAddr() net.Addr             { return nil }
func (*memoryConn) SetDeadline(time.Time) error      { return nil }
func (*memoryConn) SetReadDeadline(time.Time) error  { return nil }
func (*memoryConn) SetWriteDeadline(time.Time) error { return nil }

type memoryDialer struct{ conn net.Conn }

func (d memoryDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if network != "tcp" {
		return nil, errors.ErrUnsupported
	}
	return d.conn, nil
}

func (memoryDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, errors.ErrUnsupported
}

// payloadCheck verifies output as it arrives without buffering a second copy.
type payloadCheck struct {
	expected []byte
	offset   int
}

func (c *payloadCheck) Write(p []byte) (int, error) {
	if len(p) > len(c.expected)-c.offset || !bytes.Equal(p, c.expected[c.offset:c.offset+len(p)]) {
		return 0, fmt.Errorf("payload mismatch at offset %d", c.offset)
	}
	c.offset += len(p)
	return len(p), nil
}

func (c *payloadCheck) complete() error {
	if c.offset != len(c.expected) {
		return fmt.Errorf("expected %d payload bytes, got %d", len(c.expected), c.offset)
	}
	return nil
}
