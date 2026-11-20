// SPDX-License-Identifier: AGPL-3.0-only

package netproxy

import (
	"net"
	"sync"
	"syscall"
)

// TrackConn transfers a connection and one ownership reference to a wrapper.
// Closing releases the reference once, including when the underlying Close
// fails. Nested tracking shares a single connection wrapper, preserving native
// socket access, half-close and dependency identity through every owner.
func TrackConn(conn net.Conn, release func()) net.Conn {
	if c := trackedConnOf(conn); c != nil {
		conn, release = c.Conn, joinRelease(c.release, release)
	}
	tracked := &trackedConn{Conn: conn, release: sync.OnceFunc(release)}
	if raw, ok := conn.(syscall.Conn); ok {
		return &trackedSyscallConn{tracked, raw}
	}
	return tracked
}

// TrackPacketConn is TrackConn's packet-oriented counterpart.
func TrackPacketConn(conn net.PacketConn, release func()) net.PacketConn {
	switch c := conn.(type) {
	case *trackedSyscallPacketConn:
		return TrackPacketConn(c.PacketConn, joinRelease(c.release, release))
	case *trackedPacketConn:
		return TrackPacketConn(c.PacketConn, joinRelease(c.release, release))
	}
	tracked := &trackedPacketConn{PacketConn: conn, release: sync.OnceFunc(release)}
	if raw, ok := conn.(syscall.Conn); ok {
		return &trackedSyscallPacketConn{tracked, raw}
	}
	return tracked
}

func joinRelease(inner, outer func()) func() {
	return func() { defer outer(); inner() }
}

type trackedConn struct {
	net.Conn
	release func()
}

func (c *trackedConn) Close() error            { defer c.release(); return c.Conn.Close() }
func (c *trackedConn) CloseWrite() error       { return CloseWrite(c.Conn) }
func (c *trackedConn) DependencyLease() *Lease { return DependencyOf(c.Conn) }

type trackedPacketConn struct {
	net.PacketConn
	release func()
}

func (c *trackedPacketConn) Close() error            { defer c.release(); return c.PacketConn.Close() }
func (c *trackedPacketConn) DependencyLease() *Lease { return DependencyOf(c.PacketConn) }
func (c *trackedPacketConn) Unwrap() net.PacketConn  { return c.PacketConn }

type trackedSyscallConn struct {
	*trackedConn
	syscall.Conn
}

type trackedSyscallPacketConn struct {
	*trackedPacketConn
	syscall.Conn
}

func trackedConnOf(conn net.Conn) *trackedConn {
	switch c := conn.(type) {
	case *trackedSyscallConn:
		return c.trackedConn
	case *trackedConn:
		return c
	}
	return nil
}

func untrackConn(conn net.Conn) net.Conn {
	if c := trackedConnOf(conn); c != nil {
		return c.Conn
	}
	return conn
}

// TCPSocket is a wrapper that adds no framing to its TCP socket.
type TCPSocket interface{ TCPSocket() *net.TCPConn }

// NativeTCPConn unwraps ownership tracking and TCPSocket wrappers only.
// Protocol adapters are never unwrapped, and callers still close the original
// connection.
func NativeTCPConn(conn net.Conn) *net.TCPConn {
	switch c := untrackConn(conn).(type) {
	case *net.TCPConn:
		return c
	case TCPSocket:
		return c.TCPSocket()
	default:
		return nil
	}
}

// BuffersWriterOf returns conn's vectorised writer, looking through ownership
// tracking, or nil if conn has none.
func BuffersWriterOf(conn net.Conn) BuffersWriter {
	writer, _ := untrackConn(conn).(BuffersWriter)
	return writer
}

// PreferredWriteSizeOf returns the connection's bulk write size hint, if any.
func PreferredWriteSizeOf(conn net.Conn) int {
	if writer, ok := untrackConn(conn).(interface{ PreferredWriteSize() int }); ok {
		return writer.PreferredWriteSize()
	}
	return 0
}

// PassthroughReader is implemented by adapters whose reads may become a
// verbatim pass-through. ReadPassthrough returns the wrapped connection once
// every later read is served from it unchanged, and nil before then.
type PassthroughReader interface{ ReadPassthrough() net.Conn }

// ReadSocket returns the TCP socket whose receive queue holds conn's next
// bytes unchanged, or nil. Unlike NativeTCPConn it also looks through
// pass-through readers, so the socket only suits receive tuning.
func ReadSocket(conn net.Conn) *net.TCPConn {
	switch c := untrackConn(conn).(type) {
	case *net.TCPConn:
		return c
	case PassthroughReader:
		return ReadSocket(c.ReadPassthrough())
	}
	return nil
}
