// SPDX-License-Identifier: AGPL-3.0-only

package netproxy

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

type trackedTestConn struct {
	net.Conn
	lease   *Lease
	half    atomic.Int32
	failure error
}

func (c *trackedTestConn) Close() error                          { return c.failure }
func (c *trackedTestConn) CloseWrite() error                     { c.half.Add(1); return nil }
func (c *trackedTestConn) DependencyLease() *Lease               { return c.lease }
func (c *trackedTestConn) SyscallConn() (syscall.RawConn, error) { return nil, c.failure }

type trackedTestPacket struct {
	net.PacketConn
	failure error
}

func (c *trackedTestPacket) Close() error                          { return c.failure }
func (c *trackedTestPacket) SyscallConn() (syscall.RawConn, error) { return nil, c.failure }

func TestTrackedConnectionPreservesOwnersAndCapabilities(t *testing.T) {
	failure := errors.New("socket close")
	raw := &trackedTestConn{Conn: new(net.TCPConn), lease: NewLease(NewResourceRef()), failure: failure}
	var a, b atomic.Int32
	conn := TrackConn(TrackConn(raw, func() { a.Add(1) }), func() { b.Add(1) })
	if DependencyOf(conn) != raw.lease || NativeTCPConn(conn) != nil {
		t.Fatal("tracking crossed a protocol adapter")
	}
	if _, err := conn.(syscall.Conn).SyscallConn(); !errors.Is(err, failure) {
		t.Fatal("raw socket access lost")
	}
	if err := CloseWrite(conn); err != nil || raw.half.Load() != 1 || a.Load()+b.Load() != 0 {
		t.Fatal("half-close released resource ownership")
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if err := conn.Close(); !errors.Is(err, failure) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if a.Load() != 1 || b.Load() != 1 {
		t.Fatalf("references released %d/%d times", a.Load(), b.Load())
	}
	native := new(net.TCPConn)
	if NativeTCPConn(TrackConn(TrackConn(native, func() {}), func() {})) != native {
		t.Fatal("native socket hidden by tracking")
	}
}

func TestTrackedPacketReleasesEachOwnerOnce(t *testing.T) {
	failure := errors.New("packet close")
	var a, b atomic.Int32
	conn := TrackPacketConn(TrackPacketConn(&trackedTestPacket{failure: failure}, func() { a.Add(1) }), func() { b.Add(1) })
	if _, err := conn.(syscall.Conn).SyscallConn(); !errors.Is(err, failure) {
		t.Fatal("raw packet socket access lost")
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if err := conn.Close(); !errors.Is(err, failure) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if a.Load() != 1 || b.Load() != 1 {
		t.Fatalf("packet references released %d/%d times", a.Load(), b.Load())
	}
}

func TestTrackingDoesNotInventSyscallAccess(t *testing.T) {
	for _, conn := range []any{
		TrackConn(new(buffersTestConn), func() {}),
		TrackPacketConn(new(queuedPacketConn), func() {}),
	} {
		if _, ok := conn.(syscall.Conn); ok {
			t.Errorf("%T unexpectedly implements syscall.Conn", conn)
		}
	}
}

type passthroughTestConn struct {
	net.Conn
	open bool
}

func (c *passthroughTestConn) ReadPassthrough() net.Conn {
	if c.open {
		return c.Conn
	}
	return nil
}

func TestReadSocketFollowsOnlyTransparentReads(t *testing.T) {
	native := new(net.TCPConn)
	adapter := &passthroughTestConn{Conn: TrackConn(native, func() {})}
	conn := TrackConn(adapter, func() {})
	if ReadSocket(conn) != nil {
		t.Fatal("socket exposed while the adapter still transforms reads")
	}
	adapter.open = true
	if ReadSocket(conn) != native || NativeTCPConn(conn) != nil {
		t.Fatal("pass-through reads must expose the socket for receive tuning only")
	}
	if ReadSocket(&trackedTestConn{Conn: native}) != nil {
		t.Fatal("protocol adapter unwrapped")
	}
}

type buffersTestConn struct{ net.Conn }

func (*buffersTestConn) WriteBuffers([][]byte) (int, error) { return 0, nil }

func TestBuffersWriterOfLooksThroughTrackingOnly(t *testing.T) {
	writer := &buffersTestConn{Conn: new(net.TCPConn)}
	if BuffersWriterOf(TrackConn(TrackConn(writer, func() {}), func() {})) != writer {
		t.Fatal("tracking hid the vectorised writer")
	}
	raw := &trackedTestConn{Conn: TrackConn(writer, func() {})}
	if BuffersWriterOf(raw) != nil || BuffersWriterOf(TrackConn(new(net.TCPConn), func() {})) != nil {
		t.Fatal("vectorised writer found through a protocol adapter or a plain socket")
	}
}

type queueingTestPacket struct{ trackedTestPacket }

func (*queueingTestPacket) TryWriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }

func TestPacketConnAsFollowsOwnershipWrappers(t *testing.T) {
	inner := new(queueingTestPacket)
	conn, err := NewPacketBudget(1).Open(t.Context(), "", func(context.Context, string) (net.PacketConn, error) {
		return TrackPacketConn(TrackPacketConn(inner, func() {}), func() {}), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found, ok := PacketConnAs[NonBlockingWriter](conn); !ok || found != inner {
		t.Fatal("ownership wrappers hid a non-blocking writer")
	}
	if _, ok := PacketConnAs[NonBlockingWriter](TrackPacketConn(new(trackedTestPacket), func() {})); ok {
		t.Fatal("blocking transport reported as non-blocking")
	}
	if _, ok := PacketConnAs[NonBlockingWriter](&BindPacketConn{PacketConn: inner}); ok {
		t.Fatal("found through a wrapper that does not unwrap")
	}
}
