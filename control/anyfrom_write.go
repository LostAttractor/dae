// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"golang.org/x/sys/unix"
)

func (a *Anyfrom) initFastSocket() {
	a.socket = netproxy.NewUDPSocket(a.conn)
	raw, err := a.conn.SyscallConn()
	if err != nil {
		return
	}
	var family int
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		family, optErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
	}); err != nil || optErr != nil {
		return
	}
	a.raw = raw
	a.family = family
}

type dnsMsgSend struct {
	data []byte
	oob  []byte
	to   unix.Sockaddr
	v4   unix.SockaddrInet4
	v6   unix.SockaddrInet6
	n    int
	err  error
	send func(uintptr)
}

var dnsMsgSends = sync.Pool{New: func() any {
	req := new(dnsMsgSend)
	req.send = req.write
	return req
}}

func (w *dnsMsgSend) write(fd uintptr) {
	for {
		w.n, w.err = unix.SendmsgN(int(fd), w.data, w.oob, w.to, unix.MSG_DONTWAIT)
		if w.err != unix.EINTR {
			return
		}
	}
}

func (a *Anyfrom) trySendMsg(data, oob []byte, addr netip.AddrPort) (int, error) {
	if !addr.IsValid() || addr.Addr().Zone() != "" {
		return 0, errors.ErrUnsupported
	}
	a.socketOnce.Do(a.initFastSocket)
	if a.raw == nil {
		return 0, errors.ErrUnsupported
	}
	req := dnsMsgSends.Get().(*dnsMsgSend)
	defer func() {
		req.data, req.oob, req.to, req.err, req.n = nil, nil, nil, nil, 0
		dnsMsgSends.Put(req)
	}()
	ip := addr.Addr()
	switch {
	case a.family == unix.AF_INET && ip.Unmap().Is4():
		req.v4.Port, req.v4.Addr = int(addr.Port()), ip.Unmap().As4()
		req.to = &req.v4
	case a.family == unix.AF_INET6:
		req.v6.Port, req.v6.Addr = int(addr.Port()), ip.As16()
		req.to = &req.v6
	default:
		return 0, errors.ErrUnsupported
	}
	req.data, req.oob = data, oob
	if err := a.raw.Control(req.send); err != nil {
		return 0, err
	}
	if errno, ok := req.err.(syscall.Errno); ok && errno != syscall.EAGAIN {
		return 0, &net.OpError{Op: "write", Net: "udp", Source: a.conn.LocalAddr(), Addr: net.UDPAddrFromAddrPort(addr), Err: os.NewSyscallError("sendmsg", errno)}
	}
	return req.n, req.err
}

// trySend sends data to addr without waiting and without touching another
// writer's poller deadline. It returns syscall.EAGAIN if the send buffer is
// full, and errors.ErrUnsupported, having sent nothing, for an address only
// the net.UDPConn path can take or validate.
func (a *Anyfrom) trySend(data []byte, addr netip.AddrPort) error {
	if !addr.IsValid() {
		return errors.ErrUnsupported
	}
	a.socketOnce.Do(a.initFastSocket)
	err := a.socket.Send(data, addr)
	if errno, ok := err.(syscall.Errno); ok && errno != syscall.EAGAIN {
		err = &net.OpError{Op: "write", Net: "udp", Source: a.conn.LocalAddr(), Addr: net.UDPAddrFromAddrPort(addr), Err: os.NewSyscallError("sendto", errno)}
	}
	return err
}

// WriteToUDPAddrPortWithDeadline sends without arming the socket deadline
// unless the socket is full: only then does it serialize and wait, until the
// deadline. Callers refresh the idle deadline before writing; that refresh
// also detects a closed socket.
func (a *Anyfrom) WriteToUDPAddrPortWithDeadline(b []byte, addr netip.AddrPort, deadline time.Time) (int, error) {
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	err := a.trySend(b, addr)
	switch {
	case err == nil:
		return len(b), nil
	case errors.Is(err, syscall.EAGAIN), errors.Is(err, errors.ErrUnsupported):
		return a.writeWithDeadline(b, addr, deadline)
	}
	return 0, err
}

// Only a would-block write needs a socket-wide deadline and serialization.
func (a *Anyfrom) writeWithDeadline(b []byte, addr netip.AddrPort, deadline time.Time) (n int, err error) {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	if err := a.conn.SetWriteDeadline(deadline); err != nil {
		return 0, err
	}
	defer a.conn.SetWriteDeadline(time.Time{})
	return a.conn.WriteToUDPAddrPort(b, addr)
}
