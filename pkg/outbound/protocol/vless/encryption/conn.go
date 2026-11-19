package encryption

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/pool"
	"github.com/daeuniverse/dae/pkg/outbound/protocol"
)

type recordConn struct {
	net.Conn
	send, recv            *sequence
	sendMask, recvMask    cipher.Stream
	secret, prefix        []byte
	client                *Client
	resumed               atomic.Pointer[ticket] // pending until the first authenticated response
	readMu, writeMu       sync.Mutex
	readErr, writeErr     error
	padding, length, used int
	header                [5]byte
	buffer, plain         []byte
}

var errRecordHeader = errors.New("invalid VLESS encryption record header")

func (c *recordConn) DependencyLease() *netproxy.Lease { return netproxy.DependencyOf(c.Conn) }

func (c *recordConn) Close() error {
	c.resumed.Store(nil)
	return c.Conn.Close()
}

func (c *recordConn) failResumption(err error) {
	if c.resumed.Load() == nil {
		return
	}
	if errors.Is(err, errRecordHeader) || errors.Is(err, protocol.ErrFailAuth) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		if used := c.resumed.Swap(nil); used != nil {
			c.client.ticket.CompareAndSwap(used, nil)
		}
	}
}

func (c *recordConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return c.writeErr
	}
	c.writeErr = net.ErrClosed
	return netproxy.CloseWrite(c.Conn)
}

func (c *recordConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if len(b) == 0 {
		return 0, nil
	}
	const chunk = 8192
	buf := pool.GetBuffer(len(c.prefix) + 5 + min(len(b), chunk) + 16)
	defer pool.PutBuffer(buf)
	written := 0
	for len(b) > 0 {
		n := min(len(b), chunk)
		if c.send.nonce == maxNonce {
			c.writeErr = errors.New("VLESS encryption write nonce exhausted")
			return written, c.writeErr
		}
		offset := copy(buf, c.prefix)
		header := buf[offset : offset+5]
		header[0], header[1], header[2] = 23, 3, 3
		binary.BigEndian.PutUint16(header[3:], uint16(n+16))
		frame := c.send.Seal(buf[:offset+5], c.send.next(), b[:n], header)
		if c.sendMask != nil {
			c.sendMask.XORKeyStream(header, header)
		}
		c.prefix = nil
		if c.writeErr = writeFrame(c.Conn, frame); c.writeErr != nil {
			c.failResumption(c.writeErr)
			return written, c.writeErr
		}
		written += n
		b = b[n:]
	}
	return written, nil
}

// fill retains a partial field across read deadlines, including the resumption IV.
func (c *recordConn) fill(n int) ([]byte, error) {
	if cap(c.buffer) < n {
		c.buffer = make([]byte, n)
	}
	b := c.buffer[:n]
	m, err := io.ReadFull(c.Conn, b[c.used:])
	c.used += m
	if err != nil {
		if err == io.EOF && (c.used != 0 || c.length != 0 || c.padding != 0 || c.recv == nil) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	c.used = 0
	return b, nil
}

func (c *recordConn) nextRecord() error {
	if c.recv == nil {
		iv, err := c.fill(16)
		if err != nil {
			return err
		}
		c.recv = newSequence(iv, c.secret)
		if c.client.mode == "random" {
			c.recvMask = newMask(c.secret, iv)
		}
	}
	if c.padding != 0 {
		buf, err := c.fill(c.padding)
		if err != nil {
			return err
		}
		if _, err := c.recv.Open(buf[:0], c.recv.next(), buf, nil); err != nil {
			return peerError(protocol.ErrFailAuth, netproxy.ReasonAuth, netproxy.OpRead)
		}
		c.padding = 0
		c.buffer = nil
	}
	if c.length == 0 {
		h, err := c.fill(5)
		if err != nil {
			return err
		}
		copy(c.header[:], h)
		if c.recvMask != nil {
			c.recvMask.XORKeyStream(c.header[:], c.header[:])
		}
		l := int(binary.BigEndian.Uint16(c.header[3:]))
		if c.header[0] != 23 || c.header[1] != 3 || c.header[2] != 3 || l < 17 || l > 16640 {
			return peerError(errRecordHeader, netproxy.ReasonProtocol, netproxy.OpRead)
		}
		c.length = l
	}
	buf, err := c.fill(c.length)
	if err != nil {
		return err
	}
	if c.recv.nonce == maxNonce {
		return errors.New("VLESS encryption read nonce exhausted")
	}
	c.plain, err = c.recv.Open(buf[:0], c.recv.next(), buf, c.header[:])
	if err != nil {
		return peerError(protocol.ErrFailAuth, netproxy.ReasonAuth, netproxy.OpRead)
	}
	c.length = 0
	if c.resumed.Load() != nil {
		c.resumed.Store(nil)
	}
	return nil
}

func (c *recordConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(b) == 0 {
		return 0, nil
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	if len(c.plain) == 0 {
		if err := c.nextRecord(); err != nil {
			if timeout, ok := errors.AsType[net.Error](err); ok && timeout.Timeout() {
				return 0, err
			}
			c.failResumption(err)
			c.readErr = err
			return 0, err
		}
	}
	n := copy(b, c.plain)
	c.plain = c.plain[n:]
	return n, nil
}
