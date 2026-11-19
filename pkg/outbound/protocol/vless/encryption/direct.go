package encryption

import (
	"io"
	"net"

	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/pool"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/vless/internal/tlsrecord"
)

type directConn struct {
	*recordConn
	in, out tlsrecord.Cursor
}

// VisionDirectConn removes VLESS AEAD only. Each direction starts using this
// view independently, after its last padded Vision record.
func (c *recordConn) VisionDirectConn() net.Conn { return &directConn{recordConn: c} }

func (c *directConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.readErr != nil {
		return 0, c.readErr
	}
	if len(c.plain) > 0 {
		n := copy(p, c.plain)
		c.plain = c.plain[n:]
		return n, nil
	}
	n, err := c.Conn.Read(p)
	if c.recvMask != nil {
		if _, e := c.in.Walk(p[:n], c.recvMask, true); e != nil {
			c.readErr = peerError(e, netproxy.ReasonProtocol, netproxy.OpRead)
			return 0, c.readErr
		}
		if err == io.EOF && !c.in.AtBoundary() {
			err = io.ErrUnexpectedEOF
		}
	}
	return n, err
}

func (c *directConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.sendMask == nil || len(p) == 0 {
		return c.Conn.Write(p)
	}
	// A net.Conn writer must not modify its caller's TLS ciphertext.
	scratch := pool.GetBuffer(min(len(p), 32<<10))
	defer pool.PutBuffer(scratch)
	written := 0
	for written < len(p) {
		part := scratch[:copy(scratch, p[written:])]
		if _, err := c.out.Walk(part, c.sendMask, false); err != nil {
			c.writeErr = err
			return written, err
		}
		n, err := c.Conn.Write(part)
		written += n
		if err == nil && n != len(part) {
			err = io.ErrShortWrite
		}
		if err != nil {
			c.writeErr = err
			return written, err
		}
	}
	return written, nil
}
