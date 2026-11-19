package vision

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"sync"

	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/pool"
	"github.com/daeuniverse/dae/pkg/outbound/protocol"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/vless/internal/tlsrecord"
)

const (
	commandPaddingContinue byte = iota
	commandPaddingEnd
	commandPaddingDirect
)
const maxContent = 32*1024 - 21

type Conn struct {
	net.Conn
	overlay          net.Conn
	uuid             [16]byte
	input            *bytes.Reader
	rawInput         *bytes.Buffer
	readMu, filterMu sync.Mutex
	first            protocol.FirstWrite // the UUID goes with the first record
	readStarted      bool
	// packet streams wait for replies to their first datagram instead of
	// sending the request when a read comes first.
	packet                    bool
	writePadding, readPadding bool
	writeDirect, readDirect   bool
	readHeader                [21]byte
	headerUsed                int
	content, padding          int
	command                   byte
	readErr, writeErr         error
	packetsToFilter           int
	isTLS, enableXTLS         bool
	remainingServerHello      uint16
	cipher                    uint16
	uplink                    tlsrecord.Cursor
}

func (c *Conn) DependencyLease() *netproxy.Lease { return netproxy.DependencyOf(c.overlay) }
func visionError(message string) error {
	return netproxy.WrapFailure(fmt.Errorf("Vision: %s", message), netproxy.Failure{Scope: netproxy.ScopeStream, Layer: netproxy.LayerProxy, Origin: netproxy.OriginPeer, Reason: netproxy.ReasonProtocol, Phase: netproxy.OpRead})
}

// Read sends the request first if nothing was written yet, so server-first
// protocols work. Until the peer requests direct mode, reads go through the
// overlay, and the peer cannot request it before receiving the request.
func (c *Conn) Read(p []byte) (int, error) {
	if len(p) > 0 && !c.packet {
		if err := c.first.Flush(c.flush); err != nil {
			return 0, err
		}
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	for {
		if c.readDirect {
			if c.input != nil && c.input.Len() > 0 {
				return c.input.Read(p)
			}
			if c.rawInput != nil && c.rawInput.Len() > 0 {
				return c.rawInput.Read(p)
			}
			return c.Conn.Read(p)
		}
		if !c.readPadding {
			return c.overlay.Read(p)
		}
		if c.content > 0 {
			n, err := c.overlay.Read(p[:min(len(p), c.content)])
			c.content -= n
			if !c.packet {
				c.filterTLS(p[:n])
			}
			return n, err
		}
		if c.padding > 0 {
			n, err := io.CopyN(io.Discard, c.overlay, int64(c.padding))
			c.padding -= int(n)
			if err != nil {
				return 0, err
			}
		}
		if c.command == commandPaddingEnd {
			c.readPadding = false
			continue
		}
		if c.command == commandPaddingDirect {
			c.readDirect = true
			continue
		}
		size := 5
		if !c.readStarted {
			size += 16
		}
		n, err := io.ReadFull(c.overlay, c.readHeader[c.headerUsed:size])
		c.headerUsed += n
		if err != nil {
			return 0, err
		}
		header := c.readHeader[:size]
		if !c.readStarted {
			if subtle.ConstantTimeCompare(c.uuid[:], header[:16]) != 1 {
				c.readErr = visionError("response UUID mismatch")
				return 0, c.readErr
			}
			header = header[16:]
			c.readStarted = true
		}
		c.command = header[0]
		if c.command > commandPaddingDirect || (c.packet && c.command == commandPaddingDirect) {
			c.readErr = visionError("invalid padding command")
			return 0, c.readErr
		}
		c.content = int(binary.BigEndian.Uint16(header[1:3]))
		c.padding = int(binary.BigEndian.Uint16(header[3:5]))
		c.headerUsed = 0
	}
}
func (c *Conn) write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	writer := c.overlay
	if c.writeDirect {
		writer = c.Conn
	}
	n, err := writer.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		c.writeErr = err
	}
	return n, err
}
func (c *Conn) writeRecord(p []byte, command byte, isTLS bool) (int, error) {
	padding := mathrand.IntN(256)
	if len(p) < 900 && isTLS {
		padding = mathrand.IntN(500) + 900 - len(p)
	}
	first := c.first.Pending()
	prefix := 5
	if first {
		prefix += 16
	}
	data := pool.GetBuffer(prefix + len(p) + padding)
	defer pool.PutBuffer(data)
	offset := 0
	if first {
		copy(data, c.uuid[:])
		offset = 16
	}
	data[offset] = command
	binary.BigEndian.PutUint16(data[offset+1:], uint16(len(p)))
	binary.BigEndian.PutUint16(data[offset+3:], uint16(padding))
	copy(data[prefix:], p)
	rand.Read(data[prefix+len(p):])
	n, err := c.write(data)
	if first {
		c.first.Done(err)
	}
	if err != nil {
		return min(len(p), max(0, n-prefix)), err
	}
	if command != commandPaddingContinue {
		c.writePadding = false
	}
	if command == commandPaddingDirect {
		c.writeDirect = true
	}
	return len(p), nil
}
func (c *Conn) Write(p []byte) (int, error) {
	c.first.Lock()
	defer c.first.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if len(p) == 0 {
		return 0, c.first.FlushLocked(c.flush)
	}
	if !c.writePadding {
		return c.write(p)
	}
	final := commandPaddingContinue
	isTLS := false
	if c.packet {
		if !c.first.Pending() {
			final = commandPaddingEnd
		}
	} else {
		var enabled bool
		var left int
		isTLS, enabled, left = c.filterTLS(p)
		complete, err := c.uplink.Walk(p, nil, false)
		if !c.first.Pending() {
			switch {
			case isTLS && enabled && complete:
				final = commandPaddingDirect
			case err != nil || (isTLS && complete) || (!enabled && left <= 1):
				final = commandPaddingEnd
			}
		}
	}
	written := 0
	for written < len(p) {
		payload := p[written : written+min(maxContent, len(p)-written)]
		command := commandPaddingContinue
		if written+len(payload) == len(p) {
			command = final
		}
		n, err := c.writeRecord(payload, command, isTLS)
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// flush starts the stream with an empty long-padded record, as Xray does when
// the client has no early data, so the overlay never sends the VLESS request
// header alone. The caller holds first.
func (c *Conn) flush() error {
	_, err := c.writeRecord(nil, commandPaddingContinue, true)
	return err
}
func (c *Conn) CloseWrite() error {
	c.first.Lock()
	defer c.first.Unlock()
	if c.writeErr != nil {
		return c.writeErr
	}
	if c.writePadding {
		if _, err := c.writeRecord(nil, commandPaddingEnd, false); err != nil {
			return err
		}
	}
	c.writeErr = net.ErrClosed
	writer := c.overlay
	if c.writeDirect {
		writer = c.Conn
	}
	if half, ok := writer.(netproxy.CloseWriter); ok {
		return half.CloseWrite()
	}
	return errors.ErrUnsupported
}
