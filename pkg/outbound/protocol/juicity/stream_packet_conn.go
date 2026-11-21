package juicity

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"

	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/pool"
	"github.com/daeuniverse/dae/pkg/outbound/protocol"
)

type PacketConn struct {
	*Conn
	readMu sync.Mutex
}

func (c *PacketConn) Write(b []byte) (int, error) {
	return c.writeTo(b, net.JoinHostPort(c.Metadata.Hostname, strconv.Itoa(int(c.Metadata.Port))))
}
func (c *PacketConn) Read(b []byte) (int, error) { n, _, err := c.ReadFrom(b); return n, err }
func (c *PacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	defer func() {
		if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrShortBuffer) {
			return
		}
		failure := netproxy.ClassifyFailure(err)
		if failure.Scope == netproxy.ScopeUnknown {
			err = netproxy.WrapFailure(err, netproxy.Failure{Resource: c.lease.Resource(), Stream: c.lease.Stream(), Scope: netproxy.ScopeStream, Layer: netproxy.LayerProxy, Phase: netproxy.OpRead, Origin: netproxy.OriginPeer, Reason: netproxy.ReasonProtocol})
			c.lease.Invalidate(err)
			_ = c.Close()
		}
	}()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return readUDPPacket(c.Conn, p)
}

func readUDPPacket(r io.Reader, p []byte) (n int, addr net.Addr, err error) {
	m, err := readMetadata(r)
	if err != nil {
		return 0, nil, err
	}
	var header [2]byte
	if _, err = io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	length := int(binary.BigEndian.Uint16(header[:]))
	n, err = io.ReadFull(r, p[:min(len(p), length)])
	if err == nil && length > n {
		if _, err = io.CopyN(io.Discard, r, int64(length-n)); err == nil {
			err = io.ErrShortBuffer
		}
	}
	return n, netproxy.NewAddr("udp", net.JoinHostPort(m.Hostname, strconv.Itoa(int(m.Port)))), err
}
func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, fmt.Errorf("nil packet destination")
	}
	return c.writeTo(p, addr.String())
}
func (c *PacketConn) writeTo(p []byte, addr string) (int, error) {
	m, err := udpPacketMetadata(addr, len(p))
	if err != nil {
		return 0, err
	}
	buf := pool.GetBytesBuffer()
	defer pool.PutBytesBuffer(buf)
	if err := appendUDPPacket(buf, p, &m); err != nil {
		return 0, err
	}
	if _, err := c.Conn.Write(buf.Bytes()); err != nil {
		return 0, err
	}
	return len(p), nil
}

func udpPacketMetadata(addr string, length int) (Metadata, error) {
	if length > 65535 {
		return Metadata{}, fmt.Errorf("Juicity UDP payload exceeds 65535 bytes")
	}
	metadata, err := protocol.ParseMetadata(addr)
	return Metadata{Metadata: metadata, Network: "udp"}, err
}

func appendUDPPacket(buf *bytes.Buffer, p []byte, m *Metadata) error {
	if err := m.appendTo(buf); err != nil {
		return err
	}
	buf.Write(binary.BigEndian.AppendUint16(nil, uint16(len(p))))
	buf.Write(p)
	return nil
}
