package encryption

import (
	"context"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/protocol"
)

func peerError(err error, reason netproxy.FailureReason, op netproxy.Operation) error {
	return netproxy.WrapFailure(err, netproxy.Failure{Scope: netproxy.ScopeStream, Layer: netproxy.LayerProxy, Origin: netproxy.OriginPeer, Reason: reason, Phase: op})
}

// Handshake takes ownership of raw, closing it on failure just like protocol.Handshake.
func (c *Client) Handshake(ctx context.Context, raw net.Conn) (net.Conn, error) {
	conn := &recordConn{Conn: raw}
	err := protocol.Handshake(ctx, raw, func() error { return c.exchange(ctx, conn) })
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *Client) hello(iv []byte) (hello, secret []byte, err error) {
	hello = append(hello, iv...)
	var previous cipher.Stream
	for i, r := range c.keys {
		var wire []byte
		if r.kem != nil {
			secret, wire = r.kem.Encapsulate()
		} else {
			k, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			secret, err = k.ECDH(r.x)
			if err != nil {
				return nil, nil, err
			}
			wire = k.PublicKey().Bytes()
		}
		if c.mode != "native" {
			newMask(r.bytes, iv).XORKeyStream(wire, wire)
		}
		if previous != nil {
			previous.XORKeyStream(wire[:32], wire[:32])
		}
		hello = append(hello, wire...)
		if i+1 < len(c.keys) {
			previous = newMask(secret, iv)
			hash := c.keys[i+1].hash
			previous.XORKeyStream(hash[:], hash[:])
			hello = append(hello, hash[:]...)
		}
	}
	return hello, secret, nil
}

func appendBlock(dst []byte, s *sequence, data []byte) []byte {
	size := binary.BigEndian.AppendUint16(nil, uint16(len(data)+s.Overhead()))
	dst = s.Seal(dst, s.next(), size, nil)
	return s.Seal(dst, s.next(), data, nil)
}

func writeFrame(w io.Writer, frame []byte) error {
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func (c *Client) sendHello(ctx context.Context, conn net.Conn, hello []byte, s *sequence) error {
	steps := make([]int, len(c.padding))
	total := 0
	for i, p := range c.padding {
		steps[i] = p.sample()
		if i%2 == 0 {
			total += steps[i]
		}
	}
	steps[0] += len(hello)
	hello = appendBlock(hello, s, make([]byte, total-18-s.Overhead()))
	for i, n := range steps {
		if n == 0 {
			continue
		}
		if i%2 == 0 {
			if err := writeFrame(conn, hello[:n]); err != nil {
				return err
			}
			hello = hello[n:]
		} else {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(n) * time.Millisecond):
			}
		}
	}
	return nil
}

func (c *Client) exchange(ctx context.Context, conn *recordConn) error {
	if len(c.keys) == 0 {
		return errors.New("uninitialized VLESS encryption client")
	}
	var iv [16]byte
	rand.Read(iv[:])
	hello, auth, err := c.hello(iv[:])
	if err != nil {
		return err
	}
	nfs := newSequence(iv[:], auth)
	if t := c.ticket.Load(); t != nil && time.Now().Before(t.until) {
		conn.prefix = appendBlock(hello, nfs, t.id[:])
		conn.secret = append(t.pfs[:], auth...) // the array has no spare capacity
		conn.send = newSequence(conn.prefix[len(conn.prefix)-32:], conn.secret)
		conn.client = c
		conn.resumed.Store(t)
		if c.mode == "random" {
			conn.sendMask = newMask(conn.secret, iv[:])
		}
		return nil
	}

	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	public := append(kem.EncapsulationKey().Bytes(), x.PublicKey().Bytes()...)
	hello = appendBlock(hello, nfs, public)
	if err := c.sendHello(ctx, conn.Conn, hello, nfs); err != nil {
		return err
	}

	var response [mlkem.CiphertextSize768 + 32 + 16]byte
	if _, err := io.ReadFull(conn.Conn, response[:]); err != nil {
		return err
	}
	peer, err := nfs.Open(response[:0], maxNonce[:], response[:], nil)
	if err != nil {
		return peerError(protocol.ErrFailAuth, netproxy.ReasonAuth, netproxy.OpHandshake)
	}
	pq, err := kem.Decapsulate(peer[:mlkem.CiphertextSize768])
	if err != nil {
		return err
	}
	key, err := ecdh.X25519().NewPublicKey(peer[mlkem.CiphertextSize768:])
	if err != nil {
		return err
	}
	classic, err := x.ECDH(key)
	if err != nil {
		return err
	}
	pfs := append(pq, classic...)
	conn.secret = append(pfs, auth...)
	conn.send = newSequence(public, conn.secret)
	conn.recv = newSequence(peer, conn.secret)

	var tail [32 + 18]byte
	if _, err := io.ReadFull(conn.Conn, tail[:]); err != nil {
		return err
	}
	id, err := conn.recv.Open(tail[:0], conn.recv.next(), tail[:32], nil)
	if err != nil {
		return peerError(protocol.ErrFailAuth, netproxy.ReasonAuth, netproxy.OpHandshake)
	}
	size, err := conn.recv.Open(tail[32:32], conn.recv.next(), tail[32:], nil)
	if err != nil {
		return peerError(protocol.ErrFailAuth, netproxy.ReasonAuth, netproxy.OpHandshake)
	}
	conn.padding = int(binary.BigEndian.Uint16(size))
	if conn.padding < conn.recv.Overhead() {
		return peerError(errors.New("invalid VLESS encryption server padding length"), netproxy.ReasonProtocol, netproxy.OpHandshake)
	}
	if c.mode == "random" {
		conn.sendMask = newMask(conn.secret, iv[:])
		conn.recvMask = newMask(conn.secret, id)
	}
	if seconds := binary.BigEndian.Uint16(id); c.resume && seconds > 0 {
		c.ticket.Store(&ticket{id: [16]byte(id), pfs: [64]byte(pfs), until: time.Now().Add(time.Duration(seconds) * time.Second)})
	}
	return nil
}
