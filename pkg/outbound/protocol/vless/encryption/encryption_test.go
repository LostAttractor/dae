package encryption

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/daeuniverse/dae/pkg/outbound/protocol"
)

func testKey(t *testing.T) string {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
}

func TestConfigLimits(t *testing.T) {
	key := testKey(t)
	const prefix = "mlkem768x25519plus.native.1rtt."
	for _, tail := range []string{"", "100-35-35", "100-34-35." + key, "100-35-35.100-0-60001." + key,
		"100-65553-65553.0-0-0.1-1-1." + key, key + ".100-35-35", strings.Repeat(key+".", 16) + key,
		strings.Repeat("0", 42), key + "!", "100-9-0." + key} {
		if _, err := Parse(prefix + tail); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	if _, err := Parse(prefix + "100-35-35.0-0-0.100-1-1." + key + "." + key); err != nil {
		t.Fatal(err)
	}
}

type wireConn struct {
	net.Conn
	bytes.Buffer
}

func (c *wireConn) Read(b []byte) (int, error)  { return c.Buffer.Read(b) }
func (c *wireConn) Write(b []byte) (int, error) { return c.Buffer.Write(b) }

func TestRecordAuthentication(t *testing.T) {
	for _, mask := range []bool{false, true} {
		wire := new(wireConn)
		key := []byte("record test key")
		client := &recordConn{Conn: wire, send: newSequence(nil, key)}
		server := &recordConn{Conn: wire, recv: newSequence(nil, key)}
		if mask {
			client.sendMask = newMask(key, make([]byte, 16))
			server.recvMask = newMask(key, make([]byte, 16))
		}
		body := bytes.Repeat([]byte{1, 2, 3}, 4000)
		if _, err := client.Write(body); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(body))
		if _, err := io.ReadFull(server, got[:3]); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(server, got[3:]); err != nil || !bytes.Equal(got, body) {
			t.Fatal("record stream mismatch", err)
		}
		if _, err := client.Write(body); err != nil {
			t.Fatal(err)
		}
		wire.Bytes()[5] ^= 1
		for range 2 {
			if n, err := server.Read(got); n != 0 || !errors.Is(err, protocol.ErrFailAuth) {
				t.Fatalf("altered record: %d, %v", n, err)
			}
		}
	}
}

func TestHandshakeFailsClosed(t *testing.T) {
	client, err := Parse("mlkem768x25519plus.native.0rtt.100-35-35." + testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, cancelHandshake := range []bool{false, true} {
		raw, peer := net.Pipe()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		done := make(chan error, 1)
		go func() {
			if _, err := io.CopyN(io.Discard, peer, 16+32+18+1216+16+35); err != nil {
				done <- err
				return
			}
			if cancelHandshake {
				cancel()
			} else if _, err := peer.Write(make([]byte, 1136)); err != nil {
				done <- err
				return
			}
			_, err := peer.Read(make([]byte, 1))
			done <- err
		}()
		conn, err := client.Handshake(ctx, raw)
		cancel()
		want := protocol.ErrFailAuth
		if cancelHandshake {
			want = context.Canceled
		}
		if conn != nil || !errors.Is(err, want) || client.ticket.Load() != nil {
			t.Fatalf("failed handshake: %v %v", conn, err)
		}
		if err := <-done; err != io.EOF {
			t.Fatal("carrier not closed:", err)
		}
		peer.Close()
	}
}

type interruptedRead struct {
	wireConn
	at int
}

func (c *interruptedRead) Read(b []byte) (int, error) {
	if c.at < 0 {
		return c.Buffer.Read(b)
	}
	n, err := c.Buffer.Read(b[:min(len(b), c.at)])
	c.at -= n
	if c.at == 0 {
		c.at = -1
		return n, os.ErrDeadlineExceeded
	}
	return n, err
}

func TestReadContinuesAfterDeadline(t *testing.T) {
	for _, split := range []int{2, 7} {
		wire := &interruptedRead{at: split}
		peer := &recordConn{Conn: wire, send: newSequence(nil, nil)}
		conn := &recordConn{Conn: wire, recv: newSequence(nil, nil)}
		if _, err := peer.Write([]byte("complete record")); err != nil {
			t.Fatal(err)
		}
		var result [15]byte
		if n, err := conn.Read(result[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("partial read %d: %d, %v", split, n, err)
		}
		if _, err := io.ReadFull(conn, result[:]); err != nil || string(result[:]) != "complete record" {
			t.Fatalf("continued read: %q, %v", result, err)
		}
	}
}

type failedCarrier struct {
	net.Conn
	err error
}

func (c failedCarrier) Read([]byte) (int, error)  { return 0, c.err }
func (c failedCarrier) Write([]byte) (int, error) { return 0, c.err }
func (c failedCarrier) Close() error              { return nil }

func TestTicketInvalidation(t *testing.T) {
	client := &Client{mode: "native"}
	old, fresh := new(ticket), new(ticket)
	resume := func(raw net.Conn) *recordConn {
		conn := &recordConn{Conn: raw, send: newSequence(nil, nil), client: client}
		conn.resumed.Store(old)
		return conn
	}
	for _, stored := range []*ticket{old, fresh} {
		client.ticket.Store(stored)
		wire := new(wireConn)
		wire.Buffer.Write(make([]byte, 16+5)) // server IV followed by an invalid record header
		conn := resume(wire)
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, errRecordHeader) {
			t.Fatal(err)
		}
		if got := client.ticket.Load(); (stored == old && got != nil) || (stored == fresh && got != fresh) {
			t.Fatal("invalidated wrong ticket")
		}
	}
	for _, tc := range []struct {
		err   error
		evict bool
	}{
		{io.EOF, true}, {syscall.ECONNRESET, true}, {syscall.EPIPE, true},
		{os.ErrDeadlineExceeded, false}, {context.Canceled, false}, {net.ErrClosed, false},
	} {
		for _, write := range []bool{false, true} {
			client.ticket.Store(old)
			conn := resume(failedCarrier{err: tc.err})
			op := conn.Read
			if write {
				op = conn.Write
			}
			if _, err := op(make([]byte, 1)); err == nil || (client.ticket.Load() == nil) != tc.evict {
				t.Errorf("write=%v: carrier %v: got %v, want evict=%v", write, tc.err, err, tc.evict)
			}
		}
	}
	client.ticket.Store(old)
	closed := resume(failedCarrier{err: io.EOF})
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := closed.Read(make([]byte, 1)); err == nil || client.ticket.Load() != old {
		t.Fatal("local close invalidated the ticket")
	}
	wire := new(wireConn)
	iv := make([]byte, 16)
	wire.Buffer.Write(iv)
	peer := &recordConn{Conn: wire, send: newSequence(iv, nil)}
	if _, err := peer.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	conn := resume(wire)
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF || client.ticket.Load() != old {
		t.Fatalf("EOF after authenticated record: %v, ticket retained=%v", err, client.ticket.Load() == old)
	}
	if _, err := (&recordConn{Conn: new(wireConn), recv: newSequence(nil, nil), padding: 17}).Read(make([]byte, 1)); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated server padding: %v", err)
	}
}

func TestDirectDrainsPlaintextAndContinuesHeaderMask(t *testing.T) {
	wire := new(wireConn)
	key := []byte("direct record test key")
	iv := make([]byte, 16)
	send := &recordConn{Conn: wire, send: newSequence(nil, key), sendMask: newMask(key, iv)}
	recv := &recordConn{Conn: wire, recv: newSequence(nil, key), recvMask: newMask(key, iv)}
	w, r := send.VisionDirectConn(), recv.VisionDirectConn()
	if _, err := send.Write([]byte("last padding and buffered tail")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(recv, make([]byte, len("last padding and "))); err != nil {
		t.Fatal(err)
	}

	first := append([]byte{23, 3, 3, 0, 23}, bytes.Repeat([]byte{1}, 23)...)
	data := bytes.Repeat(first, 3)
	expected := bytes.Clone(data)
	mask := newMask(key, iv)
	mask.XORKeyStream(make([]byte, 5), make([]byte, 5)) // preceding VLESS record
	for i := 0; i < len(expected); i += len(first) {
		mask.XORKeyStream(expected[i:i+5], expected[i:i+5])
	}
	for i := 0; i < len(data); {
		n := min(3, len(data)-i)
		if _, err := w.Write(data[i : i+n]); err != nil {
			t.Fatal(err)
		}
		i += n
	}
	if !bytes.Equal(wire.Bytes(), expected) || !bytes.Equal(data, bytes.Repeat(first, 3)) {
		t.Fatal("direct write masked the wrong bytes")
	}
	want := append([]byte("buffered tail"), data...)
	for i := range want {
		var b [1]byte
		if _, err := io.ReadFull(r, b[:]); err != nil || b[0] != want[i] {
			t.Fatalf("direct read byte %d: %x, %v", i, b, err)
		}
	}
	if _, err := w.Write(first[:6]); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if !bytes.Equal(got, first[:6]) || err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated direct record: %x %v", got, err)
	}
}
