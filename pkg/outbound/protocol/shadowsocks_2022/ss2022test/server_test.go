package ss2022test

import (
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/dae/pkg/outbound/protocol"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/direct"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/shadowsocks_2022"
)

// The client of package shadowsocks_2022 reaches its target through the
// fixture, both ways, beyond one chunk.
func TestServerRelaysClientStream(t *testing.T) {
	psk := bytes.Repeat([]byte{7}, KeySize)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	type accepted struct {
		conn   *Conn
		target string
		err    error
	}
	done := make(chan accepted, 1)
	deadline := time.Now().Add(5 * time.Second)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			done <- accepted{err: err}
			return
		}
		if err := raw.SetDeadline(deadline); err != nil {
			raw.Close()
			done <- accepted{err: err}
			return
		}
		conn, target, err := Accept(raw, psk)
		if err != nil {
			raw.Close()
		}
		done <- accepted{conn, target, err}
	}()
	dialer, err := shadowsocks_2022.NewDialer(direct.NewDirectDialer(direct.Option{}), protocol.Header{
		ProxyAddress: listener.Addr().String(), Cipher: Method, Password: base64.StdEncoding.EncodeToString(psk),
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := dialer.DialContext(t.Context(), "tcp", "example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	upload := bytes.Repeat([]byte("u"), 3*maxChunk)
	uploaded := make(chan error, 1)
	go func() {
		_, err := client.Write(upload)
		uploaded <- err
	}()
	server := <-done
	if server.err != nil || server.target != "example.test:443" {
		t.Fatalf("accepted %q, %v", server.target, server.err)
	}
	defer server.conn.Close()
	got := make([]byte, len(upload))
	// Leave the rest of the opened upload record buffered over both writes.
	if _, err := io.ReadFull(server.conn, got[:1]); err != nil {
		t.Fatal(err)
	}
	download := append(bytes.Repeat([]byte("d"), maxChunk+1), "another record"...)
	downloaded := make(chan error, 1)
	go func() {
		for _, payload := range [][]byte{download[:maxChunk+1], download[maxChunk+1:]} {
			if _, err := server.conn.Write(payload); err != nil {
				downloaded <- err
				return
			}
		}
		downloaded <- nil
	}()
	reply := make([]byte, len(download))
	if n, err := io.ReadFull(client, reply); err != nil || !bytes.Equal(reply, download) {
		t.Fatalf("client read %d bytes, %v", n, err)
	}
	if err := <-downloaded; err != nil {
		t.Fatal(err)
	}
	if n, err := io.ReadFull(server.conn, got[1:]); err != nil || !bytes.Equal(got, upload) {
		t.Fatalf("server read %d bytes, %v", n+1, err)
	}
	if err := <-uploaded; err != nil {
		t.Fatal(err)
	}
}
