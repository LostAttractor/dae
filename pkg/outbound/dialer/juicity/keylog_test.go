// SPDX-License-Identifier: AGPL-3.0-only

package juicity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/pkg/outbound/dialer"
	"github.com/daeuniverse/quic-go"
)

type syncKeyLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncKeyLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncKeyLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestJuicityKeyLogPropagation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}},
		NextProtos:   []string{"h3"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var keylogBuf syncKeyLogBuf
	node := &Juicity{
		Server:            "127.0.0.1",
		Port:              listener.Addr().(*net.UDPAddr).Port,
		User:              "00000000-0000-0000-0000-000000000000",
		Password:          "test",
		Sni:               "localhost",
		AllowInsecure:     true,
		CongestionControl: "bbr",
	}
	layer, err := node.Build(&dialer.ExtraOption{KeyLogWriter: &keylogBuf}, dialer.NewUpstream(loopback{}))
	if err != nil {
		t.Fatal(err)
	}
	defer layer.Close()

	if err := layer.Sessions[0].Connect(ctx); err != nil {
		t.Fatal(err)
	}

	out := keylogBuf.String()
	if !strings.Contains(out, "CLIENT_TRAFFIC_SECRET_0 ") {
		t.Fatalf("juicity handshake did not emit QUIC/TLS keylog lines:\n%s", out)
	}
}
