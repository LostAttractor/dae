// SPDX-License-Identifier: AGPL-3.0-only

package hysteria2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/pkg/outbound/dialer"
	"github.com/daeuniverse/quic-go/http3"
)

type hy2KeyLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *hy2KeyLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *hy2KeyLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type hy2LoopbackParent struct{}

func (hy2LoopbackParent) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (hy2LoopbackParent) ListenPacket(ctx context.Context, _ string) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
}

func TestHysteria2KeyLogPropagation(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hy2.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"hy2.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	srv := &http3.Server{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		},
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}),
	}
	go func() { _ = srv.Serve(pc) }()
	defer srv.Close()

	var keylogBuf hy2KeyLogBuf
	h := &Hysteria2{
		Name:     "hy2-test",
		User:     "pass",
		Server:   pc.LocalAddr().String(),
		Insecure: true,
		Sni:      "hy2.test",
	}
	layer, err := h.Build(&dialer.ExtraOption{
		KeyLogWriter: &keylogBuf,
	}, dialer.NewUpstream(hy2LoopbackParent{}))
	if err != nil {
		t.Fatalf("Hysteria2.Build: %v", err)
	}
	defer layer.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	// Session Connect performs the QUIC/TLS 1.3 handshake before auth fails
	// with 404, which verifies KeyLogWriter reached quic-go through dialer.go.
	if len(layer.Sessions) != 1 {
		t.Fatalf("expected 1 session, got %d", len(layer.Sessions))
	}
	_ = layer.Sessions[0].Connect(ctx)

	out := keylogBuf.String()
	if !strings.Contains(out, "CLIENT_HANDSHAKE_TRAFFIC_SECRET ") || !strings.Contains(out, "CLIENT_TRAFFIC_SECRET_0 ") {
		t.Fatalf("hysteria2 handshake did not emit QUIC/TLS keylog lines, got:\n%s", out)
	}
}
