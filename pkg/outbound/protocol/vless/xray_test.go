package vless

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/daeuniverse/dae/pkg/outbound/protocol"
)

type countedCarrier struct {
	net.Conn
	reads int
}

func (c *countedCarrier) Read(b []byte) (int, error) { c.reads++; return c.Conn.Read(b) }

const xrayPadding = ".100-35-35."

func xrayBinary(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("set XRAY_BIN to run Xray interop")
	}
	return bin
}

func runXray(t *testing.T, bin, socket string, config map[string]any) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	cfg, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, bin, "run", "-c", "stdin:")
	cmd.Stdin = bytes.NewReader(cfg)
	output := t.Output()
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	for {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("Xray did not create its socket")
		case <-time.After(10 * time.Millisecond):
		}
	}
	return ctx
}

// XRAY_BIN points to a reference Xray-core binary. Its only outbound returns a
// fixed reply: the fixture neither opens a public listener nor dials a target.
func TestXrayVLESSEncryption(t *testing.T) {
	bin := xrayBinary(t)
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "mlkem768x25519plus.random."
	encode := base64.RawURLEncoding.EncodeToString
	private := encode(x.Bytes()) + "." + encode(kem.Bytes())
	public := encode(x.PublicKey().Bytes()) + "." + encode(kem.EncapsulationKey().Bytes())
	reply := bytes.Repeat([]byte("Xray VLESS Encryption\n"), 1000)
	parent := new(testParent)
	d, err := NewDialer(parent, protocol.Header{Password: testUUID, Cipher: prefix + "0rtt" + xrayPadding + public})
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []struct{ lifetime, first, second string }{
		{"600s", "cold", "resumed"},
		{"0s", "rejected", "cold"},
	} {
		socket := filepath.Join(t.TempDir(), "x.sock")
		ctx := runXray(t, bin, socket, map[string]any{
			"inbounds": []any{map[string]any{"listen": socket, "protocol": "vless", "settings": map[string]any{
				"clients": []any{map[string]string{"id": testUUID}}, "decryption": prefix + phase.lifetime + xrayPadding + private,
			}}},
			"outbounds": []any{map[string]any{"protocol": "blackhole", "settings": map[string]any{
				"response": map[string]string{"type": "custom", "customResponseData": base64.StdEncoding.EncodeToString(reply)},
			}}},
		})
		for _, attempt := range []string{phase.first, phase.second} {
			t.Run(phase.lifetime+"/"+attempt, func(t *testing.T) {
				raw, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
				if err != nil {
					t.Fatal(err)
				}
				counted := &countedCarrier{Conn: raw}
				parent.conn = counted
				conn, err := d.DialContext(ctx, "tcp", "example.test:80")
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if (counted.reads > 0) != (attempt == "cold") {
					t.Fatalf("carrier reads before first payload: %d", counted.reads)
				}
				if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(reply))
				_, err = io.ReadFull(conn, got)
				if attempt == "rejected" {
					if !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, syscall.EPIPE) {
						t.Fatalf("expected peer to close on disabled resumption, got %v", err)
					}
				} else if err != nil || !bytes.Equal(got, reply) {
					t.Fatalf("Xray response mismatch: %v", err)
				}
			})
		}
	}
}

type xrayWire struct {
	net.Conn
	sent, received bytes.Buffer
}

func (c *xrayWire) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.received.Write(b[:n])
	return n, err
}

func (c *xrayWire) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.sent.Write(b[:n])
	return n, err
}

func (c *xrayWire) reset() {
	c.sent.Reset()
	c.received.Reset()
}

func xrayEcho(t *testing.T, conn net.Conn, reader *bufio.Reader, payload []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1/", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(payload)+1)))
	if err != nil || resp.StatusCode != http.StatusOK || !bytes.Equal(body, payload) {
		t.Fatalf("echo: status %d, received %d/%d bytes, err=%v", resp.StatusCode, len(body), len(payload), err)
	}
}

// Vision direct preserves inner TLS ciphertext, but random mode still masks its header.
// When TLS is also outside VLESS Encryption, that outer TLS must remain on the wire.
func assertXrayDirect(t *testing.T, direction string, inner, carrier []byte, rawTLS []byte, masked bool) {
	t.Helper()
	var verified int
	for len(inner) >= 5 {
		n := 5 + int(binary.BigEndian.Uint16(inner[3:5]))
		if n > len(inner) {
			t.Fatalf("%s: incomplete TLS record", direction)
		}
		header, ciphertext := inner[:5], inner[5:n]
		inner = inner[n:]
		if len(ciphertext) < 1024 {
			continue
		}
		i := bytes.Index(carrier, ciphertext)
		if i < 5 {
			t.Fatalf("%s: %d-byte TLS ciphertext absent on direct carrier", direction, len(ciphertext))
		}
		if bytes.Equal(carrier[i-5:i], header) == masked {
			t.Fatalf("%s: unexpected direct record header for masked=%v", direction, masked)
		}
		if bytes.Contains(rawTLS, ciphertext) {
			t.Fatalf("%s: inner ciphertext escaped outer TLS", direction)
		}
		verified += len(ciphertext)
		carrier = carrier[i+len(ciphertext):]
	}
	if verified < 64<<10 {
		t.Fatalf("%s: verified only %d direct bytes", direction, verified)
	}
}

// XRAY_BIN must reference Xray 26.11.9 or a wire-compatible release.
func TestXrayVLESSEncryptionVision(t *testing.T) {
	bin := xrayBinary(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<10))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	server.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	target := server.Listener.Addr().String()
	_, port, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	cert := server.TLS.Certificates[0]
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	clientTLS := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	clientTLS.ServerName = "127.0.0.1"
	clientTLS.MinVersion = tls.VersionTLS13
	clientTLS.CurvePreferences = []tls.CurveID{tls.X25519}
	key, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}

	for _, mode := range []string{"native", "xorpub", "random", "random+tls"} {
		t.Run(mode, func(t *testing.T) {
			outerTLS := mode == "random+tls"
			if outerTLS {
				mode = "random"
			}
			innerTLS := clientTLS.Clone()
			if mode == "random" {
				innerTLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
			}
			encode := base64.RawURLEncoding.EncodeToString
			prefix := "mlkem768x25519plus." + mode + "."
			socket := filepath.Join(t.TempDir(), "x.sock")
			inbound := map[string]any{"listen": socket, "protocol": "vless", "settings": map[string]any{
				"clients": []any{map[string]string{"id": testUUID, "flow": XRV}}, "decryption": prefix + "600s" + xrayPadding + encode(key.Bytes()),
			}}
			if outerTLS {
				inbound["streamSettings"] = map[string]any{"security": "tls", "tlsSettings": map[string]any{
					"minVersion": "1.3", "certificates": []any{map[string][]string{
						"certificate": {string(certPEM)}, "key": {string(keyPEM)},
					}},
				}}
			}
			ctx := runXray(t, bin, socket, map[string]any{
				"inbounds": []any{inbound},
				"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
					"finalRules": []any{
						map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}, "network": "tcp", "port": port},
						map[string]any{"action": "block"},
					},
				}}},
			})
			parent := new(testParent)
			d, err := NewDialer(parent, protocol.Header{
				Password: testUUID, Cipher: prefix + "0rtt" + xrayPadding + encode(key.EncapsulationKey().Bytes()), Feature1: XRV,
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"cold", "resumed"} {
				t.Run(name, func(t *testing.T) {
					raw, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
					if err != nil {
						t.Fatal(err)
					}
					defer raw.Close()
					wire := &xrayWire{Conn: raw}
					carrier := wire
					if outerTLS {
						secure := tls.Client(wire, clientTLS)
						if err := secure.HandshakeContext(ctx); err != nil {
							t.Fatal(err)
						}
						carrier = &xrayWire{Conn: secure}
					}
					parent.conn = carrier
					vconn, err := d.DialContext(ctx, "tcp", target)
					if err != nil {
						t.Fatal(err)
					}
					defer vconn.Close()
					if (carrier.received.Len() > 0) != (name == "cold") {
						t.Fatalf("received %d encryption bytes before first payload", carrier.received.Len())
					}
					if err := vconn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
						t.Fatal(err)
					}
					inner := &xrayWire{Conn: vconn}
					conn := tls.Client(inner, innerTLS)
					defer conn.Close()
					if err := conn.HandshakeContext(ctx); err != nil {
						t.Fatal(err)
					}
					if got, want := conn.ConnectionState().CurveID, innerTLS.CurvePreferences[0]; got != want {
						t.Fatalf("inner TLS key exchange: got %s want %s", got, want)
					}
					reader := bufio.NewReader(conn)
					for range 3 {
						xrayEcho(t, conn, reader, bytes.Repeat([]byte("warm up Vision"), 100))
					}
					inner.reset()
					carrier.reset()
					wire.reset()
					xrayEcho(t, conn, reader, bytes.Repeat([]byte("vision payload\n"), 7<<10))
					var tlsSent, tlsReceived []byte
					if outerTLS {
						tlsSent, tlsReceived = wire.sent.Bytes(), wire.received.Bytes()
					}
					assertXrayDirect(t, "upload", inner.sent.Bytes(), carrier.sent.Bytes(), tlsSent, mode == "random")
					assertXrayDirect(t, "download", inner.received.Bytes(), carrier.received.Bytes(), tlsReceived, mode == "random")
				})
			}
		})
	}
}
