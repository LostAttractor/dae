// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"maps"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/internal/testutil/https"
)

func benchSingBoxOutbounds(b *testing.B, binary string) {
	const (
		password = "dae-loopback-benchmark"
		uuid     = "926aa08c-dd40-4f76-8813-149b2c98d4c7"
	)
	auth := url.UserPassword("benchmark", password)
	users := []map[string]string{{"username": auth.Username(), "password": password}}
	pass := []map[string]string{{"password": password}}
	ids := []map[string]string{{"uuid": uuid}}
	psk := base64.StdEncoding.EncodeToString([]byte("benchmark-ss2022"))
	for _, test := range []struct {
		name, inbound  string
		link           url.URL
		options        map[string]any
		tls, quic, udp bool
	}{
		{"http", "http", url.URL{Scheme: "http", User: auth}, map[string]any{"users": users}, false, false, false},
		{"socks5", "socks", url.URL{Scheme: "socks5", User: auth}, map[string]any{"users": users}, false, false, true},
		{"shadowsocks", "shadowsocks", url.URL{Scheme: "ss", User: url.UserPassword("aes-128-gcm", password)}, map[string]any{"method": "aes-128-gcm", "password": password}, false, false, true},
		{"ss2022", "shadowsocks", url.URL{Scheme: "ss", User: url.UserPassword("2022-blake3-aes-128-gcm", psk)}, map[string]any{"method": "2022-blake3-aes-128-gcm", "password": psk}, false, false, true},
		{"vless-ws", "vless", url.URL{Scheme: "vless", User: url.User(uuid), RawQuery: "type=ws&path=%2Frelay&encryption=none"}, map[string]any{"users": ids, "transport": map[string]string{"type": "ws", "path": "/relay"}}, false, false, true},
		{"vmess", "vmess", url.URL{Scheme: "vmess", User: url.UserPassword("aes-128-gcm", uuid)}, map[string]any{"users": ids}, false, false, true},
		{"trojan", "trojan", url.URL{Scheme: "trojan", User: url.User(password), RawQuery: "sni=localhost&allowInsecure=1"}, map[string]any{"users": pass}, true, false, true},
		{"anytls", "anytls", url.URL{Scheme: "anytls", User: url.User(password), RawQuery: "sni=localhost&insecure=1"}, map[string]any{"users": pass}, true, false, true},
		{"hysteria2", "hysteria2", url.URL{Scheme: "hysteria2", User: url.User(password), RawQuery: "sni=localhost&insecure=1"}, map[string]any{"users": pass}, true, true, true},
		{"tuic", "tuic", url.URL{Scheme: "tuic", User: url.UserPassword(uuid, password), RawQuery: "sni=localhost&allow_insecure=1&alpn=h3&congestion_control=cubic"}, map[string]any{"users": []map[string]string{{"uuid": uuid, "password": password}}, "congestion_control": "cubic"}, true, true, true},
	} {
		b.Run(test.name, func(b *testing.B) {
			benchOutboundCase(b, func(t testing.TB, _ string) []outbound.NodeDescriptor {
				inbound := maps.Clone(test.options)
				inbound["type"] = test.inbound
				if test.tls {
					tls := singBoxBenchmarkTLS(t)
					if test.quic {
						tls["alpn"] = []string{"h3"}
					}
					inbound["tls"] = tls
				}
				link := test.link
				link.Host = startSingBoxBenchmarkPeer(t, binary, inbound, test.quic)
				uri := link.String()
				if link.Scheme == "vmess" {
					credentials := link.User.String() + "@" + link.Host
					uri = "vmess://" + base64.RawURLEncoding.EncodeToString([]byte(credentials))
				}
				return []outbound.NodeDescriptor{{Link: uri}}
			}, test.udp, outboundBenchLoopback)
		})
	}
}

func singBoxBenchmarkTLS(t testing.TB) map[string]any {
	t.Helper()
	authority, _ := https.NewTLSAuthority(t)
	cert, err := authority.TemporaryServerCertificate("localhost", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"enabled": true,
		"certificate": []string{string(pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: cert.Certificate[0],
		}))},
		"key": []string{string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))},
	}
}

func startSingBoxBenchmarkPeer(t testing.TB, binary string, inbound map[string]any, quic bool) string {
	t.Helper()
	const host = "127.0.0.1"
	var port int
	if quic {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		port = socket.LocalAddr().(*net.UDPAddr).Port
		_ = socket.Close()
	} else {
		listener, err := net.Listen("tcp4", host+":0")
		if err != nil {
			t.Fatal(err)
		}
		port = listener.Addr().(*net.TCPAddr).Port
		_ = listener.Close()
	}
	inbound["listen"], inbound["listen_port"] = host, port
	config, err := json.Marshal(map[string]any{
		"inbounds":  []map[string]any{inbound},
		"outbounds": []map[string]string{{"type": "direct"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "sing-box.json")
	if err := os.WriteFile(configPath, config, 0600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Create(filepath.Join(dir, "peer.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logFile.Close() })
	peer := exec.Command(binary, "run", "-c", configPath, "--disable-color")
	peer.Stdout, peer.Stderr = logFile, logFile
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = peer.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		_ = peer.Process.Kill()
		<-done
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		output, _ := os.ReadFile(logFile.Name())
		if strings.Contains(string(output), "sing-box started") {
			return net.JoinHostPort(host, strconv.Itoa(port))
		}
		select {
		case <-done:
			output, _ = os.ReadFile(logFile.Name())
			t.Fatalf("sing-box peer exited: %s", output)
		case <-ctx.Done():
			t.Fatalf("sing-box peer did not start: %s", output)
		case <-tick.C:
		}
	}
}
