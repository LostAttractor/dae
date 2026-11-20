// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/internal/benchfixture"
	"github.com/daeuniverse/dae/internal/testutil"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

const (
	outboundBenchTCPSize = 1 << 20
	outboundBenchUDPSize = 1200
)

var outboundBenchLoopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})

type outboundBenchNodes func(testing.TB, string) []outbound.NodeDescriptor

type outboundExchange struct {
	bytes int64
	run   func() error
}

func newOutboundBenchTCP(t testing.TB, nodes outboundBenchNodes, origin netip.Addr) outboundExchange {
	t.Helper()
	target := testutil.ServeTCP(t, origin.String(), func(c net.Conn) { _, _ = io.Copy(c, c) })
	dialer := benchfixture.NewOutbound(t, nodes(t, target))
	ctx, cancel := netproxy.NewDialTimeoutContextFrom(t.Context())
	defer cancel()
	right, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		t.Fatalf("dial TCP benchmark origin: %v", err)
	}
	t.Cleanup(func() { _ = right.Close() })
	left, client := relayTestTCPPair(t)
	var workers sync.WaitGroup
	for _, pair := range [][2]net.Conn{{left, right}, {right, left}} {
		workers.Go(func() {
			dst, src := &relayEndpoint{conn: pair[0]}, &relayEndpoint{conn: pair[1]}
			_ = relayEndpointDirection(dst, src, func(uint64) {})
			_ = left.Close()
			_ = right.Close()
		})
	}
	payload := bytes.Repeat([]byte{0xd1, 0xae, 0xc0, 0x5e}, outboundBenchTCPSize/4)
	reply := make([]byte, len(payload))
	send, sent := make(chan struct{}), make(chan error, 1)
	workers.Go(func() {
		for range send {
			n, err := client.Write(payload)
			if err == nil && n != len(payload) {
				err = io.ErrShortWrite
			}
			sent <- err
			if err != nil {
				_ = client.Close()
				return
			}
		}
	})
	t.Cleanup(func() {
		close(send)
		_ = client.Close()
		_ = left.Close()
		_ = right.Close()
		workers.Wait()
	})
	exchange := outboundExchange{bytes: 2 * int64(len(payload)), run: func() error {
		if err := client.SetDeadline(time.Now().Add(netproxy.DialTimeout)); err != nil {
			return err
		}
		payload[0]++
		send <- struct{}{}
		if _, err := io.ReadFull(client, reply); err != nil {
			return err
		}
		if err := <-sent; err != nil {
			return err
		}
		if !bytes.Equal(reply, payload) {
			return errors.New("TCP echo changed payload")
		}
		return nil
	}}
	if err := exchange.run(); err != nil {
		t.Fatalf("warm up outbound TCP: %v", err)
	}
	return exchange
}

func newOutboundBenchUDP(t testing.TB, nodes outboundBenchNodes, origin netip.Addr) outboundExchange {
	t.Helper()
	peer, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(origin, 0)))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		packet := make([]byte, 65535)
		for {
			n, addr, err := peer.ReadFromUDPAddrPort(packet)
			if err != nil {
				return
			}
			if _, err := peer.WriteToUDPAddrPort(packet[:n], addr); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = peer.Close(); <-done })
	target := peer.LocalAddr()
	dialer := benchfixture.NewOutbound(t, nodes(t, target.String()))
	ctx, cancel := netproxy.NewDialTimeoutContextFrom(t.Context())
	defer cancel()
	association, err := dialer.ListenPacket(ctx, target.String())
	if errors.Is(err, netproxy.UnsupportedTunnelTypeError) {
		t.Skip("outbound does not support UDP associations")
	}
	if err != nil {
		t.Fatalf("open UDP benchmark association: %v", err)
	}
	t.Cleanup(func() { _ = association.Close() })
	payload := bytes.Repeat([]byte{0xda}, outboundBenchUDPSize)
	reply := make([]byte, len(payload)+1)
	exchange := outboundExchange{bytes: 2 * int64(len(payload)), run: func() error {
		if err := association.SetDeadline(time.Now().Add(netproxy.DialTimeout)); err != nil {
			return err
		}
		payload[0]++
		n, err := association.WriteTo(payload, target)
		if err != nil {
			return err
		}
		if n != len(payload) {
			return io.ErrShortWrite
		}
		n, from, err := association.ReadFrom(reply)
		if err != nil {
			return err
		}
		if from == nil || from.String() != target.String() || !bytes.Equal(reply[:n], payload) {
			return fmt.Errorf("unexpected UDP echo: %d bytes from %v", n, from)
		}
		return nil
	}}
	if err := exchange.run(); err != nil {
		t.Fatalf("warm up outbound UDP: %v", err)
	}
	return exchange
}

func benchOutboundExchange(b *testing.B, exchange outboundExchange) {
	b.Helper()
	b.SetBytes(exchange.bytes)
	b.ReportAllocs()
	for b.Loop() {
		if err := exchange.run(); err != nil {
			b.Fatal(err)
		}
	}
}

func directOutboundBenchNodes(testing.TB, string) []outbound.NodeDescriptor { return nil }

func benchOutboundCase(b *testing.B, nodes outboundBenchNodes, udp bool, origin netip.Addr) {
	b.Run("tcp", func(b *testing.B) { benchOutboundExchange(b, newOutboundBenchTCP(b, nodes, origin)) })
	if udp {
		b.Run("udp", func(b *testing.B) { benchOutboundExchange(b, newOutboundBenchUDP(b, nodes, origin)) })
	}
}

// BenchmarkOutboundRelay measures a warmed TCP round trip through the
// userspace relay or a warmed UDP round trip through the outbound association.
// MB/s counts both directions. Go allocation metrics include in-process peers.
func BenchmarkOutboundRelay(b *testing.B) {
	b.Run("direct", func(b *testing.B) { benchOutboundCase(b, directOutboundBenchNodes, true, outboundBenchLoopback) })
	b.Run("ss2022", func(b *testing.B) {
		benchOutboundCase(b, func(t testing.TB, target string) []outbound.NodeDescriptor {
			return []outbound.NodeDescriptor{benchfixture.SS2022TCP(t, target)}
		}, false, outboundBenchLoopback)
	})
	if path := os.Getenv("DAE_BENCH_OUTBOUND_FILE"); path != "" {
		b.Run("configured", func(b *testing.B) {
			nodes := benchfixture.ReadOutboundNodes(b, path)
			benchOutboundCase(b, func(testing.TB, string) []outbound.NodeDescriptor { return nodes }, true, benchfixture.OriginIP(b))
		})
	}
	if binary := os.Getenv("DAE_BENCH_SING_BOX"); binary != "" {
		b.Run("sing-box", func(b *testing.B) { benchSingBoxOutbounds(b, binary) })
	}
}

func TestOutboundRelayBenchmarkFixture(t *testing.T) {
	t.Run("direct/udp", func(t *testing.T) {
		t.Setenv("DAE_BENCH_ORIGIN_IP", "127.0.0.2")
		nodes := func(t testing.TB, target string) []outbound.NodeDescriptor {
			if ip, _, _ := net.SplitHostPort(target); ip != "127.0.0.2" {
				t.Fatalf("unexpected UDP origin %s", target)
			}
			return nil
		}
		if err := newOutboundBenchUDP(t, nodes, benchfixture.OriginIP(t)).run(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("ss2022-smux-chain/tcp", func(t *testing.T) {
		exchange := newOutboundBenchTCP(t, func(t testing.TB, target string) []outbound.NodeDescriptor {
			exit := benchfixture.SS2022TCP(t, target)
			uri, err := url.Parse(exit.Link)
			if err != nil {
				t.Fatal(err)
			}
			entry := benchfixture.SS2022TCP(t, uri.Host)
			path := filepath.Join(t.TempDir(), "outbound.dae")
			text := fmt.Sprintf("node {\n entry: '%s' [multiplex: smux, multiplex_max_connections: 1]\n exit: '%s'\n}\n", entry.Link, exit.Link)
			if err := os.WriteFile(path, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			return benchfixture.ReadOutboundNodes(t, path)
		}, outboundBenchLoopback)
		if err := exchange.run(); err != nil {
			t.Fatal(err)
		}
	})
}
