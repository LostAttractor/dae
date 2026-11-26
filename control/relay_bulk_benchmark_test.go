// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/protocol"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/shadowsocks_2022"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/shadowsocks_2022/ss2022test"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/socks5"
	"github.com/daeuniverse/dae/pkg/outbound/transport/singmux"
	"github.com/daeuniverse/dae/pkg/outbound/transport/singmux/smuxtest"
	"golang.org/x/sys/unix"
)

type bulkCarrier struct {
	net.Conn
	reads, writes atomic.Uint64
}

func (c *bulkCarrier) Read(b []byte) (int, error) {
	c.reads.Add(1)
	return c.Conn.Read(b)
}

func (c *bulkCarrier) Write(b []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(b)
}

func (c *bulkCarrier) ReadPassthrough() net.Conn { return c.Conn }

// BenchmarkSmuxTCPRelayBulk forwards 4 MiB blocks between loopback TCP peers
// through the userspace relay, smux and SS2022. Carrier counters observe dae's
// TCP calls. CPU and allocation totals include the test peer. Compare B/op
// using the same peer buffering on both sides of an A/B run.
func BenchmarkSmuxTCPRelayBulk(b *testing.B) {
	for _, direction := range []string{"upload", "download"} {
		b.Run(direction, func(b *testing.B) {
			carrier, proxySocket := relayTestTCPPair(b)
			left, client := relayTestTCPPair(b)
			setDeadlines := func() {
				deadline := time.Now().Add(netproxy.DialTimeout)
				for _, socket := range []*net.TCPConn{carrier, proxySocket, left, client} {
					if err := socket.SetDeadline(deadline); err != nil {
						b.Fatal(err)
					}
				}
			}
			setDeadlines()
			psk := bytes.Repeat([]byte{7}, ss2022test.KeySize)
			counted := &bulkCarrier{Conn: carrier}
			proxy, err := shadowsocks_2022.NewDialer(tcpTestDialer{conn: counted}, protocol.Header{
				ProxyAddress: "127.0.0.1:8388", Cipher: ss2022test.Method, Password: base64.StdEncoding.EncodeToString(psk),
			})
			if err != nil {
				b.Fatal(err)
			}
			mux := &singmux.Mux{Dialer: proxy, MaxConnections: 1}
			defer mux.Close()
			defer carrier.Close()
			if err := mux.Connect(b.Context()); err != nil {
				b.Fatal(err)
			}
			encrypted, _, err := ss2022test.Accept(proxySocket, psk)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := io.ReadFull(encrypted, make([]byte, 2)); err != nil {
				b.Fatal(err)
			}
			session := smuxtest.Server(encrypted)
			defer session.Close()
			right, err := mux.DialContext(b.Context(), "tcp", "target.example:443")
			if err != nil {
				b.Fatal(err)
			}
			right = netproxy.TrackConn(right, func() {})
			defer right.Close()
			remote, err := session.Accept()
			if err != nil {
				b.Fatal(err)
			}
			const size = 4 << 20
			payload := bytes.Repeat([]byte{0xc2, 0x45, 0xda, 0xec}, size/4)
			got := make([]byte, size)
			src := &relayEndpoint{conn: left}
			dst := &relayEndpoint{conn: right}
			var sender net.Conn = client
			var receiver net.Conn = remote
			finish := client.CloseWrite
			if direction == "download" {
				src, dst = dst, src
				sender, receiver = receiver, sender
				finish = func() error { return session.WriteFrame(smuxtest.Version, smuxtest.CmdFIN, remote.ID(), nil) }
			} else if _, err := right.Write(nil); err != nil {
				b.Fatal(err)
			}
			relayDone := make(chan error, 1)
			var forwarded uint64
			go func() { relayDone <- relayEndpointDirection(dst, src, func(n uint64) { forwarded += n }) }()
			var flags uint16
			if err := binary.Read(remote, binary.BigEndian, &flags); err != nil {
				b.Fatal(err)
			}
			if _, err := socks5.ReadAddr(remote); err != nil {
				b.Fatal(err)
			}
			if direction == "download" {
				if _, err := remote.Write([]byte{0}); err != nil {
					b.Fatal(err)
				}
			}
			send, sent := make(chan struct{}), make(chan error, 1)
			defer close(send)
			go func() {
				for range send {
					n, err := sender.Write(payload)
					if err == nil && n != len(payload) {
						err = io.ErrShortWrite
					}
					sent <- err
				}
			}()
			b.SetBytes(size)
			b.ReportAllocs()
			var before, after unix.Rusage
			if err := unix.Getrusage(unix.RUSAGE_SELF, &before); err != nil {
				b.Fatal(err)
			}
			reads, writes := counted.reads.Load(), counted.writes.Load()
			for b.Loop() {
				setDeadlines()
				send <- struct{}{}
				if _, err := io.ReadFull(receiver, got); err != nil {
					b.Fatal(err)
				}
				if err := <-sent; err != nil {
					b.Fatal(err)
				}
			}
			if err := unix.Getrusage(unix.RUSAGE_SELF, &after); err != nil {
				b.Fatal(err)
			}
			user := after.Utime.Nano() - before.Utime.Nano()
			system := after.Stime.Nano() - before.Stime.Nano()
			b.ReportMetric(float64(user+system)*float64(1<<30)/1e6/(float64(b.N)*size), "CPU-ms/GiB")
			b.ReportMetric(float64(counted.reads.Load()-reads)/float64(b.N), "carrier-read/op")
			b.ReportMetric(float64(counted.writes.Load()-writes)/float64(b.N), "carrier-write/op")
			setDeadlines()
			if err := finish(); err != nil {
				b.Fatal(err)
			}
			if err := <-relayDone; err != nil {
				b.Fatal(err)
			}
			if !bytes.Equal(got, payload) || forwarded != uint64(b.N)*size {
				b.Fatalf("payload or count changed: forwarded %d bytes", forwarded)
			}
		})
	}
}
