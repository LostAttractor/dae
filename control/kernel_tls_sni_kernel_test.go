// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Hold back the second half until the peer has read the first. Separate writes
// alone would allow the TCP stack to coalesce the ClientHello into one skb.
type splitClientHelloConn struct {
	net.Conn
	host     string
	peerRead <-chan struct{}
	split    bool
}

func (c *splitClientHelloConn) Write(p []byte) (int, error) {
	if c.split {
		return c.Conn.Write(p)
	}
	i := bytes.Index(p, []byte(c.host))
	if i < 0 {
		return 0, fmt.Errorf("missing %q in the client's first write", c.host)
	}
	c.split = true
	n, err := c.Conn.Write(p[:i+len(c.host)/2])
	if err != nil {
		return n, err
	}
	select {
	case <-c.peerRead:
	case <-time.After(4 * time.Second):
		return n, fmt.Errorf("peer did not receive the first ClientHello segment")
	}
	m, err := c.Conn.Write(p[n:])
	return n + m, err
}

type notifyFirstReadConn struct {
	net.Conn
	first chan struct{}
}

func (c *notifyFirstReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.first != nil {
		close(c.first)
		c.first = nil
	}
	return n, err
}

func TestKernelDirectSNITraffic(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires network namespaces, veth and TCX")
	}
	for _, mode := range []struct {
		name          string
		journal, live bool
	}{{"off", false, false}, {"journal", true, false}, {"observe", false, true}, {"both", true, true}} {
		t.Run(mode.name, func(t *testing.T) {
			withInternalLinkDatapath(t, "veth", true, func(ns *DaeNetns, objects *bpfObjects, _ []link.Link) {
				const generation = 17
				if err := objects.RoutingGeneration.Set(uint32(generation)); err != nil {
					t.Fatal(err)
				}
				bpf := &BPFState{bpfObjects: objects, routingGeneration: generation}
				plane := &ControlPlane{ctx: t.Context(), core: &controlPlaneCore{bpf: bpf, domainRegistry: newRoutingDomainRegistry()},
					routingGeneration: generation, kernelRouteLog: mode.journal}
				hook := mitmClientLogHook(t)
				var updates <-chan api.ObserveStreamEvent
				var unsubscribe context.CancelFunc
				if mode.live {
					hub := NewObserveHub(ObserveHubOptions{})
					defer hub.Close()
					plane.attachObserveHub(hub, false)
					if _, err := hub.UpdateSettings(t.Context(), api.ObserveSettingsRequest{KernelFlowEvents: new(true)}); err != nil {
						t.Fatal(err)
					}
					var err error
					var subscriber context.Context
					subscriber, unsubscribe = context.WithCancel(t.Context())
					defer unsubscribe()
					updates, err = hub.Subscribe(subscriber, api.ObserveStreamRequest{Channels: []string{"flows"}}, "")
					if err != nil {
						t.Fatal(err)
					}
				} else if err := plane.SetObserveFlags(0); err != nil {
					t.Fatal(err)
				}
				// Flush both bounded pending journal decisions and already-queued ring records.
				if bpf.routeLog != nil {
					defer bpf.routeLog.stop(true)
				}

				listener := listenDirectSNIPeer(t, ns)
				defer listener.Close()
				cert := httptest.NewTLSServer(nil)
				defer cert.Close()
				clientConfig := cert.Client().Transport.(*http.Transport).TLSClientConfig
				for _, name := range []string{"hello.example.com", "split.example.com", ""} {
					src := exchangeDirectSNI(t, listener, cert.TLS, clientConfig, name)
					if mode.journal || mode.live {
						deadline := time.Now().Add(3 * time.Second)
						foundFlow := false
						for {
							foundLog := false
							for _, entry := range hook.AllEntries() {
								if entry.Message == routeLogMessage && entry.Data["datapath"] == "kernel" && entry.Data["source"] == src.String() {
									if foundLog {
										t.Fatalf("duplicate route log for %v", src)
									}
									foundLog = true
									wantSNI := mode.live && name != ""
									if got := entry.Data["destination_name_source"]; (got == "sni") != wantSNI ||
										wantSNI && entry.Data["destination"] != net.JoinHostPort(name, "443") {
										t.Fatalf("wrong journal destination for %q: %+v", name, entry.Data)
									}
								}
							}
							select {
							case event := <-updates:
								if flow := event.Flow; flow != nil && flow.SourcePort == src.Port && flow.DestPort == 443 && flow.SNI == name {
									if flow.State != "active" || flow.Datapath != "kernel" || flow.Verdict != "direct" || flow.MITM {
										t.Fatalf("wrong forwarding ownership for %q: %+v", name, flow)
									}
									foundFlow = true
								}
							default:
							}
							if foundLog == mode.journal && foundFlow == mode.live {
								break
							}
							if time.Now().After(deadline) {
								t.Fatalf("missing output for direct flow %v (%q): journal=%t live=%t", src, name, foundLog, foundFlow)
							}
							time.Sleep(5 * time.Millisecond)
						}
					}
				}
				if mode.live {
					checkKernelCloseAfterDisabling(t, plane.observeHub(), listener, updates)
					unsubscribe()
					for range updates {
					}
					for _, m := range []*ebpf.Map{objects.SniAdmissions, objects.SniPartials} {
						if err := m.NextKey(nil, new(uint64)); !errors.Is(err, ebpf.ErrKeyNotExist) {
							t.Fatalf("SNI handshake retained: %v", err)
						}
					}
					var scratch []bpfSniPrefix
					if err := objects.SniScratch.Lookup(uint32(0), &scratch); err != nil {
						t.Fatal(err)
					}
					for _, cpu := range scratch {
						if cpu != (bpfSniPrefix{}) {
							t.Fatal("SNI scratch retained after unsubscribe")
						}
					}
				}
				if !mode.journal {
					for _, entry := range hook.AllEntries() {
						if entry.Message == routeLogMessage {
							t.Fatalf("disabled journal emitted a route: %+v", entry.Data)
						}
					}
				}
			})
		})
	}
}

func checkKernelCloseAfterDisabling(t *testing.T, hub *ObserveHub, listener *net.TCPListener, updates <-chan api.ObserveStreamEvent) {
	t.Helper()
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	port := client.LocalAddr().(*net.TCPAddr).Port
	next := func(kind string) api.FlowRecord {
		t.Helper()
		deadline := time.NewTimer(4 * time.Second)
		defer deadline.Stop()
		for {
			select {
			case event := <-updates:
				if event.Type == kind && event.Flow != nil && event.Flow.SourcePort == port {
					return *event.Flow
				}
			case <-deadline.C:
				t.Fatalf("missing %s for kernel flow on source port %d", kind, port)
			}
		}
	}
	opened := next("flow_open")
	if _, err := hub.UpdateSettings(t.Context(), api.ObserveSettingsRequest{KernelFlowEvents: new(false)}); err != nil {
		t.Fatal(err)
	}
	payload := []byte("final transfer")
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(peer, make([]byte, len(payload))); err != nil {
		t.Fatal(err)
	}
	if err := client.SetLinger(0); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	closed := next("flow_close")
	if closed.FlowID != opened.FlowID || closed.CloseReason != "rst" || closed.UploadBytes != uint64(len(payload)) {
		t.Fatalf("lost final close after capture stopped: %+v", closed)
	}
}

func listenDirectSNIPeer(t *testing.T, ns *DaeNetns) *net.TCPListener {
	t.Helper()
	client, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := netns.Set(ns.hostNs); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := netns.Set(client); err != nil {
			t.Fatal(err)
		}
	}()
	uplink, err := netlink.LinkByName("dae-uplink")
	if err != nil {
		t.Fatal(err)
	}
	addr, err := netlink.ParseAddr("198.18.0.254/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(uplink, addr); err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: addr.IP, Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func exchangeDirectSNI(t *testing.T, listener *net.TCPListener, serverConfig, clientConfig *tls.Config, host string) *net.TCPAddr {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	must(listener.SetDeadline(deadline))
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	must(err)
	t.Cleanup(func() { client.Close() })
	server, err := listener.AcceptTCP()
	must(err)
	t.Cleanup(func() { server.Close() })
	must(server.SetDeadline(deadline))
	must(client.SetDeadline(deadline))
	// Keep both sockets open until the live Observe assertion has completed.
	var conn, peer net.Conn = client, server
	if host != "" {
		cfg := clientConfig.Clone()
		cfg.ServerName = host
		if host == "split.example.com" {
			peerRead := make(chan struct{})
			conn = &splitClientHelloConn{Conn: client, host: host, peerRead: peerRead}
			peer = &notifyFirstReadConn{Conn: server, first: peerRead}
		}
		conn = tls.Client(conn, cfg)
		peer = tls.Server(peer, serverConfig)
	}
	body := []byte("direct application data")
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, len(body))
		_, err := io.ReadFull(peer, buf)
		if err == nil {
			_, err = peer.Write(buf)
		}
		done <- err
	}()
	_, err = conn.Write(body)
	must(err)
	response := make([]byte, len(body))
	_, err = io.ReadFull(conn, response)
	must(err)
	must(<-done)
	if !bytes.Equal(response, body) {
		t.Fatalf("direct peer echoed %q, want %q", response, body)
	}
	return client.LocalAddr().(*net.TCPAddr)
}

// Stop crypto/tls immediately after its first flight; the benchmark replays
// that record unchanged for each flow without timing cryptography.
type directHelloCapture struct {
	net.Conn
	record []byte
}

func (c *directHelloCapture) Write(p []byte) (int, error) {
	c.record = bytes.Clone(p)
	return 0, io.ErrClosedPipe
}

// Time the classifier rather than reader scheduling or packet construction.
// Recreate admission for every fresh flow, and retire the probe before timing
// a long-lived flow's data. The policy, maps and packets are shared by all modes.
func BenchmarkKernelDirectSNI(b *testing.B) {
	collection, state := routingKernelFixture(b, nil, 1, nil)
	matcher, _ := routingMatcherForTest(b, prepareFlowRulesForTest(b, "", ""))
	matcher.bpf = state
	if err := matcher.BuildKernspace(); err != nil {
		b.Fatal(err)
	}
	if err := collection.Variables["observe_rate_limit"].Set(uint32(1 << 28)); err != nil {
		b.Fatal(err)
	}
	ring, err := ringbuf.NewReader(collection.Maps["flow_events"])
	if err != nil {
		b.Fatal(err)
	}
	defer ring.Close()
	src, dst := netip.MustParseAddrPort("192.0.2.1:54321"), netip.MustParseAddrPort("198.51.100.1:443")
	key := tuplesKey(src, dst, unix.IPPROTO_TCP)
	syn, _ := routingKernelPacket(src, dst, consts.L4ProtoType_TCP)
	firstPacket := func(payload []byte) []byte {
		data := append(bytes.Clone(syn), payload...)
		data[len(syn)-7] = 0x18 // PSH/ACK
		binary.BigEndian.PutUint32(data[len(syn)-16:], 1)
		binary.BigEndian.PutUint16(data[16:], uint16(len(data)-14))
		return data
	}
	const host = "bench.example.test"
	data := firstPacket(bytes.Repeat([]byte("x"), 1400))
	minimal := firstPacket(directTestHello(host))
	capture := new(directHelloCapture)
	client := tls.Client(capture, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13})
	if err := client.Handshake(); !errors.Is(err, io.ErrClosedPipe) || !bytes.Contains(capture.record, []byte(host)) {
		b.Fatalf("capture TLS 1.3 ClientHello: %v", err)
	}
	hello := firstPacket(capture.record)

	for _, mode := range []struct {
		name  string
		flags uint32
	}{{"off", 0}, {"journal", ObserveFlagRouteLog}, {"observe", ObserveFlagFlowEvents}} {
		if err := collection.Variables["observe_flags"].Set(mode.flags); err != nil {
			b.Fatal(err)
		}
		run := func(b *testing.B, packet []byte, repeat int) time.Duration {
			b.Helper()
			verdict, duration, err := collection.Programs["lan_ingress_l2"].Benchmark(packet, repeat, nil)
			if err != nil || verdict != ^uint32(0) {
				b.Fatalf("direct verdict=%d, error=%v", verdict, err)
			}
			return duration
		}
		for _, first := range []struct {
			name   string
			packet []byte
		}{{"non-TLS", data}, {"minimal-ClientHello", minimal}, {"TLS13-ClientHello", hello}} {
			b.Run(mode.name+"/new-"+first.name, func(b *testing.B) {
				var total time.Duration
				var names int
				for b.Loop() {
					for range 64 {
						if err := collection.Maps["tcp_flow_map"].Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
							b.Fatal(err)
						}
						total += run(b, syn, 1) + run(b, first.packet, 1)
					}
					for ring.AvailableBytes() > 0 {
						rec, err := ring.Read()
						if err != nil {
							b.Fatal(err)
						}
						if _, _, name, _ := decodeKernelSNI(rec.RawSample); name == host {
							names++
						}
					}
				}
				b.ReportMetric(0, "ns/op")
				b.ReportMetric(float64(names)/float64(b.N*64), "SNI/flow")
				b.ReportMetric(float64(total.Nanoseconds())/float64(b.N*64), "bpf-ns/flow")
			})
		}
		b.Run(mode.name+"/established-1400B", func(b *testing.B) {
			run(b, syn, 1)
			run(b, data, 1)
			var total time.Duration
			for b.Loop() {
				total += run(b, data, 4096)
			}
			b.ReportMetric(0, "ns/op")
			b.ReportMetric(float64(total.Nanoseconds())/float64(b.N), "bpf-ns/packet")
		})
	}
}
