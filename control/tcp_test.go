/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/stats"
	"github.com/daeuniverse/dae/component/sniffing"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

type tcpTestDialer struct{ conn net.Conn }

func (d tcpTestDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, nil
}

func (tcpTestDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

type closeTrackingConn struct {
	closed chan struct{}
	once   sync.Once
}

func newCloseTrackingConn() *closeTrackingConn {
	return &closeTrackingConn{closed: make(chan struct{})}
}

func (c *closeTrackingConn) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (c *closeTrackingConn) Write([]byte) (int, error)        { return 0, net.ErrClosed }
func (c *closeTrackingConn) LocalAddr() net.Addr              { return nil }
func (c *closeTrackingConn) RemoteAddr() net.Addr             { return nil }
func (c *closeTrackingConn) SetDeadline(time.Time) error      { return nil }
func (c *closeTrackingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *closeTrackingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *closeTrackingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func TestStopAndAbortConnectionsClosesConcurrentSetups(t *testing.T) {
	for range 1000 {
		plane := newLifecycleTestControlPlane(t, new(UdpEndpointPool))
		conn := newCloseTrackingConn()
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			if plane.tcpConnections.beginSetup(conn) {
				plane.tcpConnections.finishSetup()
			} else {
				_ = conn.Close() // rejected sockets remain with the admission caller
			}
		})
		wg.Go(func() {
			<-start
			plane.StopAndAbortConnections()
		})
		close(start)
		wg.Wait()
		if err := plane.retireTraffic(); err != nil {
			t.Fatal(err)
		}

		select {
		case <-conn.closed:
		case <-time.After(time.Second):
			t.Fatal("connection escaped concurrent abort")
		}
	}
}

func TestBeginTCPSetupAfterStopRejectsAdmission(t *testing.T) {
	plane := newLifecycleTestControlPlane(t, new(UdpEndpointPool))
	t.Cleanup(func() { _ = plane.retireTraffic() })
	plane.StopAndAbortConnections()
	conn := newCloseTrackingConn()
	if plane.tcpConnections.beginSetup(conn) {
		t.Fatal("registration succeeded after abort")
	}
	select {
	case <-conn.closed:
		t.Fatal("tracker took ownership of a rejected connection")
	default:
	}
	_ = conn.Close()
}

func TestTCPConnectionTrackerWaitsForSetups(t *testing.T) {
	tracker := &tcpConnectionTracker{connections: new(tcpConnectionSet)}
	conn := newCloseTrackingConn()
	if !tracker.beginSetup(conn) {
		t.Fatal("registration failed")
	}
	tracker.stopAccepting()

	done := make(chan struct{})
	waitStarted := make(chan struct{})
	go func() {
		close(waitStarted)
		tracker.waitForSetups()
		close(done)
	}()
	<-waitStarted
	select {
	case <-done:
		t.Fatal("wait returned before setup handoff")
	default:
	}

	tracker.finishSetup()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("wait did not return after setup handoff")
	}
}

func TestRuntimeConnectionRetainsDirectSpliceCapability(t *testing.T) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan *net.TCPConn, 1)
	go func() {
		conn, _ := listener.AcceptTCP()
		accepted <- conn
	}()
	remote, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	if server == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { _ = server.Close() })

	runtime := netproxy.NewRuntime(netproxy.Layer{Data: tcpTestDialer{conn: remote}})
	conn, err := runtime.Dialer().DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if netproxy.NativeTCPConn(conn) == nil {
		t.Fatal("runtime connection hid direct splice capability")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	runtime.Retire()
	if err := runtime.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func startTCPRelayTest(t *testing.T, left, right net.Conn, drainTimeout time.Duration) <-chan error {
	t.Helper()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	traffic := stats.DefaultStore.OpenConnection(stats.Path{Dialer: t.Name()}, false)
	done := make(chan error, 1)
	go func() {
		relay := &tcpRelay{lConn: left, rConn: right}
		err := relay.copyTCP(traffic, drainTimeout)
		_ = traffic.Close()
		done <- err
	}()
	return done
}

func waitTCPRelayTest(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not finish")
		return nil
	}
}

func TestRelayTCPHalfClose(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "upload"
		if reverse {
			name = "download"
		}
		t.Run(name, func(t *testing.T) {
			left, client := relayTestTCPPair(t)
			right, server := relayTestTCPPair(t)
			before := stats.DefaultStore.Snapshot()[stats.Path{Dialer: t.Name()}]
			done := startTCPRelayTest(t, left, right, time.Second)
			if reverse {
				client, server = server, client
			}
			if _, err := client.Write([]byte("request")); err != nil {
				t.Fatal(err)
			}
			if err := client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(server)
			if err != nil || string(got) != "request" {
				t.Fatalf("request = %q, err = %v", got, err)
			}
			// The response starts only after the request EOF reaches the peer.
			if _, err := server.Write([]byte("response after EOF")); err != nil {
				t.Fatal(err)
			}
			if err := server.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err = io.ReadAll(client)
			if err != nil || string(got) != "response after EOF" {
				t.Fatalf("response = %q, err = %v", got, err)
			}
			if err := waitTCPRelayTest(t, done); err != nil {
				t.Fatal(err)
			}
			gotStats := stats.DefaultStore.Snapshot()[stats.Path{Dialer: t.Name()}]
			upload, download := uint64(len("request")), uint64(len("response after EOF"))
			if reverse {
				upload, download = download, upload
			}
			if gotStats.UploadBytes-before.UploadBytes != upload || gotStats.DownloadBytes-before.DownloadBytes != download {
				t.Fatalf("relay byte counts: %+v", gotStats)
			}
		})
	}
}

type relayCloseWriteConn struct {
	net.Conn
	closeWrite func() error
}

func (c relayCloseWriteConn) CloseWrite() error { return c.closeWrite() }

func TestRelayTCPCloseWriteFailure(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "upload"
		if reverse {
			name = "download"
		}
		t.Run(name, func(t *testing.T) {
			left, client := relayTestTCPPair(t)
			right, server := relayTestTCPPair(t)
			want := errors.New("half-close failed")
			wrap := func(conn net.Conn) net.Conn {
				return relayCloseWriteConn{Conn: conn, closeWrite: func() error {
					return &net.OpError{Op: "write", Net: "tcp", Err: want}
				}}
			}
			var l, r net.Conn = left, wrap(right)
			if reverse {
				l, r = wrap(left), right
				client, server = server, client
			}
			done := startTCPRelayTest(t, l, r, time.Second)
			if err := client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if err := waitTCPRelayTest(t, done); !errors.Is(err, want) {
				t.Fatalf("relay error = %v, want %v", err, want)
			}
			// Failure must unblock the reverse copy and close both endpoints.
			for _, peer := range []*net.TCPConn{client, server} {
				if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("peer read = %v, want EOF", err)
				}
			}
		})
	}
}

func TestRelayTCPIdleInterruptsCloseWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, right := relayTestNewConn(), relayTestNewConn()
		defer left.Close()
		defer right.Close()
		left.read = func([]byte) (int, error) { return 0, io.EOF }
		entered := make(chan struct{})
		upstream := relayCloseWriteConn{Conn: right, closeWrite: func() error {
			close(entered)
			<-right.closed
			return relayTestCleanupError()
		}}
		monitor := new(tcpRelayMonitor)
		defer monitor.close()
		monitor.setTimeouts(tcpIdleTimeouts{established: time.Hour, halfClosed: time.Second})
		traffic := stats.DefaultStore.OpenConnection(stats.Path{Dialer: t.Name()}, false)
		defer traffic.Close()
		relay := &tcpRelay{lConn: left, rConn: upstream, monitor: monitor}
		done := make(chan error, 1)
		go func() { done <- relay.copyTCP(traffic, time.Second) }()

		<-entered
		time.Sleep(time.Second)
		monitor.sample()
		synctest.Wait()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("idle timeout did not interrupt CloseWrite")
		}
	})
}

type relayReadConn struct {
	*closeTrackingConn
	read func([]byte) (int, error)
}

func (c relayReadConn) Read(p []byte) (int, error) { return c.read(p) }

func TestRelayTCPErrorAfterEOF(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "upload"
		if reverse {
			name = "download"
		}
		t.Run(name, func(t *testing.T) {
			want := errors.New("reverse copy failed")
			halfClosed := make(chan struct{})
			fail := make(chan struct{})
			eof := relayCloseWriteConn{
				Conn:       relayReadConn{newCloseTrackingConn(), func([]byte) (int, error) { return 0, io.EOF }},
				closeWrite: func() error { return nil },
			}
			base := newCloseTrackingConn()
			failed := relayCloseWriteConn{
				Conn: relayReadConn{base, func([]byte) (int, error) {
					select {
					case <-fail:
						return 0, want
					case <-base.closed:
						return 0, net.ErrClosed
					}
				}},
				closeWrite: func() error { close(halfClosed); return nil },
			}
			var l, r net.Conn = eof, failed
			if reverse {
				l, r = r, l
			}
			t.Cleanup(func() { _ = l.Close(); _ = r.Close() })
			done := startTCPRelayTest(t, l, r, time.Second)
			select {
			case <-halfClosed:
			case <-time.After(5 * time.Second):
				t.Fatal("EOF was not propagated")
			}
			close(fail)
			if err := waitTCPRelayTest(t, done); !errors.Is(err, want) {
				t.Fatalf("relay error = %v, want %v", err, want)
			}
		})
	}
}

func TestRelayTCPDrainTimeout(t *testing.T) {
	for _, blockedWrite := range []bool{false, true} {
		name := "active reads"
		if blockedWrite {
			name = "blocked write"
		}
		t.Run(name, func(t *testing.T) {
			left, client := net.Pipe()
			right, server := net.Pipe()
			t.Cleanup(func() {
				_ = left.Close()
				_ = right.Close()
				_ = client.Close()
				_ = server.Close()
			})
			// This source has reached EOF but its write side remains usable.
			l := &relayEOFConn{Conn: left}
			done := startTCPRelayTest(t, l, right, 100*time.Millisecond)
			writesDone := make(chan struct{})
			go func() {
				defer close(writesDone)
				for {
					if _, err := server.Write([]byte("data")); err != nil {
						return
					}
				}
			}()
			if !blockedWrite {
				go func() { _, _ = io.Copy(io.Discard, client) }()
			}
			err := waitTCPRelayTest(t, done)
			// Raw pipes supply no protocol-owned cleanup evidence, so retain
			// their close errors, but do not invent an upstream timeout on EOF.
			if !errors.Is(err, io.ErrClosedPipe) || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("relay error = %v, want pipe closure without a drain timeout failure", err)
			}
			select {
			case <-writesDone:
			case <-time.After(time.Second):
				t.Fatal("drain timeout did not unblock peer writer")
			}
		})
	}
}

type relayEOFConn struct{ net.Conn }

func (c *relayEOFConn) Read([]byte) (int, error) { return 0, io.EOF }

func TestRelayTCPReturnsBothDirectionErrors(t *testing.T) {
	leftErr := errors.New("upload copy failed")
	rightErr := errors.New("download copy failed")
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	makeConn := func(want error) net.Conn {
		base := newCloseTrackingConn()
		t.Cleanup(func() { _ = base.Close() })
		return relayReadConn{base, func([]byte) (int, error) {
			started <- struct{}{}
			select {
			case <-release:
				return 0, want
			case <-base.closed:
				// Both reads have already failed when release is closed,
				// regardless of which result the relay processes first.
				select {
				case <-release:
					return 0, want
				default:
					return 0, net.ErrClosed
				}
			}
		}}
	}
	done := startTCPRelayTest(t, makeConn(leftErr), makeConn(rightErr), time.Second)
	for range 2 {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("both relay reads did not start")
		}
	}
	close(release)
	err := waitTCPRelayTest(t, done)
	if !errors.Is(err, leftErr) || !errors.Is(err, rightErr) {
		t.Fatalf("relay error = %v, want both %v and %v", err, leftErr, rightErr)
	}
}

func TestRelayTCPDrainGracePreservesReverseTraffic(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "upload"
		if reverse {
			name = "download"
		}
		t.Run(name, func(t *testing.T) {
			left, client := net.Pipe()
			right, server := net.Pipe()
			t.Cleanup(func() {
				_ = left.Close()
				_ = right.Close()
				_ = client.Close()
				_ = server.Close()
			})
			if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := server.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var l, r net.Conn = &relayEOFConn{Conn: left}, right
			if reverse {
				l, r = r, l
			}
			done := startTCPRelayTest(t, l, r, time.Second)
			select {
			case err := <-done:
				t.Fatalf("relay ended within drain grace period: %v", err)
			case <-time.After(20 * time.Millisecond):
			}
			const response = "response within drain grace period"
			writeDone := make(chan error, 1)
			go func() {
				_, err := io.WriteString(server, response)
				_ = server.Close()
				writeDone <- err
			}()
			got := make([]byte, len(response))
			if _, err := io.ReadFull(client, got); err != nil {
				t.Fatal(err)
			}
			if string(got) != response {
				t.Fatalf("response = %q, want %q", got, response)
			}
			if err := <-writeDone; err != nil {
				t.Fatal(err)
			}
			if err := waitTCPRelayTest(t, done); err != nil {
				t.Fatalf("relay within drain grace period: %v", err)
			}
		})
	}
}

// A proxy defers its request header to the first write, so setup sends the
// sniffed bytes as that write before the relay can read the upstream. A client
// that has sent nothing leaves the header to the relay's first upstream read.
func TestTCPSetupSendsSniffedBytesAsFirstUpstreamWrite(t *testing.T) {
	for name, payload := range map[string]string{"sniffed": "\x00\x01request", "silent": ""} {
		t.Run(name, func(t *testing.T) {
			upstream, peer := net.Pipe()
			defer peer.Close()
			unexpected := func(context.Context, string, string) (net.Conn, error) {
				t.Error("dialed a non-proxy outbound")
				return nil, net.ErrClosed
			}
			proxy := downloadTestGroup(t, "proxy", func(context.Context, string, string) (net.Conn, error) { return upstream, nil })
			c := downloadTestPlane(t, "l4proto(tcp) -> proxy", downloadTestGroup(t, "direct", unexpected), downloadTestGroup(t, "block", unexpected), proxy)
			c.core.domainRegistry = newRoutingDomainRegistry()
			c.core.bpf = &BPFState{}
			c.deviceRoutes = new(deviceRoutes)
			c.sniffingTimeout = 50 * time.Millisecond
			accepted, client := relayTestTCPPair(t)
			if _, err := client.Write([]byte(payload)); err != nil {
				t.Fatal(err)
			}
			received := make(chan string, 1)
			go func() {
				buf := make([]byte, 64)
				n, _ := peer.Read(buf)
				received <- string(buf[:n])
			}()
			relay, err := c.prepareTCPRelay(t.Context(), accepted, &routingResult{Outbound: uint8(consts.OutboundControlPlaneRouting)})
			if err != nil || relay == nil {
				t.Fatalf("relay = %v, error = %v", relay, err)
			}
			defer relay.rConn.Close()
			defer relay.lConn.Close()
			if payload == "" {
				select {
				case got := <-received:
					t.Fatalf("setup wrote %q for a silent client", got)
				case <-time.After(50 * time.Millisecond):
				}
			} else {
				select {
				case got := <-received:
					if got != payload {
						t.Fatalf("first upstream write = %q, want %q", got, payload)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("setup did not write the sniffed bytes")
				}
			}
			if relay.prefix != uint64(len(payload)) {
				t.Fatalf("prefix = %d, want %d", relay.prefix, len(payload))
			}
			var rest strings.Builder
			if n, err := relay.lConn.(sniffing.ConnSnifferInterface).WriteBufferedTo(&rest); err != nil || n != 0 || rest.Len() != 0 {
				t.Fatalf("relay would resend %d bytes %q: %v", n, rest.String(), err)
			}
		})
	}
}

func TestTCPSetupPreservesEOFFromSilentClient(t *testing.T) {
	upstream, server := relayTestTCPPair(t)
	unexpected := func(context.Context, string, string) (net.Conn, error) {
		t.Error("dialed a non-proxy outbound")
		return nil, net.ErrClosed
	}
	proxy := downloadTestGroup(t, "proxy", func(context.Context, string, string) (net.Conn, error) { return upstream, nil })
	c := downloadTestPlane(t, "l4proto(tcp) -> proxy", downloadTestGroup(t, "direct", unexpected), downloadTestGroup(t, "block", unexpected), proxy)
	c.core.domainRegistry = newRoutingDomainRegistry()
	c.core.bpf = &BPFState{}
	c.deviceRoutes = new(deviceRoutes)
	c.sniffingTimeout = time.Second
	accepted, client := relayTestTCPPair(t)
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	relay, err := c.prepareTCPRelay(t.Context(), accepted, &routingResult{Outbound: uint8(consts.OutboundControlPlaneRouting)})
	if err != nil || relay == nil {
		t.Fatalf("relay = %v, error = %v", relay, err)
	}
	done := make(chan error, 1)
	go func() { done <- relay.run() }()
	if got, err := io.ReadAll(server); len(got) != 0 || err != nil {
		t.Fatalf("server read %q, %v; want empty request with EOF", got, err)
	}
	const response = "response after empty request"
	if _, err := io.WriteString(server, response); err != nil {
		t.Fatal(err)
	}
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(client); string(got) != response || err != nil {
		t.Fatalf("client read %q, %v; want %q", got, err, response)
	}
	if err := waitTCPRelayTest(t, done); err != nil {
		t.Fatal(err)
	}
}

// Bytes setup already sent upstream count as upload once.
func TestRelayTCPCountsSetupPrefix(t *testing.T) {
	path := stats.Path{Dialer: t.Name()}
	before := stats.DefaultStore.Snapshot()[path].UploadBytes
	traffic := stats.DefaultStore.OpenConnection(path, false)
	left, client := relayTestTCPPair(t)
	right, peer := relayTestTCPPair(t)
	done := make(chan error, 1)
	go func() {
		relay := &tcpRelay{lConn: left, rConn: right, prefix: 7}
		done <- relay.copyTCP(traffic, time.Second)
	}()
	if _, err := client.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	_ = client.CloseWrite()
	_ = peer.CloseWrite()
	if got, err := io.ReadAll(peer); err != nil || string(got) != "abc" {
		t.Fatalf("upstream read %q, %v", got, err)
	}
	if err := waitTCPRelayTest(t, done); err != nil {
		t.Fatal(err)
	}
	_ = traffic.Close()
	if got := stats.DefaultStore.Snapshot()[path].UploadBytes - before; got != 7+3 {
		t.Fatalf("upload = %d, want %d", got, 7+3)
	}
}
