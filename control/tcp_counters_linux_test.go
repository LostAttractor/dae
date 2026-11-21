// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func BenchmarkIdleTCPWriteCounter(b *testing.B) {
	conn, _ := relayTestTCPPair(b)
	read, err := tcpWriteCounter(conn)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if n, err := read(); err != nil || n != 0 {
			b.Fatalf("idle sample = %d, %v", n, err)
		}
	}
}

func TestTCPWriteCounter(t *testing.T) {
	for _, reset := range []bool{false, true} {
		name := "drain"
		if reset {
			name = "reset_with_pending_write"
		}
		t.Run(name, func(t *testing.T) {
			conn, peer := relayTestTCPPair(t)
			if err := conn.SetWriteBuffer(32 << 10); err != nil {
				t.Fatal(err)
			}
			prefix := []byte("previous write")
			if _, err := conn.Write(prefix); err != nil {
				t.Fatal(err)
			}
			if _, err := io.CopyN(io.Discard, peer, int64(len(prefix))); err != nil {
				t.Fatal(err)
			}
			var counter func() (uint64, error)
			waitNativeCondition(t, func() bool {
				counter, _ = tcpWriteCounter(conn)
				return counter != nil
			})
			if n, err := counter(); err != nil || n != 0 {
				t.Fatalf("pre-relay writes counted as payload: %d, %v", n, err)
			}
			type result struct {
				n   int
				err error
			}
			done := make(chan result, 1)
			payload := bytes.Repeat([]byte("payload"), 1<<20)
			go func() {
				n, err := conn.Write(payload)
				done <- result{n, err}
			}()
			var high uint64
			// Observe queued data before allowing the receiver to proceed.
			for deadline := time.Now().Add(time.Second); high == 0; {
				n, err := counter()
				if err != nil {
					t.Fatal(err)
				}
				high = max(high, n)
				if time.Now().After(deadline) {
					t.Fatal("pending write was not observed")
				}
			}
			received := make(chan error, 1)
			if reset {
				if err := peer.SetLinger(0); err != nil {
					t.Fatal(err)
				}
				_ = peer.Close()
			} else {
				go func() {
					_, err := io.CopyN(io.Discard, peer, int64(len(payload)))
					received <- err
				}()
			}
			for {
				select {
				case result := <-done:
					if !reset && (result.err != nil || result.n != len(payload)) {
						t.Fatalf("write: %+v", result)
					}
					if reset && result.err == nil {
						t.Fatal("reset did not interrupt blocked write")
					}
					if high > uint64(result.n) {
						t.Fatalf("sample %d exceeds actual write %d (%v)", high, result.n, result.err)
					}
					if !reset {
						if err := <-received; err != nil {
							t.Fatal(err)
						}
						n, err := counter()
						if err != nil || n != uint64(result.n) {
							t.Fatalf("final sample %d, %v; want %d", n, err, result.n)
						}
					}
					_ = conn.Close()
					if _, err := counter(); !errors.Is(err, net.ErrClosed) {
						t.Fatalf("closed descriptor still sampled: %v", err)
					}
					return
				default:
					n, err := counter()
					if err == nil {
						high = max(high, n)
					}
				}
			}
		})
	}
}

func TestTCPWriteCounterRejectsDeferredFastOpen(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	dialer := net.Dialer{
		Timeout: time.Second,
		Control: func(_, _ string, raw syscall.RawConn) error {
			var optionErr error
			err := raw.Control(func(fd uintptr) {
				for _, option := range []int{unix.TCP_FASTOPEN_NO_COOKIE, unix.TCP_FASTOPEN_CONNECT} {
					if optionErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, option, 1); optionErr != nil {
						return
					}
				}
			})
			return errors.Join(err, optionErr)
		},
	}
	conn, err := dialer.DialContext(t.Context(), "tcp4", listener.Addr().String())
	if errors.Is(err, unix.EOPNOTSUPP) {
		t.Skip("kernel disabled client Fast Open")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tcp := conn.(*net.TCPConn)
	raw, err := tcp.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var info *unix.TCPInfo
	var infoErr error
	if err := raw.Control(func(fd uintptr) {
		info, infoErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || infoErr != nil {
		t.Fatal(errors.Join(err, infoErr))
	}
	if info.State != unix.BPF_TCP_SYN_SENT || info.Segs_out != 0 {
		t.Skip("kernel did not defer Fast Open SYN")
	}
	if _, err := tcpWriteCounter(tcp); err == nil {
		t.Fatal("accepted TCP counter before the SYN")
	}
}
