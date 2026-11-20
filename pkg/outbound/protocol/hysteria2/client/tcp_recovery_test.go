package client

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/hysteria2/internal/utils"
	"github.com/daeuniverse/quic-go/quicvarint"
)

func TestRecoveryFastOpenTargetFailurePreservesQUICSession(t *testing.T) {
	for _, reject := range []bool{true, false} {
		t.Run(map[bool]string{true: "target rejection", false: "truncated response"}[reject], func(t *testing.T) {
			conn, server := quicTestPair(t, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			stream, err := conn.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := stream.Write([]byte{0}); err != nil {
				t.Fatal(err)
			}
			peer, err := server.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			if reject {
				if err := writeTargetRejection(peer, "target connection refused"); err != nil {
					t.Fatal(err)
				}
			}
			if err := peer.Close(); err != nil {
				t.Fatal(err)
			}
			parent := netproxy.NewLease(netproxy.NewResourceRef())
			sibling := parent.NewStream()
			fatal := false
			client := &tcpConn{Orig: &utils.QStream{Stream: stream, Lease: parent.NewStream(), Fail: func(error) { fatal = true }}}
			_, err = client.Read(make([]byte, 1))
			failure := netproxy.ClassifyFailure(err)
			if failure.Scope != netproxy.ScopeStream || fatal || !parent.Valid() || !sibling.Valid() || conn.Context().Err() != nil {
				t.Fatalf("request rejection killed shared session: failure=%+v fatal=%v", failure, fatal)
			}
			if reject {
				if _, ok := errors.AsType[*TargetDialError](err); !ok || failure.Origin != netproxy.OriginTarget {
					t.Fatalf("lost target rejection: %v", err)
				}
			} else if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("truncated reply became normal EOF: %v", err)
			}
			if _, again := client.Read(make([]byte, 1)); again != err {
				t.Fatalf("terminal response error changed: %v => %v", err, again)
			}
			if client.DependencyLease().AbortCause() == nil {
				t.Fatal("failed response did not authorize resetting the TCP client")
			}
			if n, again := client.Write([]byte("must not be sent")); n != 0 || again != err {
				t.Fatalf("write after failed response = %d, %v; want original error %v", n, again, err)
			}
			cause := client.DependencyLease().AbortCause()
			_ = client.Close()
			if client.DependencyLease().AbortCause() != cause {
				t.Fatal("cleanup replaced the response failure")
			}
		})
	}
}

func TestRecoveryOpenStreamFatalInvalidatesAndCleansSession(t *testing.T) {
	conn, server := quicTestPair(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	resource := &clientResource{conn: conn}
	closed := make(chan struct{})
	c := &Client{}
	c.lifecycle = netproxy.NewSingleSession(netproxy.SingleSessionConfig[*clientResource]{
		Layer:     netproxy.LayerQUIC,
		Establish: func(context.Context) (*clientResource, error) { return resource, nil },
		Close:     func(r *clientResource) error { defer close(closed); return r.close() },
	})
	defer c.Close()
	if err := c.lifecycle.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	handle, err := c.lifecycle.CurrentHandle()
	if err != nil {
		t.Fatal(err)
	}
	_ = server.CloseWithError(42, "remote connection failure")
	select {
	case <-conn.Context().Done():
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_, err = c.openStream(ctx, resource)
	if f := netproxy.ClassifyFailure(err); f.Scope != netproxy.ScopeSharedResource || f.Resource != handle.Ref() || f.Code != "42" {
		t.Fatalf("fatal open error=%+v", f)
	}
	if handle.Lease().Valid() || c.Snapshot().State == netproxy.SessionConnected {
		t.Fatal("failed stream admission did not synchronously gate session")
	}
	if !errors.Is(handle.Lease().AbortCause(), err) {
		t.Fatalf("fatal stream admission did not issue abort: %v", handle.Lease().AbortCause())
	}
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("fatal open gated lease but did not clean resource")
	}
}

// The peer fixture deliberately lives in tests; the production codec is client-only.
func writeTargetRejection(w io.Writer, msg string) error {
	frame := quicvarint.Append([]byte{1}, uint64(len(msg)))
	frame = append(frame, msg...)
	frame = append(frame, 0) // no padding
	_, err := w.Write(frame)
	return err
}
