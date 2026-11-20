// SPDX-License-Identifier: AGPL-3.0-only

package plugin

import (
	"bufio"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/daeuniverse/dae/pkg/membuffer"
)

func TestSnapshotCancellationDoesNotPublishReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		budget := membuffer.NewBudget(4096)
		reader, writer := io.Pipe()
		r, forward := NewHostRequest(&http.Request{Body: reader, ContentLength: -1}, RequestOptions{Budget: budget})
		finished := make(chan error, 1)
		go func() {
			view, err := r.Body().Snapshot(t.Context(), 64)
			if view != nil {
				view.Close()
				t.Error("snapshot returned after Close")
			}
			finished <- err
		}()
		if _, err := writer.Write([]byte("prefix")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if err := r.Body().Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-finished; !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
		_ = writer.Close()
		_ = r.Body().Close()
		if budget.Status().Used != 0 {
			t.Fatal("replay buffer leaked after cancellation", budget.Status())
		}
		if _, err := forward(); err == nil {
			t.Fatal("closed request published a new body cursor")
		}
	})
}

type signaledReadBody struct {
	io.ReadCloser
	once    sync.Once
	started chan struct{}
}

func (b *signaledReadBody) Read(dst []byte) (int, error) {
	n, err := b.ReadCloser.Read(dst)
	b.once.Do(func() { close(b.started) })
	return n, err
}

func TestSnapshotContextCancelInterruptsHTTP1BodyAndCloseDoesNotHang(t *testing.T) {
	budget := membuffer.NewBudget(4096)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go io.WriteString(client, "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 6\r\n\r\nb")
	raw, err := http.ReadRequest(bufio.NewReader(server))
	if err != nil {
		t.Fatal(err)
	}
	body := &signaledReadBody{ReadCloser: raw.Body, started: make(chan struct{})}
	raw.Body = body
	req, forward := NewHostRequest(raw, RequestOptions{
		Budget:          budget,
		SetReadDeadline: server.SetReadDeadline,
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		view, err := req.Body().Snapshot(ctx, 64)
		if view != nil {
			view.Close()
			t.Error("canceled snapshot returned a view")
		}
		done <- err
	}()
	<-body.started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Snapshot err = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Snapshot cancellation did not unblock HTTP/1 body read")
	}
	// Closing either the raw HTTP/1 body or the managed Body must return immediately.
	closeDone := make(chan struct{})
	go func() {
		_ = raw.Body.Close()
		_ = req.Body().Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(time.Second):
		t.Fatal("Close hung after Snapshot cancellation")
	}
	if budget.Status().Used != 0 {
		t.Fatalf("leaked budget after cancel: %+v", budget.Status())
	}
	if _, err := forward(); err == nil {
		t.Fatal("canceled request published a replay cursor")
	}
}

func TestSnapshotContextCancelWithoutDeadlineRaceFree(t *testing.T) {
	for range 20 {
		budget := membuffer.NewBudget(4096)
		pr, pw := io.Pipe()
		resp := NewResponse(&http.Response{
			StatusCode:    http.StatusOK,
			Header:        make(http.Header),
			Body:          pr,
			ContentLength: -1,
		}, budget)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			view, err := resp.Body().Snapshot(ctx, 64)
			if view != nil {
				view.Close()
				t.Error("canceled response snapshot returned a view")
			}
			done <- err
		}()
		_, _ = pw.Write([]byte("prefix"))
		cancel()
		err := <-done
		_ = pw.Close()
		_ = resp.Close()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Snapshot err = %v, want context.Canceled", err)
		}
		if budget.Status().Used != 0 {
			t.Fatalf("leaked budget: %+v", budget.Status())
		}
	}
}

func TestBodyCloseInterruptsIncompleteRequestWithoutTouchingComplete(t *testing.T) {
	t.Run("incomplete-unforwarded", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		go io.WriteString(client, "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 6\r\n\r\nb")
		raw, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		req, _ := NewHostRequest(raw, RequestOptions{
			Budget: membuffer.NewBudget(4096),
			SetReadDeadline: func(deadline time.Time) error {
				calls.Add(1)
				return server.SetReadDeadline(deadline)
			},
		})
		closed := make(chan error, 1)
		go func() { closed <- req.Body().Close() }()
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("Body.Close hung on incomplete HTTP/1 request")
		}
		if calls.Load() != 1 {
			t.Fatalf("SetReadDeadline calls = %d, want 1", calls.Load())
		}
	})

	t.Run("complete-buffered", func(t *testing.T) {
		budget := membuffer.NewBudget(4096)
		var calls atomic.Int32
		req, _ := NewHostRequest(&http.Request{
			Body:          io.NopCloser(strings.NewReader("full")),
			ContentLength: 4,
		}, RequestOptions{
			Budget: budget,
			SetReadDeadline: func(time.Time) error {
				calls.Add(1)
				return nil
			},
		})
		view, err := req.Body().Snapshot(t.Context(), 64)
		if err != nil {
			t.Fatal(err)
		}
		view.Close()
		if err := req.Body().Close(); err != nil {
			t.Fatal(err)
		}
		if calls.Load() != 0 {
			t.Fatalf("SetReadDeadline called %d times on complete body", calls.Load())
		}
		if budget.Status().Used != 0 {
			t.Fatalf("leaked budget: %+v", budget.Status())
		}
	})

	t.Run("forwarded", func(t *testing.T) {
		var calls atomic.Int32
		req, forward := NewHostRequest(&http.Request{
			Body:          io.NopCloser(strings.NewReader("stream")),
			ContentLength: 6,
		}, RequestOptions{
			SetReadDeadline: func(time.Time) error {
				calls.Add(1)
				return nil
			},
		})
		wire, err := forward()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(wire.Body); err != nil {
			t.Fatal(err)
		}
		_ = wire.Body.Close()
		if err := req.Body().Close(); err != nil {
			t.Fatal(err)
		}
		if calls.Load() != 0 {
			t.Fatalf("SetReadDeadline called %d times on forwarded body", calls.Load())
		}
	})
}

func TestObserveEmptyAndInvalidLimits(t *testing.T) {
	for _, tt := range []struct {
		length, limit int64
		want          int
	}{
		{0, 1, 1}, {-1, 1, 1}, {1, 2, 0}, {0, 0, 0}, {0, -1, 0}, {0, int64(math.MaxInt), 0},
	} {
		r := NewRequest(&http.Request{Body: http.NoBody, ContentLength: tt.length}, nil)
		calls := 0
		stop, err := r.Body().Observe(tt.limit, func([]byte) { calls++ })
		if err != nil {
			t.Fatal(err)
		}
		stop()
		_ = r.Body().Close()
		if calls != tt.want {
			t.Fatalf("%+v: %d", tt, calls)
		}
	}
}

func TestObservePanicReleasesBudget(t *testing.T) {
	budget := membuffer.NewBudget(4096)
	r, forward := NewHostRequest(&http.Request{Body: io.NopCloser(strings.NewReader("x")), ContentLength: 1}, RequestOptions{Budget: budget})
	stop, err := r.Body().Observe(8, func([]byte) { panic("fixture") })
	if err != nil {
		t.Fatal(err)
	}
	wire, err := forward()
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if recover() != "fixture" {
				t.Error("callback was not invoked")
			}
		}()
		_, _ = wire.Body.Read(make([]byte, 1))
	}()
	stop()
	_ = r.Body().Close()
	if budget.Status().Used != 0 {
		t.Fatal(budget.Status())
	}
}

type eofDataBody struct {
	finish func()
	done   bool
}

func (b *eofDataBody) Read(dst []byte) (int, error) {
	if b.done {
		return 0, io.EOF
	}
	b.done = true
	b.finish()
	return copy(dst, "x"), io.EOF
}
func (b *eofDataBody) Close() error { b.finish(); return nil }

func TestResponseTrailerPublicationRequiresEOF(t *testing.T) {
	for _, read := range []bool{true, false} {
		raw := &http.Response{StatusCode: 200, Header: make(http.Header), Trailer: http.Header{"Grpc-Status": nil}}
		raw.Body = &eofDataBody{finish: func() { raw.Trailer = http.Header{"Grpc-Status": {"0"}} }}
		r := NewResponse(raw, nil)
		wire, _, err := TakeHTTPResponse(r)
		if err != nil {
			t.Fatal(err)
		}
		if read {
			n, err := wire.Body.Read(make([]byte, 1))
			if n != 1 || err != io.EOF || wire.Trailer.Get("Grpc-Status") != "0" {
				t.Fatal(n, err, wire.Trailer)
			}
		}
		_ = wire.Body.Close()
		if !read && wire.Trailer.Get("Grpc-Status") != "" {
			t.Fatal("Close published trailers without observing EOF")
		}
	}
}
