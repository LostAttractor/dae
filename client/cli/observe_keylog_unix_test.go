//go:build unix

// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
)

func TestObserveCLIKeylogPullFIFOSafetyAndCancellation(t *testing.T) {
	t.Run("rejects existing FIFO with permissive mode before enabling capture", func(t *testing.T) {
		fifoPath := filepath.Join(t.TempDir(), "wide.fifo")
		if err := syscall.Mkfifo(fifoPath, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(fifoPath, 0644); err != nil {
			t.Fatal(err)
		}

		var apiCalls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			apiCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		cmd := NewObserveCommand()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"keylog", "pull", "--api", server.URL, "--fifo", "-o", fifoPath, "--auto-enable", "-q"})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "0600") {
			t.Fatalf("expected 0600 permission rejection error, got %v", err)
		}
		if apiCalls.Load() != 0 {
			t.Fatalf("expected 0 daemon API calls when FIFO validation fails, got %d", apiCalls.Load())
		}
	})

	t.Run("cancel while waiting for FIFO reader exits cleanly without enabling capture", func(t *testing.T) {
		fifoPath := filepath.Join(t.TempDir(), "noreader.fifo")
		var putCalls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				putCalls.Add(1)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
		defer cancel()

		cmd := NewObserveCommand()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"keylog", "pull", "--api", server.URL, "--fifo", "-o", fifoPath, "--auto-enable", "-q"})
		done := make(chan error, 1)
		go func() { done <- cmd.ExecuteContext(ctx) }()

		select {
		case err := <-done:
			if err != nil && !strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
				t.Fatalf("unexpected error on FIFO reader wait cancel: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("keylog pull --fifo hung waiting for reader despite context cancel")
		}
		if putCalls.Load() != 0 {
			t.Fatalf("expected capture NOT to be enabled before FIFO reader attached, got %d PUT calls", putCalls.Load())
		}
	})

	t.Run("cancel during blocked FIFO write unblocks and releases daemon stream lease", func(t *testing.T) {
		fifoPath := filepath.Join(t.TempDir(), "blocked.fifo")
		if err := syscall.Mkfifo(fifoPath, 0600); err != nil {
			t.Fatal(err)
		}
		// Open read end in non-blocking mode and never drain it so writes fill the pipe buffer and block.
		rfd, err := syscall.Open(fifoPath, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		readerFile := os.NewFile(uintptr(rfd), fifoPath)
		defer readerFile.Close()

		var putCount atomic.Int32
		var gotAutoEnable atomic.Bool
		streamStarted := make(chan struct{}, 1)
		streamClosed := make(chan struct{}, 1)

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method + " " + r.URL.Path {
			case "PUT /api/moon/keylog":
				putCount.Add(1)
				w.WriteHeader(http.StatusOK)
			case "POST /api/moon/keylog/stream":
				defer func() {
					select {
					case streamClosed <- struct{}{}:
					default:
					}
				}()
				var req api.KeylogStreamRequest
				_ = json.UnmarshalRead(r.Body, &req)
				gotAutoEnable.Store(req.AutoEnable)
				select {
				case streamStarted <- struct{}{}:
				default:
				}
				w.Header().Set("Content-Type", "text/event-stream")
				fl, _ := w.(http.Flusher)
				// Emit enough unique lines (>128 KiB) to fill Linux's 64 KiB pipe buffer and force a blocking write.
				for i := range 2000 {
					ev := api.KeylogStreamEvent{
						Seq:  uint64(i + 1),
						Type: "keylog",
						Line: "CLIENT_RANDOM " + strings.Repeat("a", 56) + string([]byte{
							byte('0' + (i/1000)%10), byte('0' + (i/100)%10), byte('0' + (i/10)%10), byte('0' + i%10),
							'0', '0', '0', '0',
						}) + " " + strings.Repeat("b", 96),
					}
					b, _ := json.Marshal(ev)
					if _, wErr := io.WriteString(w, "id: ep1:1\nevent: keylog\ndata: "+string(b)+"\n\n"); wErr != nil {
						return
					}
					if fl != nil && i%32 == 0 {
						fl.Flush()
					}
				}
				<-r.Context().Done()
			}
		}))
		defer server.Close()

		ctx, cancel := context.WithCancel(t.Context())
		cmd := NewObserveCommand()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"keylog", "pull", "--api", server.URL, "--fifo", "-o", fifoPath, "--auto-enable", "--reconnect=false", "-q"})

		done := make(chan error, 1)
		go func() { done <- cmd.ExecuteContext(ctx) }()

		select {
		case <-streamStarted:
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatal("timed out waiting for keylog stream to start")
		}
		// Give writer a brief moment to fill the FIFO pipe buffer and block on Write.
		time.Sleep(100 * time.Millisecond)
		cancel()

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("expected clean nil exit on canceled blocked FIFO write, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("blocked FIFO write did not unblock on context cancel")
		}
		select {
		case <-streamClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("expected daemon stream to close and release lease on cancel")
		}
		if !gotAutoEnable.Load() {
			t.Fatal("expected stream request to carry auto_enable=true")
		}
		if putCount.Load() != 0 {
			t.Fatalf("expected 0 client-side PUT /api/moon/keylog calls, got %d", putCount.Load())
		}
	})
}

func TestObserveCLIKeylogPullValidateBeforeTruncateAndNoFIFOHang(t *testing.T) {
	t.Run("rejected permissive file retains original contents when --truncate is set", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "existing.log")
		const original = "precious-unmodified-content\n"
		if err := os.WriteFile(target, []byte(original), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0644); err != nil {
			t.Fatal(err)
		}

		var apiCalls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			apiCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		cmd := NewObserveCommand()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"keylog", "pull", "--api", server.URL, "-o", target, "--truncate", "-q"})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "0600") {
			t.Fatalf("expected 0600 permission error, got %v", err)
		}
		if apiCalls.Load() != 0 {
			t.Fatalf("expected 0 daemon API calls on rejected output file, got %d", apiCalls.Load())
		}
		got, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != original {
			t.Fatalf("rejected file was truncated/modified: got %q, want %q", string(got), original)
		}
	})

	t.Run("passing FIFO with no reader without --fifo returns promptly without hanging", func(t *testing.T) {
		fifoPath := filepath.Join(t.TempDir(), "no-reader.fifo")
		if err := syscall.Mkfifo(fifoPath, 0600); err != nil {
			t.Fatal(err)
		}

		cmd := NewObserveCommand()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"keylog", "pull", "--api", "http://127.0.0.1:1", "-o", fifoPath, "--truncate", "-q"})

		done := make(chan error, 1)
		start := time.Now()
		go func() { done <- cmd.Execute() }()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected error when passing FIFO without --fifo")
			}
			if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
				t.Fatalf("FIFO rejection took too long (%s), expected prompt non-blocking return", elapsed)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("keylog pull hung opening FIFO without reader")
		}
	})

	t.Run("valid 0600 file is truncated only after validation passes", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "valid.log")
		if err := os.WriteFile(target, []byte("stale-old-key\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0600); err != nil {
			t.Fatal(err)
		}
		newLine := "CLIENT_RANDOM " + strings.Repeat("aa", 32) + " " + strings.Repeat("bb", 48)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			b, _ := json.Marshal(api.KeylogStreamEvent{Seq: 1, Epoch: "ep1", Type: "keylog", Line: newLine})
			_, _ = io.WriteString(w, "id: ep1:1\nevent: keylog\ndata: "+string(b)+"\n\n")
		}))
		defer server.Close()

		cmd := NewObserveCommand()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"keylog", "pull", "--api", server.URL, "-o", target, "--truncate", "--reconnect=false", "-q"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("keylog pull --truncate on valid 0600 file failed: %v", err)
		}
		got, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(got)) != newLine {
			t.Fatalf("file content = %q, want %q", string(got), newLine)
		}
	})
}
