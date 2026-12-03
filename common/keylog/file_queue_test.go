// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package keylog

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFileQueueDropsWithoutBlockingAndDrainsOnDisable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.log")
	cfg := Config{FilePath: path, Enabled: true, Legs: DefaultLegs, RingCapacity: 4}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	writer := m.LegWriter(LegProxyOutbound)
	sink := m.sink
	sink.mu.Lock() // Hold file I/O without taking the manager lock.
	unblock := sync.OnceFunc(sink.mu.Unlock)
	defer unblock()

	line := func(i int) string { return fmt.Sprintf("CLIENT_RANDOM %064x %096x\n", i+1, i+1) }
	first := make(chan struct{})
	go func() {
		_, _ = io.WriteString(writer, line(0))
		close(first)
	}()
	select {
	case <-first:
	case <-time.After(3 * time.Second):
		t.Fatal("TLS writer waited for the first file write")
	}
	waitFor := func(description string, ready func() bool) {
		t.Helper()
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		deadline := time.After(3 * time.Second)
		for !ready() {
			select {
			case <-ticker.C:
			case <-deadline:
				t.Fatal(description)
			}
		}
	}
	waitFor("file worker did not receive the first line", func() bool { return len(m.fileQueue) == 0 })

	written := make(chan Status, 1)
	go func() {
		for i := 1; i <= fileQueueLines+1; i++ {
			_, _ = io.WriteString(writer, line(i))
		}
		written <- m.Status()
	}()
	var status Status
	select {
	case status = <-written:
	case <-time.After(3 * time.Second):
		t.Fatal("TLS writer or status waited for blocked file I/O")
	}
	if status.FileDropped != 1 || status.FileErrors != 0 || status.TotalLines != fileQueueLines+2 || status.Handshakes != 4 {
		t.Fatalf("unexpected capture counters: %+v", status)
	}

	cfg.Enabled = false
	disabled := make(chan error, 1)
	go func() { disabled <- m.Configure(cfg) }()
	waitFor("capture did not disable while file I/O was blocked", func() bool { return !m.Enabled() })
	select {
	case err := <-disabled:
		t.Fatalf("disable returned before draining accepted writes: %v", err)
	default:
	}
	_, _ = io.WriteString(writer, line(fileQueueLines+2))
	unblock()
	select {
	case err := <-disabled:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("disable did not drain the file queue")
	}

	var want strings.Builder
	for i := range fileQueueLines + 1 {
		want.WriteString(line(i))
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want.String() {
		t.Fatalf("file contains %d bytes, want %d ordered bytes: %v", len(got), want.Len(), err)
	}
}

func TestFileQueuePathBoundaryAndClose(t *testing.T) {
	dir := t.TempDir()
	first, second := filepath.Join(dir, "first.log"), filepath.Join(dir, "second.log")
	cfg := Config{FilePath: first, Enabled: true, Legs: DefaultLegs}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	writer := m.LegWriter(LegProxyOutbound)
	before, after := makeValidLine("CLIENT_RANDOM", 1, 2, 48), makeValidLine("CLIENT_RANDOM", 3, 4, 48)
	_, _ = io.WriteString(writer, before)
	cfg.FilePath = second
	if err := m.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(first); err != nil || string(got) != before {
		t.Fatalf("old path was not flushed during replacement: %v", err)
	}
	_, _ = io.WriteString(writer, after)
	sink := m.sink
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(second); err != nil || string(got) != after {
		t.Fatalf("new path was not flushed on close: %v", err)
	}
	if err := sink.openFileLocked(); !errors.Is(err, errSinkClosed) {
		t.Fatalf("reopening closed sink: %v", err)
	}
}

func TestFileCaptureReopensConfiguredPath(t *testing.T) {
	for _, mode := range []string{"configure", "stream lease"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "active", "keys.log")
			cfg := Config{FilePath: path, Enabled: true, Legs: DefaultLegs}
			m, err := NewManager(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.Close() })
			writer := m.LegWriter(LegProxyOutbound)
			activeFile := m.sink.file
			before := makeValidLine("CLIENT_RANDOM", 1, 2, 48)
			after := makeValidLine("CLIENT_RANDOM", 3, 4, 48)
			_, _ = io.WriteString(writer, before)
			cfg.Enabled = false
			if err := m.Configure(cfg); err != nil {
				t.Fatal(err)
			}
			if _, err := activeFile.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("disabled file descriptor: got %v, want closed", err)
			}
			archive := filepath.Join(dir, "archive")
			if err := os.Rename(filepath.Dir(path), archive); err != nil {
				t.Fatal(err)
			}
			if mode == "stream lease" {
				sub, err := m.Subscribe(t.Context(), StreamFilter{AutoEnable: true})
				if err != nil {
					t.Fatal(err)
				}
				defer sub.Close()
			} else {
				cfg.Enabled = true
				if err := m.Configure(cfg); err != nil {
					t.Fatal(err)
				}
			}
			_, _ = io.WriteString(writer, after)
			if err := m.Flush(); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != after {
				t.Fatalf("configured path did not receive the new record: %v", err)
			}
			if got, err := os.ReadFile(filepath.Join(archive, "keys.log")); err != nil || string(got) != before {
				t.Fatalf("archive contents changed: %v", err)
			}
		})
	}
}

func TestFileQueueReportsWriteError(t *testing.T) {
	m, err := NewManager(Config{FilePath: filepath.Join(t.TempDir(), "keys.log"), Enabled: true, Legs: DefaultLegs})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.sink.file.Close(); err != nil {
		t.Fatal(err)
	}
	line := makeValidLine("CLIENT_RANDOM", 1, 2, 48)
	if n, err := io.WriteString(m.LegWriter(LegProxyOutbound), line); n != len(line) || err != nil {
		t.Fatalf("TLS writer returned (%d, %v)", n, err)
	}
	if err := m.Flush(); err == nil {
		t.Fatal("flush did not return the write error")
	}
	if status := m.Status(); status.FileErrors != 1 || status.FileDropped != 0 || status.LastError == "" {
		t.Fatalf("write failure not reported: %+v", status)
	}
}
