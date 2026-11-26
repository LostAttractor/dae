// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRuntimeStoreRejectsFIFO(t *testing.T) {
	for _, loaded := range []bool{false, true} {
		for _, write := range []bool{false, true} {
			t.Run(fmt.Sprintf("loaded=%t/write=%t", loaded, write), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "store.json")
				var store *runtimeStore
				if loaded {
					if err := os.WriteFile(path, []byte(`{"local":{"cookie":"old"}}`), 0600); err != nil {
						t.Fatal(err)
					}
					var err error
					store, err = openRuntimeStore(path)
					if err != nil {
						t.Fatal(err)
					}
					if got, err := store.read(t.Context(), testLocalScope, "cookie"); err != nil || got != "old" {
						t.Fatalf("initial read = %v, %v", got, err)
					}
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() {
					if !loaded {
						var err error
						store, err = openRuntimeStore(path)
						if err != nil {
							done <- fmt.Errorf("open accessed FIFO contents: %w", err)
							return
						}
					}
					if write {
						if store.write(t.Context(), testLocalScope, "result", "signed", false) {
							done <- errors.New("write replaced FIFO")
							return
						}
					} else if _, err := store.read(t.Context(), testLocalScope, "cookie"); !errors.Is(err, fs.ErrInvalid) {
						done <- fmt.Errorf("FIFO error = %v, want invalid file", err)
						return
					}
					done <- nil
				}()
				select {
				case err := <-done:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(time.Second):
					// Unblock a regressed reader so it cannot retain the store gate.
					writer, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0)
					if err != nil {
						t.Fatal(err)
					}
					_, _ = writer.WriteString("{}")
					_ = writer.Close()
					<-done
					t.Fatal("store access waited for a FIFO writer")
				}
				if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
					t.Fatalf("failed access replaced FIFO: %v, %v", info, err)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(`{"local":{"cookie":"fixed"}}`), 0600); err != nil {
					t.Fatal(err)
				}
				if write && !store.write(t.Context(), testLocalScope, "result", "signed", false) {
					t.Fatal("write after FIFO repair failed")
				}
				if got, err := store.read(t.Context(), testLocalScope, "cookie"); err != nil || got != "fixed" {
					t.Fatalf("read after FIFO repair = %v, %v", got, err)
				}
			})
		}
	}
}

func TestRuntimeStoreInvalidJSONFirstAccess(t *testing.T) {
	for _, write := range []bool{false, true} {
		t.Run(fmt.Sprintf("write=%t", write), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store.json")
			if err := os.WriteFile(path, []byte(`{`), 0600); err != nil {
				t.Fatal(err)
			}
			store, err := openRuntimeStore(path)
			if err != nil {
				t.Fatalf("open decoded store contents: %v", err)
			}
			for range 2 {
				if write {
					if store.write(t.Context(), testLocalScope, "result", "signed", false) {
						t.Fatal("write replaced invalid JSON")
					}
				} else if got, err := store.read(t.Context(), testLocalScope, "cookie"); err == nil || got != nil {
					t.Fatalf("invalid JSON read = %v, %v", got, err)
				}
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != "{" {
				t.Fatalf("failed access modified invalid JSON: %q, %v", data, err)
			}
			if err := os.WriteFile(path, []byte(`{"local":{"cookie":"fixed"}}`), 0600); err != nil {
				t.Fatal(err)
			}
			if write && !store.write(t.Context(), testLocalScope, "result", "signed", false) {
				t.Fatal("write after JSON repair failed")
			}
			if got, err := store.read(t.Context(), testLocalScope, "cookie"); err != nil || got != "fixed" {
				t.Fatalf("read after JSON repair = %v, %v", got, err)
			}
		})
	}
}

func TestRuntimeStoreFirstAccessUsesLatestSnapshot(t *testing.T) {
	for _, write := range []bool{false, true} {
		t.Run(fmt.Sprintf("write=%t", write), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store.json")
			if err := os.WriteFile(path, []byte(`{"local":{"cookie":"old","retired":"drop"}}`), 0600); err != nil {
				t.Fatal(err)
			}
			store, err := openRuntimeStore(path)
			if err != nil {
				t.Fatal(err)
			}
			if store.info != nil || len(store.values) != 0 {
				t.Fatal("open loaded store contents")
			}
			if err := os.WriteFile(path+".next", []byte(`{"local":{"cookie":"new","external":"keep"}}`), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".next", path); err != nil {
				t.Fatal(err)
			}
			want := map[string]string{"cookie": "new", "external": "keep"}
			if write {
				if !store.write(t.Context(), testLocalScope, "result", "signed", false) {
					t.Fatal("first write after external replacement failed")
				}
				want["result"] = "signed"
			} else if got, err := store.read(t.Context(), testLocalScope, "cookie"); err != nil || got != "new" {
				t.Fatalf("first read = %v, %v", got, err)
			}
			values, _, err := readRuntimeStoreSnapshot(path)
			if err != nil || !maps.Equal(values["local"], want) {
				t.Fatalf("latest snapshot = %v, %v; want %v", values, err, want)
			}
		})
	}
}

func TestRuntimeStoreCacheExternalChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	store, err := openRuntimeStore(path)
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Unix(1700000000, 0)
	replace := func(contents string) {
		t.Helper()
		// Deliberately preserve size and mtime when changing old -> new. Atomic
		// writers must invalidate a cache even on a low-resolution filesystem.
		if err := os.WriteFile(path+".next", []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path+".next", stamp, stamp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".next", path); err != nil {
			t.Fatal(err)
		}
	}
	read := func(want any) {
		t.Helper()
		if got, err := store.read(t.Context(), testDeviceScope, "cookie"); err != nil || got != want {
			t.Fatalf("cookie=%v, error=%v; want %v", got, err, want)
		}
	}
	read(nil)
	replace(`{"02:00:00:00:00:01":{"cookie":"old"}}`)
	read("old")
	for range 10 {
		read("old")
	}
	replace(`{"02:00:00:00:00:01":{"cookie":"new"}}`)
	read("new")
	// Also recognize in-place edits with a changed mtime, without relying on
	// the wall clock or the filesystem's timestamp precision.
	if err := os.WriteFile(path, []byte(`{"02:00:00:00:00:01":{"cookie":"edit"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, stamp.Add(time.Second), stamp.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	read("edit")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	read(nil)
	replace(`{"02:00:00:00:00:01":{"cookie":"back"}}`)
	read("back")
	for _, invalid := range []string{`{`, strings.Repeat("x", maxStoreSize+1)} {
		replace(invalid)
		for range 2 {
			if got, err := store.read(t.Context(), testDeviceScope, "cookie"); err == nil || got != nil {
				t.Fatalf("invalid external store returned cached data: %v, %v", got, err)
			}
		}
	}
	// A writer must refresh as well, even without a preceding read. Invalid
	// reloads must not prevent recovery once a valid snapshot is committed.
	replace(`{"02:00:00:00:00:01":{"cookie":"latest"}}`)
	if !store.write(t.Context(), testDeviceScope, "result", "signed", false) {
		t.Fatal("write after external update failed")
	}
	values, _, err := readRuntimeStoreSnapshot(path)
	if err != nil || values[testDeviceName]["cookie"] != "latest" || values[testDeviceName]["result"] != "signed" {
		t.Fatalf("writer lost external data: %v, %v", values, err)
	}
	read("latest")
}

func TestRuntimeStoreRetryAfterSyncDirFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	store, err := openRuntimeStore(path)
	if err != nil {
		t.Fatal(err)
	}
	var failSync atomic.Bool
	var syncCalls atomic.Int64
	failSync.Store(true)
	store.syncDir = func(dir string) error {
		syncCalls.Add(1)
		if failSync.Load() {
			return errors.New("simulated directory sync failure")
		}
		return nil
	}

	// First write publishes the file but fails directory sync.
	if store.write(t.Context(), testLocalScope, "cookie", "v1", false) {
		t.Fatal("write succeeded despite syncDir failure")
	}
	if got := syncCalls.Load(); got != 1 {
		t.Fatalf("syncDir calls = %d, want 1", got)
	}
	afterPublish, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	// Same-value retry must re-run syncDir and keep returning false while failing.
	if store.write(t.Context(), testLocalScope, "cookie", "v1", false) {
		t.Fatal("same-value retry short-circuited while syncDir still failing")
	}
	if got := syncCalls.Load(); got != 2 {
		t.Fatalf("syncDir calls after failing retry = %d, want 2", got)
	}

	// Once syncDir recovers, same-value retry succeeds and clears pending state.
	failSync.Store(false)
	if !store.write(t.Context(), testLocalScope, "cookie", "v1", false) {
		t.Fatal("same-value retry failed after syncDir recovered")
	}
	if got := syncCalls.Load(); got != 3 {
		t.Fatalf("syncDir calls after recovery = %d, want 3", got)
	}

	// Subsequent same-value write preserves the no-op optimization without syncing or replacing.
	if !store.write(t.Context(), testLocalScope, "cookie", "v1", false) {
		t.Fatal("subsequent no-op write failed")
	}
	if got := syncCalls.Load(); got != 3 {
		t.Fatalf("syncDir called on clean no-op write: got %d, want 3", got)
	}
	afterNoop, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(afterPublish, afterNoop) {
		t.Fatal("retry/no-op write replaced already-published store file")
	}

	// Repeat delete retry after syncDir failure.
	failSync.Store(true)
	if store.write(t.Context(), testLocalScope, "cookie", "", true) {
		t.Fatal("delete succeeded despite syncDir failure")
	}
	if got := syncCalls.Load(); got != 4 {
		t.Fatalf("syncDir calls after failed delete = %d, want 4", got)
	}
	if store.write(t.Context(), testLocalScope, "cookie", "", true) {
		t.Fatal("repeat delete short-circuited while syncDir still failing")
	}
	if got := syncCalls.Load(); got != 5 {
		t.Fatalf("syncDir calls after failing repeat delete = %d, want 5", got)
	}
	failSync.Store(false)
	if !store.write(t.Context(), testLocalScope, "cookie", "", true) {
		t.Fatal("repeat delete failed after syncDir recovered")
	}
	if got := syncCalls.Load(); got != 6 {
		t.Fatalf("syncDir calls after delete recovery = %d, want 6", got)
	}
	if !store.write(t.Context(), testLocalScope, "cookie", "", true) {
		t.Fatal("clean no-op delete failed")
	}
	if got := syncCalls.Load(); got != 6 {
		t.Fatalf("syncDir called on clean no-op delete: got %d, want 6", got)
	}
	if got, err := store.read(t.Context(), testLocalScope, "cookie"); err != nil || got != nil {
		t.Fatalf("deleted key still present: (%v, %v)", got, err)
	}
}

func writeLargeStoreFile(t *testing.T, path, version string) {
	t.Helper()
	chunk := strings.Repeat("a", 3<<20)
	payload, err := json.Marshal(map[string]map[string]string{
		"local": {
			"version": version,
			"blob0":   chunk,
			"blob1":   chunk,
			"blob2":   chunk,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tmp := path + ".next"
	if err := os.WriteFile(tmp, payload, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeStoreCoalescesConcurrentReads(t *testing.T) {
	const callers = 16
	path := filepath.Join(t.TempDir(), "store.json")
	writeLargeStoreFile(t, path, "v1")

	// Measure a single decode baseline so allocation checks stay accurate under -race.
	runtime.GC()
	var baseBefore, baseAfter runtime.MemStats
	runtime.ReadMemStats(&baseBefore)
	if _, _, err := readRuntimeStoreSnapshot(path); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&baseAfter)
	singleDecodeAlloc := baseAfter.TotalAlloc - baseBefore.TotalAlloc

	store, err := openRuntimeStore(path)
	if err != nil {
		t.Fatal(err)
	}
	var decodes atomic.Int64
	store.readSnapshot = func(p string) (map[string]map[string]string, os.FileInfo, error) {
		decodes.Add(1)
		return readRuntimeStoreSnapshot(p)
	}

	runBurst := func(phase, wantVersion string) {
		t.Helper()
		decodes.Store(0)
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)

		start := make(chan struct{})
		ready := make(chan struct{}, callers)
		errs := make(chan error, callers)
		var wg sync.WaitGroup
		for range callers {
			wg.Go(func() {
				ready <- struct{}{}
				<-start
				got, err := store.read(t.Context(), testLocalScope, "version")
				if err != nil {
					errs <- err
					return
				}
				if got != wantVersion {
					errs <- fmt.Errorf("got version %v, want %q", got, wantVersion)
				}
			})
		}
		for range callers {
			<-ready
		}
		close(start)
		wg.Wait()
		close(errs)
		runtime.ReadMemStats(&after)

		for err := range errs {
			t.Fatalf("%s: %v", phase, err)
		}
		if got := decodes.Load(); got != 1 {
			t.Fatalf("%s: decodes = %d, want 1", phase, got)
		}
		allocDelta := after.TotalAlloc - before.TotalAlloc
		maxAllowed := singleDecodeAlloc*3 + (4 << 20)
		if allocDelta > maxAllowed {
			t.Fatalf("%s: TotalAlloc delta = %d bytes (single decode = %d bytes, limit = %d bytes)", phase, allocDelta, singleDecodeAlloc, maxAllowed)
		}
	}

	runBurst("initial-cold-load", "v1")
	writeLargeStoreFile(t, path, "v2")
	runBurst("post-atomic-replace", "v2")
}

func TestRuntimeStoreCoalescedReadRespectsWaiterContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	if err := os.WriteFile(path, []byte(`{"local":{"cookie":"fresh"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := openRuntimeStore(path)
	if err != nil {
		t.Fatal(err)
	}
	var decodes atomic.Int64
	entered := make(chan struct{})
	release := make(chan struct{})
	store.readSnapshot = func(p string) (map[string]map[string]string, os.FileInfo, error) {
		if decodes.Add(1) == 1 {
			close(entered)
			<-release
		}
		return readRuntimeStoreSnapshot(p)
	}

	ctx1, cancel1 := context.WithCancel(t.Context())
	defer cancel1()
	res1 := make(chan error, 1)
	go func() {
		_, err := store.read(ctx1, testLocalScope, "cookie")
		res1 <- err
	}()
	<-entered

	// A waiter with a short timeout must unblock promptly without canceling the shared load.
	ctx2, cancel2 := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel2()
	if _, err := store.read(ctx2, testLocalScope, "cookie"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timed-out waiter err = %v, want DeadlineExceeded", err)
	}

	// Another waiter joins the same in-flight load, then the initiator cancels.
	type readResult struct {
		val any
		err error
	}
	res3 := make(chan readResult, 1)
	go func() {
		v, err := store.read(t.Context(), testLocalScope, "cookie")
		res3 <- readResult{v, err}
	}()
	cancel1()
	select {
	case err := <-res1:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled initiator err = %v, want Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled initiator blocked on in-flight load")
	}

	close(release)
	select {
	case r := <-res3:
		if r.err != nil || r.val != "fresh" {
			t.Fatalf("surviving waiter got (%v, %v), want (fresh, nil)", r.val, r.err)
		}
	case <-time.After(time.Second):
		t.Fatal("surviving waiter did not finish")
	}
	if got := decodes.Load(); got != 1 {
		t.Fatalf("decodes = %d, want 1", got)
	}
}

func BenchmarkRuntimeStoreCachedRead(b *testing.B) {
	for _, size := range []int{0, 3 << 20} {
		name := "small"
		if size != 0 {
			name = "3MiB"
		}
		b.Run(name, func(b *testing.B) {
			store, err := openRuntimeStore(filepath.Join(b.TempDir(), "store.json"))
			if err != nil {
				b.Fatal(err)
			}
			if !store.write(b.Context(), testDeviceScope, "cookie", "token", false) || !store.write(b.Context(), testDeviceScope, "cached", strings.Repeat("x", size), false) {
				b.Fatal("initialize persistent store")
			}
			b.ReportAllocs()
			for b.Loop() {
				if got, err := store.read(b.Context(), testDeviceScope, "cookie"); err != nil || got != "token" {
					b.Fatalf("cookie=%v, err=%v", got, err)
				}
			}
		})
	}
}
