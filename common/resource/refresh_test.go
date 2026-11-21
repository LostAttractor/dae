// SPDX-License-Identifier: AGPL-3.0-only

package resource

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type refreshTransport func(*http.Request) (*http.Response, error)

func (f refreshTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRefreshCachePersistenceSwitches(t *testing.T) {
	var store RefreshStore
	revision := "v1"
	client := &http.Client{Transport: refreshTransport(func(r *http.Request) (*http.Response, error) {
		if revision == "offline" {
			return nil, errors.New("offline")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(revision)), Request: r}, nil
	})}
	dir := t.TempDir()
	for _, step := range []struct {
		dir, revision, want string
	}{
		{dir, "v1", "v1"},
		{"", "offline", "v1"},
		{"", "v2", "v2"},
		{dir, "offline", "v2"},
		{t.TempDir(), "offline", "v2"},
	} {
		revision = step.revision
		ctx, session := store.Begin(t.Context(), time.Hour, false)
		value, status, err := (Cache{Namespace: "subscriptions", Dir: step.dir}).Load(ctx, client, LoadOptions{Key: "https://example.test/nodes", MaxBytes: 128}, func(read ReadFunc) (Result, error) {
			return read(Source{Location: "https://example.test/nodes"}, ReadOptions{MaxBytes: 128})
		})
		if err != nil || string(value.Data) != step.want || (status.RefreshError != nil) != (revision == "offline") || status.WriteError != nil {
			t.Fatalf("cache directory=%q upstream=%q: value=%q status=%+v err=%v", step.dir, revision, value.Data, status, err)
		}
		session.Commit()
		if len(store.groups) != 1 {
			t.Fatal("changing persistence settings changed the in-memory resource identity")
		}
	}
}

func TestRefreshNamespacesKeepIndependentSnapshots(t *testing.T) {
	var store RefreshStore
	revision := ""
	client := &http.Client{Transport: refreshTransport(func(r *http.Request) (*http.Response, error) {
		if revision == "offline" {
			return nil, errors.New("offline")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(revision)), Request: r}, nil
	})}
	for _, offline := range []bool{false, true} {
		ctx, session := store.Begin(t.Context(), time.Hour, false)
		for _, namespace := range []string{"subscriptions", "surge"} {
			revision = namespace
			if offline {
				revision = "offline"
			}
			value, status, err := (Cache{Namespace: namespace}).Load(ctx, client, LoadOptions{Key: "https://example.test/resource", MaxBytes: 128}, func(read ReadFunc) (Result, error) {
				return read(Source{Location: "https://example.test/resource"}, ReadOptions{MaxBytes: 128})
			})
			if err != nil || string(value.Data) != namespace || (status.RefreshError != nil) != offline {
				t.Fatalf("namespace=%q offline=%t: value=%q status=%+v err=%v", namespace, offline, value.Data, status, err)
			}
		}
		session.Commit()
		if len(store.groups) != 2 {
			t.Fatal("resources with different interpretations shared an in-memory snapshot")
		}
	}
}

func TestRefreshRetriesUnavailableInitialResource(t *testing.T) {
	var store RefreshStore
	client := &http.Client{Transport: refreshTransport(func(*http.Request) (*http.Response, error) { return nil, errors.New("offline") })}
	for _, automatic := range []bool{false, true} {
		ctx, session := store.Begin(t.Context(), time.Hour, automatic)
		_, _, err := (Cache{}).Load(ctx, client, LoadOptions{Key: "subscription", MaxBytes: 128}, func(read ReadFunc) (Result, error) {
			return read(Source{Location: "https://example.test/nodes"}, ReadOptions{MaxBytes: 128})
		})
		if err == nil {
			t.Fatal("offline resource accepted")
		}
		session.Commit()
		if next := time.Until(store.Next()); next <= 0 || next > 5*time.Minute {
			t.Fatalf("missing retry: %v", next)
		}
	}
}

func TestRefreshIntervalChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var store RefreshStore
		reads := 0
		client := &http.Client{Transport: refreshTransport(func(r *http.Request) (*http.Response, error) {
			reads++
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("current")), Request: r}, nil
		})}
		load := func(interval *time.Duration) {
			t.Helper()
			ctx, session := store.Begin(t.Context(), time.Hour, true)
			_, _, err := (Cache{}).Load(ctx, client, LoadOptions{Key: "script", MaxBytes: 128}, func(read ReadFunc) (Result, error) {
				return read(Source{Location: "https://example.test/script"}, ReadOptions{MaxBytes: 128, RefreshInterval: interval})
			})
			if err != nil {
				t.Fatal(err)
			}
			session.Commit()
		}
		load(nil)
		load(nil)
		if reads != 1 || !store.Next().Equal(time.Now().Add(time.Hour)) {
			t.Fatalf("unchanged default: reads=%d next=%v", reads, store.Next())
		}
		load(new(time.Minute))
		if reads != 2 || !store.Next().Equal(time.Now().Add(time.Minute)) {
			t.Fatalf("changed interval: reads=%d next=%v", reads, store.Next())
		}
		load(new(time.Duration(0)))
		load(new(time.Duration(0)))
		if reads != 3 || !store.Next().IsZero() {
			t.Fatalf("disabled checks: reads=%d next=%v", reads, store.Next())
		}
		load(nil)
		if reads != 4 || !store.Next().Equal(time.Now().Add(time.Hour)) {
			t.Fatalf("restored default: reads=%d next=%v", reads, store.Next())
		}
	})
}

func TestRefreshIntervalsPublicationAndFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var store RefreshStore
		counts := make(map[string]int)
		revision, fail := "old", ""
		client := &http.Client{Transport: refreshTransport(func(r *http.Request) (*http.Response, error) {
			counts[r.URL.Path]++
			if r.URL.Path == fail {
				return nil, errors.New("unavailable")
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(revision)), Request: r}, nil
		})}
		cache := Cache{}
		load := func(automatic, commit bool) (string, CacheStatus) {
			t.Helper()
			ctx, session := store.Begin(t.Context(), time.Hour, automatic)
			value, status, err := cache.Load(ctx, client, LoadOptions{Key: "module", MaxBytes: 128}, func(read ReadFunc) (string, error) {
				var value string
				for _, item := range []struct {
					path     string
					interval *time.Duration
				}{{"/module", nil}, {"/script", new(time.Minute)}, {"/manual", new(time.Duration(0))}} {
					result, err := read(Source{Location: "https://resources.test" + item.path}, ReadOptions{MaxBytes: 128, RefreshInterval: item.interval})
					if err != nil {
						return "", err
					}
					value += string(result.Data) + "/"
				}
				return value, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if commit {
				session.Commit()
			}
			return value, status
		}
		if value, _ := load(false, true); value != "old/old/old/" {
			t.Fatal(value)
		}
		if next := store.Next(); !next.Equal(time.Now().Add(time.Minute)) {
			t.Fatalf("next=%v", next)
		}
		revision = "new"
		if value, _ := load(true, true); value != "old/old/old/" {
			t.Fatal(value)
		}
		time.Sleep(time.Minute)
		if value, _ := load(true, true); value != "old/new/old/" {
			t.Fatal(value)
		}
		if counts["/module"] != 1 || counts["/script"] != 2 || counts["/manual"] != 1 {
			t.Fatal(counts)
		}
		// A rejected configuration must not replace the active working set.
		load(false, false)
		if value, _ := load(true, true); value != "old/new/old/" {
			t.Fatal(value)
		}
		if value, _ := load(false, true); value != "new/new/new/" {
			t.Fatal(value)
		}
		revision, fail = "partial", "/manual"
		if value, status := load(false, true); value != "new/new/new/" || status.RefreshError == nil {
			t.Fatalf("mixed revisions on failure: %s %+v", value, status)
		}
		if !store.Next().After(time.Now()) {
			t.Fatal("failed refresh immediately rescheduled")
		}
		// A commit without the old group removes both its data and its timer.
		_, empty := store.Begin(t.Context(), time.Hour, true)
		empty.Commit()
		if !store.Next().IsZero() || len(store.groups) != 0 {
			t.Fatal("removed resources retained")
		}
	})
}

func TestRefreshSkipsUnchangedCacheRewriteAndRetriesWriteError(t *testing.T) {
	var store RefreshStore
	reads := 0
	client := &http.Client{Transport: refreshTransport(func(r *http.Request) (*http.Response, error) {
		reads++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("subscription-body")), Request: r}, nil
	})}
	dir := t.TempDir()
	key := "https://example.test/sub"
	load := func(cacheDir string, dueOnly bool) CacheStatus {
		t.Helper()
		ctx, session := store.Begin(t.Context(), time.Hour, dueOnly)
		_, status, err := (Cache{Namespace: "subscriptions", Dir: cacheDir}).Load(ctx, client, LoadOptions{Key: key, MaxBytes: 128}, func(read ReadFunc) (Result, error) {
			return read(Source{Location: key}, ReadOptions{MaxBytes: 128})
		})
		if err != nil {
			t.Fatal(err)
		}
		session.Commit()
		return status
	}

	if status := load(dir, false); status.WriteError != nil {
		t.Fatalf("initial write failed: %v", status.WriteError)
	}
	cachePath := filepath.Join(dir, cacheName(key))
	before, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if status := load(dir, true); status.WriteError != nil {
		t.Fatalf("dueOnly reload write error: %v", status.WriteError)
	}
	after, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if reads != 1 || !os.SameFile(before, after) {
		t.Fatalf("unchanged dueOnly refresh rewrote cache file: reads=%d sameFile=%v", reads, os.SameFile(before, after))
	}

	// If writing fails (e.g. unwritable path), the next refresh must retry writing once the directory is valid.
	retryDir := filepath.Join(t.TempDir(), "cache")
	if err := os.WriteFile(retryDir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if status := load(retryDir, true); status.WriteError == nil {
		t.Fatal("expected write error against regular file path")
	}
	if err := os.Remove(retryDir); err != nil {
		t.Fatal(err)
	}
	if status := load(retryDir, true); status.WriteError != nil {
		t.Fatalf("retry write failed: %v", status.WriteError)
	}
	if _, err := os.Stat(filepath.Join(retryDir, cacheName(key))); err != nil {
		t.Fatalf("cache file was not written after previous write failure: %v", err)
	}
}

func TestRefreshRestoresAcceptedCacheAfterAbandonedWrite(t *testing.T) {
	var store RefreshStore
	dir := t.TempDir()
	cache := Cache{Dir: dir, Namespace: "subscriptions"}
	const key = "https://resources.test/nodes"
	revision := "accepted"
	client := &http.Client{Transport: refreshTransport(func(r *http.Request) (*http.Response, error) {
		if revision == "" {
			return nil, errors.New("offline")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(revision)), Request: r}, nil
	})}
	load := func(store *RefreshStore, dueOnly, commit bool, want string) {
		t.Helper()
		ctx, session := store.Begin(t.Context(), time.Hour, dueOnly)
		value, status, err := cache.Load(ctx, client, LoadOptions{Key: key, MaxBytes: 128}, func(read ReadFunc) (Result, error) {
			return read(Source{Location: key}, ReadOptions{MaxBytes: 128})
		})
		if err != nil || status.WriteError != nil || (status.RefreshError != nil) != (revision == "") || string(value.Data) != want {
			t.Fatalf("want %q, got %q status=%+v err=%v", want, value.Data, status, err)
		}
		if commit {
			session.Commit()
		}
	}
	load(&store, false, true, "accepted")
	revision = "abandoned"
	load(&store, false, false, "abandoned")
	load(&store, true, true, "accepted")
	revision = ""
	load(new(RefreshStore), false, true, "accepted")
}
