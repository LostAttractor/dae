// SPDX-License-Identifier: AGPL-3.0-only

package resource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Cache persists complete validated resource groups. An empty Dir disables disk
// access; RefreshStore independently retains the accepted groups in memory.
// Callers supply their routed HTTP client and content validation.
type Cache struct {
	Dir string
	// Namespace isolates snapshots by interpretation, independent of persistence.
	Namespace string
}

type LoadOptions struct {
	// Key includes the source and all options affecting interpretation.
	Key             string
	MaxBytes        int64 // Total remote payload size, before JSON encoding.
	RefreshDeadline time.Time
	Timeout         time.Duration // Per-resource timeout, zero uses the client/context.
}

type CacheStatus struct {
	// A non-nil RefreshError means the last complete cache was used successfully.
	RefreshError error
	WriteError   error
}

type ReadFunc func(Source, ReadOptions) (Result, error)

type cacheSnapshot struct {
	file      *unix.Stat_t      // Identity of this revision on disk; replayed inputs have none.
	Version   int               `json:"version"`
	Key       string            `json:"key"`
	Resources map[string]Result `json:"resources"`
}

// Load validates a group using fresh reads or the refresh session's scheduled
// resources. On failure it reruns load using the previous remote group exclusively;
// local files are current during live loads. An explicit input context records the
// accepted attempt, or strictly replays it without live reads or cache access.
// A failed attempt never publishes a partial group. load must be safe to retry
// and must not modify the returned byte slices.
func (c Cache) Load[T any](ctx context.Context, client *http.Client, opts LoadOptions, load func(ReadFunc) (T, error)) (value T, status CacheStatus, err error) {
	defer func() { err = RedactError(err) }()
	if binding, ok := boundInputs(ctx); ok {
		return c.loadInputs(ctx, binding, client, opts, load)
	}
	return c.load(ctx, client, opts, load)
}

func (c Cache) load[T any](ctx context.Context, client *http.Client, opts LoadOptions, load func(ReadFunc) (T, error)) (value T, status CacheStatus, err error) {
	if err := ctx.Err(); err != nil {
		return value, status, err
	}
	if opts.MaxBytes <= 0 || opts.MaxBytes > MaxInputBytes {
		return value, status, errors.New("resource group byte limit must be between 1 and 128 MiB")
	}
	refreshCtx := ctx
	if !opts.RefreshDeadline.IsZero() {
		var cancel context.CancelFunc
		refreshCtx, cancel = context.WithDeadline(ctx, opts.RefreshDeadline)
		defer cancel()
	}
	read := func(source Source, options ReadOptions) (Result, error) {
		readCtx := ctx
		if source.Remote() {
			readCtx = refreshCtx
		}
		if opts.Timeout > 0 {
			var cancel context.CancelFunc
			readCtx, cancel = context.WithTimeout(readCtx, opts.Timeout)
			defer cancel()
		}
		return Read(readCtx, client, source, options)
	}
	candidate := cacheSnapshot{Version: 1, Key: opts.Key, Resources: make(map[string]Result)}
	session := refreshSession(ctx)
	groupKey := c.Namespace + "\x00" + opts.Key
	previous := session.previous[groupKey]
	checks := make(map[string]refreshCheck)
	attempted := make(map[string]bool)
	defer func() {
		// Startup may skip an unavailable subscription. Keep its retry scheduled
		// even when there has never been a usable snapshot.
		if err != nil {
			for location, check := range checks {
				if attempted[location] {
					checks[location] = check.reschedule(true)
				}
			}
			session.stage(groupKey, nil, checks, false)
		}
	}()
	var total int64
	value, freshErr := load(func(source Source, options ReadOptions) (Result, error) {
		if !source.Remote() {
			return read(source, options)
		}
		if previous, ok := candidate.Resources[source.Location]; ok {
			return boundedCachedResult(previous, options)
		}
		check := refreshCheck{interval: session.readInterval(options)}
		var result Result
		var err error
		reused := false
		if session.dueOnly && previous.snapshot != nil && previous.checks[source.Location].interval == check.interval {
			if cached, ok := previous.snapshot.Resources[source.Location]; ok {
				next := previous.checks[source.Location].due
				if next.IsZero() || time.Now().Before(next) {
					result, err = boundedCachedResult(cached, options)
					check.due, reused = next, true
				}
			}
		}
		if !reused {
			attempted[source.Location] = true
			result, err = read(source, options)
			check = check.reschedule(false)
		}
		checks[source.Location] = check
		if err == nil {
			total += int64(len(result.Data))
			if total > opts.MaxBytes || len(candidate.Resources) >= 4096 {
				return Result{}, errors.New("resource group exceeds its size or count limit")
			}
			candidate.Resources[source.Location] = result
		}
		return result, err
	})
	if ctx.Err() != nil {
		return value, status, ctx.Err()
	}
	if freshErr == nil {
		if c.Dir != "" && len(candidate.Resources) != 0 {
			if snapshotsEqual(previous.snapshot, &candidate) && c.stillPublished(previous.snapshot) {
				candidate.file = previous.snapshot.file
			} else {
				candidate.file, status.WriteError = c.write(ctx, opts, &candidate)
				status.WriteError = RedactError(status.WriteError)
			}
		}
		session.stage(groupKey, &candidate, checks, false)
		return value, status, ctx.Err()
	}
	if c.Dir == "" && previous.snapshot == nil {
		return value, status, freshErr
	}
	var snapshot *cacheSnapshot
	var cacheErr error
	if previous.snapshot != nil {
		snapshot = previous.snapshot
	} else {
		snapshot, cacheErr = c.read(ctx, opts)
	}
	if ctx.Err() != nil {
		return value, status, ctx.Err()
	}
	if cacheErr != nil {
		return value, status, fmt.Errorf("resource refresh failed: %w; cached fallback unavailable: %v", freshErr, cacheErr)
	}
	// A rejected group does not reset the clocks of resources we did not read.
	// In particular, a short-lived dependency must not continually postpone its
	// parent module. Retry attempted inputs; retain all other accepted deadlines.
	for location, check := range checks {
		if attempted[location] {
			checks[location] = check.reschedule(true)
		}
	}
	total = 0
	fallback := &cacheSnapshot{Version: 1, Key: opts.Key, Resources: make(map[string]Result)}
	value, cacheErr = load(func(source Source, options ReadOptions) (Result, error) {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		if !source.Remote() {
			return read(source, options)
		}
		if _, checked := checks[source.Location]; !checked {
			check := previous.checks[source.Location]
			interval := session.readInterval(options)
			if check.interval != interval || check.due.IsZero() && interval != 0 {
				check = (refreshCheck{interval: interval}).reschedule(false)
			}
			checks[source.Location] = check
		}
		result, ok := snapshot.Resources[source.Location]
		if !ok {
			return Result{}, errors.New("resource is not present in the last complete cache")
		}
		if _, exists := fallback.Resources[source.Location]; !exists {
			total += int64(len(result.Data))
			if total > opts.MaxBytes {
				return Result{}, errors.New("cached resource group exceeds its size limit")
			}
		}
		fallback.Resources[source.Location] = result
		return boundedCachedResult(result, options)
	})
	if ctx.Err() != nil {
		return value, status, ctx.Err()
	}
	if cacheErr != nil {
		return value, status, fmt.Errorf("resource refresh failed: %w; cached fallback unusable: %v", freshErr, cacheErr)
	}
	status.RefreshError = RedactError(freshErr)
	if snapshotsEqual(snapshot, fallback) {
		fallback.file = snapshot.file
	}
	session.stage(groupKey, fallback, checks, true)
	return value, status, nil
}

func snapshotsEqual(a, b *cacheSnapshot) bool {
	if a == nil || b == nil || a.Version != b.Version || a.Key != b.Key || len(a.Resources) != len(b.Resources) {
		return false
	}
	for k, ar := range a.Resources {
		br, ok := b.Resources[k]
		if !ok || ar.Location != br.Location || !bytes.Equal(ar.Data, br.Data) {
			return false
		}
	}
	return true
}

func boundedCachedResult(result Result, opts ReadOptions) (Result, error) {
	if opts.MaxBytes <= 0 || int64(len(result.Data)) > opts.MaxBytes {
		return Result{}, errors.New("cached resource exceeds the resource byte limit")
	}
	return result, nil
}

func cacheName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:]) + ".json"
}

func (c Cache) read(ctx context.Context, opts LoadOptions) (*cacheSnapshot, error) {
	dir, err := openCacheDir(c.Dir, false)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	data, stat, err := readCacheFile(ctx, dir, cacheName(opts.Key), opts.MaxBytes*4/3+8<<20)
	if err != nil {
		return nil, err
	}
	var snapshot cacheSnapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return nil, errors.New("invalid resource cache JSON")
	}
	if snapshot.Version != 1 || snapshot.Key != opts.Key || len(snapshot.Resources) > 4096 {
		return nil, errors.New("resource cache version, identity or count is invalid")
	}
	var total int64
	for raw, result := range snapshot.Resources {
		source, err := Parse(raw, "")
		if err != nil || !source.Remote() || source.Location != raw {
			return nil, errors.New("invalid resource cache source")
		}
		location, err := Resolve(raw, result.Location)
		if err != nil || location.Location != result.Location {
			return nil, errors.New("invalid resource cache response location")
		}
		total += int64(len(result.Data))
		if total > opts.MaxBytes {
			return nil, errors.New("resource cache exceeds the group byte limit")
		}
	}
	snapshot.file = stat
	return &snapshot, ctx.Err()
}

func (c Cache) write(ctx context.Context, opts LoadOptions, snapshot *cacheSnapshot) (*unix.Stat_t, error) {
	data, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > opts.MaxBytes*4/3+8<<20 {
		return nil, errors.New("encoded resource cache exceeds the size limit")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := openCacheDir(c.Dir, true)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return writeCacheFile(ctx, dir, cacheName(opts.Key), data)
}

// Prune removes only this cache namespace's inactive, hash-named snapshots.
func (c Cache) Prune(keys []string) error {
	if c.Dir == "" {
		return nil
	}
	dir, err := openCacheDir(c.Dir, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	active := make(map[string]bool, len(keys))
	for _, key := range keys {
		active[cacheName(key)] = true
	}
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		stem, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || len(stem) != sha256.Size*2 || active[entry.Name()] {
			continue
		}
		if _, err := hex.DecodeString(stem); err != nil {
			continue
		}
		if err := unix.Unlinkat(int(dir.Fd()), entry.Name(), 0); err != nil {
			return err
		}
	}
	return dir.Sync()
}
