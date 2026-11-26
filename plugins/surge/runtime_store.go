// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"weak"

	"github.com/daeuniverse/dae/common/fileio"
	"github.com/daeuniverse/dae/common/macaddr"
	"github.com/daeuniverse/dae/common/persist"
)

// ctxRWLock is a context-cancellable reader-writer lock with writer priority.
// Uncontended acquire/release performs zero allocations.
type ctxRWLock struct {
	mu             sync.Mutex
	readers        int
	writer         bool
	waitingWriters int
	changed        chan struct{}
}

func (l *ctxRWLock) notifyLocked() {
	if l.changed != nil {
		close(l.changed)
		l.changed = nil
	}
}

func (l *ctxRWLock) waitChanLocked() chan struct{} {
	if l.changed == nil {
		l.changed = make(chan struct{})
	}
	return l.changed
}

func (l *ctxRWLock) rlock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	for l.writer || l.waitingWriters > 0 {
		ch := l.waitChanLocked()
		l.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
	}
	l.readers++
	l.mu.Unlock()
	return nil
}

func (l *ctxRWLock) runlock() {
	l.mu.Lock()
	l.readers--
	if l.readers == 0 {
		l.notifyLocked()
	}
	l.mu.Unlock()
}

func (l *ctxRWLock) wlock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	if !l.writer && l.readers == 0 {
		l.writer = true
		l.mu.Unlock()
		return nil
	}
	l.waitingWriters++
	for l.writer || l.readers > 0 {
		ch := l.waitChanLocked()
		l.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			l.mu.Lock()
			l.waitingWriters--
			if l.waitingWriters == 0 && !l.writer {
				l.notifyLocked()
			}
			l.mu.Unlock()
			return ctx.Err()
		}
		if err := ctx.Err(); err != nil {
			l.mu.Lock()
			l.waitingWriters--
			if l.waitingWriters == 0 && !l.writer {
				l.notifyLocked()
			}
			l.mu.Unlock()
			return ctx.Err()
		}
		l.mu.Lock()
	}
	l.waitingWriters--
	l.writer = true
	l.mu.Unlock()
	return nil
}

func (l *ctxRWLock) wunlock() {
	l.mu.Lock()
	l.writer = false
	l.notifyLocked()
	l.mu.Unlock()
}

type storeRefreshCall struct {
	done chan struct{}
	err  error
}

type runtimeStore struct {
	// Lock order (strictly acyclic): writeGate -> flock -> rw -> {activeMu, refreshMu}.
	// writeGate serializes in-process disk writers while disk I/O runs outside
	// rw, so concurrent read() and beginExecution() calls never stall on fsync.
	writeGate      chan struct{}
	dirSyncPending bool // Guarded by writeGate.

	rw          ctxRWLock
	path        string
	values      map[string]map[string]string
	info        os.FileInfo // The exact file snapshot represented by values; nil if absent.
	approxBytes int         // Conservative size estimate for in-memory stores.

	refreshMu   sync.Mutex
	refreshCall *storeRefreshCall

	activeMu     sync.Mutex
	active       map[[6]byte]int
	generation   atomic.Uint64 // Increment only on migration publication; ordinary writes preserve DNS TTLs.
	syncDir      func(string) error
	readSnapshot func(string) (map[string]map[string]string, os.FileInfo, error)
}

// Reloaded control planes can overlap while established requests finish. Share
// the store by absolute path so the old and new plane cannot lose each other's
// writes. Only live runtimes retain a store: retired instances must not keep
// every store path and its contents alive for the lifetime of the process.
var runtimeStores = struct {
	sync.Mutex
	byPath map[string]weak.Pointer[runtimeStore]
}{byPath: make(map[string]weak.Pointer[runtimeStore])}

const (
	maxStoreValueSize = 4 << 20
	maxStoreSize      = 64 << 20
)

func openRuntimeStore(path string) (*runtimeStore, error) {
	store := &runtimeStore{
		writeGate:    make(chan struct{}, 1),
		values:       make(map[string]map[string]string),
		syncDir:      persist.SyncDir,
		readSnapshot: readRuntimeStoreSnapshot,
	}
	if path == "" {
		return store, nil
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve script persistent store: %w", err)
	}
	// Keep the registry key stable across first-write directory creation without creating it during preparation.
	dir, suffix := filepath.Dir(path), filepath.Base(path)
	for {
		parent, err := filepath.EvalSymlinks(dir)
		if err == nil {
			path = filepath.Join(parent, suffix)
			break
		}
		if !errors.Is(err, os.ErrNotExist) || filepath.Dir(dir) == dir {
			return nil, fmt.Errorf("resolve script persistent store: %w", err)
		}
		suffix = filepath.Join(filepath.Base(dir), suffix)
		dir = filepath.Dir(dir)
	}
	runtimeStores.Lock()
	defer runtimeStores.Unlock()
	if existing := runtimeStores.byPath[path].Value(); existing != nil {
		return existing, nil
	}
	maps.DeleteFunc(runtimeStores.byPath, func(_ string, store weak.Pointer[runtimeStore]) bool { return store.Value() == nil })
	store.path = path
	runtimeStores.byPath[path] = weak.Make(store)
	return store, nil
}

func readRuntimeStoreSnapshot(path string) (map[string]map[string]string, os.FileInfo, error) {
	f, info, err := fileio.OpenRegular(path)
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]map[string]string), nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("open script persistent store: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxStoreSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxStoreSize {
		return nil, nil, errors.New("script persistent store exceeds 64 MiB")
	}
	var values map[string]map[string]string
	if err := json.Unmarshal(data, &values); err != nil {
		return nil, nil, fmt.Errorf("decode script persistent store: %w", err)
	}
	if values == nil {
		values = make(map[string]map[string]string)
	}
	for scope, entries := range values {
		if scope != "local" {
			mac, err := macaddr.ParseClient(scope)
			if err != nil || net.HardwareAddr(mac[:]).String() != scope {
				return nil, nil, errors.New("invalid script persistent store scope")
			}
		}
		if entries == nil {
			return nil, nil, errors.New("invalid script persistent store entries")
		}
		for key, value := range entries {
			if key == "" || len(key) > maxStoreValueSize || len(value) > maxStoreValueSize {
				return nil, nil, errors.New("invalid script persistent store entry")
			}
		}
	}
	return values, info, nil
}

func snapshotMatchesInfo(cached, current os.FileInfo, statErr error) bool {
	if errors.Is(statErr, os.ErrNotExist) {
		return cached == nil
	}
	if statErr != nil || cached == nil {
		return false
	}
	return os.SameFile(cached, current) && cached.Size() == current.Size() && cached.ModTime().Equal(current.ModTime())
}

// refreshFromDisk coalesces concurrent reloads so only one goroutine reads and
// decodes the file while waiters respect their own ctx cancellation.
func (s *runtimeStore) refreshFromDisk(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.refreshMu.Lock()
	call := s.refreshCall
	if call == nil {
		call = &storeRefreshCall{done: make(chan struct{})}
		s.refreshCall = call
		go s.runRefresh(call)
	}
	s.refreshMu.Unlock()
	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *runtimeStore) finishRefresh(call *storeRefreshCall, err error) {
	s.refreshMu.Lock()
	call.err = err
	if s.refreshCall == call {
		s.refreshCall = nil
	}
	close(call.done)
	s.refreshMu.Unlock()
}

func (s *runtimeStore) runRefresh(call *storeRefreshCall) {
	info, err := os.Stat(s.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		s.finishRefresh(call, fmt.Errorf("stat script persistent store: %w", err))
		return
	}
	_ = s.rw.rlock(context.Background())
	same := snapshotMatchesInfo(s.info, info, err)
	s.rw.runlock()
	if same {
		s.finishRefresh(call, nil)
		return
	}
	if errors.Is(err, os.ErrNotExist) {
		_ = s.rw.wlock(context.Background())
		refreshErr := s.refreshFromDiskLocked()
		s.finishRefresh(call, refreshErr)
		s.rw.wunlock()
		return
	}
	values, loaded, err := s.readSnapshot(s.path)
	if err != nil {
		s.finishRefresh(call, err) // Do not mark a failed reload as current.
		return
	}
	_ = s.rw.wlock(context.Background())
	// Re-stat under lock in case a concurrent writer or external process changed the file.
	latestInfo, latestErr := os.Stat(s.path)
	switch {
	case errors.Is(latestErr, os.ErrNotExist):
		s.values, s.info = make(map[string]map[string]string), nil
	case latestErr != nil:
		err = fmt.Errorf("stat script persistent store: %w", latestErr)
	case snapshotMatchesInfo(s.info, latestInfo, nil):
	default:
		if loaded != nil && !snapshotMatchesInfo(loaded, latestInfo, nil) {
			values, loaded, err = s.readSnapshot(s.path)
		}
		if err == nil {
			s.values, s.info = values, loaded
		}
	}
	s.finishRefresh(call, err)
	s.rw.wunlock()
}

// Caller holds s.rw.wlock.
func (s *runtimeStore) refreshFromDiskLocked() error {
	info, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		if s.info != nil {
			s.values, s.info = make(map[string]map[string]string), nil
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat script persistent store: %w", err)
	}
	if snapshotMatchesInfo(s.info, info, nil) {
		return nil
	}
	values, loaded, err := s.readSnapshot(s.path)
	if err != nil {
		return err
	}
	s.values, s.info = values, loaded
	return nil
}

func (s *runtimeStore) read(ctx context.Context, scope ScriptScope, key string) (any, error) {
	if !scope.valid() {
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.path != "" {
		for {
			info, statErr := os.Stat(s.path)
			if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
				return nil, fmt.Errorf("stat script persistent store: %w", statErr)
			}
			if err := s.rw.rlock(ctx); err != nil {
				return nil, err
			}
			if snapshotMatchesInfo(s.info, info, statErr) {
				value, ok := s.values[scope.key()][key]
				s.rw.runlock()
				if !ok {
					return nil, nil
				}
				return value, ctx.Err()
			}
			s.rw.runlock()
			if err := s.refreshFromDisk(ctx); err != nil {
				return nil, err
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
	}
	if err := s.rw.rlock(ctx); err != nil {
		return nil, err
	}
	value, ok := s.values[scope.key()][key]
	s.rw.runlock()
	if !ok {
		return nil, nil
	}
	return value, ctx.Err()
}

func storeEntryApproxBytes(key, value string) int {
	// Worst-case JSON escaping is 6x per byte (\uXXXX); track raw size + overhead
	// and check exact json.Marshal only when approaching maxStoreSize/6.
	return len(key) + len(value) + 16
}

// flushDirSync syncs the parent directory and clears dirSyncPending on success.
// Caller holds writeGate.
func (s *runtimeStore) flushDirSync() error {
	if err := persist.AfterPublish(s.syncDir(filepath.Dir(s.path))); err != nil {
		return err
	}
	s.dirSyncPending = false
	return nil
}

func (s *runtimeStore) write(ctx context.Context, scope ScriptScope, key, value string, remove bool) bool {
	if !scope.valid() || key == "" || len(value) > maxStoreValueSize || len(key) > maxStoreValueSize {
		return false
	}
	if ctx.Err() != nil {
		return false
	}
	device := scope.key()
	if s.path == "" {
		return s.writeInMemory(ctx, device, key, value, remove)
	}
	// Waiting on another process or writer honors ctx.Done without blocking readers.
	if err := s.lockWrite(ctx); err != nil {
		return false
	}
	defer s.unlockWrite()
	lock, err := lockRuntimeStore(ctx, s.path)
	if err != nil {
		return false
	}
	defer lock.Close()
	if ctx.Err() != nil {
		return false
	}
	for {
		info, statErr := os.Stat(s.path)
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return false
		}
		if err := s.rw.rlock(ctx); err != nil {
			return false
		}
		if snapshotMatchesInfo(s.info, info, statErr) {
			break
		}
		s.rw.runlock()
		if err := s.refreshFromDisk(ctx); err != nil {
			return false
		}
	}
	currentEntries := s.values[device]
	noop := false
	if remove {
		_, exists := currentEntries[key]
		noop = !exists
	} else if existing, exists := currentEntries[key]; exists && existing == value {
		noop = true
	}
	if noop {
		s.rw.runlock()
		if !s.dirSyncPending {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		return s.flushDirSync() == nil
	}
	next := maps.Clone(s.values)
	entries := maps.Clone(currentEntries)
	s.rw.runlock()
	if remove {
		delete(entries, key)
	} else {
		if entries == nil {
			entries = make(map[string]string)
		}
		entries[key] = value
	}
	if len(entries) == 0 {
		delete(next, device)
	} else {
		next[device] = entries
	}
	newInfo, err := s.commitPersistedFiles(ctx, next)
	if err != nil {
		return false
	}
	s.dirSyncPending = true
	// Disk rename already published next; update in-memory snapshot unconditionally.
	_ = s.rw.wlock(context.Background())
	s.info, s.values = newInfo, next
	s.rw.wunlock()
	return s.flushDirSync() == nil
}

func (s *runtimeStore) writeInMemory(ctx context.Context, device, key, value string, remove bool) bool {
	if err := s.rw.wlock(ctx); err != nil {
		return false
	}
	defer s.rw.wunlock()
	if ctx.Err() != nil {
		return false
	}
	entries := s.values[device]
	existing, exists := entries[key]
	if remove {
		if !exists {
			return true
		}
		delete(entries, key)
		s.approxBytes = max(0, s.approxBytes-storeEntryApproxBytes(key, existing))
		if len(entries) == 0 {
			delete(s.values, device)
		}
		return true
	}
	if exists && existing == value {
		return true
	}
	delta := storeEntryApproxBytes(key, value)
	if exists {
		delta -= storeEntryApproxBytes(key, existing)
	}
	nextApprox := s.approxBytes + delta
	if nextApprox*6 > maxStoreSize {
		if entries == nil {
			entries = make(map[string]string)
			s.values[device] = entries
		}
		entries[key] = value
		data, err := json.Marshal(s.values)
		if err != nil || len(data) > maxStoreSize {
			if exists {
				entries[key] = existing
			} else {
				delete(entries, key)
				if len(entries) == 0 {
					delete(s.values, device)
				}
			}
			return false
		}
		s.approxBytes = nextApprox
		return true
	}
	if entries == nil {
		entries = make(map[string]string)
		s.values[device] = entries
	}
	entries[key] = value
	s.approxBytes = nextApprox
	return true
}

// The caller holds writeGate and the cross-process sidecar lock.
func (s *runtimeStore) commitPersistedFiles(ctx context.Context, next map[string]map[string]string) (os.FileInfo, error) {
	data, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	if len(data) > maxStoreSize {
		return nil, errors.New("script persistent store exceeds 64 MiB")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path := s.path
	f, err := os.CreateTemp(filepath.Dir(path), ".surge-store-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	info, statErr := f.Stat()
	if err := errors.Join(err, statErr, f.Close(), ctx.Err()); err != nil {
		return nil, err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return nil, err
	}
	return info, nil
}

func (s *runtimeStore) migrate(ctx context.Context, from, to [6]byte) (int, error) {
	if !macaddr.ValidClient(from) || !macaddr.ValidClient(to) || from == to {
		return 0, ErrScriptStoreInvalid
	}
	if err := s.lockWrite(ctx); err != nil {
		return 0, err
	}
	defer s.unlockWrite()
	if s.path != "" {
		lock, err := lockRuntimeStore(ctx, s.path)
		if err != nil {
			return 0, err
		}
		defer lock.Close()
	}
	if err := s.rw.wlock(ctx); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		s.rw.wunlock()
		return 0, err
	}
	s.activeMu.Lock()
	busy := s.active[from] != 0 || s.active[to] != 0
	s.activeMu.Unlock()
	if busy {
		s.rw.wunlock()
		return 0, ErrScriptStoreBusy
	}
	if s.path != "" {
		if err := s.refreshFromDiskLocked(); err != nil {
			s.rw.wunlock()
			return 0, err
		}
	}
	oldKey, newKey := net.HardwareAddr(from[:]).String(), net.HardwareAddr(to[:]).String()
	entries, ok := s.values[oldKey]
	_, exists := s.values[newKey]
	if !ok {
		s.rw.wunlock()
		return 0, ErrScriptStoreNotFound
	}
	if exists {
		s.rw.wunlock()
		return 0, ErrScriptStoreConflict
	}
	next := maps.Clone(s.values)
	next[newKey] = entries
	delete(next, oldKey)
	if s.path != "" {
		info, err := s.commitPersistedFiles(ctx, next)
		if err != nil {
			s.rw.wunlock()
			return 0, err
		}
		s.dirSyncPending = true
		s.info, s.values = info, next
		s.generation.Add(1)
		s.rw.wunlock()
		return len(entries), s.flushDirSync()
	}
	s.values = next
	s.generation.Add(1)
	s.rw.wunlock()
	return len(entries), nil
}

func (s *runtimeStore) beginExecution(ctx context.Context, mac [6]byte) error {
	if err := s.rw.rlock(ctx); err != nil {
		return err
	}
	defer s.rw.runlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	if s.active == nil {
		s.active = make(map[[6]byte]int)
	}
	s.active[mac]++
	return nil
}

func (s *runtimeStore) endExecution(mac [6]byte) {
	// Cleanup must clear the count without waiting for another scope's file I/O.
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	if s.active[mac]--; s.active[mac] == 0 {
		delete(s.active, mac)
	}
}

func (s *runtimeStore) lock(ctx context.Context) error { return s.rw.wlock(ctx) }

func (s *runtimeStore) unlock() { s.rw.wunlock() }

func (s *runtimeStore) lockWrite(ctx context.Context) error {
	select {
	case s.writeGate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *runtimeStore) unlockWrite() { <-s.writeGate }
