package common

import (
	"hash/maphash"
	"sync"
)

const keyLockerShards = 64

var (
	keyLockerSeed = maphash.MakeSeed()
	lockerPool    = sync.Pool{New: func() any { return new(locker) }}
)

type locker struct {
	mu  sync.Mutex
	ref int
}

type keyLockerShard[K comparable] struct {
	mu sync.Mutex
	m  map[K]*locker
}

// KeyLocker provides per-key mutual exclusion using 64 sharded maps and a
// sync.Pool of lock entries to avoid global contention and per-op allocations.
// The zero value is ready to use.
type KeyLocker[K comparable] struct {
	shards [keyLockerShards]keyLockerShard[K]
}

func (kl *KeyLocker[K]) shard(key K) *keyLockerShard[K] {
	return &kl.shards[maphash.Comparable(keyLockerSeed, key)&(keyLockerShards-1)]
}

func (kl *KeyLocker[K]) Lock(key K) (l *locker, isNew bool) {
	s := kl.shard(key)
	s.mu.Lock()
	if s.m == nil {
		s.m = make(map[K]*locker)
	}
	l, ok := s.m[key]
	if !ok {
		l = lockerPool.Get().(*locker)
		l.ref = 1
		s.m[key] = l
	} else {
		l.ref++
	}
	s.mu.Unlock()

	l.mu.Lock()
	return l, !ok
}

// TryLock acquires the key without waiting for its current owner.
func (kl *KeyLocker[K]) TryLock(key K) (*locker, bool) {
	s := kl.shard(key)
	s.mu.Lock()
	if l := s.m[key]; l != nil {
		if !l.mu.TryLock() {
			s.mu.Unlock()
			return nil, false
		}
		l.ref++
		s.mu.Unlock()
		return l, true
	}
	if s.m == nil {
		s.m = make(map[K]*locker)
	}
	l := lockerPool.Get().(*locker)
	l.ref = 1
	l.mu.Lock()
	s.m[key] = l
	s.mu.Unlock()
	return l, true
}

func (kl *KeyLocker[K]) Unlock(key K, l *locker) {
	l.mu.Unlock()

	s := kl.shard(key)
	s.mu.Lock()
	l.ref--
	release := l.ref == 0
	if release {
		delete(s.m, key)
	}
	s.mu.Unlock()
	if release {
		lockerPool.Put(l)
	}
}
