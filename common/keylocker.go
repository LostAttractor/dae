package common

import (
	"sync"
)

type locker struct {
	mu  sync.Mutex
	ref int
}

type KeyLocker[K comparable] struct {
	mu sync.Mutex
	m  map[K]*locker
}

func (kl *KeyLocker[K]) Lock(key K) (l *locker, isNew bool) {
	kl.mu.Lock()
	if kl.m == nil {
		kl.m = make(map[K]*locker)
	}
	l, ok := kl.m[key]
	if !ok {
		l = &locker{ref: 1}
		kl.m[key] = l
	} else {
		l.ref++
	}
	kl.mu.Unlock()

	l.mu.Lock()
	return l, !ok
}

// TryLock acquires the key without waiting for its current owner.
func (kl *KeyLocker[K]) TryLock(key K) (*locker, bool) {
	kl.mu.Lock()
	defer kl.mu.Unlock()
	if l := kl.m[key]; l != nil {
		if !l.mu.TryLock() {
			return nil, false
		}
		l.ref++
		return l, true
	}
	if kl.m == nil {
		kl.m = make(map[K]*locker)
	}
	l := &locker{ref: 1}
	l.mu.Lock()
	kl.m[key] = l
	return l, true
}

func (kl *KeyLocker[K]) Unlock(key K, l *locker) {
	l.mu.Unlock()

	kl.mu.Lock()
	l.ref--
	if l.ref == 0 {
		delete(kl.m, key)
	}
	kl.mu.Unlock()
}
