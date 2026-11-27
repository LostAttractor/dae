// SPDX-License-Identifier: AGPL-3.0-only

package common

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
)

func TestKeyLockerExclusionAndTryLock(t *testing.T) {
	var kl KeyLocker[netip.AddrPort]
	key := netip.MustParseAddrPort("192.0.2.1:5000")

	l, isNew := kl.Lock(key)
	if !isNew {
		t.Fatal("first Lock reported isNew=false")
	}
	if _, ok := kl.TryLock(key); ok {
		t.Fatal("TryLock succeeded while key was held")
	}
	kl.Unlock(key, l)

	l2, ok := kl.TryLock(key)
	if !ok {
		t.Fatal("TryLock failed after Unlock")
	}
	kl.Unlock(key, l2)
}

func TestKeyLockerConcurrentContention(t *testing.T) {
	var kl KeyLocker[int]
	const (
		keys       = 16
		goroutines = 32
		iters      = 500
	)
	var counters [keys]int
	var active [keys]atomic.Int32
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Go(func() {
			for i := range iters {
				k := (g + i) % keys
				l, _ := kl.Lock(k)
				if active[k].Add(1) != 1 {
					t.Errorf("concurrent access to key %d", k)
				}
				counters[k]++
				active[k].Add(-1)
				kl.Unlock(k, l)
			}
		})
	}
	wg.Wait()
	total := 0
	for _, c := range counters {
		total += c
	}
	if total != goroutines*iters {
		t.Fatalf("total increments = %d, want %d", total, goroutines*iters)
	}
}

func BenchmarkKeyLockerUncontended(b *testing.B) {
	var kl KeyLocker[netip.AddrPort]
	key := netip.MustParseAddrPort("192.0.2.1:5000")
	b.ReportAllocs()
	for b.Loop() {
		l, _ := kl.Lock(key)
		kl.Unlock(key, l)
	}
}

func BenchmarkKeyLockerParallelDistinctKeys(b *testing.B) {
	var kl KeyLocker[uint32]
	var next atomic.Uint32
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		key := next.Add(1)
		for pb.Next() {
			l, _ := kl.Lock(key)
			kl.Unlock(key, l)
		}
	})
}
