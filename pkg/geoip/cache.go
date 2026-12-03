// SPDX-License-Identifier: AGPL-3.0-only

package geoip

import (
	"math/rand/v2"
	"sync/atomic"
)

// DefaultOffsetCacheSize is the default bounded entry capacity per MMDB handle.
// 4096 slots = 1024 4-way sets = 32 KiB pointer table.
const DefaultOffsetCacheSize = 4096

const offsetCacheWays = 4

type offsetCacheEntry[T any] struct {
	offset uintptr
	info   T
}

// offsetCache is a lock-free, bounded, 4-way set-associative cache mapping
// MMDB data-section offsets to decoded records.
//
// Each 4-way set occupies 32 bytes (four atomic pointers) so all four probes
// reside in a single CPU cache line. Reads perform zero allocations and zero
// writes/mutex locks.
type offsetCache[T any] struct {
	setMask uint64
	sets    [][offsetCacheWays]atomic.Pointer[offsetCacheEntry[T]]
}

func newOffsetCache[T any](size int) *offsetCache[T] {
	if size <= 0 {
		size = DefaultOffsetCacheSize
	}
	// Round up to a power of two at least equal to offsetCacheWays.
	capSlots := offsetCacheWays
	for capSlots < size && capSlots < (1<<20) {
		capSlots <<= 1
	}
	numSets := capSlots / offsetCacheWays
	return &offsetCache[T]{
		setMask: uint64(numSets - 1),
		sets:    make([][offsetCacheWays]atomic.Pointer[offsetCacheEntry[T]], numSets),
	}
}

// hashOffset mixes a data-section offset with SplitMix64 finalizer constants.
func hashOffset(offset uintptr) uint64 {
	x := uint64(offset)
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func (c *offsetCache[T]) Get(offset uintptr) (T, bool) {
	var zero T
	if c == nil {
		return zero, false
	}
	set := &c.sets[hashOffset(offset)&c.setMask]
	if e := set[0].Load(); e != nil && e.offset == offset {
		return e.info, true
	}
	if e := set[1].Load(); e != nil && e.offset == offset {
		return e.info, true
	}
	if e := set[2].Load(); e != nil && e.offset == offset {
		return e.info, true
	}
	if e := set[3].Load(); e != nil && e.offset == offset {
		return e.info, true
	}
	return zero, false
}

func (c *offsetCache[T]) Put(offset uintptr, info T) {
	if c == nil {
		return
	}
	entry := &offsetCacheEntry[T]{offset: offset, info: info}
	set := &c.sets[hashOffset(offset)&c.setMask]
	for i := range offsetCacheWays {
		cur := set[i].Load()
		if cur == nil {
			if set[i].CompareAndSwap(nil, entry) {
				return
			}
			cur = set[i].Load()
		}
		if cur != nil && cur.offset == offset {
			set[i].Store(entry)
			return
		}
	}
	victim := int(rand.Uint32() & (offsetCacheWays - 1))
	set[victim].Store(entry)
}
