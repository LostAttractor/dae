//go:build !surge_nodejs

// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"crypto/sha256"
	"sync"
	"sync/atomic"
	"unsafe"
)

// Only locally compiled bytecode is retained. Each invocation still receives
// a fresh runtime and context, including its own globals and resource limits.
var runtimeBytecode = bytecodeCache{limit: 16 << 20}

type bytecodeEntry struct {
	key      [32]byte
	data     []byte
	lastUsed atomic.Uint64
}

type bytecodeCache struct {
	mu           sync.RWMutex
	entries      map[[32]byte]*bytecodeEntry
	clock        atomic.Uint64
	bytes, limit int
}

func hashSource(source string) [32]byte {
	return sha256.Sum256(unsafe.Slice(unsafe.StringData(source), len(source)))
}

func (c *bytecodeCache) get(source string) []byte {
	key := hashSource(source)
	c.mu.RLock()
	entry := c.entries[key]
	if entry != nil {
		entry.lastUsed.Store(c.clock.Add(1))
		data := entry.data
		c.mu.RUnlock()
		return data
	}
	c.mu.RUnlock()
	return nil
}

func (c *bytecodeCache) put(source string, data []byte) {
	if len(data) == 0 || len(data) > c.limit {
		return
	}
	key := hashSource(source)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[[32]byte]*bytecodeEntry)
	}
	if entry := c.entries[key]; entry != nil {
		entry.lastUsed.Store(c.clock.Add(1))
		return
	}
	for c.bytes+len(data) > c.limit || len(c.entries) >= 256 {
		var oldest *bytecodeEntry
		var oldestTick uint64
		for _, candidate := range c.entries {
			tick := candidate.lastUsed.Load()
			if oldest == nil || tick < oldestTick {
				oldest = candidate
				oldestTick = tick
			}
		}
		if oldest == nil {
			break
		}
		delete(c.entries, oldest.key)
		c.bytes -= len(oldest.data)
	}
	entry := &bytecodeEntry{key: key, data: data}
	entry.lastUsed.Store(c.clock.Add(1))
	c.entries[key] = entry
	c.bytes += len(data)
}
