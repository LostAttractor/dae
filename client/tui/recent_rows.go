// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"cmp"
	"maps"
	"slices"
	"time"
)

// recentRows keeps stable physical slots for ID lookups while the UI indexes newest first.
type recentRows[T any] struct {
	rows         []T
	slots        map[string]int
	newest       int
	limit        int
	id           func(T) string
	stamp        func(T) time.Time
	liveAt       map[string]time.Time
	since, until time.Time
}

func newRecentRows[T any](limit int, id func(T) string, stamp func(T) time.Time) recentRows[T] {
	return recentRows[T]{limit: limit, id: id, stamp: stamp, slots: make(map[string]int), liveAt: make(map[string]time.Time)}
}

func (r *recentRows[T]) at(position int) T {
	return r.rows[(r.newest-position+len(r.rows))%len(r.rows)]
}

func (r *recentRows[T]) position(id string) (int, bool) {
	slot, ok := r.slots[id]
	if !ok {
		return 0, false
	}
	return (r.newest - slot + len(r.rows)) % len(r.rows), true
}

func (r *recentRows[T]) put(row T, at time.Time) (inserted bool) {
	if !r.inWindow(row) {
		return false
	}
	id := r.id(row)
	r.liveAt[id] = liveEventTime(at, r.stamp(row))
	if slot, exists := r.slots[id]; exists {
		r.rows[slot] = row
		return false
	}
	if len(r.rows) < r.limit {
		r.newest = len(r.rows)
		r.rows = append(r.rows, row)
	} else {
		r.newest = (r.newest + 1) % len(r.rows)
		evicted := r.id(r.rows[r.newest])
		delete(r.slots, evicted)
		delete(r.liveAt, evicted)
		r.rows[r.newest] = row
	}
	r.slots[id] = r.newest
	return true
}

// reset takes ownership of a snapshot in display order.
func (r *recentRows[T]) reset(newestFirst []T) {
	r.rows = newestFirst[:min(len(newestFirst), r.limit)]
	slices.Reverse(r.rows)
	r.newest = len(r.rows) - 1
	clear(r.slots)
	for i, row := range r.rows {
		r.slots[r.id(row)] = i
	}
	maps.DeleteFunc(r.liveAt, func(id string, _ time.Time) bool {
		_, keep := r.slots[id]
		return !keep
	})
}

func (r *recentRows[T]) inWindow(row T) bool {
	t := r.stamp(row)
	return t.IsZero() || (!t.Before(r.since) && (r.until.IsZero() || !t.After(r.until)))
}

// merge keeps records seen only over SSE because the REST response is a bounded page.
func (r *recentRows[T]) merge(page []T, asOf time.Time, selection *int, follow bool) {
	merged := make(map[string]T, len(r.rows)+len(page))
	for _, row := range r.rows {
		if r.inWindow(row) {
			merged[r.id(row)] = row
		}
	}
	for _, row := range page {
		id := r.id(row)
		if at, isLive := r.liveAt[id]; isLive && (asOf.IsZero() || at.IsZero() || at.After(asOf)) {
			continue
		}
		if r.inWindow(row) {
			merged[id] = row
		}
	}
	next := slices.SortedFunc(maps.Values(merged), func(a, b T) int {
		if c := r.stamp(b).Compare(r.stamp(a)); c != 0 {
			return c
		}
		return cmp.Compare(r.id(b), r.id(a))
	})
	r.replace(next, selection, follow)
}

func (r *recentRows[T]) replace(next []T, selection *int, follow bool) {
	selectedID := ""
	if !follow && *selection >= 0 && *selection < len(r.rows) {
		selectedID = r.id(r.at(*selection))
	}
	r.reset(next)
	if follow {
		*selection = 0
	} else if i, ok := r.position(selectedID); ok {
		*selection = i
	}
}

func (r *recentRows[T]) setWindow(since, until time.Time, selection *int, follow bool) {
	if r.since.Equal(since) && r.until.Equal(until) {
		return
	}
	r.since, r.until = since, until
	for _, row := range r.rows {
		if !r.inWindow(row) {
			keep := make([]T, 0, len(r.rows)-1)
			for i := range len(r.rows) {
				current := r.at(i)
				if r.inWindow(current) {
					keep = append(keep, current)
				}
			}
			r.replace(keep, selection, follow)
			return
		}
	}
}
