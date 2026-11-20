/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package stats

import (
	"slices"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
)

func TestRecentGroupStatesBucketsWorstState(t *testing.T) {
	now := time.Date(2026, time.August, 28, 12, 0, 0, 0, time.UTC)
	var recent recentAvailability
	recordAvailability(&recent, now.Add(-70*time.Minute), true, false)
	recordAvailability(&recent, now.Add(-50*time.Minute), false, false)
	recordAvailability(&recent, now.Add(-49*time.Minute), true, false)
	recordAvailability(&recent, now.Add(-20*time.Minute), false, false)
	recordAvailability(&recent, now.Add(-19*time.Minute), true, false)

	window := recent.groupWindow(now)
	want := []api.GroupHistoryState{
		api.GroupHistoryAvailable,
		api.GroupHistoryUnavailable,
		api.GroupHistoryAvailable,
		api.GroupHistoryAvailable,
		api.GroupHistoryAvailable,
		api.GroupHistoryAvailable,
		api.GroupHistoryUnavailable,
		api.GroupHistoryAvailable,
		api.GroupHistoryAvailable,
		api.GroupHistoryAvailable,
	}
	if !slices.Equal(window.States, want) {
		t.Fatalf("bucket states = %q, want %q", window.States, want)
	}
}

func TestRecentGroupStatesUsesNewerBucketAtBoundary(t *testing.T) {
	now := time.Date(2026, time.August, 28, 12, 0, 0, 0, time.UTC)
	var recent recentAvailability
	recordAvailability(&recent, now.Add(-70*time.Minute), true, false)
	recordAvailability(&recent, now.Add(-54*time.Minute), false, false)

	window := recent.groupWindow(now)
	if window.States[0] != api.GroupHistoryAvailable || window.States[1] != api.GroupHistoryUnavailable {
		t.Fatalf("boundary buckets = %q/%q, want available/unavailable", window.States[0], window.States[1])
	}
}

func TestRecentGroupStatesRecoveryAtBoundaryDoesNotPolluteNewBucket(t *testing.T) {
	now := time.Date(2026, time.August, 28, 12, 0, 0, 0, time.UTC)
	var recent recentAvailability
	recordAvailability(&recent, now.Add(-70*time.Minute), false, false)
	recordAvailability(&recent, now.Add(-54*time.Minute), true, false)

	window := recent.groupWindow(now)
	if window.States[0] != api.GroupHistoryUnavailable || window.States[1] != api.GroupHistoryAvailable {
		t.Fatalf("boundary buckets = %q/%q, want unavailable/available", window.States[0], window.States[1])
	}
}

func TestRecentGroupStatesUsesFirstObservedStateForPartialBucket(t *testing.T) {
	now := time.Date(2026, time.August, 28, 12, 0, 0, 0, time.UTC)
	var recent recentAvailability
	recordAvailability(&recent, now.Add(-57*time.Minute), true, false)

	window := recent.groupWindow(now)
	if window.States[0] != api.GroupHistoryAvailable {
		t.Fatalf("partially observed bucket = %q, want available", window.States[0])
	}
	for i, state := range window.States[1:] {
		if state != api.GroupHistoryAvailable {
			t.Fatalf("bucket %d = %q, want available", i+1, state)
		}
	}
}

func TestRecentGroupStatesCoalescesRepeatedState(t *testing.T) {
	now := time.Date(2026, time.August, 28, 12, 0, 0, 0, time.UTC)
	var recent recentAvailability
	for i := 0; i < 100; i++ {
		recordAvailability(&recent, now.Add(time.Duration(i)*time.Second), true, false)
	}
	if len(recent.transitions) != 1 {
		t.Fatalf("transition count = %d, want 1", len(recent.transitions))
	}
}

func TestGroupWindowsAfterSharedHistoryPruning(t *testing.T) {
	now := time.Date(2026, time.August, 28, 12, 0, 0, 0, time.UTC)
	var group availability
	for i, age := range []time.Duration{30 * time.Hour, 25 * time.Hour, 23 * time.Hour, 3 * time.Hour, 2 * time.Hour, 54 * time.Minute, 53 * time.Minute, 0, 0} {
		group.record(i%2 == 0, false, now.Add(-age), time.Time{})
	}
	// The first 24h predecessor was down. The -3h dip affects only 24h,
	// and the instantaneous dip at now affects only the final state bucket.
	if got, want := group.snapshot(now).Recent24h.UpRatio, 1319.0/1440.0; got != want {
		t.Fatalf("24h up ratio = %v, want %v", got, want)
	}
	states := group.recent.groupWindow(now).States
	for i, state := range states {
		want := api.GroupHistoryAvailable
		if i == 1 || i == len(states)-1 {
			want = api.GroupHistoryUnavailable
		}
		if state != want {
			t.Fatalf("bucket %d = %q, want %q", i, state, want)
		}
	}
}
