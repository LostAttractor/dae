/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package stats

import (
	"slices"
	"time"

	"github.com/daeuniverse/dae/api"
)

func emptyGroupStateWindow() api.GroupStateWindow {
	window := api.GroupStateWindow{
		States: make([]api.GroupHistoryState, api.GroupStateBucketCount),
	}
	for i := range window.States {
		window.States[i] = api.GroupHistoryUnknown
	}
	return window
}

// groupWindow projects the last hour from the same transitions as Recent24h.
func (r *recentAvailability) groupWindow(now time.Time) api.GroupStateWindow {
	window := emptyGroupStateWindow()
	if len(r.transitions) == 0 {
		return window
	}

	windowStart := now.Add(-api.GroupStateWindowDuration)
	bucketDuration := api.GroupStateWindowDuration / api.GroupStateBucketCount
	transitionIndex, _ := slices.BinarySearchFunc(r.transitions, windowStart, func(transition availabilityTransition, start time.Time) int {
		return transition.at.Compare(start)
	})
	current := api.GroupHistoryUnknown
	if transitionIndex > 0 {
		current = groupHistoryState(r.transitions[transitionIndex-1].alive)
	}

	for bucketIndex := range window.States {
		bucketStart := windowStart.Add(time.Duration(bucketIndex) * bucketDuration)
		bucketEnd := bucketStart.Add(bucketDuration)
		for transitionIndex < len(r.transitions) && r.transitions[transitionIndex].at.Equal(bucketStart) {
			current = groupHistoryState(r.transitions[transitionIndex].alive)
			transitionIndex++
		}
		worst := current
		for transitionIndex < len(r.transitions) {
			transition := r.transitions[transitionIndex]
			inside := transition.at.Before(bucketEnd)
			if bucketIndex == len(window.States)-1 {
				inside = !transition.at.After(bucketEnd)
			}
			if !inside {
				break
			}
			current = groupHistoryState(transition.alive)
			if worst != api.GroupHistoryUnavailable {
				worst = current
			}
			transitionIndex++
		}
		window.States[bucketIndex] = worst
	}

	return window
}

func groupHistoryState(alive bool) api.GroupHistoryState {
	if alive {
		return api.GroupHistoryAvailable
	}
	return api.GroupHistoryUnavailable
}
