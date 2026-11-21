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

const recentAvailabilityDuration = 24 * time.Hour

type availabilityTransition struct {
	at    time.Time
	alive bool
}

// recentAvailability stores exact check timestamps plus state transitions.
// With the default 30-second check interval, this is about 2,880 timestamps
// per node; transitions are only appended when aliveness changes.
//
// availabilityStore.mu serializes all access.
type recentAvailability struct {
	transitions  []availabilityTransition
	checkTimes   []time.Time
	failureTimes []time.Time
}

func (r *recentAvailability) record(now, transitionAt time.Time, alive, checked bool) {
	if len(r.transitions) == 0 || r.transitions[len(r.transitions)-1].alive != alive {
		r.transitions = append(r.transitions, availabilityTransition{at: transitionAt, alive: alive})
	}
	if checked {
		r.checkTimes = append(r.checkTimes, now)
		if !alive {
			r.failureTimes = append(r.failureTimes, now)
		}
	}
	r.prune(now.Add(-recentAvailabilityDuration))
}

func (r *recentAvailability) snapshot(firstSeen, now time.Time) api.AvailabilityWindow {
	if firstSeen.IsZero() {
		return api.AvailabilityWindow{}
	}

	cutoff := now.Add(-recentAvailabilityDuration)
	r.prune(cutoff)
	window := api.AvailabilityWindow{
		ChecksTotal:  int64(len(r.checkTimes)),
		ChecksFailed: int64(len(r.failureTimes)),
	}
	start := cutoff
	if firstSeen.After(start) {
		start = firstSeen
	}
	if !now.After(start) {
		return window
	}

	// record always creates an initial transition, and prune retains the last
	// transition before the cutoff as the state at the window boundary.
	if len(r.transitions) == 0 {
		return window
	}
	alive := r.transitions[0].alive
	cursor := start
	var up time.Duration
	for _, transition := range r.transitions[1:] {
		if transition.at.After(now) {
			break
		}
		if !transition.at.After(start) {
			alive = transition.alive
			continue
		}
		if alive {
			up += transition.at.Sub(cursor)
		}
		cursor = transition.at
		alive = transition.alive
	}
	if alive {
		up += now.Sub(cursor)
	}

	observed := now.Sub(start)
	up = min(max(0, up), observed)
	window.UpRatio = float64(up) / float64(observed)
	return window
}

func (r *recentAvailability) prune(cutoff time.Time) {
	r.checkTimes = trimTimePoints(r.checkTimes, cutoff)
	r.failureTimes = trimTimePoints(r.failureTimes, cutoff)

	firstInside := 0
	for firstInside < len(r.transitions) && r.transitions[firstInside].at.Before(cutoff) {
		firstInside++
	}
	// Keep the last transition before the cutoff as the state at the start of
	// the window. All earlier transitions can no longer affect a snapshot.
	if firstInside > 1 {
		r.transitions = slices.Delete(r.transitions, 0, firstInside-1)
	}
}

func trimTimePoints(points []time.Time, cutoff time.Time) []time.Time {
	firstInside := 0
	for firstInside < len(points) && points[firstInside].Before(cutoff) {
		firstInside++
	}
	if firstInside == len(points) {
		return nil
	}
	points = points[firstInside:]
	// Periodically detach from a much larger backing array after old samples
	// have expired. Normally this copies at most once per window.
	if cap(points) > len(points)*2+64 {
		return slices.Clone(points)
	}
	return points
}

// groupSwitches tracks cumulative and 24-hour rolling node selection switch
// events for an outbound group. availabilityStore.mu serializes all access.
type groupSwitches struct {
	failoversTotal int64
	reselectsTotal int64
	manualTotal    int64
	failoverTimes  []time.Time
	reselectTimes  []time.Time
	manualTimes    []time.Time
	lastSwitchAt   time.Time
	lastFailoverAt time.Time
}

func (g *groupSwitches) record(now time.Time, reason api.SelectionSwitchReason) {
	switch reason {
	case api.SelectionSwitchFailover:
		g.failoversTotal++
		g.failoverTimes = append(g.failoverTimes, now)
		g.lastFailoverAt = now
	case api.SelectionSwitchReselect:
		g.reselectsTotal++
		g.reselectTimes = append(g.reselectTimes, now)
	case api.SelectionSwitchManual:
		g.manualTotal++
		g.manualTimes = append(g.manualTimes, now)
	default:
		return
	}
	g.lastSwitchAt = now
	g.prune(now.Add(-recentAvailabilityDuration))
}

func (g *groupSwitches) prune(cutoff time.Time) {
	g.failoverTimes = trimTimePoints(g.failoverTimes, cutoff)
	g.reselectTimes = trimTimePoints(g.reselectTimes, cutoff)
	g.manualTimes = trimTimePoints(g.manualTimes, cutoff)
}

func (g *groupSwitches) snapshot(now time.Time) api.SelectionSwitches {
	g.prune(now.Add(-recentAvailabilityDuration))
	failovers24h := int64(len(g.failoverTimes))
	reselects24h := int64(len(g.reselectTimes))
	manual24h := int64(len(g.manualTimes))
	return api.SelectionSwitches{
		Total:               g.failoversTotal + g.reselectsTotal + g.manualTotal,
		FailoversTotal:      g.failoversTotal,
		ReselectsTotal:      g.reselectsTotal,
		ManualSwitchesTotal: g.manualTotal,
		Recent24h:           failovers24h + reselects24h + manual24h,
		Failovers24h:        failovers24h,
		Reselects24h:        reselects24h,
		ManualSwitches24h:   manual24h,
		LastSwitchAt:        g.lastSwitchAt,
		LastFailoverAt:      g.lastFailoverAt,
	}
}
