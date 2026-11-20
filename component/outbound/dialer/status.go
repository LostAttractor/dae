/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/stats"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

type SelectionSnapshot struct {
	Usable          bool
	Alive           bool
	ObservedHealthy bool
	Support         api.NetworkSupportState
	HasLatency      bool
	Latency         api.LatencyStats
	MeasuredAt      time.Time // Last successful representative check.
	Degraded        bool
	Monitoring      bool // Shared worker demand, including other groups.
	// Failed reports a confirmed failure awaiting recovery. A configuration
	// block stops retries until a manual check, so it is not failed here.
	Failed bool
}

// Recovering reports a failed path whose worker retries on its own schedule
// and reports recovery to every group, so no group needs to probe it.
func (s SelectionSnapshot) Recovering() bool { return s.Failed && s.Monitoring }

// ConnectivitySnapshot is the state needed to aggregate a dialer into its
// group. It deliberately excludes process-lifetime statistics.
type ConnectivitySnapshot struct {
	Usable            [common.NetworkTypeCount]bool
	InitialCheckDone  bool
	ConfirmingFailure bool
}

func supportState(state networkState) api.NetworkSupportState {
	switch state {
	case networkSupported:
		return api.NetworkSupportConfirmed
	case networkUnsupported:
		return api.NetworkSupportUnsupported
	default:
		return api.NetworkSupportUnknown
	}
}

// RuntimeSnapshot is a coherent view of a dialer's current connectivity state.
// Process-lifetime availability statistics are sampled after releasing its lock.
type RuntimeSnapshot struct {
	ObservedHealthy    bool
	Revision           uint64
	ObservedSessionSeq uint64
	Recovery           api.RecoverySnapshot
	Failure            *api.FailureSnapshot
	Healthy            bool
	Dormant            bool // Physical transport released, not a group's probe policy.
	InitialCheckDone   bool
	CheckEnabled       bool
	Checking           bool
	CheckedAt          time.Time
	ConfirmingFailure  bool
	SupportState       [common.NetworkTypeCount]api.NetworkSupportState
	Failing            [common.NetworkTypeCount]bool // Supported modes whose latest probe failed.
	Session            netproxy.StateEvent
	HasSession         bool
	HasLatency         bool
	Latency            api.LatencyStats
	Availability       api.Availability
	Degraded           bool
	RecoveryElapsed    time.Duration
	FailureRecovery    time.Duration
	MeasuredAt         time.Time
}

func (d *Dialer) SelectionSnapshot(networkType *common.NetworkType) SelectionSnapshot {
	d.mu.RLock()
	state := d.health.networks[networkType.Index()]
	snapshot := SelectionSnapshot{
		Usable:          !d.closed && d.healthyLocked(d.sessionSnapshot()) && d.servesLocked(networkType.Index()),
		Alive:           !d.closed && d.aliveLocked(networkType.Index()),
		ObservedHealthy: !d.closed && d.health.phase == healthHealthy,
		Support:         supportState(state),
		MeasuredAt:      d.health.measuredAt,
	}
	snapshot.Latency, snapshot.HasLatency = d.latencyStatsLocked()
	snapshot.Degraded, _, _ = d.degradationLocked()
	snapshot.Monitoring = !d.checks.paused
	snapshot.Failed = !d.closed && d.checksConnectivity && d.awaitingRecoveryLocked() &&
		d.recovery.Phase != api.RecoveryBlocked && d.recovery.Phase != api.RecoveryStopped
	d.mu.RUnlock()
	return snapshot
}

func (d *Dialer) ConnectivitySnapshot() ConnectivitySnapshot {
	d.mu.RLock()
	session := d.sessionSnapshot()
	healthy := !d.closed && d.healthyLocked(session)
	snapshot := ConnectivitySnapshot{
		InitialCheckDone:  d.initialCheckCompletedLocked(),
		ConfirmingFailure: healthy && d.health.phase == healthConfirming,
	}
	for i := range d.health.networks {
		snapshot.Usable[i] = healthy && d.servesLocked(common.NetworkIndex(i))
	}
	d.mu.RUnlock()
	return snapshot
}

func (c *pathChecks) checking() bool {
	return c.operation != checkIdle || c.pending != 0 || (!c.paused && c.checkedAt.IsZero())
}

// HasCheckActivity reports whether this handle tracks the path or its shared
// worker has a check to report, without sampling the full runtime and stats.
func (d *Dialer) HasCheckActivity() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.checkEnabled && !d.closed || d.checks.checking()
}

func (d *Dialer) RuntimeStatus() RuntimeSnapshot {
	d.mu.RLock()
	snapshot := d.runtimeStatusLocked()
	snapshot.Healthy = snapshot.Healthy && !d.closed
	snapshot.CheckEnabled = d.checkEnabled && !d.closed
	snapshot.Latency, snapshot.HasLatency = d.latencyStatsLocked()
	snapshot.Degraded, snapshot.RecoveryElapsed, snapshot.FailureRecovery = d.degradationLocked()
	snapshot.MeasuredAt = d.health.measuredAt
	d.mu.RUnlock()
	snapshot.Availability = stats.DefaultStore.GetNode(d.StatsKey())
	return snapshot
}

func (d *pathRuntime) runtimeStatus() RuntimeSnapshot {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.runtimeStatusLocked()
}

func (d *pathRuntime) runtimeStatusLocked() RuntimeSnapshot {
	session := d.sessionSnapshot()
	dormant := false
	if d.dormant != nil {
		// Sample readiness and physical sleep together while connections may
		// independently release the last transport reference.
		session, dormant = d.dormant.status()
	}
	healthy := d.healthyLocked(session)
	snapshot := RuntimeSnapshot{
		ObservedHealthy:    d.health.phase.usable(),
		Revision:           d.statusRevision,
		ObservedSessionSeq: d.health.observedSessionSeq,
		Recovery:           d.recoverySnapshotLocked(session, healthy),
		Failure:            d.failures.last,
		Healthy:            healthy,
		Dormant:            dormant,
		InitialCheckDone:   d.initialCheckCompletedLocked(),
		CheckEnabled:       !d.checks.paused,
		Checking:           d.checks.checking(),
		CheckedAt:          d.checks.checkedAt,
		ConfirmingFailure:  healthy && d.health.phase == healthConfirming,
		Session:            session,
		HasSession:         d.session != nil,
	}
	for i, state := range d.health.networks {
		snapshot.SupportState[i] = supportState(state)
		snapshot.Failing[i] = state == networkSupported && d.health.failing.has(common.NetworkIndex(i))
	}
	return snapshot
}
