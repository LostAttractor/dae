/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

// Package stats owns process-lifetime availability, connection and traffic
// state. Prometheus and status are read-only projections of this typed state.
package stats

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
)

// Store owns process-lifetime runtime statistics. Its zero value is not usable.
type Store struct {
	*availabilityStore

	startedAt time.Time

	pathsMu         sync.RWMutex
	paths           map[Path]*pathCounters
	currentNodes    map[string]NodeIdentity
	currentGroups   map[string]struct{}
	pathPeak        int
	retiredGroups   map[string][common.NetworkTypeCount]api.PathStats
	retiredNetworks [common.NetworkTypeCount]api.PathStats
	networkHistory  [api.TrafficHistorySampleCount][common.NetworkTypeCount]trafficRate
	kernelDirect    *kernelTraffic
	directFallback  atomic.Int64
	samplePathsMu   sync.Mutex
	samplePaths     map[*pathCounters]struct{}
	samplePeak      int

	devicesMu        sync.RWMutex
	devices          map[[6]byte]*Store
	devicePeak       int
	deviceRollupsMu  sync.RWMutex
	deviceRollups    map[[6]byte]*multiWindowRollups
	deviceRollupPeak int

	externalReadErrors atomic.Uint64

	samplerMu        sync.Mutex
	samplerRunning   bool
	samplingMu       sync.RWMutex
	windowStartedAt  time.Time
	history          [api.TrafficHistorySampleCount]map[Path]trafficRate
	sampleMeta       *[api.TrafficHistorySampleCount]sample1mMeta
	rollups          *multiWindowRollups
	isDeviceStore    bool
	completedSamples uint64

	geoTrafficMu sync.RWMutex
	geoTraffic   map[string]*geoTrafficCounters

	inboundProbeReader atomic.Pointer[func() api.InboundProbeSummary]

	lastReload atomic.Int64
	metrics    storeMetrics
}

// SetInboundProbeReader registers a read-only eBPF per-CPU counter projection
// shared between Moon API views and Prometheus export without duplicate counters.
func (s *Store) SetInboundProbeReader(fn func() api.InboundProbeSummary) {
	if s == nil {
		return
	}
	if fn == nil {
		s.inboundProbeReader.Store(nil)
		return
	}
	s.inboundProbeReader.Store(&fn)
}

// DefaultStore records process-wide statistics without starting background work.
// The daemon owns its traffic sampler through StartSampling.
var DefaultStore = newStoreAt(time.Now())

func newStoreAt(windowStartedAt time.Time) *Store {
	return &Store{
		availabilityStore: newAvailabilityStore(),
		startedAt:         windowStartedAt,
		paths:             make(map[Path]*pathCounters),
		samplePaths:       make(map[*pathCounters]struct{}),
		windowStartedAt:   windowStartedAt,
		metrics:           newStoreMetrics(),
	}
}

func (s *Store) RecordReload() {
	s.lastReload.Store(time.Now().Unix())
}

func (s *Store) StartedAt() time.Time {
	return s.startedAt
}

// LastReload returns when the last control-plane reload finished, or the zero
// time if no reload has happened since process start.
func (s *Store) LastReload() time.Time {
	seconds := s.lastReload.Load()
	if seconds == 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0)
}
