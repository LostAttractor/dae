// SPDX-License-Identifier: AGPL-3.0-only

package stats

import (
	"bytes"
	"maps"
	"slices"
	"time"

	"github.com/daeuniverse/dae/api"
)

const (
	rollup15mStep     = 10 * time.Second
	rollup15mCapacity = 90
	rollup1hStep      = time.Minute
	rollup1hCapacity  = 60
	rollup24hStep     = 10 * time.Minute
	rollup24hCapacity = 144

	rollupRetention24h       = 24 * time.Hour
	maxRetainedDeviceRollups = 512
)

type sample1mMeta struct {
	timestamp         time.Time
	activeConnections int64
	incomplete        bool
	superseded        bool
	bytes             api.ObserveGlobalBytes
}

type trafficRollupBucket struct {
	bucketStart      time.Time
	uploadBPSSum     uint64
	downloadBPSSum   uint64
	directUpBPSSum   uint64
	directDownBPSSum uint64
	proxyUpBPSSum    uint64
	proxyDownBPSSum  uint64
	samples          uint64
	activeMax        int64
	incomplete       bool
	bytes            *api.ObserveGlobalBytes
}

type trafficRollupRing struct {
	step    time.Duration
	buckets []trafficRollupBucket
	head    int
	count   int
}

func newTrafficRollupRing(step time.Duration, capacity int) trafficRollupRing {
	return trafficRollupRing{
		step:    step,
		buckets: make([]trafficRollupBucket, capacity),
	}
}

func (r *trafficRollupRing) ensureBucket(ts time.Time) *trafficRollupBucket {
	aligned := ts.Truncate(r.step)
	if r.count != 0 && r.buckets[r.head].bucketStart.Equal(aligned) {
		return &r.buckets[r.head]
	}
	r.head = (r.head + 1) % len(r.buckets)
	if r.count < len(r.buckets) {
		r.count++
	}
	r.buckets[r.head] = trafficRollupBucket{bucketStart: aligned}
	return &r.buckets[r.head]
}

func (r *trafficRollupRing) record(sample TrafficSample) {
	b := r.ensureBucket(sample.Timestamp)
	b.uploadBPSSum = addRate(b.uploadBPSSum, sample.UploadBPS)
	b.downloadBPSSum = addRate(b.downloadBPSSum, sample.DownloadBPS)
	b.directUpBPSSum = addRate(b.directUpBPSSum, sample.DirectUploadBPS)
	b.directDownBPSSum = addRate(b.directDownBPSSum, sample.DirectDownloadBPS)
	b.proxyUpBPSSum = addRate(b.proxyUpBPSSum, sample.ProxyUploadBPS)
	b.proxyDownBPSSum = addRate(b.proxyDownBPSSum, sample.ProxyDownloadBPS)
	b.samples++
	if sample.ActiveConnections > b.activeMax {
		b.activeMax = sample.ActiveConnections
	}
	if sample.Incomplete {
		b.incomplete = true
	}
	if !sample.bytes.Until.IsZero() {
		if b.bytes == nil {
			b.bytes = new(api.ObserveGlobalBytes)
		}
		addTrafficByteSpan(b.bytes, sample.bytes)
	}
}

func (r *trafficRollupRing) project(now time.Time) []api.TrafficSeriesPoint {
	if r == nil || r.count == 0 {
		return []api.TrafficSeriesPoint{}
	}
	cutoff := now.Add(-r.step * time.Duration(len(r.buckets)))
	start := (r.head - r.count + 1 + len(r.buckets)) % len(r.buckets)
	out := make([]api.TrafficSeriesPoint, 0, r.count)
	for i := range r.count {
		b := r.buckets[(start+i)%len(r.buckets)]
		if b.bucketStart.Before(cutoff) || b.bucketStart.After(now) {
			continue
		}
		pt := api.TrafficSeriesPoint{
			Timestamp:         b.bucketStart,
			ActiveConnections: b.activeMax,
			Incomplete:        b.incomplete,
		}
		if b.samples > 0 {
			pt.UploadBPS = b.uploadBPSSum / b.samples
			pt.DownloadBPS = b.downloadBPSSum / b.samples
			pt.DirectUploadBPS = b.directUpBPSSum / b.samples
			pt.DirectDownloadBPS = b.directDownBPSSum / b.samples
			pt.ProxyUploadBPS = b.proxyUpBPSSum / b.samples
			pt.ProxyDownloadBPS = b.proxyDownBPSSum / b.samples
		}
		out = append(out, pt)
	}
	return out
}

type multiWindowRollups struct {
	ring15m    trafficRollupRing
	ring1h     trafficRollupRing
	ring24h    trafficRollupRing
	lastSample time.Time
	lastActive time.Time
}

func newMultiWindowRollups() *multiWindowRollups {
	return &multiWindowRollups{
		ring15m: newTrafficRollupRing(rollup15mStep, rollup15mCapacity),
		ring1h:  newTrafficRollupRing(rollup1hStep, rollup1hCapacity),
		ring24h: newTrafficRollupRing(rollup24hStep, rollup24hCapacity),
	}
}

func (m *multiWindowRollups) record(sample TrafficSample) {
	wall := sample.Timestamp.Round(0)
	if wall.Before(m.lastSample) {
		// Samples arrive in monotonic order. Discard wall-clock buckets that
		// overlap the new timeline, preserving earlier history.
		for _, r := range []*trafficRollupRing{&m.ring15m, &m.ring1h, &m.ring24h} {
			start := wall.Truncate(r.step)
			for r.count > 0 && !r.buckets[r.head].bucketStart.Before(start) {
				r.buckets[r.head] = trafficRollupBucket{}
				r.head = (r.head - 1 + len(r.buckets)) % len(r.buckets)
				r.count--
			}
		}
		if m.lastActive.After(wall) {
			m.lastActive = wall
		}
		sample.bytes.Incomplete = true
	}
	m.ring15m.record(sample)
	m.ring1h.record(sample)
	m.ring24h.record(sample)
	m.lastSample = wall
	if m.lastActive.IsZero() || sample.UploadBPS > 0 || sample.DownloadBPS > 0 || sample.ActiveConnections > 0 {
		m.lastActive = wall
	}
}

func (m *multiWindowRollups) project(window string, now time.Time) []api.TrafficSeriesPoint {
	ring := m.ring(window)
	if ring == nil {
		return []api.TrafficSeriesPoint{}
	}
	return ring.project(now)
}

func (m *multiWindowRollups) ring(window string) *trafficRollupRing {
	if m == nil {
		return nil
	}
	switch window {
	case api.TrafficWindow15m:
		return &m.ring15m
	case api.TrafficWindow1h:
		return &m.ring1h
	case api.TrafficWindow24h:
		return &m.ring24h
	default:
		return nil
	}
}

func (s *Store) recordRollupLocked(slot uint64, sample TrafficSample) {
	if s.sampleMeta == nil {
		s.sampleMeta = new([api.TrafficHistorySampleCount]sample1mMeta)
	}
	wall := sample.Timestamp.Round(0)
	previousSlot := (slot + api.TrafficHistorySampleCount - 1) % api.TrafficHistorySampleCount
	if wall.Before(s.sampleMeta[previousSlot].timestamp) {
		for i, meta := range s.sampleMeta {
			if !meta.timestamp.Before(wall) {
				s.sampleMeta[i] = sample1mMeta{superseded: true}
			}
		}
		sample.bytes.Incomplete = true
	}
	s.sampleMeta[slot] = sample1mMeta{
		timestamp:         wall,
		activeConnections: sample.ActiveConnections,
		incomplete:        sample.Incomplete,
		bytes:             sample.bytes,
	}
	if s.isDeviceStore {
		return
	}
	if s.rollups == nil {
		s.rollups = newMultiWindowRollups()
	}
	s.rollups.record(sample)
}

func (s *Store) recordDeviceRollup(mac [6]byte, sample TrafficSample) {
	s.deviceRollupsMu.Lock()
	defer s.deviceRollupsMu.Unlock()
	if s.deviceRollups == nil {
		s.deviceRollups = make(map[[6]byte]*multiWindowRollups)
	}
	rollups := s.deviceRollups[mac]
	if rollups == nil {
		rollups = newMultiWindowRollups()
		s.deviceRollups[mac] = rollups
		s.deviceRollupPeak = max(s.deviceRollupPeak, len(s.deviceRollups))
	}
	rollups.record(sample)
}

// pruneDeviceRollupsLocked removes expired (>24h) and over-cap (>512) idle
// device rollup rings. Caller must hold s.devicesMu.Lock().
func (s *Store) pruneDeviceRollupsLocked(now time.Time) {
	s.deviceRollupsMu.Lock()
	defer s.deviceRollupsMu.Unlock()
	if len(s.deviceRollups) == 0 {
		return
	}
	cutoff := now.Add(-rollupRetention24h)
	idleCount := 0
	for mac, r := range s.deviceRollups {
		if _, active := s.devices[mac]; active {
			continue
		}
		if r.lastSample.Before(cutoff) {
			delete(s.deviceRollups, mac)
			continue
		}
		idleCount++
	}
	if idleCount > maxRetainedDeviceRollups {
		type idleDevice struct {
			mac        [6]byte
			lastActive time.Time
			lastSample time.Time
		}
		idle := make([]idleDevice, 0, idleCount)
		for mac, r := range s.deviceRollups {
			if _, active := s.devices[mac]; active {
				continue
			}
			idle = append(idle, idleDevice{
				mac:        mac,
				lastActive: r.lastActive,
				lastSample: r.lastSample,
			})
		}
		slices.SortFunc(idle, func(a, b idleDevice) int {
			if c := a.lastActive.Compare(b.lastActive); c != 0 {
				return c
			}
			if c := a.lastSample.Compare(b.lastSample); c != 0 {
				return c
			}
			return bytes.Compare(a.mac[:], b.mac[:])
		})
		evict := len(idle) - maxRetainedDeviceRollups
		for i := range evict {
			delete(s.deviceRollups, idle[i].mac)
		}
	}
	if s.deviceRollupPeak > 4*max(len(s.deviceRollups), 32) {
		compacted := make(map[[6]byte]*multiWindowRollups, len(s.deviceRollups))
		maps.Copy(compacted, s.deviceRollups)
		s.deviceRollups, s.deviceRollupPeak = compacted, len(compacted)
	}
}

type storeTrafficTotals struct {
	uploadBytes       uint64
	downloadBytes     uint64
	activeConnections int64
	totalConnections  int64
}

func (s *Store) totalsLocked() storeTrafficTotals {
	var totals storeTrafficTotals
	s.pathsMu.RLock()
	for _, netStats := range s.retiredNetworks {
		totals.uploadBytes += netStats.UploadBytes
		totals.downloadBytes += netStats.DownloadBytes
		totals.totalConnections += netStats.TotalConnections
	}
	for path, counters := range s.paths {
		if !path.Network.Valid() {
			continue
		}
		ps := counters.snapshot()
		totals.uploadBytes += ps.UploadBytes
		totals.downloadBytes += ps.DownloadBytes
		totals.activeConnections += ps.ActiveConnections
		totals.totalConnections += ps.TotalConnections
	}
	s.pathsMu.RUnlock()
	if kernel := s.kernelDirect; kernel != nil && kernel.ready {
		for _, counters := range kernel.counters {
			totals.uploadBytes += counters.UploadBytes
			totals.downloadBytes += counters.DownloadBytes
		}
	}
	return totals
}

func addTrafficByteSpan(total *api.ObserveGlobalBytes, next api.ObserveGlobalBytes) {
	if total.Since.IsZero() {
		total.Since = next.Since
	}
	if !total.Until.IsZero() && !total.Until.Equal(next.Since) {
		total.Incomplete = true
	}
	total.Until = next.Until
	total.UploadBytes = addRate(total.UploadBytes, next.UploadBytes)
	total.DownloadBytes = addRate(total.DownloadBytes, next.DownloadBytes)
	total.Incomplete = total.Incomplete || next.Incomplete
}

// GlobalTrafficBytes returns exact counter increments for whole sampled
// intervals within the requested rolling window, or the Store's cumulative
// process counters for all. A nil result means no whole interval is available.
func (s *Store) GlobalTrafficBytes(window string, now time.Time) (*api.ObserveGlobalBytes, error) {
	win, duration, _, all, err := api.NormalizeObserveWindow(window)
	if err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.samplingMu.RLock()
	defer s.samplingMu.RUnlock()
	if all {
		totals := s.totalsLocked()
		return &api.ObserveGlobalBytes{
			UploadBytes: totals.uploadBytes, DownloadBytes: totals.downloadBytes,
			Since: s.startedAt, Incomplete: s.kernelDirect != nil && !s.kernelDirect.baseline,
		}, nil
	}
	cutoff := now.Add(-duration)
	var result api.ObserveGlobalBytes
	include := func(span api.ObserveGlobalBytes) {
		if !span.Until.IsZero() && !span.Since.Before(cutoff) && !span.Until.After(now) {
			addTrafficByteSpan(&result, span)
		}
	}
	if win == api.TrafficWindow1m && s.sampleMeta != nil {
		count := min(s.completedSamples, api.TrafficHistorySampleCount)
		for seq := s.completedSamples - count; seq < s.completedSamples; seq++ {
			include(s.sampleMeta[seq%api.TrafficHistorySampleCount].bytes)
		}
	} else if ring := s.rollups.ring(win); ring != nil {
		start := (ring.head - ring.count + 1 + len(ring.buckets)) % len(ring.buckets)
		for i := range ring.count {
			if span := ring.buckets[(start+i)%len(ring.buckets)].bytes; span != nil {
				include(*span)
			}
		}
	}
	if result.Until.IsZero() {
		return nil, nil
	}
	return &result, nil
}

func (s *Store) project1mSeriesLocked(now time.Time) []api.TrafficSeriesPoint {
	count := int(min(s.completedSamples, api.TrafficHistorySampleCount))
	if count == 0 {
		return []api.TrafficSeriesPoint{}
	}
	start := (s.completedSamples - uint64(count)) % api.TrafficHistorySampleCount
	alignedNow := now.Truncate(api.TrafficHistoryInterval)
	cutoff := now.Add(-time.Minute)
	series := make([]api.TrafficSeriesPoint, 0, count)
	for i := range count {
		slot := int((start + uint64(i)) % api.TrafficHistorySampleCount)
		var pt api.TrafficSeriesPoint
		if s.sampleMeta != nil {
			meta := &s.sampleMeta[slot]
			if meta.superseded {
				continue
			}
			pt.Timestamp = meta.timestamp
			pt.ActiveConnections = meta.activeConnections
			pt.Incomplete = meta.incomplete
		}
		if pt.Timestamp.IsZero() {
			pt.Timestamp = alignedNow.Add(-time.Duration(count-1-i) * api.TrafficHistoryInterval)
		}
		if pt.Timestamp.Before(cutoff) || pt.Timestamp.After(now) {
			continue
		}
		for path, rate := range s.history[slot] {
			if path.InGroup() {
				pt.ProxyUploadBPS = addRate(pt.ProxyUploadBPS, rate.UploadBytesPerSecond)
				pt.ProxyDownloadBPS = addRate(pt.ProxyDownloadBPS, rate.DownloadBytesPerSecond)
			} else {
				pt.DirectUploadBPS = addRate(pt.DirectUploadBPS, rate.UploadBytesPerSecond)
				pt.DirectDownloadBPS = addRate(pt.DirectDownloadBPS, rate.DownloadBytesPerSecond)
			}
		}
		if kernel := s.kernelDirect; kernel != nil {
			if !kernel.complete[slot] {
				pt.Incomplete = true
			} else {
				rate := kernel.history[slot]
				pt.DirectUploadBPS = addRate(pt.DirectUploadBPS, rate.UploadBytesPerSecond)
				pt.DirectDownloadBPS = addRate(pt.DirectDownloadBPS, rate.DownloadBytesPerSecond)
			}
		}
		pt.UploadBPS = addRate(pt.DirectUploadBPS, pt.ProxyUploadBPS)
		pt.DownloadBPS = addRate(pt.DirectDownloadBPS, pt.ProxyDownloadBPS)
		series = append(series, pt)
	}
	return series
}

func populateSeriesRates(resp *api.TrafficSeriesResponse) {
	if resp.Series == nil {
		resp.Series = []api.TrafficSeriesPoint{}
	}
	if len(resp.Series) == 0 {
		return
	}
	latest := resp.Series[len(resp.Series)-1]
	resp.UploadRateBPS = latest.UploadBPS
	resp.DownloadRateBPS = latest.DownloadBPS
	for _, pt := range resp.Series {
		if pt.Incomplete {
			continue
		}
		resp.PeakUploadBPS = max(resp.PeakUploadBPS, pt.UploadBPS)
		resp.PeakDownloadBPS = max(resp.PeakDownloadBPS, pt.DownloadBPS)
	}
}

// TrafficSeries projects the store's traffic rate history for the requested
// rolling window (1m, 15m, 1h, or 24h) alongside cumulative byte and connection totals.
func (s *Store) TrafficSeries(window string, now time.Time) (api.TrafficSeriesResponse, error) {
	win, _, stepSec, err := api.NormalizeTrafficWindow(window)
	if err != nil {
		return api.TrafficSeriesResponse{}, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.samplingMu.RLock()
	totals := s.totalsLocked()
	var series []api.TrafficSeriesPoint
	if win == api.TrafficWindow1m {
		series = s.project1mSeriesLocked(now)
	} else {
		series = s.rollups.project(win, now)
	}
	s.samplingMu.RUnlock()

	resp := api.TrafficSeriesResponse{
		Schema:            api.TrafficSeriesSchemaVersion,
		Window:            win,
		StepSeconds:       stepSec,
		ObservedAt:        now,
		UploadBytes:       totals.uploadBytes,
		DownloadBytes:     totals.downloadBytes,
		ActiveConnections: totals.activeConnections,
		TotalConnections:  totals.totalConnections,
		Series:            series,
	}
	populateSeriesRates(&resp)
	return resp, nil
}

// DeviceTrafficSeries projects a single LAN device's traffic rate history for
// the requested rolling window (1m, 15m, 1h, or 24h). Querying an unseen device
// returns an empty valid response without allocating counters.
func (s *Store) DeviceTrafficSeries(mac [6]byte, window string, now time.Time) (api.TrafficSeriesResponse, error) {
	win, _, stepSec, err := api.NormalizeTrafficWindow(window)
	if err != nil {
		return api.TrafficSeriesResponse{}, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	resp := api.TrafficSeriesResponse{
		Schema:      api.TrafficSeriesSchemaVersion,
		Window:      win,
		StepSeconds: stepSec,
		ObservedAt:  now,
		Series:      []api.TrafficSeriesPoint{},
	}
	if mac == [6]byte{} || mac[0]&1 != 0 {
		return resp, nil
	}
	s.devicesMu.RLock()
	dev := s.devices[mac]
	s.devicesMu.RUnlock()

	if win == api.TrafficWindow1m {
		if dev == nil {
			return resp, nil
		}
		return dev.TrafficSeries(win, now)
	}

	if dev != nil {
		dev.samplingMu.RLock()
		totals := dev.totalsLocked()
		dev.samplingMu.RUnlock()
		resp.UploadBytes = totals.uploadBytes
		resp.DownloadBytes = totals.downloadBytes
		resp.ActiveConnections = totals.activeConnections
		resp.TotalConnections = totals.totalConnections
	}
	s.deviceRollupsMu.RLock()
	if rollups := s.deviceRollups[mac]; rollups != nil {
		resp.Series = rollups.project(win, now)
	}
	s.deviceRollupsMu.RUnlock()
	populateSeriesRates(&resp)
	return resp, nil
}
