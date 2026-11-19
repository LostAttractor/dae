/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package stats

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
	"github.com/prometheus/client_golang/prometheus"
)

func trafficTestPath(name string) Path {
	return Path{
		NodeID:   name,
		Outbound: name,
		Subtag:   "sub",
		Dialer:   "node",
		Network:  common.NetworkTCP4,
	}
}

func pathStats(t *testing.T, store *Store, path Path) api.PathStats {
	t.Helper()
	snapshot := store.Snapshot()
	stats, ok := snapshot[path]
	if !ok {
		t.Fatalf("path %v is absent from snapshot", path)
	}
	return stats
}

func pathStatsWithHistory(t *testing.T, store *Store, path Path) api.PathStats {
	t.Helper()
	snapshot := store.SnapshotWithHistory()
	stats, ok := snapshot[path]
	if !ok {
		t.Fatalf("path %v is absent from snapshot", path)
	}
	return stats
}

func TestStoreSamplesConnectionAndKeepsExactTotals(t *testing.T) {
	path := trafficTestPath(t.Name())
	windowStart := time.Now()
	store := newStoreAt(windowStart)
	connection := store.OpenConnection(path, false)
	connection.RecordUpload(6000)
	connection.RecordDownload(17000)
	store.sampleAt(windowStart.Add(api.TrafficHistoryInterval))

	got := pathStats(t, store, path)
	want := api.PathStats{
		ActiveConnections: 1,
		TotalConnections:  1,
		UploadBytes:       6000,
		DownloadBytes:     17000,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("path stats = %+v, want %+v", got, want)
	}
	history := pathStatsWithHistory(t, store, path).History
	if !reflect.DeepEqual(history, api.TrafficHistory{
		UploadBytesPerSecond:   []uint64{1200},
		DownloadBytesPerSecond: []uint64{3400},
	}) {
		t.Fatalf("traffic history = %+v", history)
	}

	store.sampleAt(windowStart.Add(2 * api.TrafficHistoryInterval))
	history = pathStatsWithHistory(t, store, path).History
	if !reflect.DeepEqual(history.UploadBytesPerSecond, []uint64{1200, 0}) ||
		!reflect.DeepEqual(history.DownloadBytesPerSecond, []uint64{3400, 0}) {
		t.Fatalf("idle traffic history = %+v", history)
	}
	connection.Close()
	got = pathStats(t, store, path)
	if got.ActiveConnections != 0 || got.TotalConnections != 1 {
		t.Fatalf("closed connection counts = %+v", got)
	}
}

func TestKernelTrafficSharesSamplerWithoutAddingConnectionsOrPaths(t *testing.T) {
	start := time.Now()
	store := newStoreAt(start)
	path := trafficTestPath("proxy")
	conn := store.OpenConnection(path, false)
	t.Cleanup(func() { _ = conn.Close() })
	conn.RecordUpload(250)
	if snapshot := store.TrafficSnapshot(); snapshot.KernelDirect != nil {
		t.Fatal("unavailable kernel counters reported as measured")
	}
	kernel := [common.NetworkTypeCount]api.TrafficCounters{
		common.NetworkTCP4: {UploadBytes: 500, DownloadBytes: 100},
		common.NetworkUDP6: {DownloadBytes: 900},
	}
	store.sampleTrafficAt(start.Add(5*time.Second), &kernel)
	conn.RecordUpload(250)
	store.sampleAt(start.Add(10 * time.Second)) // Missing kernel sample does not reset lifetime totals.
	kernel[common.NetworkTCP4].UploadBytes += 200
	store.sampleTrafficAt(start.Add(15*time.Second), &kernel)
	if direct := store.TrafficSnapshot().KernelDirect; direct.UploadBytes != 700 {
		t.Fatalf("baseline read did not restore cumulative bytes: %+v", direct)
	}
	kernel[common.NetworkTCP4].UploadBytes += 150
	store.sampleTrafficAt(start.Add(20*time.Second), &kernel)
	snapshot := store.TrafficSnapshot()
	direct, tcp := snapshot.KernelDirect, snapshot.Networks[common.NetworkTCP4]
	missing := []bool{false, true, true, false}
	if direct.UploadBytes != 850 || direct.DownloadBytes != 1000 ||
		!reflect.DeepEqual(direct.History.IncompleteSamples, missing) ||
		!reflect.DeepEqual(direct.History.UploadBytesPerSecond, []uint64{100, 0, 0, 30}) ||
		!reflect.DeepEqual(direct.History.DownloadBytesPerSecond, []uint64{200, 0, 0, 0}) {
		t.Fatalf("bad kernel totals or window alignment: %+v", direct)
	}
	if tcp.UploadBytes != 1350 || tcp.DownloadBytes != 100 || tcp.ActiveConnections != 1 || tcp.TotalConnections != 1 ||
		!reflect.DeepEqual(tcp.History.IncompleteSamples, missing) ||
		!reflect.DeepEqual(tcp.History.UploadBytesPerSecond, []uint64{150, 50, 0, 30}) ||
		snapshot.Networks[common.NetworkUDP6].TotalConnections != 0 {
		t.Fatalf("kernel traffic was lost, double-counted, or treated as connections: %+v", snapshot.Networks)
	}
	if group := snapshot.GroupTotals()[path.Outbound][path.Network]; group.UploadBytes != 500 || group.DownloadBytes != 0 ||
		len(group.History.IncompleteSamples) != 0 || !reflect.DeepEqual(group.History.UploadBytesPerSecond, []uint64{50, 50, 0, 0}) {
		t.Fatalf("kernel traffic leaked into userspace groups: %+v", group)
	}
}

func TestStoreHistoryKeepsLastMinute(t *testing.T) {
	path := trafficTestPath(t.Name())
	windowStart := time.Now()
	store := newStoreAt(windowStart)
	connection := store.OpenConnection(path, false)
	defer connection.Close()

	for sample := 1; sample <= api.TrafficHistorySampleCount+2; sample++ {
		connection.RecordUpload(uint64(sample) * uint64(api.TrafficHistoryInterval/time.Second))
		store.sampleAt(windowStart.Add(time.Duration(sample) * api.TrafficHistoryInterval))
	}
	history := pathStatsWithHistory(t, store, path).History.UploadBytesPerSecond
	want := make([]uint64, api.TrafficHistorySampleCount)
	for i := range want {
		want[i] = uint64(i + 3)
	}
	if !reflect.DeepEqual(history, want) {
		t.Fatalf("upload history = %v, want %v", history, want)
	}
	if history := pathStats(t, store, path).History; history.UploadBytesPerSecond != nil || history.DownloadBytesPerSecond != nil {
		t.Fatalf("plain snapshot includes history: %+v", history)
	}
}

func TestStoreCountsFallbackConnections(t *testing.T) {
	path := trafficTestPath(t.Name())
	path.Outbound = "direct"
	store := newStoreAt(time.Now())
	regular := store.OpenConnection(path, false)
	fallback := store.OpenConnection(path, true)
	regular.Close()
	fallback.Close()

	got := pathStats(t, store, path)
	if got.TotalConnections != 2 || store.DirectFallbackConnections() != 1 {
		t.Fatalf("connection counts = %+v", got)
	}
	other := path
	other.Network = common.NetworkUDP6
	other.NodeID = "replacement-direct"
	store.OpenConnection(other, true).Close()
	store.RecordReload()
	if got := store.DirectFallbackConnections(); got != 2 {
		t.Fatalf("fallback total across paths and reload = %d, want 2", got)
	}
	if got := newStoreAt(time.Now()).DirectFallbackConnections(); got != 0 {
		t.Fatalf("new process inherited fallback total %d", got)
	}
}

func TestSnapshotKeepsConcurrentFallbackCountsConsistent(t *testing.T) {
	path := trafficTestPath(t.Name())
	store := newStoreAt(time.Now())
	store.OpenConnection(path, false).Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100000 {
			store.OpenConnection(path, true)
		}
	}()

	for {
		snapshot := store.TrafficSnapshot()
		got := snapshot.Paths[path]
		if snapshot.DirectFallbackConnections > got.TotalConnections || snapshot.DirectFallbackConnections > snapshot.Networks[path.Network].TotalConnections || got.ActiveConnections > got.TotalConnections {
			t.Fatalf("inconsistent connection counts: fallback=%d, path=%+v, network=%+v", snapshot.DirectFallbackConnections, got, snapshot.Networks[path.Network])
		}
		select {
		case <-done:
			return
		default:
		}
	}
}

func TestExternalRefreshFailureOnlySkipsAffectedPath(t *testing.T) {
	failedPath := trafficTestPath(t.Name() + "-failed")
	healthyPath := trafficTestPath(t.Name() + "-healthy")
	windowStart := time.Now()
	store := newStoreAt(windowStart)
	failed := store.OpenConnection(failedPath, false)
	defer failed.Close()
	healthy := store.OpenConnection(healthyPath, false)
	defer healthy.Close()

	if err := failed.UpdateCounters(api.TrafficCounters{}, errors.New("read failed")); err == nil {
		t.Fatal("missing read failure")
	}
	healthy.RecordUpload(5000)
	store.sampleAt(windowStart.Add(api.TrafficHistoryInterval))
	if store.completedSamples != 1 {
		t.Fatalf("history count after failed refresh = %d, want 1", store.completedSamples)
	}
	if got := pathStatsWithHistory(t, store, healthyPath).History.UploadBytesPerSecond; !reflect.DeepEqual(got, []uint64{1000}) {
		t.Fatalf("healthy path history = %v, want [1000]", got)
	}

	if err := failed.UpdateCounters(api.TrafficCounters{UploadBytes: 100}, nil); err != nil {
		t.Fatal(err)
	}
	healthy.RecordUpload(5000)
	store.sampleAt(windowStart.Add(2 * api.TrafficHistoryInterval))
	if got := pathStatsWithHistory(t, store, failedPath).History.UploadBytesPerSecond; !reflect.DeepEqual(got, []uint64{0, 0}) {
		t.Fatalf("failed path history = %v, want recovery window omitted", got)
	}
	if got := pathStatsWithHistory(t, store, healthyPath).History.UploadBytesPerSecond; !reflect.DeepEqual(got, []uint64{1000, 1000}) {
		t.Fatalf("healthy path history after recovery = %v", got)
	}
}

func TestConnectionCloseKeepsShortConnectionTotals(t *testing.T) {
	path := trafficTestPath(t.Name())
	windowStart := time.Now()
	store := newStoreAt(windowStart)
	connection := store.OpenConnection(path, false)
	connection.RecordUpload(77)
	connection.RecordDownload(88)
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	if err := connection.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	store.sampleAt(windowStart.Add(api.TrafficHistoryInterval))

	got := pathStats(t, store, path)
	if got.ActiveConnections != 0 || got.TotalConnections != 1 ||
		got.TrafficCounters != (api.TrafficCounters{UploadBytes: 77, DownloadBytes: 88}) {
		t.Fatalf("short connection stats = %+v", got)
	}
	history := pathStatsWithHistory(t, store, path).History
	if !reflect.DeepEqual(history.UploadBytesPerSecond, []uint64{15}) ||
		!reflect.DeepEqual(history.DownloadBytesPerSecond, []uint64{17}) {
		t.Fatalf("short connection history = %+v", history)
	}
}

func TestSnapshotReadsPublishedCounters(t *testing.T) {
	path := trafficTestPath(t.Name())
	store := newStoreAt(time.Now())
	connection := store.OpenConnection(path, false)
	defer connection.Close()
	connection.RecordUpload(77)
	connection.RecordDownload(88)
	if err := connection.UpdateCounters(api.TrafficCounters{UploadBytes: 23, DownloadBytes: 12}, nil); err != nil {
		t.Fatal(err)
	}

	got := pathStats(t, store, path)
	if got.TrafficCounters != (api.TrafficCounters{UploadBytes: 100, DownloadBytes: 100}) {
		t.Fatalf("active connection totals = %+v", got.TrafficCounters)
	}
}

func TestConnectionRecordsAfterClose(t *testing.T) {
	path := trafficTestPath(t.Name())
	windowStart := time.Now()
	store := newStoreAt(windowStart)
	connection := store.OpenConnection(path, false)
	connection.Close()
	connection.RecordUpload(77)
	store.sampleAt(windowStart.Add(api.TrafficHistoryInterval))

	got := pathStats(t, store, path)
	if got.UploadBytes != 77 {
		t.Fatalf("late upload stats = %+v", got)
	}
	if history := pathStatsWithHistory(t, store, path).History.UploadBytesPerSecond; !reflect.DeepEqual(history, []uint64{15}) {
		t.Fatalf("late upload history = %v", history)
	}
}

func TestConnectionRejectsCountersAfterClose(t *testing.T) {
	store := newStoreAt(time.Now())
	connection := store.OpenConnection(trafficTestPath(t.Name()), false)
	connection.Close()
	if err := connection.UpdateCounters(api.TrafficCounters{UploadBytes: 10}, nil); err == nil {
		t.Fatal("closed connection accepted external counters")
	}
}

func TestExternalCounterRollbackIsReported(t *testing.T) {
	store := newStoreAt(time.Now())
	connection := store.OpenConnection(trafficTestPath(t.Name()), false)
	counters := api.TrafficCounters{UploadBytes: 10, DownloadBytes: 20}
	if err := connection.UpdateCounters(counters, nil); err != nil {
		t.Fatal(err)
	}
	store.Snapshot()
	counters.UploadBytes = 9
	defer connection.Close()
	if err := connection.UpdateCounters(counters, nil); err == nil {
		t.Fatal("external counter rollback was not reported")
	}
	if got := pathStats(t, store, trafficTestPath(t.Name())).TrafficCounters; got != (api.TrafficCounters{UploadBytes: 10, DownloadBytes: 20}) {
		t.Fatalf("rollback changed totals: %+v", got)
	}
}

func TestStoreKeepsTotalsAbovePrometheusPrecision(t *testing.T) {
	path := trafficTestPath(t.Name())
	windowStart := time.Now()
	store := newStoreAt(windowStart)
	connection := store.OpenConnection(path, false)
	want := uint64(1<<53 + 1)
	connection.RecordUpload(want)
	connection.Close()
	store.sampleAt(windowStart.Add(api.TrafficHistoryInterval))

	got := pathStats(t, store, path)
	if got.UploadBytes != want {
		t.Fatalf("exact upload stats = %+v, want %d", got, want)
	}
}

func TestSnapshotSurvivesExternalReadFailure(t *testing.T) {
	store := newStoreAt(time.Now())
	path := trafficTestPath(t.Name())
	connection := store.OpenConnection(path, false)
	wantErr := errors.New("counter source failed")
	if err := connection.UpdateCounters(api.TrafficCounters{}, wantErr); !errors.Is(err, wantErr) {
		t.Fatal(err)
	}

	snapshot := store.Snapshot()
	if _, ok := snapshot[path]; !ok {
		t.Fatalf("failed external path is absent from snapshot: %+v", snapshot)
	}
	if got := store.externalReadErrors.Load(); got != 1 {
		t.Fatalf("external read errors = %d, want 1", got)
	}
	_ = connection.Close()
}

func TestConnectionCloseDoesNotResample(t *testing.T) {
	store := newStoreAt(time.Now())
	connection := store.OpenConnection(trafficTestPath(t.Name()), false)
	wantErr := errors.New("counter source failed")
	if err := connection.UpdateCounters(api.TrafficCounters{}, wantErr); !errors.Is(err, wantErr) {
		t.Fatal(err)
	}

	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	if got := store.externalReadErrors.Load(); got != 1 {
		t.Fatalf("close sampled counters: errors=%d", got)
	}
}

func TestStoreCollectsConnectionMetrics(t *testing.T) {
	path := trafficTestPath(t.Name())
	store := newStoreAt(time.Now())
	connection := store.OpenConnection(path, true)
	connection.RecordUpload(42)
	connection.Close()
	store.OpenConnection(trafficTestPath(t.Name()+"-other"), false).Close()
	registry := prometheus.NewRegistry()
	registry.MustRegister(store)

	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	uploadFound := false
	fallbackFound := false
	for _, family := range families {
		if family.GetName() == "dae_fallback_connections_total" {
			if len(family.Metric) != 1 || len(family.Metric[0].Label) != 0 {
				t.Fatalf("fallback metric retained per-path series: %v", family)
			}
		}
		for _, metric := range family.GetMetric() {
			if family.GetName() == "dae_fallback_connections_total" && metric.GetCounter().GetValue() == 1 {
				fallbackFound = true
			}
			if family.GetName() != "dae_traffic_bytes_total" {
				continue
			}
			direction := ""
			for _, label := range metric.GetLabel() {
				if label.GetName() == "direction" {
					direction = label.GetValue()
				}
			}
			if direction == trafficDirectionUpload && metric.GetCounter().GetValue() == 42 {
				uploadFound = true
			}
		}
	}
	if !uploadFound || !fallbackFound {
		t.Fatalf("connection metrics: upload=%v fallback=%v", uploadFound, fallbackFound)
	}
}

func TestConnectionRecordTrafficDoesNotAllocate(t *testing.T) {
	store := newStoreAt(time.Now())
	connection := store.OpenConnection(trafficTestPath(t.Name()), false)
	defer connection.Close()

	allocs := testing.AllocsPerRun(1000, func() {
		connection.RecordUpload(1)
		connection.RecordDownload(1)
	})
	if allocs != 0 {
		t.Fatalf("steady-state traffic recording allocations = %v, want 0", allocs)
	}
}

func BenchmarkTrafficRecord(b *testing.B) {
	store := newStoreAt(time.Now())
	connection := store.OpenConnection(trafficTestPath(b.Name()), false)
	defer connection.Close()
	b.ReportAllocs()
	for b.Loop() {
		connection.RecordUpload(1)
		connection.RecordDownload(1)
	}
}

func BenchmarkTrafficConnectionLifecycle(b *testing.B) {
	store := newStoreAt(time.Now())
	path := trafficTestPath(b.Name())
	connection := store.OpenConnection(path, false)
	_ = connection.Close()
	b.ReportAllocs()
	for b.Loop() {
		connection := store.OpenConnection(path, false)
		connection.RecordUpload(1)
		connection.RecordDownload(1)
		if err := connection.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkTrafficStore(pathCount int) (*Store, time.Time) {
	windowStart := time.Now()
	store := newStoreAt(windowStart)
	for i := range pathCount {
		connection := store.OpenConnection(trafficTestPath(fmt.Sprintf("path-%d", i)), false)
		connection.RecordUpload(uint64(i + 1))
		connection.RecordDownload(uint64(i + 1))
		_ = connection.Close()
	}
	return store, windowStart
}

func BenchmarkTrafficSample(b *testing.B) {
	for _, pathCount := range []int{1, 64, 256} {
		b.Run(fmt.Sprintf("paths=%d", pathCount), func(b *testing.B) {
			store, now := benchmarkTrafficStore(pathCount)
			b.ReportAllocs()
			for b.Loop() {
				now = now.Add(api.TrafficHistoryInterval)
				store.sampleAt(now)
			}
		})
	}
}

var benchmarkTrafficSnapshot map[Path]api.PathStats

func BenchmarkTrafficSnapshot(b *testing.B) {
	for _, pathCount := range []int{1, 64, 256} {
		b.Run(fmt.Sprintf("paths=%d", pathCount), func(b *testing.B) {
			store, _ := benchmarkTrafficStore(pathCount)
			b.ReportAllocs()
			for b.Loop() {
				benchmarkTrafficSnapshot = store.Snapshot()
			}
		})
	}
}

func BenchmarkTrafficExternalCounters(b *testing.B) {
	for _, connectionCount := range []int{1, 64, 256} {
		b.Run(fmt.Sprintf("connections=%d", connectionCount), func(b *testing.B) {
			store := newStoreAt(time.Now())
			connections := make([]*Connection, 0, connectionCount)
			counters := api.TrafficCounters{UploadBytes: 1, DownloadBytes: 1}
			for i := range connectionCount {
				connection := store.OpenConnection(trafficTestPath(fmt.Sprintf("path-%d", i)), false)
				if err := connection.UpdateCounters(counters, nil); err != nil {
					b.Fatal(err)
				}
				connections = append(connections, connection)
			}
			b.Cleanup(func() {
				for _, connection := range connections {
					_ = connection.Close()
				}
			})
			b.ReportAllocs()
			for b.Loop() {
				for _, connection := range connections {
					_ = connection.UpdateCounters(counters, nil)
				}
			}
		})
	}
}
func TestPathStatsHistoryAggregation(t *testing.T) {
	var total api.PathStats
	AddPathStats(&total, api.PathStats{History: api.TrafficHistory{
		UploadBytesPerSecond:   []uint64{1, 2},
		DownloadBytesPerSecond: []uint64{3, 4},
	}})
	AddPathStats(&total, api.PathStats{History: api.TrafficHistory{
		UploadBytesPerSecond: []uint64{10, math.MaxUint64}, DownloadBytesPerSecond: []uint64{30, math.MaxUint64},
	}})
	want := api.TrafficHistory{
		UploadBytesPerSecond: []uint64{11, math.MaxUint64}, DownloadBytesPerSecond: []uint64{33, math.MaxUint64},
	}
	if !reflect.DeepEqual(total.History, want) {
		t.Fatalf("aggregated history = %+v, want %+v", total.History, want)
	}
}
