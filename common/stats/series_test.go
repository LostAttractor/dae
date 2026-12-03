// SPDX-License-Identifier: AGPL-3.0-only

package stats

import (
	"errors"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
)

func TestTrafficSeriesRetainsKnownRatesDuringTCPReadGap(t *testing.T) {
	start := time.Unix(1000, 0)
	store := newStoreAt(start)
	path, mac := trafficTestPath(t.Name()), [6]byte{2, 1}
	healthy := store.OpenDeviceConnection(path, false, mac)
	failed := store.OpenDeviceConnection(path, false, mac)
	defer healthy.Close()
	defer failed.Close()

	for step := 1; step <= 4; step++ {
		now := start.Add(time.Duration(step) * api.TrafficHistoryInterval)
		healthy.RecordUpload(500)
		switch step {
		case 1:
			_ = failed.UpdateCounters(api.TrafficCounters{}, errors.New("TCP read failed"))
		case 3: // No counter reading arrived during the second five-second sample.
			if err := failed.UpdateCounters(api.TrafficCounters{DownloadBytes: 700}, nil); err != nil {
				t.Fatal(err)
			}
		}
		store.sampleAt(now)
		for _, snapshot := range []TrafficSnapshot{store.TrafficSnapshot(), store.DeviceTrafficSnapshot(mac)} {
			for _, stats := range []api.PathStats{snapshot.Paths[path], snapshot.Networks[path.Network]} {
				h := stats.History
				if len(h.IncompleteSamples) != step || h.IncompleteSamples[step-1] != (step <= 3) || h.UploadBytesPerSecond[step-1] != 100 {
					t.Fatalf("step %d, status history = %+v", step, h)
				}
			}
			if got := snapshot.Networks[common.NetworkUDP4].History.IncompleteSamples; len(got) != 0 {
				t.Fatalf("TCP read gap affected UDP history: %v", got)
			}
		}
		for _, window := range []string{"1m", "15m"} {
			bytes, err := store.GlobalTrafficBytes(window, now)
			if err != nil || bytes == nil || !bytes.Incomplete || bytes.UploadBytes != uint64(step)*500 || bytes.DownloadBytes != 0 {
				t.Fatalf("step %d, %s: window bytes = %+v (%v)", step, window, bytes, err)
			}
			global, err := store.TrafficSeries(window, now)
			if err != nil {
				t.Fatal(err)
			}
			device, err := store.DeviceTrafficSeries(mac, window, now)
			if err != nil {
				t.Fatal(err)
			}
			for _, series := range []api.TrafficSeriesResponse{global, device} {
				point := series.Series[len(series.Series)-1]
				incomplete := step <= 3
				if point.UploadBPS != 100 || point.DownloadBPS != 0 || point.Incomplete != incomplete {
					t.Errorf("step %d, %s: %+v", step, window, point)
				}
				if step >= 3 && series.DownloadBytes != 700 {
					t.Errorf("step %d, %s: recovered total = %d", step, window, series.DownloadBytes)
				}
			}
		}
	}
}

func TestStoreTrafficSeriesMultiWindowAndDirectProxySplit(t *testing.T) {
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := newStoreAt(start)

	if store.rollups != nil || store.sampleMeta != nil {
		t.Fatal("rollups and sampleMeta should be lazily allocated on first sample")
	}

	// Empty store returns empty valid response.
	empty, err := store.TrafficSeries("", start)
	if err != nil {
		t.Fatalf("empty TrafficSeries: %v", err)
	}
	if empty.Schema != api.TrafficSeriesSchemaVersion || empty.Window != api.TrafficWindow1m || empty.StepSeconds != 5 || len(empty.Series) != 0 {
		t.Fatalf("unexpected empty response: %+v", empty)
	}

	// Invalid window returns ErrInvalidWindow.
	if _, err := store.TrafficSeries("5m", start); !errors.Is(err, api.ErrInvalidWindow) {
		t.Fatalf("expected ErrInvalidWindow, got %v", err)
	}

	proxyPath := Path{NodeID: NodeID("node-1"), Outbound: "proxy", Dialer: "node-1", Network: common.NetworkTCP4}
	directPath := Path{Outbound: "direct", Network: common.NetworkTCP4}

	proxyConn := store.OpenConnection(proxyPath, false)
	directConn := store.OpenConnection(directPath, false)

	// Sample 1 at +5s: proxy 500 up / 1000 down, userspace direct 250 up / 500 down, kernel direct 500 up / 1500 down.
	proxyConn.RecordUpload(500)
	proxyConn.RecordDownload(1000)
	directConn.RecordUpload(250)
	directConn.RecordDownload(500)
	kernel1 := [common.NetworkTypeCount]api.TrafficCounters{}
	kernel1[common.NetworkTCP4] = api.TrafficCounters{UploadBytes: 500, DownloadBytes: 1500}
	t1 := start.Add(5 * time.Second)
	store.sampleTrafficAt(t1, &kernel1)

	// Sample 2 at +10s: proxy 1000 up / 2000 down, kernel read fails (incomplete).
	proxyConn.RecordUpload(1000)
	proxyConn.RecordDownload(2000)
	t2 := start.Add(10 * time.Second)
	store.sampleTrafficAt(t2, nil)

	// Sample 3 at +15s: kernel recovers (still incomplete because baseline was lost on t2).
	proxyConn.RecordUpload(500)
	proxyConn.RecordDownload(500)
	kernel3 := [common.NetworkTypeCount]api.TrafficCounters{}
	kernel3[common.NetworkTCP4] = api.TrafficCounters{UploadBytes: 1000, DownloadBytes: 2500}
	t3 := start.Add(15 * time.Second)
	store.sampleTrafficAt(t3, &kernel3)

	// Sample 4 at +20s: complete again.
	proxyConn.RecordUpload(1500)
	proxyConn.RecordDownload(3000)
	kernel4 := [common.NetworkTypeCount]api.TrafficCounters{}
	kernel4[common.NetworkTCP4] = api.TrafficCounters{UploadBytes: 1500, DownloadBytes: 3500}
	t4 := start.Add(20 * time.Second)
	store.sampleTrafficAt(t4, &kernel4)

	directConn.Close()

	// Verify 1m window projects existing 12x5s history with direct/proxy split and incomplete flags.
	resp1m, err := store.TrafficSeries("1m", t4)
	if err != nil {
		t.Fatalf("TrafficSeries(1m): %v", err)
	}
	if resp1m.StepSeconds != 5 || len(resp1m.Series) != 4 {
		t.Fatalf("1m series count = %d, step = %d", len(resp1m.Series), resp1m.StepSeconds)
	}
	// Sample 0 (t1): proxy = 100 up / 200 down; direct = 50+100=150 up / 100+300=400 down; total = 250 up / 600 down.
	p0 := resp1m.Series[0]
	if p0.ProxyUploadBPS != 100 || p0.ProxyDownloadBPS != 200 || p0.DirectUploadBPS != 150 || p0.DirectDownloadBPS != 400 ||
		p0.UploadBPS != 250 || p0.DownloadBPS != 600 || p0.ActiveConnections != 2 || p0.Incomplete {
		t.Fatalf("1m point[0] = %+v", p0)
	}
	// Sample 1 (t2) & Sample 2 (t3) are incomplete.
	if !resp1m.Series[1].Incomplete || !resp1m.Series[2].Incomplete {
		t.Fatalf("expected points 1 and 2 to be incomplete: %+v %+v", resp1m.Series[1], resp1m.Series[2])
	}
	// Sample 3 (t4): proxy = 300 up / 600 down; kernel direct = 100 up / 200 down; total = 400 up / 800 down.
	p3 := resp1m.Series[3]
	if p3.ProxyUploadBPS != 300 || p3.ProxyDownloadBPS != 600 || p3.DirectUploadBPS != 100 || p3.DirectDownloadBPS != 200 ||
		p3.UploadBPS != 400 || p3.DownloadBPS != 800 || p3.Incomplete {
		t.Fatalf("1m point[3] = %+v", p3)
	}
	// Totals: upload = 3500 (proxy) + 250 (direct) + 1500 (kernel) = 5250; download = 6500 + 500 + 3500 = 10500.
	if resp1m.UploadBytes != 5250 || resp1m.DownloadBytes != 10500 {
		t.Fatalf("totals = (%d, %d), want (5250, 10500)", resp1m.UploadBytes, resp1m.DownloadBytes)
	}
	if resp1m.ActiveConnections != 1 || resp1m.TotalConnections != 2 {
		t.Fatalf("connections = (%d active, %d total), want (1, 2)", resp1m.ActiveConnections, resp1m.TotalConnections)
	}
	if resp1m.UploadRateBPS != 400 || resp1m.DownloadRateBPS != 800 {
		t.Fatalf("latest rates = (%d, %d), want (400, 800)", resp1m.UploadRateBPS, resp1m.DownloadRateBPS)
	}
	if resp1m.PeakUploadBPS != 400 || resp1m.PeakDownloadBPS != 800 {
		t.Fatalf("peak rates = (%d, %d), want (400, 800)", resp1m.PeakUploadBPS, resp1m.PeakDownloadBPS)
	}

	// Verify 15m (10s buckets), 1h (1m buckets), and 24h (10m buckets) rollups are populated.
	for _, tc := range []struct {
		win      string
		wantStep int
		minPts   int
	}{
		{api.TrafficWindow15m, 10, 2},
		{api.TrafficWindow1h, 60, 1},
		{api.TrafficWindow24h, 600, 1},
	} {
		resp, err := store.TrafficSeries(tc.win, t4)
		if err != nil {
			t.Fatalf("TrafficSeries(%s): %v", tc.win, err)
		}
		if resp.Window != tc.win || resp.StepSeconds != tc.wantStep || len(resp.Series) < tc.minPts {
			t.Fatalf("TrafficSeries(%s): step=%d pts=%d, want step=%d pts>=%d", tc.win, resp.StepSeconds, len(resp.Series), tc.wantStep, tc.minPts)
		}
		if resp.UploadBytes != 5250 || resp.DownloadBytes != 10500 {
			t.Fatalf("TrafficSeries(%s) totals = (%d, %d)", tc.win, resp.UploadBytes, resp.DownloadBytes)
		}
	}
	proxyConn.Close()

	for _, window := range []string{"1m", "15m", "1h", "24h"} {
		got, err := store.GlobalTrafficBytes(window, t4)
		if err != nil || got == nil || got.UploadBytes != 4750 || got.DownloadBytes != 9500 || !got.Incomplete ||
			!got.Since.Equal(start) || !got.Until.Equal(t4) {
			t.Fatalf("global bytes for %s = %+v err=%v, want available bytes and an incomplete interval", window, got, err)
		}
	}
}

func TestGlobalTrafficBytesKeepsLowVolumesAndExactSampleBounds(t *testing.T) {
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := newStoreAt(start)
	conn := store.OpenConnection(Path{Outbound: "direct", Network: common.NetworkTCP4}, false)
	defer conn.Close()
	if got, err := store.GlobalTrafficBytes("1m", start); err != nil || got != nil {
		t.Fatalf("before sampling got %+v err=%v", got, err)
	}
	conn.RecordUpload(1)
	conn.RecordDownload(2)
	kernel := [common.NetworkTypeCount]api.TrafficCounters{common.NetworkTCP4: {UploadBytes: 2, DownloadBytes: 1}}
	t1 := start.Add(7 * time.Second)
	store.sampleTrafficAt(t1, &kernel)
	series, err := store.TrafficSeries("1m", t1)
	if err != nil || series.UploadRateBPS != 0 || series.DownloadRateBPS != 0 {
		t.Fatalf("sample rates should round to zero: %+v err=%v", series, err)
	}

	conn.RecordUpload(2)
	conn.RecordDownload(4)
	kernel[common.NetworkTCP4] = api.TrafficCounters{UploadBytes: 4, DownloadBytes: 3}
	t2 := start.Add(61 * time.Second)
	store.sampleTrafficAt(t2, &kernel)
	conn.RecordUpload(5) // Unsampled, visible in process totals only.

	now := t2.Add(time.Second)
	got, err := store.GlobalTrafficBytes("1m", now)
	if err != nil || got == nil || got.UploadBytes != 4 || got.DownloadBytes != 6 ||
		!got.Since.Equal(t1) || !got.Until.Equal(t2) || got.Incomplete {
		t.Fatalf("1m bytes = %+v err=%v, want 4/6 from %v to %v", got, err, t1, t2)
	}
	got, err = store.GlobalTrafficBytes("15m", now)
	if err != nil || got == nil || got.UploadBytes != 7 || got.DownloadBytes != 9 ||
		!got.Since.Equal(start) || !got.Until.Equal(t2) || got.Incomplete {
		t.Fatalf("15m bytes = %+v err=%v, want 7/9 from %v to %v", got, err, start, t2)
	}
	got, err = store.GlobalTrafficBytes("all", now)
	if err != nil || got == nil || got.UploadBytes != 12 || got.DownloadBytes != 9 ||
		!got.Since.Equal(start) || !got.Until.IsZero() || got.Incomplete {
		t.Fatalf("all bytes = %+v err=%v, want process totals 12/9", got, err)
	}
	series, err = store.TrafficSeries("1m", now)
	if err != nil || series.UploadBytes != 12 || series.DownloadBytes != 9 {
		t.Fatalf("TrafficSeries cumulative bytes changed: %+v err=%v", series, err)
	}
}

func TestDeviceTrafficSeriesIsolationRetentionAndEviction(t *testing.T) {
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := newStoreAt(start)
	path := Path{NodeID: NodeID("n1"), Outbound: "proxy", Dialer: "n1", Network: common.NetworkTCP4}
	macA := [6]byte{2, 0, 0, 0, 0, 1}
	macB := [6]byte{2, 0, 0, 0, 0, 2}
	unseen := [6]byte{2, 0, 0, 0, 0, 9}

	connA := store.OpenDeviceConnection(path, false, macA)
	connB := store.OpenDeviceConnection(path, false, macB)
	connA.RecordUpload(500)
	connA.RecordDownload(1500)
	connB.RecordUpload(2500)
	connB.RecordDownload(5000)

	now := start.Add(5 * time.Second)
	store.sampleAt(now)
	connA.Close()
	connB.Close()

	// Unseen device returns empty valid response without allocating.
	empty, err := store.DeviceTrafficSeries(unseen, "15m", now)
	if err != nil || len(empty.Series) != 0 || empty.UploadBytes != 0 {
		t.Fatalf("unseen device = %+v, err=%v", empty, err)
	}
	if _, allocated := store.devices[unseen]; allocated {
		t.Fatal("querying unseen device allocated device store")
	}

	// Device A sees only its own traffic, never device B's.
	respA, err := store.DeviceTrafficSeries(macA, "1m", now)
	if err != nil {
		t.Fatalf("DeviceTrafficSeries(A, 1m): %v", err)
	}
	if respA.UploadBytes != 500 || respA.DownloadBytes != 1500 || len(respA.Series) != 1 || respA.Series[0].UploadBPS != 100 || respA.Series[0].DownloadBPS != 300 {
		t.Fatalf("device A 1m = %+v", respA)
	}

	// Advance past 1m idle retirement (12 more samples -> device stores retire from s.devices).
	for range api.TrafficHistorySampleCount + 1 {
		now = now.Add(api.TrafficHistoryInterval)
		store.sampleAt(now)
	}
	if len(store.devices) != 0 {
		t.Fatalf("expected idle device stores retired, got %d", len(store.devices))
	}
	// 1m window is now empty for retired device A, while 15m/1h/24h retain its rollup history!
	respA1m, err := store.DeviceTrafficSeries(macA, "1m", now)
	if err != nil || len(respA1m.Series) != 0 {
		t.Fatalf("retired device A 1m = %+v, err=%v", respA1m, err)
	}
	respA15m, err := store.DeviceTrafficSeries(macA, "15m", now)
	if err != nil || len(respA15m.Series) == 0 || respA15m.PeakUploadBPS == 0 {
		t.Fatalf("retired device A 15m lost history: %+v, err=%v", respA15m, err)
	}
	respA24h, err := store.DeviceTrafficSeries(macA, "24h", now)
	if err != nil || len(respA24h.Series) == 0 {
		t.Fatalf("retired device A 24h lost history: %+v, err=%v", respA24h, err)
	}

	// Advance >24h: expired device rollups are pruned automatically.
	now = now.Add(24*time.Hour + time.Minute)
	store.sampleAt(now)
	if len(store.deviceRollups) != 0 {
		t.Fatalf("expected expired 24h device rollups pruned, got %d", len(store.deviceRollups))
	}
}

func TestDeviceRollupCapEvictsOldestIdleDevices(t *testing.T) {
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := newStoreAt(start)
	path := Path{Outbound: "direct", Network: common.NetworkTCP4}

	now := start
	totalDevices := maxRetainedDeviceRollups + 20
	for i := range totalDevices {
		mac := [6]byte{2, 0, 0, 0, byte(i >> 8), byte(i)}
		conn := store.OpenDeviceConnection(path, false, mac)
		conn.RecordUpload(100)
		now = now.Add(api.TrafficHistoryInterval)
		store.sampleAt(now)
		conn.Close()
	}
	// Retire all remaining active devices.
	for range api.TrafficHistorySampleCount + 1 {
		now = now.Add(api.TrafficHistoryInterval)
		store.sampleAt(now)
	}
	if len(store.devices) != 0 {
		t.Fatalf("expected all devices retired from s.devices, got %d", len(store.devices))
	}
	if len(store.deviceRollups) != maxRetainedDeviceRollups {
		t.Fatalf("deviceRollups = %d, want capped at %d", len(store.deviceRollups), maxRetainedDeviceRollups)
	}
	// Oldest device (index 0) must have been evicted; newest device must be retained.
	oldest := [6]byte{2, 0, 0, 0, 0, 0}
	newestIdx := totalDevices - 1
	newest := [6]byte{2, 0, 0, 0, byte(newestIdx >> 8), byte(newestIdx)}
	if _, ok := store.deviceRollups[oldest]; ok {
		t.Fatal("oldest idle device rollup was not evicted")
	}
	if _, ok := store.deviceRollups[newest]; !ok {
		t.Fatal("newest idle device rollup was unexpectedly evicted")
	}
}

func TestTrafficSeriesResumesAfterWallClockRollback(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newStoreAt(start)
	record := func(wall time.Time, rate uint64) {
		sample := TrafficSample{Timestamp: wall, UploadBPS: rate}
		store.recordRollupLocked(store.completedSamples%api.TrafficHistorySampleCount, sample)
		store.completedSamples++
	}
	record(start, 5)
	record(start.Add(22*time.Minute), 99)
	rewound := start.Add(10 * time.Second)
	record(rewound, 7)
	for _, win := range []string{"1m", "15m", "1h", "24h"} {
		series, err := store.TrafficSeries(win, rewound)
		if err != nil || len(series.Series) == 0 {
			t.Fatalf("%s: series = %+v, err=%v", win, series, err)
		}
		for i, point := range series.Series {
			if point.Timestamp.After(rewound) || (i > 0 && !point.Timestamp.After(series.Series[i-1].Timestamp)) {
				t.Errorf("%s: invalid chronology: %+v", win, series.Series)
			}
		}
		if win != "1m" && series.UploadRateBPS != 7 {
			t.Errorf("%s: latest rate = %d, want 7", win, series.UploadRateBPS)
		}
	}
}
