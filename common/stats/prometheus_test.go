/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package stats

import (
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func gatheredPathMetric(t *testing.T, registry *prometheus.Registry, familyName string, path Path, extraLabels map[string]string) (*dto.Metric, bool) {
	t.Helper()
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"id": path.NodeID, "outbound": path.Outbound, "subtag": path.Subtag,
		"dialer": path.Dialer, "network": path.Network.String(),
	}
	maps.Copy(want, extraLabels)
	for _, family := range families {
		if family.GetName() != familyName {
			continue
		}
		for _, metric := range family.GetMetric() {
			matched := 0
			for _, label := range metric.GetLabel() {
				if value, ok := want[label.GetName()]; ok && value == label.GetValue() {
					matched++
				}
			}
			if matched == len(want) {
				return metric, true
			}
		}
	}
	return nil, false
}

type testSelectionSource struct{ snapshots []SelectionMetrics }

func (s *testSelectionSource) SelectionMetrics() []SelectionMetrics { return s.snapshots }

func TestStoreMetricsKeepLifetimeValuesAcrossCurrentReset(t *testing.T) {
	store := newStoreAt(time.Now())
	path := trafficTestPath(t.Name())
	source := &testSelectionSource{snapshots: []SelectionMetrics{{
		Path: path, HasLatency: true, Latency: api.LatencyStats{Last: 42 * time.Millisecond, MovingAvg: 50 * time.Millisecond},
		HasScore: true, Score: 60 * time.Millisecond, Ranked: true, Rank: 2,
	}}}
	store.Reconcile(nil, nil, source)
	store.RecordDial(path, 25*time.Millisecond)
	store.RecordError(path)
	registry := prometheus.NewRegistry()
	registry.MustRegister(store)

	for sample, want := range map[string]float64{
		"last":   0.042,
		"moving": 0.050,
	} {
		metric, ok := gatheredPathMetric(t, registry, "dae_check_latency_seconds", path, map[string]string{"sample": sample})
		if !ok {
			t.Fatalf("check latency sample %s is absent", sample)
		}
		if value := metric.GetGauge().GetValue(); value != want {
			t.Fatalf("check latency sample %s = %v, want %v", sample, value, want)
		}
	}
	if metric, ok := gatheredPathMetric(t, registry, "dae_selection_rank", path, nil); !ok || metric.GetGauge().GetValue() != 2 {
		t.Fatalf("selection rank = %+v, present=%v", metric, ok)
	}
	source.snapshots[0].Latency = api.LatencyStats{}
	source.snapshots[0].Score = -time.Second
	if metric, ok := gatheredPathMetric(t, registry, "dae_check_latency_seconds", path, map[string]string{"sample": "moving"}); !ok || metric.GetGauge().GetValue() != 0 {
		t.Fatalf("zero measured latency = %+v, present=%v", metric, ok)
	}
	if metric, ok := gatheredPathMetric(t, registry, "dae_selection_score_seconds", path, nil); !ok || metric.GetGauge().GetValue() != -1 {
		t.Fatalf("signed selection score = %+v, present=%v", metric, ok)
	}
	source.snapshots[0].Ranked = false
	if _, ok := gatheredPathMetric(t, registry, "dae_selection_rank", path, nil); ok {
		t.Fatal("ineligible path retained a stale rank")
	}
	if metric, ok := gatheredPathMetric(t, registry, "dae_path_errors_total", path, nil); !ok || metric.GetCounter().GetValue() != 1 {
		t.Fatalf("path error counter = %+v, present=%v", metric, ok)
	}
	if metric, ok := gatheredPathMetric(t, registry, "dae_dial_duration_seconds", path, nil); !ok || metric.GetHistogram().GetSampleCount() != 1 {
		t.Fatalf("dial histogram = %+v, present=%v", metric, ok)
	}

	store.Reconcile(nil, nil)
	if _, ok := gatheredPathMetric(t, registry, "dae_check_latency_seconds", path, map[string]string{"sample": "last"}); ok {
		t.Fatal("current check metric survived reset")
	}
	if _, ok := gatheredPathMetric(t, registry, "dae_selection_rank", path, nil); ok {
		t.Fatal("current selection rank survived reset")
	}
	if _, ok := gatheredPathMetric(t, registry, "dae_selection_score_seconds", path, nil); ok {
		t.Fatal("current selection score survived reset")
	}
	if metric, ok := gatheredPathMetric(t, registry, "dae_path_errors_total", path, nil); !ok || metric.GetCounter().GetValue() != 1 {
		t.Fatalf("lifetime error counter after reset = %+v, present=%v", metric, ok)
	}
	if metric, ok := gatheredPathMetric(t, registry, "dae_dial_duration_seconds", path, nil); !ok || metric.GetHistogram().GetSampleCount() != 1 {
		t.Fatalf("lifetime dial histogram after reset = %+v, present=%v", metric, ok)
	}
}

func TestStoreCollectorSurvivesExternalReadFailure(t *testing.T) {
	store := newStoreAt(time.Now())
	connection := store.OpenConnection(trafficTestPath(t.Name()), false)
	_ = connection.UpdateCounters(api.TrafficCounters{}, errors.New("counter source failed"))
	registry := prometheus.NewRegistry()
	registry.MustRegister(store)

	if _, err := registry.Gather(); err != nil {
		t.Fatalf("collector failed after an external counter error: %v", err)
	}
	if got := store.externalReadErrors.Load(); got == 0 {
		t.Fatal("external counter error was not recorded")
	}
	_ = connection.Close()
}

var testTransportDrop = netproxy.NewDrop("stats-test", netproxy.DropDownload, "transport_receive_full")

// Every UDP drop counter is exported with its transport, also before its
// first drop.
func TestStoreExportsUDPPacketDrops(t *testing.T) {
	registry := prometheus.NewRegistry()
	registry.MustRegister(newStoreAt(time.Now()))
	before := testTransportDrop.Load()
	testTransportDrop.Add(1)
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	exported, found := 0, false
	for _, family := range families {
		if family.GetName() != "dae_udp_packet_drops_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			exported++
			labels := map[string]string{}
			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["transport"] == testTransportDrop.Transport() && labels["direction"] == testTransportDrop.Direction() &&
				labels["reason"] == testTransportDrop.Reason() {
				found = true
				if metric.GetCounter().GetValue() != float64(before+1) {
					t.Fatalf("exported %v, want %d", metric.GetCounter().GetValue(), before+1)
				}
			}
		}
	}
	if want := len(slices.Collect(netproxy.Drops())); exported != want || !found {
		t.Fatalf("exported %d drop counters, want %d; transport counter found: %v", exported, want, found)
	}
}

// Queue delays are exported as a histogram per transport, in seconds.
var testQueueDelay = netproxy.NewQueueDelay("test")

func TestStoreExportsUDPQueueDelay(t *testing.T) {
	delay := testQueueDelay
	before, beforeSum, _ := delay.Snapshot()
	delay.Observe(3 * time.Millisecond)
	registry := prometheus.NewRegistry()
	registry.MustRegister(newStoreAt(time.Now()))
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "dae_udp_queue_delay_seconds" {
			continue
		}
		for _, metric := range family.GetMetric() {
			if metric.GetLabel()[0].GetValue() != "test" {
				continue
			}
			histogram := metric.GetHistogram()
			counts := map[float64]uint64{}
			for _, bucket := range histogram.GetBucket() {
				counts[bucket.GetUpperBound()] = bucket.GetCumulativeCount()
			}
			if histogram.GetSampleCount() != before+1 || histogram.GetSampleSum() != (beforeSum+3*time.Millisecond).Seconds() || counts[0.002] != 0 || counts[0.005] != before+1 || len(counts) != len(netproxy.QueueDelayBuckets) {
				t.Fatalf("exported %v", histogram)
			}
			return
		}
	}
	t.Fatal("queue delay not exported")
}

// Lane placements are exported by lane and result.
var testLanePlacement = netproxy.NewLanePlacement("test", "own")

func TestStoreExportsMuxLanePlacements(t *testing.T) {
	placement := testLanePlacement
	before := placement.Load()
	placement.Add(2)
	registry := prometheus.NewRegistry()
	registry.MustRegister(newStoreAt(time.Now()))
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "dae_mux_lane_placements_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			labels := map[string]string{}
			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["lane"] == "test" && labels["result"] == "own" && metric.GetCounter().GetValue() == float64(before+2) {
				return
			}
		}
	}
	t.Fatal("lane placement not exported")
}

func TestStoreExportsInboundProbesFromSharedReader(t *testing.T) {
	store := newStoreAt(time.Now())
	store.SetInboundProbeReader(func() api.InboundProbeSummary {
		return api.InboundProbeSummary{
			TCPSYNNoLocalListener: 42,
			UDPNoLocalListener:    7,
			BudgetDropped:         3,
		}
	})
	registry := prometheus.NewRegistry()
	registry.MustRegister(store)
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]float64)
	for _, family := range families {
		if family.GetName() != "dae_inbound_probes_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "type" {
					got[label.GetValue()] = metric.GetCounter().GetValue()
				}
			}
		}
	}
	if got["tcp_syn_no_local_listener"] != 42 || got["udp_no_local_listener"] != 7 || got["budget_dropped"] != 3 {
		t.Fatalf("dae_inbound_probes_total = %v, want tcp_syn_no_local_listener=42 udp_no_local_listener=7 budget_dropped=3", got)
	}
	store.SetInboundProbeReader(nil)
	families, err = registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == "dae_inbound_probes_total" {
			t.Fatal("expected dae_inbound_probes_total omitted after clearing reader")
		}
	}
}
