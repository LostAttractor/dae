/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package stats

import (
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/prometheus/client_golang/prometheus"
)

const maxGeoPrometheusCountries = 300

type geoTrafficCounters struct {
	upload   atomic.Uint64
	download atomic.Uint64
}

func normalizeISOCountryLabel(country string) (string, bool) {
	if len(country) != 2 {
		return "", false
	}
	b0, b1 := country[0], country[1]
	if b0 >= 'a' && b0 <= 'z' {
		b0 -= 'a' - 'A'
	}
	if b1 >= 'a' && b1 <= 'z' {
		b1 -= 'a' - 'A'
	}
	if b0 < 'A' || b0 > 'Z' || b1 < 'A' || b1 > 'Z' {
		return "", false
	}
	if b0 == country[0] && b1 == country[1] {
		return country, true
	}
	return string([]byte{b0, b1}), true
}

// RecordGeoTraffic records bounded per-country payload bytes for Prometheus
// export under dae_geo_traffic_bytes_total{country,direction}. Only 2-letter
// ISO-3166 alpha-2 country codes are accepted to keep label cardinality bounded.
func (s *Store) RecordGeoTraffic(country string, uploadBytes, downloadBytes uint64) {
	if s == nil || (uploadBytes == 0 && downloadBytes == 0) {
		return
	}
	code, ok := normalizeISOCountryLabel(country)
	if !ok {
		return
	}
	s.geoTrafficMu.RLock()
	counters := s.geoTraffic[code]
	s.geoTrafficMu.RUnlock()
	if counters == nil {
		s.geoTrafficMu.Lock()
		if s.geoTraffic == nil {
			s.geoTraffic = make(map[string]*geoTrafficCounters)
		}
		counters = s.geoTraffic[code]
		if counters == nil && len(s.geoTraffic) < maxGeoPrometheusCountries {
			counters = new(geoTrafficCounters)
			s.geoTraffic[code] = counters
		}
		s.geoTrafficMu.Unlock()
		if counters == nil {
			return
		}
	}
	if uploadBytes > 0 {
		counters.upload.Add(uploadBytes)
	}
	if downloadBytes > 0 {
		counters.download.Add(downloadBytes)
	}
}

type storeMetrics struct {
	dialDuration *prometheus.HistogramVec
	errors       *prometheus.CounterVec
}

func newStoreMetrics() storeMetrics {
	return storeMetrics{
		dialDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "dae_dial_duration_seconds",
			Help:    "Duration of outbound dial attempts in seconds.",
			Buckets: prometheus.ExponentialBuckets(0.001, 2, 15),
		}, pathLabels),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "dae_path_errors_total",
			Help: "Cumulative errors encountered on an outbound path.",
		}, pathLabels),
	}
}

func (m *storeMetrics) describe(ch chan<- *prometheus.Desc) {
	for _, collector := range []prometheus.Collector{
		m.dialDuration,
		m.errors,
	} {
		collector.Describe(ch)
	}
}

func (m *storeMetrics) collect(ch chan<- prometheus.Metric) {
	m.dialDuration.Collect(ch)
	m.errors.Collect(ch)
}

var (
	processConnectionsDesc = prometheus.NewDesc("dae_process_connections_total", "Process-lifetime established connections, including retired paths.", []string{"network"}, nil)
	processTrafficDesc     = prometheus.NewDesc("dae_process_traffic_bytes_total", "Process-lifetime payload bytes, including retired paths and observed kernel direct traffic.", []string{"network", "direction"}, nil)
	groupConnectionsDesc   = prometheus.NewDesc("dae_group_connections_total", "Established connections of a configured outbound group, including its retired paths.", []string{"outbound", "network"}, nil)
	groupTrafficDesc       = prometheus.NewDesc("dae_group_traffic_bytes_total", "Payload bytes of a configured outbound group, including its retired paths.", []string{"outbound", "network", "direction"}, nil)
	pathLabels             = []string{"id", "outbound", "subtag", "dialer", "network"}
	trafficLabels          = []string{"id", "outbound", "subtag", "dialer", "network", "direction"}

	activeConnectionsDesc = prometheus.NewDesc(
		"dae_active_connections",
		"Current number of established traffic connections.",
		pathLabels,
		nil,
	)
	totalConnectionsDesc = prometheus.NewDesc(
		"dae_connections_total",
		"Cumulative number of established traffic connections.",
		pathLabels,
		nil,
	)
	fallbackConnectionsDesc = prometheus.NewDesc(
		"dae_fallback_connections_total",
		"Cumulative number of userspace connections established as direct fallback when no proxy node is available; kernel-forwarded fallback flows are not counted.",
		nil,
		nil,
	)
	trafficBytesDesc = prometheus.NewDesc(
		"dae_traffic_bytes_total",
		"Payload bytes transferred by established traffic connections.",
		trafficLabels,
		nil,
	)
	externalCounterErrorsDesc = prometheus.NewDesc(
		"dae_external_counter_read_errors_total",
		"Cumulative failures reading externally maintained traffic counters.",
		nil,
		nil,
	)
	processTimestampDesc = prometheus.NewDesc(
		"dae_process_timestamp_seconds",
		"Unix timestamp of a process lifecycle event.",
		[]string{"event"},
		nil,
	)
	udpPacketDropsDesc = prometheus.NewDesc(
		"dae_udp_packet_drops_total",
		"Process-lifetime UDP packets dropped by dae and its tproxy socket, by the layer that dropped them: an outbound transport, or none for dae's own datapath and local sockets.",
		[]string{"transport", "direction", "reason"},
		nil,
	)
	muxLanePlacementsDesc = prometheus.NewDesc(
		"dae_mux_lane_placements_total",
		"Process-lifetime user streams a multiplexed transport placed in a lane: on a session of the lane, a spare session, or one of another lane.",
		[]string{"lane", "result"},
		nil,
	)
	udpQueueDelayDesc = prometheus.NewDesc(
		"dae_udp_queue_delay_seconds",
		"Process-lifetime time that UDP datagrams waited in a transport's send queue.",
		[]string{"transport"},
		nil,
	)
	geoTrafficDesc = prometheus.NewDesc(
		"dae_geo_traffic_bytes_total",
		"Process-lifetime observed payload bytes attributed to an ISO-3166 alpha-2 destination country.",
		[]string{"country", "direction"},
		nil,
	)
	inboundProbesDesc = prometheus.NewDesc(
		"dae_inbound_probes_total",
		"WAN ingress packets without a matching local socket before NAT and inbound flow observation budget drops.",
		[]string{"type"},
		nil,
	)
)

func (s *Store) Describe(ch chan<- *prometheus.Desc) {
	for _, descriptor := range []*prometheus.Desc{
		activeConnectionsDesc,
		processConnectionsDesc, processTrafficDesc,
		groupConnectionsDesc, groupTrafficDesc,
		totalConnectionsDesc,
		fallbackConnectionsDesc,
		trafficBytesDesc,
		externalCounterErrorsDesc,
		processTimestampDesc,
		udpPacketDropsDesc,
		udpQueueDelayDesc,
		muxLanePlacementsDesc,
		geoTrafficDesc,
		inboundProbesDesc,
	} {
		ch <- descriptor
	}
	s.availabilityStore.describe(ch)
	s.metrics.describe(ch)
}

func pathLabelValues(path Path) []string {
	return []string{path.NodeID, path.Outbound, path.Subtag, path.Dialer, path.Network.String()}
}

// Dial and error labels are created during admission, so retirement cannot
// delete a path's labels while they are being recreated.
func (s *Store) RecordDial(path Path, elapsed time.Duration) {
	s.admitPath(path, func(counters *pathCounters) {
		s.track(counters)
		s.metrics.dialDuration.WithLabelValues(pathLabelValues(path)...).Observe(elapsed.Seconds())
	})
}

func (s *Store) RecordError(path Path) {
	s.admitPath(path, func(counters *pathCounters) {
		s.track(counters)
		s.metrics.errors.WithLabelValues(pathLabelValues(path)...).Inc()
	})
}

func boolValue(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

func unixSeconds(value time.Time) float64 {
	if value.IsZero() {
		return 0
	}
	return float64(value.UnixNano()) / float64(time.Second)
}

func (s *Store) collectConnections(ch chan<- prometheus.Metric) {
	snapshot := s.snapshot(false)
	ch <- prometheus.MustNewConstMetric(fallbackConnectionsDesc, prometheus.CounterValue, float64(snapshot.DirectFallbackConnections))
	for network, values := range snapshot.Networks {
		name := common.NetworkIndex(network).String()
		ch <- prometheus.MustNewConstMetric(processConnectionsDesc, prometheus.CounterValue, float64(values.TotalConnections), name)
		ch <- prometheus.MustNewConstMetric(processTrafficDesc, prometheus.CounterValue, float64(values.UploadBytes), name, trafficDirectionUpload)
		ch <- prometheus.MustNewConstMetric(processTrafficDesc, prometheus.CounterValue, float64(values.DownloadBytes), name, trafficDirectionDownload)
	}
	for outbound, networks := range snapshot.GroupTotals() {
		for network, values := range networks {
			if values.TotalConnections == 0 {
				continue
			}
			name := common.NetworkIndex(network).String()
			ch <- prometheus.MustNewConstMetric(groupConnectionsDesc, prometheus.CounterValue, float64(values.TotalConnections), outbound, name)
			ch <- prometheus.MustNewConstMetric(groupTrafficDesc, prometheus.CounterValue, float64(values.UploadBytes), outbound, name, trafficDirectionUpload)
			ch <- prometheus.MustNewConstMetric(groupTrafficDesc, prometheus.CounterValue, float64(values.DownloadBytes), outbound, name, trafficDirectionDownload)
		}
	}
	for path, stats := range snapshot.Paths {
		labels := pathLabelValues(path)
		ch <- prometheus.MustNewConstMetric(activeConnectionsDesc, prometheus.GaugeValue, float64(stats.ActiveConnections), labels...)
		ch <- prometheus.MustNewConstMetric(totalConnectionsDesc, prometheus.CounterValue, float64(stats.TotalConnections), labels...)
		ch <- prometheus.MustNewConstMetric(trafficBytesDesc, prometheus.CounterValue, float64(stats.UploadBytes),
			path.NodeID, path.Outbound, path.Subtag, path.Dialer, path.Network.String(), trafficDirectionUpload)
		ch <- prometheus.MustNewConstMetric(trafficBytesDesc, prometheus.CounterValue, float64(stats.DownloadBytes),
			path.NodeID, path.Outbound, path.Subtag, path.Dialer, path.Network.String(), trafficDirectionDownload)
	}
}

func (s *Store) collectProcess(ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstMetric(processTimestampDesc, prometheus.GaugeValue, unixSeconds(s.startedAt), "start")
	lastReload := s.lastReload.Load()
	ch <- prometheus.MustNewConstMetric(processTimestampDesc, prometheus.GaugeValue, float64(lastReload), "reload")
	ch <- prometheus.MustNewConstMetric(externalCounterErrorsDesc, prometheus.CounterValue, float64(s.externalReadErrors.Load()))
	for drop := range netproxy.Drops() {
		ch <- prometheus.MustNewConstMetric(udpPacketDropsDesc, prometheus.CounterValue, float64(drop.Load()), drop.Transport(), drop.Direction(), drop.Reason())
	}
	for placement := range netproxy.LanePlacements() {
		ch <- prometheus.MustNewConstMetric(muxLanePlacementsDesc, prometheus.CounterValue, float64(placement.Load()), placement.Lane(), placement.Result())
	}
	for delay := range netproxy.QueueDelays() {
		count, sum, cumulative := delay.Snapshot()
		buckets := make(map[float64]uint64, len(cumulative))
		for i, bound := range netproxy.QueueDelayBuckets {
			buckets[bound.Seconds()] = cumulative[i]
		}
		ch <- prometheus.MustNewConstHistogram(udpQueueDelayDesc, count, sum.Seconds(), buckets, delay.Transport())
	}
}

func (s *Store) collectGeoTraffic(ch chan<- prometheus.Metric) {
	s.geoTrafficMu.RLock()
	defer s.geoTrafficMu.RUnlock()
	for country, counters := range s.geoTraffic {
		ch <- prometheus.MustNewConstMetric(geoTrafficDesc, prometheus.CounterValue, float64(counters.upload.Load()), country, trafficDirectionUpload)
		ch <- prometheus.MustNewConstMetric(geoTrafficDesc, prometheus.CounterValue, float64(counters.download.Load()), country, trafficDirectionDownload)
	}
}

func (s *Store) collectInboundProbes(ch chan<- prometheus.Metric) {
	reader := s.inboundProbeReader.Load()
	if reader == nil || *reader == nil {
		return
	}
	probes := (*reader)()
	ch <- prometheus.MustNewConstMetric(inboundProbesDesc, prometheus.CounterValue, float64(probes.TCPSYNNoLocalListener), "tcp_syn_no_local_listener")
	ch <- prometheus.MustNewConstMetric(inboundProbesDesc, prometheus.CounterValue, float64(probes.UDPNoLocalListener), "udp_no_local_listener")
	ch <- prometheus.MustNewConstMetric(inboundProbesDesc, prometheus.CounterValue, float64(probes.BudgetDropped), "budget_dropped")
}

func (s *Store) Collect(ch chan<- prometheus.Metric) {
	s.collectConnections(ch)
	s.collectGeoTraffic(ch)
	s.collectInboundProbes(ch)
	s.availabilityStore.collect(ch)
	s.collectProcess(ch)
	s.metrics.collect(ch)
}
