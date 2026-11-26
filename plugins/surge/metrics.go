// SPDX-License-Identifier: AGPL-3.0-only

package surge

import "github.com/prometheus/client_golang/prometheus"

// All authority-scoped engine copies share these instance-owned collectors.
type engineMetrics struct {
	scripts  *prometheus.CounterVec
	duration *prometheus.HistogramVec
	wait     *prometheus.HistogramVec
	matches  *prometheus.CounterVec
	skips    *prometheus.CounterVec
	all      []prometheus.Collector

	// Pre-resolved fixed-label handles avoid MetricVec lock+hash on hot paths.
	waitHTTPRequest  prometheus.Observer
	waitHTTPResponse prometheus.Observer
	waitDNS          prometheus.Observer
	waitCron         prometheus.Observer
	waitGeneric      prometheus.Observer
	waitBodyRewrite  prometheus.Observer

	durHTTPRequest  prometheus.Observer
	durHTTPResponse prometheus.Observer
	durDNS          prometheus.Observer
	durCron         prometheus.Observer
	durGeneric      prometheus.Observer

	matchURLRewrite    prometheus.Counter
	matchHeaderRewrite prometheus.Counter
	matchBodyRewrite   prometheus.Counter
	matchMapLocal      prometheus.Counter
	matchDNSHost       prometheus.Counter
}

func newEngineMetrics(e *Engine) *engineMetrics {
	m := &engineMetrics{
		scripts:  prometheus.NewCounterVec(prometheus.CounterOpts{Name: "surge_scripts_total", Help: "Matched script invocations by phase and result, including skips before runtime execution and failures followed by transparent forwarding."}, []string{"phase", "result"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "surge_script_duration_seconds", Help: "Runtime execution duration, excluding slot waits, body buffering and result application.", Buckets: prometheus.DefBuckets}, []string{"phase"}),
		wait:     prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "surge_execution_wait_duration_seconds", Help: "Execution slot acquisition duration, including canceled and timed out waits.", Buckets: prometheus.DefBuckets}, []string{"kind"}),
		matches:  prometheus.NewCounterVec(prometheus.CounterOpts{Name: "surge_rule_matches_total", Help: "HTTP rewrite, Map Local and DNS Host rule matches; a match need not result in a modification. DNS alias hops count separately."}, []string{"kind"}),
		skips:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "surge_processing_skips_total", Help: "Skipped script invocations or rewrite operations by bounded cause; body rewrite preparation failures count once per pass."}, []string{"stage", "reason"}),
	}
	modules := prometheus.NewGauge(prometheus.GaugeOpts{Name: "surge_modules", Help: "Loaded Surge modules."})
	modules.Set(float64(len(e.options.Modules)))
	rules := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "surge_rules", Help: "Loaded Surge rules by kind."}, []string{"kind"})
	for _, kind := range []string{"script", "url_rewrite", "header_rewrite", "body_rewrite", "map_local", "dns_host", "destination", "route"} {
		rules.WithLabelValues(kind)
	}
	for _, module := range e.options.Modules {
		counts := module.ruleCounts()
		for kind, count := range map[string]int{
			"script": counts.scripts, "url_rewrite": counts.urlRewrites, "header_rewrite": counts.headerRewrites,
			"body_rewrite": counts.bodyRewrites, "map_local": counts.mapLocals, "dns_host": counts.dnsHosts,
			"destination": counts.destinations, "route": counts.routes,
		} {
			rules.WithLabelValues(kind).Add(float64(count))
		}
	}
	for _, phase := range []string{"http-request", "http-response", "dns", "cron", "generic"} {
		for _, result := range []string{"unchanged", "success", "synthetic", "abort", "failed", "skipped"} {
			m.scripts.WithLabelValues(phase, result)
		}
		m.duration.WithLabelValues(phase)
		m.wait.WithLabelValues(phase)
	}
	m.waitHTTPRequest = m.wait.WithLabelValues("http-request")
	m.waitHTTPResponse = m.wait.WithLabelValues("http-response")
	m.waitDNS = m.wait.WithLabelValues("dns")
	m.waitCron = m.wait.WithLabelValues("cron")
	m.waitGeneric = m.wait.WithLabelValues("generic")
	m.waitBodyRewrite = m.wait.WithLabelValues("body_rewrite")

	m.durHTTPRequest = m.duration.WithLabelValues("http-request")
	m.durHTTPResponse = m.duration.WithLabelValues("http-response")
	m.durDNS = m.duration.WithLabelValues("dns")
	m.durCron = m.duration.WithLabelValues("cron")
	m.durGeneric = m.duration.WithLabelValues("generic")

	m.matchURLRewrite = m.matches.WithLabelValues("url_rewrite")
	m.matchHeaderRewrite = m.matches.WithLabelValues("header_rewrite")
	m.matchBodyRewrite = m.matches.WithLabelValues("body_rewrite")
	m.matchMapLocal = m.matches.WithLabelValues("map_local")
	m.matchDNSHost = m.matches.WithLabelValues("dns_host")

	m.all = []prometheus.Collector{m.scripts, m.duration, m.wait, m.matches, m.skips, modules, rules,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "surge_execution_slots_in_use", Help: "Occupied execution slots, including body processing; downstream DNS waits do not retain a slot."}, func() float64 { return float64(len(e.slots)) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "surge_execution_slots_limit", Help: "Maximum concurrent execution slots shared by scripts and body rewrites."}, func() float64 { return float64(cap(e.slots)) }),
	}
	if e.options.Runtime != nil {
		m.all = append(m.all, newRuntimeMetrics(e.options.Runtime))
	}
	return m
}

func (m *engineMetrics) Describe(ch chan<- *prometheus.Desc) {
	for _, collector := range m.all {
		collector.Describe(ch)
	}
}

func (m *engineMetrics) Collect(ch chan<- prometheus.Metric) {
	for _, collector := range m.all {
		collector.Collect(ch)
	}
}

func (m *engineMetrics) observeWait(kind string, seconds float64) {
	switch kind {
	case "http-request":
		m.waitHTTPRequest.Observe(seconds)
	case "http-response":
		m.waitHTTPResponse.Observe(seconds)
	case "dns":
		m.waitDNS.Observe(seconds)
	case "cron":
		m.waitCron.Observe(seconds)
	case "generic":
		m.waitGeneric.Observe(seconds)
	case "body_rewrite":
		m.waitBodyRewrite.Observe(seconds)
	default:
		m.wait.WithLabelValues(kind).Observe(seconds)
	}
}

func (m *engineMetrics) observeDuration(phase string, seconds float64) {
	switch phase {
	case "http-request":
		m.durHTTPRequest.Observe(seconds)
	case "http-response":
		m.durHTTPResponse.Observe(seconds)
	case "dns":
		m.durDNS.Observe(seconds)
	case "cron":
		m.durCron.Observe(seconds)
	case "generic":
		m.durGeneric.Observe(seconds)
	default:
		m.duration.WithLabelValues(phase).Observe(seconds)
	}
}

func (m *engineMetrics) match(kind string) {
	switch kind {
	case "url_rewrite":
		m.matchURLRewrite.Inc()
	case "header_rewrite":
		m.matchHeaderRewrite.Inc()
	case "body_rewrite":
		m.matchBodyRewrite.Inc()
	case "map_local":
		m.matchMapLocal.Inc()
	case "dns_host":
		m.matchDNSHost.Inc()
	default:
		m.matches.WithLabelValues(kind).Inc()
	}
}

func (m *engineMetrics) skip(stage, reason string) {
	m.skips.WithLabelValues(stage, reason).Inc()
}
