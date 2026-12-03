// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"fmt"
	"strings"
	"time"
)

const (
	TrafficHistoryInterval     = 5 * time.Second
	TrafficHistorySampleCount  = 12
	TrafficSeriesSchemaVersion = 1

	TrafficWindow1m  = "1m"
	TrafficWindow15m = "15m"
	TrafficWindow1h  = "1h"
	TrafficWindow24h = "24h"
	ObserveWindowAll = "all"
)

// NormalizeTrafficWindow validates and normalizes a rolling traffic window name.
// Empty input defaults to "1m".
func NormalizeTrafficWindow(raw string) (window string, duration time.Duration, stepSeconds int, err error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", TrafficWindow1m:
		return TrafficWindow1m, time.Minute, 5, nil
	case TrafficWindow15m:
		return TrafficWindow15m, 15 * time.Minute, 10, nil
	case TrafficWindow1h:
		return TrafficWindow1h, time.Hour, 60, nil
	case TrafficWindow24h:
		return TrafficWindow24h, 24 * time.Hour, 600, nil
	default:
		return "", 0, 0, fmt.Errorf("%w %q: expected 1m, 15m, 1h, or 24h", ErrInvalidWindow, raw)
	}
}

// NormalizeObserveWindow validates and normalizes an observability time window.
// It accepts 1m, 15m, 1h, 24h, and "all" (unbounded retained history).
// Empty input defaults to "1m".
func NormalizeObserveWindow(raw string) (window string, duration time.Duration, stepSeconds int, all bool, err error) {
	if strings.EqualFold(strings.TrimSpace(raw), ObserveWindowAll) {
		return ObserveWindowAll, 0, 600, true, nil
	}
	window, duration, stepSeconds, err = NormalizeTrafficWindow(raw)
	if err != nil {
		return "", 0, 0, false, fmt.Errorf("%w %q: expected 1m, 15m, 1h, 24h, or all", ErrInvalidWindow, raw)
	}
	return window, duration, stepSeconds, false, nil
}

// TrafficSeriesRequest requests a multi-window traffic rate series.
type TrafficSeriesRequest struct {
	Window string `json:"window,omitempty"`
}

// TrafficSeriesPoint represents one time-aligned throughput sample bucket.
type TrafficSeriesPoint struct {
	Timestamp         time.Time `json:"timestamp"`
	UploadBPS         uint64    `json:"upload_bps"`
	DownloadBPS       uint64    `json:"download_bps"`
	DirectUploadBPS   uint64    `json:"direct_upload_bps"`
	DirectDownloadBPS uint64    `json:"direct_download_bps"`
	ProxyUploadBPS    uint64    `json:"proxy_upload_bps"`
	ProxyDownloadBPS  uint64    `json:"proxy_download_bps"`
	ActiveConnections int64     `json:"active_connections"`
	Incomplete        bool      `json:"incomplete,omitzero"`
}

// TrafficSeriesResponse contains a multi-window traffic rate series and totals.
type TrafficSeriesResponse struct {
	Schema            int                  `json:"schema"`
	Window            string               `json:"window"`
	StepSeconds       int                  `json:"step_seconds"`
	ObservedAt        time.Time            `json:"observed_at"`
	UploadBytes       uint64               `json:"upload_bytes"`
	DownloadBytes     uint64               `json:"download_bytes"`
	UploadRateBPS     uint64               `json:"upload_rate_bps"`
	DownloadRateBPS   uint64               `json:"download_rate_bps"`
	PeakUploadBPS     uint64               `json:"peak_upload_bps"`
	PeakDownloadBPS   uint64               `json:"peak_download_bps"`
	ActiveConnections int64                `json:"active_connections"`
	TotalConnections  int64                `json:"total_connections"`
	Series            []TrafficSeriesPoint `json:"series"`
}

// TrafficCounters contains cumulative payload bytes for both directions.
type TrafficCounters struct {
	UploadBytes   uint64 `json:"upload_bytes"`
	DownloadBytes uint64 `json:"download_bytes"`
}

type TrafficHistory struct {
	UploadBytesPerSecond   []uint64 `json:"upload_bytes_per_second"`
	DownloadBytesPerSecond []uint64 `json:"download_bytes_per_second"`
	IncompleteSamples      []bool   `json:"incomplete_samples,omitempty"` // Aligned with both directions; omitted when all are complete.
}

// TrafficStats describes traffic for which connection lifetimes are not tracked.
type TrafficStats struct {
	TrafficCounters
	History TrafficHistory `json:"history"`
}

// PathStats contains cumulative counters and recent traffic history. Process
// totals survive detail retirement; individual paths reset after retirement.
type PathStats struct {
	ActiveConnections int64 `json:"active_connections"`
	TotalConnections  int64 `json:"total_connections"`
	TrafficCounters
	History TrafficHistory `json:"history"`
}
