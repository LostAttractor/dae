// SPDX-License-Identifier: AGPL-3.0-only

package api

import "time"

const (
	TrafficHistoryInterval    = 5 * time.Second
	TrafficHistorySampleCount = 12
)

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
