/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package api

import "time"

const StatusSchemaVersion = 19

type NetworkValues[T any] [NetworkTypeCount]T

type StatusSnapshot struct {
	PluginStatus
	Schema                    int                      `json:"schema"`
	Version                   string                   `json:"version"`
	StartedAt                 time.Time                `json:"started_at"`
	Uptime                    time.Duration            `json:"uptime"` // Server-observed time since StartedAt, in nanoseconds.
	LastReloadAt              time.Time                `json:"last_reload_at"`
	Stats                     PathStats                `json:"stats"`
	KernelDirect              *TrafficStats            `json:"kernel_direct,omitempty"`
	DirectFallbackConnections int64                    `json:"direct_fallback_connections"`
	Networks                  NetworkValues[PathStats] `json:"networks"`
	Tables                    []TableUsage             `json:"tables"`
	Groups                    []GroupStatus            `json:"groups"`
}

// TableUsage describes a table or resource pool. Limit zero means no capacity limit.
type TableUsage struct {
	Name       string               `json:"name"`
	Scope      string               `json:"scope"`           // kernel or userspace
	OnFull     string               `json:"on_full"`         // evict, reject, omit, or unlimited
	Error      string               `json:"error,omitempty"` // nonempty means Used is unavailable
	Used       int64                `json:"used"`            // entries or resources; estimated bytes for domain-registry
	Limit      int64                `json:"limit"`           // capacity in the same units as Used
	Candidates int                  `json:"candidates,omitempty"`
	Pending    int                  `json:"pending,omitzero"` // desired kernel changes awaiting retry
	Breakdown  *TableUsageBreakdown `json:"breakdown,omitempty"`
	Alert      *TableAlert          `json:"alert,omitempty"`
}

// TableAlert reports the highest-priority current capacity or observation issue.
type TableAlert struct {
	Level   GroupHealth `json:"level"` // warning or degraded
	Message string      `json:"message"`
}

type TableUsageBreakdown struct {
	Pairs             int    `json:"pairs"`              // retained domain-IP pairs
	Domains           int    `json:"domains"`            // distinct retained domain names
	IPs               int    `json:"ips"`                // distinct retained IPs across all domains
	IPv4              int    `json:"ipv4"`               // distinct IPv4 addresses, not pairs
	IPv6              int    `json:"ipv6"`               // distinct IPv6 addresses, not pairs
	GC                uint64 `json:"gc"`                 // pairs removed by time-based GC; cumulative across reload
	IncompleteBuckets int    `json:"incomplete_buckets"` // active buckets with omitted pair history
	OmittedPairs      uint64 `json:"omitted_pairs"`      // cumulative pair omission events across reload
}

type GroupStatus struct {
	Health             GroupHealth              `json:"health"`
	Name               string                   `json:"name"`
	TargetKind         string                   `json:"target_kind"`
	Policy             string                   `json:"policy"`
	Critical           bool                     `json:"critical"`
	ChecksConnectivity bool                     `json:"checks_connectivity"`
	CheckAsync         bool                     `json:"check_async,omitempty"`
	Connectivity       GroupState               `json:"connectivity,omitempty"`
	Availability       GroupAvailability        `json:"availability"`
	Stats              PathStats                `json:"stats"`
	Networks           NetworkValues[PathStats] `json:"networks"`
	SelectedNodeIDs    NetworkValues[string]    `json:"selected_node_ids"`
	Nodes              []NodeStatus             `json:"nodes"`
}

type NodeStatus struct {
	Health             NodeHealth                         `json:"health"`
	Revision           uint64                             `json:"revision"`
	ObservedSessionSeq uint64                             `json:"observed_session_seq"`
	SessionDetail      *SessionStatus                     `json:"session_detail,omitempty"`
	Recovery           RecoverySnapshot                   `json:"recovery"`
	Failure            *FailureSnapshot                   `json:"failure,omitempty"`
	ID                 string                             `json:"id"`
	Name               string                             `json:"name"`
	Subtag             string                             `json:"subtag"`
	Protocol           string                             `json:"protocol"`
	Address            string                             `json:"address"`
	Annotation         *NodeAnnotationStatus              `json:"annotation,omitempty"`
	Egress             *NodeEgress                        `json:"egress,omitempty"`
	ChecksConnectivity bool                               `json:"checks_connectivity"`
	InitialCheckDone   bool                               `json:"-"`       // Current runtime only, for startup logs.
	Healthy            bool                               `json:"healthy"` // Runtime readiness; render Health for the latest observation.
	Dormant            bool                               `json:"dormant,omitzero"`
	ConfirmingFailure  bool                               `json:"confirming_failure"`
	Availability       Availability                       `json:"availability"`
	Latency            *LatencyStats                      `json:"latency,omitempty"`
	Selection          *SelectionStatus                   `json:"selection,omitempty"`
	Support            NetworkValues[NetworkSupportState] `json:"support"`
	Failing            NetworkValues[bool]                `json:"failing,omitzero"` // Confirmed networks whose latest probe failed; they serve nothing.
	Stats              PathStats                          `json:"stats"`
}

type SessionStatus struct {
	State            string      `json:"state"`
	Seq              uint64      `json:"seq"`
	ReadinessVersion uint64      `json:"readiness_version"`
	Resource         ResourceRef `json:"resource"`
	EpisodeID        uint64      `json:"episode_id"`
	Accepting        bool        `json:"accepting"`
	UsableCapacity   int         `json:"usable_capacity"`
	RecoveryRequired bool        `json:"recovery_required"`
}

type NodeAnnotationStatus struct {
	AddLatency          string `json:"add_latency,omitempty"`
	Priority            *int   `json:"priority,omitempty"`
	PriorityConditional bool   `json:"priority_conditional,omitempty"`
}

// NodeEgress describes the local socket to the first proxy. IPVersion is
// independent of Support, which describes the proxy's destination capabilities.
type NodeEgress struct {
	IPVersion int    `json:"ipversion"`
	Mark      uint32 `json:"mark"`
	Interface string `json:"interface,omitempty"`
}
