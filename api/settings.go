// SPDX-License-Identifier: AGPL-3.0-only

package api

import "time"

type SelectorNode struct {
	Health    NodeHealth  `json:"health"`
	ID        string      `json:"id"`
	Name      string      `json:"name"`
	Egress    *NodeEgress `json:"egress,omitempty"`
	Healthy   bool        `json:"healthy"` // Runtime readiness; render Health for the latest observation.
	Checking  bool        `json:"checking"`
	Tested    bool        `json:"tested"`
	Tracking  bool        `json:"tracking"`
	CheckedAt time.Time   `json:"checked_at,omitzero"`
	LatencyMS *float64    `json:"latency_ms,omitempty"`
}

type SelectorState struct {
	Name           string                  `json:"name"`
	DefaultNodeID  string                  `json:"default_node_id,omitempty"`
	NodeID         string                  `json:"node_id"`
	Overridden     bool                    `json:"overridden"`
	SavedSelection *SavedSelectorSelection `json:"saved_selection,omitempty"`
	TrackAll       bool                    `json:"track_all"`
	Nodes          []SelectorNode          `json:"nodes"`
}

// SavedSelectorSelection remains visible while the actual node uses a fallback.
type SavedSelectorSelection struct {
	Name   string `json:"name"`
	Status string `json:"status"` // matched, missing or ambiguous
}

type ClientSetState struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Joined      bool   `json:"joined"`
}

type MITMState struct {
	Enabled  bool  `json:"enabled"`
	Override *bool `json:"override"`
	// Default is the router configuration for this device, which applies when
	// Override is null and again after the override is cleared.
	Default       bool   `json:"default"`
	CAFingerprint string `json:"ca_fingerprint"`
}

type DeviceState struct {
	SourceIP string           `json:"source_ip"`
	MAC      string           `json:"mac"`
	Sets     []ClientSetState `json:"sets"`
	MITM     *MITMState       `json:"mitm,omitempty"`
}

type SelectorsResponse struct {
	Selectors    []SelectorState `json:"selectors"`
	AdminEnabled bool            `json:"admin_enabled"`
	// AuthMode is user_key or admin_key (Bearer/session), lan (verified direct LAN), or unix.
	AuthMode string `json:"auth_mode"`
}
type SelectNodeRequest struct {
	NodeID string `json:"node_id"`
}

type SetMITMRequest struct {
	Enabled *bool `json:"enabled"`
}
type Certificate struct {
	Name               string   `json:"name"`
	Fingerprint        string   `json:"fingerprint"`
	MITMTestGeneration string   `json:"mitm_test_generation,omitempty"`
	MITMTestOrigins    []string `json:"mitm_test_origins,omitempty"`
}

// Session describes a browser login; its credential is an HttpOnly cookie.
type Session struct {
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
}

type SessionContext struct {
	AuthMode          string          `json:"auth_mode"`
	AdminEnabled      bool            `json:"admin_enabled"`
	Features          SessionFeatures `json:"features"`
	ObserveCacheScope string          `json:"observe_cache_scope,omitempty"`
}

// SessionFeatures lists optional APIs available to the caller.
type SessionFeatures struct {
	Moon bool `json:"moon"`
}
