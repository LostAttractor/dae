// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
)

const (
	DefaultFlowHistorySize    = 0
	MaxFlowHistorySize        = 131072
	DefaultKeylogMaxFileMB    = 32
	MaxKeylogMaxFileMB        = 1024
	DefaultKeylogMaxBackups   = 2
	MaxKeylogMaxBackups       = 32
	DefaultKeylogMaxAgeDays   = 1
	MaxKeylogMaxAgeDays       = 365
	DefaultKeylogRingCapacity = 4096
	MaxKeylogRingCapacity     = 65536
)

var DefaultKeylogLegs = []string{"mitm_downstream", "mitm_upstream", "proxy_outbound"}

// Observability configures runtime flow telemetry, GeoIP lookup, and TLS key logging.
type Observability struct {
	Enabled          bool                `mapstructure:"enabled" default:"true"`
	GeoIP            ObservabilityGeoIP  `mapstructure:"geoip"`
	FlowHistorySize  int                 `mapstructure:"flow_history_size" default:"0"`
	KernelFlowEvents bool                `mapstructure:"kernel_flow_events" default:"true"`
	Keylog           ObservabilityKeylog `mapstructure:"keylog"`
}

type ObservabilityGeoIP struct {
	MMDB         string `mapstructure:"mmdb"`
	ASNMMDB      string `mapstructure:"asn_mmdb"`
	AutoDiscover bool   `mapstructure:"auto_discover" default:"true"`
}

type ObservabilityKeylog struct {
	Enabled      bool     `mapstructure:"enabled" default:"false"`
	Legs         []string `mapstructure:"legs" default:"mitm_downstream,mitm_upstream,proxy_outbound"`
	File         string   `mapstructure:"file"`
	MaxFileMB    int      `mapstructure:"max_file_mb" default:"32"`
	MaxBackups   int      `mapstructure:"max_backups" default:"2"`
	MaxAgeDays   int      `mapstructure:"max_age_days" default:"1"`
	RingCapacity int      `mapstructure:"ring_capacity" default:"4096"`
}

// DefaultObservability permits on-demand flow observation without a server history.
func DefaultObservability() Observability {
	return Observability{
		Enabled: true,
		GeoIP: ObservabilityGeoIP{
			AutoDiscover: true,
		},
		FlowHistorySize:  DefaultFlowHistorySize,
		KernelFlowEvents: true,
		Keylog: ObservabilityKeylog{
			Enabled:      false,
			Legs:         slices.Clone(DefaultKeylogLegs),
			MaxFileMB:    DefaultKeylogMaxFileMB,
			MaxBackups:   DefaultKeylogMaxBackups,
			MaxAgeDays:   DefaultKeylogMaxAgeDays,
			RingCapacity: DefaultKeylogRingCapacity,
		},
	}
}

// EffectiveMITMInspect keeps the configured scope inactive while Moon is off.
func (c *Config) EffectiveMITMInspect() MITMInspect {
	inspect := c.MITM.Inspect
	inspect.Enabled = inspect.Enabled && c.Observability.Enabled
	return inspect
}

func (o *Observability) Validate() error {
	if o.FlowHistorySize < 0 || o.FlowHistorySize > MaxFlowHistorySize {
		return fmt.Errorf("observability.flow_history_size: must be between 0 and %d", MaxFlowHistorySize)
	}
	if err := validatePathLiteral("observability.geoip.mmdb", o.GeoIP.MMDB); err != nil {
		return err
	}
	if err := validatePathLiteral("observability.geoip.asn_mmdb", o.GeoIP.ASNMMDB); err != nil {
		return err
	}
	if err := validatePathLiteral("observability.keylog.file", o.Keylog.File); err != nil {
		return err
	}
	legs, err := normalizeKeylogLegs(o.Keylog.Legs)
	if err != nil {
		return err
	}
	o.Keylog.Legs = legs
	if o.Keylog.MaxFileMB < 1 || o.Keylog.MaxFileMB > MaxKeylogMaxFileMB {
		return fmt.Errorf("observability.keylog.max_file_mb: must be between 1 and %d", MaxKeylogMaxFileMB)
	}
	if o.Keylog.MaxBackups < 0 || o.Keylog.MaxBackups > MaxKeylogMaxBackups {
		return fmt.Errorf("observability.keylog.max_backups: must be between 0 and %d", MaxKeylogMaxBackups)
	}
	if o.Keylog.MaxAgeDays < 0 || o.Keylog.MaxAgeDays > MaxKeylogMaxAgeDays {
		return fmt.Errorf("observability.keylog.max_age_days: must be between 0 and %d", MaxKeylogMaxAgeDays)
	}
	if o.Keylog.RingCapacity < 0 || o.Keylog.RingCapacity > MaxKeylogRingCapacity {
		return fmt.Errorf("observability.keylog.ring_capacity: must be between 0 and %d", MaxKeylogRingCapacity)
	}
	return nil
}

func normalizeKeylogLegs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		leg := strings.ToLower(strings.TrimSpace(entry))
		if leg == "" {
			continue
		}
		switch leg {
		case "mitm_downstream", "mitm_upstream", "proxy_outbound", "dns_upstream":
		default:
			return nil, fmt.Errorf("observability.keylog.legs: invalid leg %q (expected mitm_downstream, mitm_upstream, proxy_outbound, or dns_upstream)", entry)
		}
		if !seen[leg] {
			seen[leg] = true
			out = append(out, leg)
		}
	}
	return out, nil
}

func validatePathLiteral(field, path string) error {
	if strings.ContainsFunc(path, unicode.IsControl) {
		return fmt.Errorf("%s: path must not contain control characters", field)
	}
	return nil
}
