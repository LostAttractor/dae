// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"slices"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/membuffer"
)

const (
	DefaultInspectMaxBodyBytes int64 = 64 << 10 // 64 KiB
	MaxInspectMaxBodyBytes     int64 = 4 << 20  // 4 MiB hard cap
	maxInspectorBudgetCap      int64 = 32 << 20 // 32 MiB sub-budget ceiling
)

// InspectConfig controls selective L7 HTTP/HTTPS inspection independent of
// plugins. It can be updated dynamically on a live Host via SetInspect.
type InspectConfig struct {
	Enabled       bool
	Scope         plugin.Scope
	CaptureBody   bool
	MaxBodyBytes  int64
	RedactHeaders bool
}

// DefaultInspectConfig returns safe inspection defaults: disabled, metadata
// only, sensitive headers redacted, and 64 KiB body cap.
func DefaultInspectConfig() InspectConfig {
	return InspectConfig{
		Enabled:       false,
		CaptureBody:   false,
		MaxBodyBytes:  DefaultInspectMaxBodyBytes,
		RedactHeaders: true,
	}
}

func normalizeInspectConfig(cfg InspectConfig) InspectConfig {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultInspectMaxBodyBytes
	}
	if cfg.MaxBodyBytes > MaxInspectMaxBodyBytes {
		cfg.MaxBodyBytes = MaxInspectMaxBodyBytes
	}
	if len(cfg.Scope) > 0 {
		cloned := make(plugin.Scope, len(cfg.Scope))
		for i, rule := range cfg.Scope {
			rule.Ports = slices.Clone(rule.Ports)
			cloned[i] = rule
		}
		cfg.Scope = cloned
	} else {
		cfg.Scope = nil
	}
	return cfg
}

func newInspectorBudget(bufferMemoryLimit int64) *membuffer.Budget {
	if bufferMemoryLimit <= 0 {
		bufferMemoryLimit = DefaultBufferMemoryLimit
	}
	limit := min(maxInspectorBudgetCap, bufferMemoryLimit/4)
	if limit <= 0 {
		limit = 1
	}
	return membuffer.NewBudget(limit)
}

// SetInspect atomically updates the runtime L7 inspection policy on h.
func (h *Host) SetInspect(cfg InspectConfig) {
	if h == nil {
		return
	}
	normalized := normalizeInspectConfig(cfg)
	for {
		current := h.inspect.Load()
		if current != nil && inspectConfigEqual(current, &normalized) || h.inspect.CompareAndSwap(current, &normalized) {
			return
		}
	}
}

// Inspect returns a copy of the current runtime L7 inspection configuration.
func (h *Host) Inspect() InspectConfig {
	if h == nil {
		return DefaultInspectConfig()
	}
	cur := h.inspect.Load()
	if cur == nil {
		return DefaultInspectConfig()
	}
	return normalizeInspectConfig(*cur)
}

// InspectBudgetStatus reports memory usage of the dedicated inspector body sub-budget.
func (h *Host) InspectBudgetStatus() membuffer.Status {
	if h == nil || h.inspectBudget == nil {
		return membuffer.Status{}
	}
	return h.inspectBudget.Status()
}

func inspectConfigEqual(a, b *InspectConfig) bool {
	var ca, cb InspectConfig
	if a != nil {
		ca = *a
	} else {
		ca = DefaultInspectConfig()
	}
	if b != nil {
		cb = *b
	} else {
		cb = DefaultInspectConfig()
	}
	if ca.Enabled != cb.Enabled ||
		ca.CaptureBody != cb.CaptureBody ||
		ca.MaxBodyBytes != cb.MaxBodyBytes ||
		ca.RedactHeaders != cb.RedactHeaders ||
		len(ca.Scope) != len(cb.Scope) {
		return false
	}
	for i := range ca.Scope {
		if ca.Scope[i].Host != cb.Scope[i].Host ||
			ca.Scope[i].Exclude != cb.Scope[i].Exclude ||
			!slices.Equal(ca.Scope[i].Ports, cb.Scope[i].Ports) {
			return false
		}
	}
	return true
}
