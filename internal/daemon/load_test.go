// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"testing"

	"github.com/daeuniverse/dae/config"
)

func TestSameControlConfigKernelLogging(t *testing.T) {
	for _, tc := range []struct {
		before, after string
		want          bool
	}{
		{"info", "warning", false},
		{"warning", "error", true},
		{"info", "debug", true},
		{"debug", "trace", true},
		{"trace", "info", true},
		{"error", "info", false},
		{"", "INFO", true},
		{"invalid", "info", true},
	} {
		a := &config.Config{Global: config.Global{LogLevel: tc.before}}
		b := &config.Config{Global: config.Global{LogLevel: tc.after}}
		if got := sameControlConfig(a, b); got != tc.want {
			t.Errorf("same plane for %q -> %q: got %v, want %v", tc.before, tc.after, got, tc.want)
		}
	}
}

func TestSameControlConfigIgnoresObservability(t *testing.T) {
	a := &config.Config{}
	b := &config.Config{Observability: config.DefaultObservability()}
	b.Observability.KernelFlowEvents = true
	b.Observability.GeoIP.MMDB = "geo.mmdb"
	b.Observability.Keylog.Enabled = true
	if !sameControlConfig(a, b) {
		t.Fatal("observability-only changes require a new routing plane")
	}
}
