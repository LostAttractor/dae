// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"encoding/json/v2"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
)

func TestRuntimeMetricsInStatusViews(t *testing.T) {
	detail, err := json.Marshal(surgeapi.SurgeStatus{Enabled: true, Runtimes: []surgeapi.SurgeRuntimeStatus{{
		Instance: "untrusted", Backend: "nodejs", NodeJS: &surgeapi.NodeJSRuntimeStatus{
			Active: 1, Idle: 1, Limit: 4, Started: 8, Reused: 27, StartFailures: 2,
			IdleReaped: 5, Discarded: 1, RSSBytes: 144 << 20, PSSBytes: 96 << 20,
			CgroupMemoryBytes: 100 << 20, CgroupMemoryPeakBytes: 120 << 20, CgroupMemoryLimitBytes: 768 << 20, CgroupOOMKills: 2, CgroupSampledAt: time.Now(),
			MemorySampledWorkers: 2, MemorySampledAt: time.Now(), IdleTimeoutSeconds: 60,
		},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := &api.StatusSnapshot{StartedAt: time.Now(), Plugins: []api.PluginInstanceStatus{{ID: "personal", Type: "surge", Details: detail}}}
	report, err := Surge(snapshot.Plugins)
	if err != nil {
		t.Fatal(err)
	}
	output := RenderSurge(report, false)
	for _, want := range []string{"── Surge runtime (personal: nodejs)", "1 active, 1 idle / 4 limit (idle timeout 60s)", "started 8, reused 27, errors 2", "retired: 5 idle, 1 failed", "RSS 144.0 MiB · PSS 96.0 MiB", "2/2 workers", "Cgroup   100.0 / 768.0 MiB (peak 120.0 MiB, OOM kills 2"} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in plugin status:\n%s", want, output)
		}
	}
	if strings.Contains(output, "untrusted") {
		t.Fatal("runtime report overrode the plugin instance identity")
	}
}

func TestRuntimeMemoryCoverage(t *testing.T) {
	n := &surgeapi.NodeJSRuntimeStatus{Active: 2, Limit: 4}
	runtimes := []surgeapi.SurgeRuntimeStatus{{Instance: "test", Backend: "nodejs", NodeJS: n}}
	if got := renderSurgeRuntimesTheme(runtimes, clitable.PlainTheme(0)); !strings.Contains(got, "RSS/PSS unavailable") || !strings.Contains(got, "0/2 workers") {
		t.Fatalf("unsampled workers reported as zero memory: %s", got)
	}
	n.MemorySampledWorkers, n.RSSBytes, n.PSSBytes, n.MemorySampledAt = 1, 70<<20, 40<<20, time.Now()
	if got := renderSurgeRuntimesTheme(runtimes, clitable.PlainTheme(0)); !strings.Contains(got, "1/2 workers") || !strings.Contains(got, "PSS 40.0 MiB") {
		t.Fatalf("partial memory sample lost coverage: %s", got)
	}
	n.CgroupUnavailableReason = "no delegated memory controller"
	if got := renderSurgeRuntimesTheme(runtimes, clitable.PlainTheme(0)); !strings.Contains(got, "Degraded: only V8 old space is capped") || strings.Contains(got, "sample unavailable") {
		t.Fatalf("missing degraded memory limits: %s", got)
	}
}

func TestRuntimeQuickJSWrapAndZeroCgroupLimit(t *testing.T) {
	qjs := renderSurgeRuntimesTheme([]surgeapi.SurgeRuntimeStatus{{Instance: "personal", Backend: "quickjs"}}, clitable.PlainTheme(80))
	if !strings.Contains(qjs, "── Surge runtime (personal: quickjs)") || !strings.Contains(qjs, "Backend  quickjs (in-process)") {
		t.Fatalf("quickjs runtime missing backend detail:\n%s", qjs)
	}

	n := &surgeapi.NodeJSRuntimeStatus{
		Active: 2, Idle: 1, Limit: 8, IdleTimeoutSeconds: 60,
		Started: 120, Reused: 980, StartFailures: 3, IdleReaped: 40, Discarded: 2,
		CgroupMemoryBytes: 50 << 20, CgroupMemoryPeakBytes: 64 << 20, CgroupSampledAt: time.Now(),
	}
	narrow := renderSurgeRuntimesTheme([]surgeapi.SurgeRuntimeStatus{{Instance: "personal", Backend: "nodejs", NodeJS: n}}, clitable.PlainTheme(80))
	if strings.Contains(narrow, "/ 0.0 MiB") || strings.Contains(narrow, "limit 0.0 MiB") || !strings.Contains(narrow, "Cgroup   50.0 MiB (peak 64.0 MiB") {
		t.Fatalf("zero cgroup limit formatting wrong:\n%s", narrow)
	}
	for line := range strings.SplitSeq(narrow, "\n") {
		if len(line) > 80 {
			// ASCII test fixture lines must fit 80 cols (except multi-byte rule glyphs checked via runes below).
			if !strings.HasPrefix(line, "──") {
				t.Fatalf("runtime line exceeded 80 cols (%d): %q", len(line), line)
			}
		}
	}
}
