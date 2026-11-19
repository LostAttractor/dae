// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"fmt"
	"strings"
	"time"

	"github.com/daeuniverse/dae/pkg/terminaltext"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
)

func renderSurgeRuntimes(runtimes []surgeapi.SurgeRuntimeStatus) string {
	var blocks []string
	for _, runtime := range runtimes {
		lines := []string{
			surgeSection(fmt.Sprintf("Surge runtime (%s: %s)", terminaltext.Line(runtime.Instance), terminaltext.Line(runtime.Backend))),
		}
		n := runtime.NodeJS
		if n != nil {
			lines = append(lines, fmt.Sprintf(
				"Workers  %d active, %d idle / %d limit (idle timeout %gs) · pool: started %d, reused %d, errors %d · retired: %d idle, %d failed",
				n.Active, n.Idle, n.Limit, n.IdleTimeoutSeconds,
				n.Started, n.Reused, n.StartFailures, n.IdleReaped, n.Discarded,
			))
			if n.MemorySampledWorkers == 0 && n.Active+n.Idle > 0 {
				lines = append(lines, fmt.Sprintf("Memory   RSS/PSS unavailable (sampled 0/%d workers)", n.Active+n.Idle))
			} else {
				sampleAge := "-"
				if !n.MemorySampledAt.IsZero() {
					sampleAge = max(0, time.Since(n.MemorySampledAt)).Round(time.Second).String() + " ago"
				}
				lines = append(lines, fmt.Sprintf("Memory   RSS %.1f MiB · PSS %.1f MiB (sampled %d/%d workers, %s)",
					float64(n.RSSBytes)/(1<<20), float64(n.PSSBytes)/(1<<20),
					n.MemorySampledWorkers, n.Active+n.Idle, sampleAge))
			}
			if n.CgroupSampledAt.IsZero() {
				lines = append(lines, fmt.Sprintf("Cgroup   sample unavailable (limit %.1f MiB)", float64(n.CgroupMemoryLimitBytes)/(1<<20)))
			} else {
				lines = append(lines, fmt.Sprintf("Cgroup   %.1f / %.1f MiB (peak %.1f MiB, OOM kills %d, sampled %s ago)",
					float64(n.CgroupMemoryBytes)/(1<<20), float64(n.CgroupMemoryLimitBytes)/(1<<20),
					float64(n.CgroupMemoryPeakBytes)/(1<<20), n.CgroupOOMKills,
					max(0, time.Since(n.CgroupSampledAt)).Round(time.Second)))
			}
		}
		blocks = append(blocks, strings.Join(lines, "\n"))
	}
	return strings.Join(blocks, "\n\n")
}
