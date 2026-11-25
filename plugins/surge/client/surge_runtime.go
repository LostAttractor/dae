// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"fmt"
	"strings"
	"time"

	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
)

func renderSurgeRuntimesTheme(runtimes []surgeapi.SurgeRuntimeStatus, theme clitable.Theme) string {
	var blocks []string
	for _, runtime := range runtimes {
		backend := terminaltext.Line(runtime.Backend)
		lines := []string{
			theme.Section(fmt.Sprintf("Surge runtime (%s: %s)", terminaltext.Line(runtime.Instance), backend)),
		}
		n := runtime.NodeJS
		if n == nil {
			if backend != "" {
				lines = append(lines, fmt.Sprintf("%s  %s %s", theme.Dim("Backend"), backend, theme.Dim("(in-process)")))
			}
			blocks = append(blocks, strings.Join(lines, "\n"))
			continue
		}
		errorsPart := fmt.Sprintf("errors %d", n.StartFailures)
		if n.StartFailures > 0 {
			errorsPart = theme.Warn(errorsPart)
		}
		workerParts := []string{
			fmt.Sprintf("%d active, %d idle / %d limit (idle timeout %gs)", n.Active, n.Idle, n.Limit, n.IdleTimeoutSeconds),
			fmt.Sprintf("pool: started %d, reused %d, %s", n.Started, n.Reused, errorsPart),
			fmt.Sprintf("retired: %d idle, %d failed", n.IdleReaped, n.Discarded),
		}
		lines = append(lines, theme.WrapParts(theme.Dim("Workers")+"  ", "         ", workerParts, theme.Dim(" · "), nil)...)
		if n.MemorySampledWorkers == 0 && n.Active+n.Idle > 0 {
			lines = append(lines, fmt.Sprintf("%s   RSS/PSS unavailable (sampled 0/%d workers)", theme.Dim("Memory"), n.Active+n.Idle))
		} else {
			sampleAge := "-"
			if !n.MemorySampledAt.IsZero() {
				sampleAge = max(0, time.Since(n.MemorySampledAt)).Round(time.Second).String() + " ago"
			}
			lines = append(lines, fmt.Sprintf("%s   RSS %.1f MiB · PSS %.1f MiB (sampled %d/%d workers, %s)",
				theme.Dim("Memory"),
				float64(n.RSSBytes)/(1<<20), float64(n.PSSBytes)/(1<<20),
				n.MemorySampledWorkers, n.Active+n.Idle, sampleAge))
		}
		oomPart := fmt.Sprintf("OOM kills %d", n.CgroupOOMKills)
		if n.CgroupOOMKills > 0 {
			oomPart = theme.Error(oomPart)
		}
		if n.CgroupUnavailableReason != "" {
			lines = append(lines, theme.Dim("Cgroup")+"   "+theme.Warn("Degraded: only V8 old space is capped"))
		} else if n.CgroupSampledAt.IsZero() {
			if n.CgroupMemoryLimitBytes > 0 {
				lines = append(lines, fmt.Sprintf("%s   sample unavailable (limit %.1f MiB)", theme.Dim("Cgroup"), float64(n.CgroupMemoryLimitBytes)/(1<<20)))
			} else {
				lines = append(lines, fmt.Sprintf("%s   sample unavailable", theme.Dim("Cgroup")))
			}
		} else if n.CgroupMemoryLimitBytes > 0 {
			lines = append(lines, fmt.Sprintf("%s   %.1f / %.1f MiB (peak %.1f MiB, %s, sampled %s ago)",
				theme.Dim("Cgroup"),
				float64(n.CgroupMemoryBytes)/(1<<20), float64(n.CgroupMemoryLimitBytes)/(1<<20),
				float64(n.CgroupMemoryPeakBytes)/(1<<20), oomPart,
				max(0, time.Since(n.CgroupSampledAt)).Round(time.Second)))
		} else {
			lines = append(lines, fmt.Sprintf("%s   %.1f MiB (peak %.1f MiB, %s, sampled %s ago)",
				theme.Dim("Cgroup"),
				float64(n.CgroupMemoryBytes)/(1<<20),
				float64(n.CgroupMemoryPeakBytes)/(1<<20), oomPart,
				max(0, time.Since(n.CgroupSampledAt)).Round(time.Second)))
		}
		blocks = append(blocks, strings.Join(lines, "\n"))
	}
	return strings.Join(blocks, "\n\n")
}
