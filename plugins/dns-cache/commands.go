// SPDX-License-Identifier: AGPL-3.0-only

package dnscache

import (
	"fmt"
	"math/bits"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"
)

// Report is the JSON-serializable status snapshot returned by (*Cache).Report.
type Report struct {
	Entries     int    `json:"entries"`
	Limit       int    `json:"limit"`
	Bytes       int    `json:"bytes"`
	MemoryLimit int    `json:"memory_limit"`
	Hits        uint64 `json:"hits"`
	Misses      uint64 `json:"misses"`
}

// Commands provides the dns-cache status subcommand for `dae plugins dns-cache`.
func Commands(services plugincli.Services) []*cobra.Command {
	return []*cobra.Command{newStatusCommand(services.Status)}
}

func newStatusCommand(fetch plugincli.StatusSource) *cobra.Command {
	command := plugincli.NewStatusCommand[Report](fetch, func(cmd *cobra.Command, _ api.PluginStatus, instances []plugincli.DecodedInstance[Report], theme clitable.Theme) error {
		rendered, err := renderCacheStatus(instances, theme)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), rendered)
		return err
	})
	command.Short = "Show DNS cache occupancy, memory usage, and hit rate."
	command.Example = `  dae plugins dns-cache status
  dae plugins dns-cache status --json
  dae plugins --instance dns-cache dns-cache status`
	return command
}

func renderCacheStatus(instances []plugincli.DecodedInstance[Report], theme clitable.Theme) (string, error) {
	var caches []plugincli.DecodedInstance[Report]
	for _, inst := range instances {
		if inst.Status.Type == "dns-cache" || inst.Status.Type == "" {
			caches = append(caches, inst)
		}
	}
	if len(caches) == 0 {
		return "DNS cache: no configured instances", nil
	}

	singleInst := ""
	if len(caches) == 1 && caches[0].Status.ID != "" {
		singleInst = terminaltext.Line(caches[0].Status.ID)
	}

	var cols []clitable.Column
	if singleInst == "" {
		cols = append(cols, clitable.Column{Header: "INSTANCE", Align: text.AlignLeft, MinWidth: 10, HardMinWidth: 8})
	}
	cols = append(cols,
		clitable.Column{Header: "STATE", Align: text.AlignLeft, HardMinWidth: 8},
		clitable.Column{Header: "ENTRIES", Align: text.AlignLeft},
		clitable.Column{Header: "MEMORY", Align: text.AlignLeft},
		clitable.Column{Header: "HITS/MISSES", Align: text.AlignLeft},
	)

	rows := make([]table.Row, 0, len(caches))
	for _, entry := range caches {
		inst := entry.Status
		stateText := terminaltext.Line(inst.State)
		if !inst.Enabled && !entry.HasDetails {
			if stateText == "" {
				stateText = "disabled"
			}
			var row table.Row
			if singleInst == "" {
				row = append(row, terminaltext.Line(inst.ID))
			}
			row = append(row, theme.Dim(stateText), "-", "-", "-")
			rows = append(rows, row)
			continue
		}
		if !entry.HasDetails {
			return "", fmt.Errorf("plugins.%s: DNS cache status unavailable; plugin details require administrator access", inst.ID)
		}
		rep := entry.Report
		if stateText == "" {
			stateText = "active"
		}
		var stateCell any
		switch strings.ToLower(stateText) {
		case "active", "running", "loaded":
			stateCell = theme.OK(stateText)
		case "disabled", "inactive":
			stateCell = theme.Dim(stateText)
		case "error", "failed":
			stateCell = theme.Error(stateText)
		default:
			stateCell = theme.Warn(stateText)
		}
		entriesCell := clitable.Slash(fmt.Sprint(rep.Entries), fmt.Sprint(rep.Limit))
		if rep.Limit > 0 {
			entriesCell = entriesCell.WithParen(fmt.Sprintf("%.1f%%", float64(rep.Entries)*100/float64(rep.Limit)))
		}
		memCell := clitable.Slash(formatIECBytes(int64(rep.Bytes)), formatIECBytes(int64(rep.MemoryLimit)))
		if rep.MemoryLimit > 0 {
			memCell = memCell.WithParen(fmt.Sprintf("%.1f%%", float64(rep.Bytes)*100/float64(rep.MemoryLimit)))
		}
		hitsCell := clitable.Slash(fmt.Sprint(rep.Hits), fmt.Sprint(rep.Misses))
		if total := rep.Hits + rep.Misses; total > 0 {
			hitsCell = hitsCell.WithParen(fmt.Sprintf("%.1f%% hit", float64(rep.Hits)*100/float64(total)))
		}
		var row table.Row
		if singleInst == "" {
			row = append(row, terminaltext.Line(inst.ID))
		}
		row = append(row, stateCell, entriesCell, memCell, hitsCell)
		rows = append(rows, row)
	}

	title := "DNS cache"
	if singleInst != "" {
		title = fmt.Sprintf("DNS cache (%s)", singleInst)
	}
	return theme.Section(title) + "\n" + theme.AdaptiveTable(cols, rows), nil
}

func formatIECBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := [...]string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	power := (bits.Len64(uint64(n)) - 1) / 10
	size := float64(n) / float64(uint64(1)<<(10*power))
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", size), "0"), ".") + " " + units[power]
}
