// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

type trafficMode uint8

const (
	trafficOrdinary trafficMode = iota
	trafficRecent
	trafficVerbose
)

const (
	trafficLabelWidth = 42
	trafficLabelMin   = 18
	trafficLabelSep   = " · "
)

func trafficRateCell(average, maximum uint64) clitable.Cell {
	averageValue, averageUnit := formatBitRateParts(average)
	maximumValue, maximumUnit := formatBitRateParts(maximum)
	if averageUnit == maximumUnit {
		averageUnit = ""
	}
	return clitable.Slash(averageValue+averageUnit, maximumValue+maximumUnit)
}

func hasTraffic(value api.PathStats) bool {
	return value.ActiveConnections > 0 || value.UploadBytes > 0 || value.DownloadBytes > 0
}

func hasRecentTraffic(value api.PathStats) bool {
	return trafficMaximum(value.History.UploadBytesPerSecond) > 0 || trafficMaximum(value.History.DownloadBytesPerSecond) > 0
}

func trafficRow(label string, value api.PathStats) table.Row {
	row := table.Row{label,
		"-", "-", "-", "-",
		clitable.WithParen(formatBytes(value.UploadBytes)), clitable.WithParen(formatBytes(value.DownloadBytes))}
	upload, download := value.History.UploadBytesPerSecond, value.History.DownloadBytesPerSecond
	if len(upload) > 0 {
		incomplete := value.History.IncompleteSamples
		completeUp := completeTrafficSamples(upload, incomplete)
		completeDown := completeTrafficSamples(download, incomplete)
		upMax, downMax := trafficMaximum(completeUp), trafficMaximum(completeDown)
		scale := max(upMax, downMax)
		row[1], row[2] = trafficSparkline(upload, scale, incomplete), trafficSparkline(download, scale, incomplete)
		if len(completeUp) > 0 {
			row[3], row[4] = trafficRateCell(trafficAverage(completeUp), upMax), trafficRateCell(trafficAverage(completeDown), downMax)
		}
	}
	return row
}

func trafficNodeLabel(group api.GroupStatus, index int) string {
	node := group.Nodes[index]
	label := terminaltext.Compact(nodeLabel(node, index))
	return colorSelected(label, slices.Contains(group.SelectedNodeIDs[:], node.ID))
}

func truncateTrafficLabel(label string, width int) string {
	if text.StringWidthWithoutEscSequences(label) <= width {
		return label
	}
	for _, sep := range []string{dim(trafficLabelSep), trafficLabelSep} {
		if groupPart, dialerPart, ok := strings.Cut(label, sep); ok {
			groupW := text.StringWidthWithoutEscSequences(groupPart)
			sepW := text.StringWidthWithoutEscSequences(sep)
			if groupW+sepW+2 <= width {
				return groupPart + sep + clitable.Truncate(dialerPart, width-groupW-sepW)
			}
			return clitable.Truncate(groupPart, width)
		}
	}
	return clitable.Truncate(label, width)
}

func completeTrafficSamples(values []uint64, incomplete []bool) []uint64 {
	if len(incomplete) == 0 {
		return values
	}
	complete := make([]uint64, 0, len(values))
	for i, value := range values {
		if i >= len(incomplete) || !incomplete[i] {
			complete = append(complete, value)
		}
	}
	return complete
}

func renderTrafficWithIdle(snapshot *api.StatusSnapshot, mode trafficMode) (string, []string) {
	include := hasTraffic
	if mode == trafficRecent {
		include = hasRecentTraffic
	}
	cols := []clitable.Column{
		{Header: "TARGET", Align: text.AlignLeft, MinWidth: trafficLabelMin, MaxWidth: trafficLabelWidth, Truncate: truncateTrafficLabel},
		{Header: "UP 1M", Align: text.AlignLeft},
		{Header: "DOWN 1M", Align: text.AlignLeft},
		{Header: clitable.Parts("AVG", "/", "MAX ↑"), Align: text.AlignLeft, DropGroup: 1},
		{Header: clitable.Parts("AVG", "/", "MAX ↓"), Align: text.AlignLeft, DropGroup: 1},
		{Header: "TOTAL ↑", Align: text.AlignLeft},
		{Header: "TOTAL ↓", Align: text.AlignLeft},
	}

	totalUp, totalDown := float64(snapshot.Stats.UploadBytes), float64(snapshot.Stats.DownloadBytes)
	row := func(label string, value api.PathStats) table.Row {
		r := trafficRow(label, value)
		r[5] = clitable.WithParen(formatBytes(value.UploadBytes), formatInlineShareValue(float64(value.UploadBytes), totalUp))
		r[6] = clitable.WithParen(formatBytes(value.DownloadBytes), formatInlineShareValue(float64(value.DownloadBytes), totalDown))
		return r
	}

	rows := []table.Row{trafficRow(colorize("ALL", text.Bold), snapshot.Stats)}
	if direct := snapshot.KernelDirect; direct != nil {
		rows = append(rows, row(colorize("direct (kernel)", text.Bold), api.PathStats{TrafficCounters: direct.TrafficCounters, History: direct.History}))
	}

	var idleGroups []string
	for _, group := range snapshot.Groups {
		if group.TargetKind == "builtin" {
			if mode != trafficVerbose && !include(group.Stats) {
				continue
			}
			label := group.Name
			if label == "direct" {
				label = "direct (userspace)"
			}
			rows = append(rows, row(colorize(label, text.Bold), group.Stats))
			continue
		}

		name := terminaltext.Compact(group.Name)
		if mode == trafficVerbose {
			hasAnyNodeTraffic := false
			for _, node := range group.Nodes {
				if hasTraffic(node.Stats) {
					hasAnyNodeTraffic = true
					break
				}
			}
			if !hasTraffic(group.Stats) && !hasAnyNodeTraffic {
				idleGroups = append(idleGroups, fmt.Sprintf("%s (%d)", name, len(group.Nodes)))
				continue
			}
			var shownNodes []int
			for i, node := range group.Nodes {
				if hasTraffic(node.Stats) || slices.Contains(group.SelectedNodeIDs[:], node.ID) {
					shownNodes = append(shownNodes, i)
				}
			}
			rows = append(rows, row(colorize(clitable.Truncate(name, trafficLabelWidth), text.Bold), group.Stats))
			idleCount := len(group.Nodes) - len(shownNodes)
			for i, index := range shownNodes {
				branch := "  ├ "
				if i == len(shownNodes)-1 && idleCount == 0 {
					branch = "  └ "
				}
				rows = append(rows, row(dim(branch)+trafficNodeLabel(group, index), group.Nodes[index].Stats))
			}
			if idleCount > 0 {
				rows = append(rows, row(dim(fmt.Sprintf("  └ %d idle", idleCount)), api.PathStats{}))
			}
			continue
		}

		if !include(group.Stats) {
			continue
		}
		var nodes []int
		for i, node := range group.Nodes {
			if include(node.Stats) || mode == trafficOrdinary && slices.Contains(group.SelectedNodeIDs[:], node.ID) {
				nodes = append(nodes, i)
			}
		}
		label := colorize(clitable.Truncate(name, trafficLabelWidth), text.Bold)
		if len(nodes) == 1 {
			nodeIdx := nodes[0]
			dialerName := terminaltext.Compact(nodeLabel(group.Nodes[nodeIdx], nodeIdx))
			if suffix, ok := strings.CutPrefix(dialerName, name+" "); ok {
				if remaining := trafficLabelWidth - text.StringWidthWithoutEscSequences(label) - 1; remaining > 0 {
					label += " " + dim(clitable.Truncate(suffix, remaining))
				}
			} else if dialerName != name {
				sepWidth := text.StringWidthWithoutEscSequences(trafficLabelSep)
				if remaining := trafficLabelWidth - text.StringWidthWithoutEscSequences(label) - sepWidth; remaining > 0 {
					label += dim(trafficLabelSep) + clitable.Truncate(trafficNodeLabel(group, nodeIdx), remaining)
				}
			}
			nodes = nil
		}
		rows = append(rows, row(label, group.Stats))
		for i, index := range nodes {
			branch := "  ├ "
			if i == len(nodes)-1 {
				branch = "  └ "
			}
			rows = append(rows, row(dim(branch)+trafficNodeLabel(group, index), group.Nodes[index].Stats))
		}
	}

	return statusTheme(getStatusTerminalWidth()).AdaptiveTable(cols, rows), idleGroups
}

func renderTraffic(snapshot *api.StatusSnapshot, mode trafficMode) string {
	tableStr, _ := renderTrafficWithIdle(snapshot, mode)
	return tableStr
}

func printTraffic(out io.Writer, snapshot *api.StatusSnapshot, mode trafficMode) {
	theme := statusTheme(getStatusTerminalWidth())
	tableStr, idleGroups := renderTrafficWithIdle(snapshot, mode)
	fmt.Fprintf(out, "\n%s\n%s\n", theme.Section("Traffic"), tableStr)
	if len(idleGroups) > 0 {
		for _, line := range theme.WrapParts(dim("Idle (0B): "), "           ", idleGroups, ", ", dim) {
			fmt.Fprintln(out, line)
		}
	}
}
