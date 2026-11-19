// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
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
	trafficLabelWidth  = 52
	trafficTotalSuffix = " (total)"
)

func trafficRateCell(average, maximum uint64) clitable.Cell {
	averageValue, averageUnit := formatBitRateParts(average)
	maximumValue, maximumUnit := formatBitRateParts(maximum)
	if averageUnit == maximumUnit {
		averageUnit = ""
	}
	return clitable.Parts(averageValue+averageUnit, "/", maximumValue+maximumUnit)
}

func hasTraffic(value api.PathStats) bool {
	return value.ActiveConnections > 0 || value.UploadBytes > 0 || value.DownloadBytes > 0
}

func hasRecentTraffic(value api.PathStats) bool {
	return trafficMaximum(value.History.UploadBytesPerSecond) > 0 || trafficMaximum(value.History.DownloadBytesPerSecond) > 0
}

func trafficRow(label string, value api.PathStats) table.Row {
	row := table.Row{label,
		"-", "-", "-", "-", formatBytes(value.UploadBytes), formatBytes(value.DownloadBytes)}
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
	label := strings.Join(strings.Fields(nodeLabel(node, index)), " ")
	return colorSelected(label, slices.Contains(group.SelectedNodeIDs[:], node.ID))
}

func truncateTrafficLabel(label string, width int) string {
	if text.StringWidthWithoutEscSequences(label) > width {
		if name, _, ok := strings.Cut(label, trafficTotalSuffix); ok {
			return truncateStatusCell(name, width-len(trafficTotalSuffix)) + trafficTotalSuffix
		}
	}
	return truncateStatusCell(label, width)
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

func trafficShareValues(value api.PathStats, mode trafficMode, incomplete []bool) (up, down float64) {
	if mode != trafficRecent {
		return float64(value.UploadBytes), float64(value.DownloadBytes)
	}
	// All histories share the same sample windows, so the sums give the
	// average rate ratio without truncating sub-byte averages to zero.
	for _, rate := range completeTrafficSamples(value.History.UploadBytesPerSecond, incomplete) {
		up += float64(rate)
	}
	for _, rate := range completeTrafficSamples(value.History.DownloadBytesPerSecond, incomplete) {
		down += float64(rate)
	}
	return up, down
}

func renderTraffic(snapshot *api.StatusSnapshot, mode trafficMode) string {
	shareLabel := "TOTAL % ↑/↓"
	include := hasTraffic
	if mode == trafficRecent {
		shareLabel, include = "1M % ↑/↓", hasRecentTraffic
	}
	header := table.Row{"GROUP / DIALER", "UPLOAD 1M", "DOWNLOAD 1M",
		clitable.Parts("AVG", "/", "MAX ↑"), clitable.Parts("AVG", "/", "MAX ↓"), "TOTAL ↑", "TOTAL ↓", shareLabel}
	incomplete := snapshot.Stats.History.IncompleteSamples
	totalUp, totalDown := trafficShareValues(snapshot.Stats, mode, incomplete)
	row := func(label string, value api.PathStats) table.Row {
		up, down := trafficShareValues(value, mode, incomplete)
		return append(trafficRow(label, value), clitable.Parts(formatShare(up, totalUp), "/", formatShare(down, totalDown)))
	}
	rows := []table.Row{row(colorize("ALL", text.Bold), snapshot.Stats)}
	if direct := snapshot.KernelDirect; direct != nil {
		rows = append(rows, row(colorize("Kernel direct", text.Bold), api.PathStats{TrafficCounters: direct.TrafficCounters, History: direct.History}))
	}
	for _, group := range snapshot.Groups {
		if mode != trafficVerbose && !include(group.Stats) {
			continue
		}
		if group.TargetKind == "builtin" {
			label := group.Name
			if label == "direct" {
				label = "direct (userspace)"
			}
			rows = append(rows, row(colorize(label, text.Bold), group.Stats))
			continue
		}
		var nodes []int
		for i, node := range group.Nodes {
			if mode == trafficVerbose || include(node.Stats) || mode == trafficOrdinary && slices.Contains(group.SelectedNodeIDs[:], node.ID) {
				nodes = append(nodes, i)
			}
		}
		name := strings.Join(strings.Fields(group.Name), " ")
		label := colorize(truncateStatusCell(name, trafficLabelWidth-len(trafficTotalSuffix)), text.Bold) + trafficTotalSuffix
		if mode != trafficVerbose && len(nodes) == 1 {
			if remaining := trafficLabelWidth - text.StringWidthWithoutEscSequences(label) - len(" []"); remaining > 0 {
				label += " [" + truncateStatusCell(trafficNodeLabel(group, nodes[0]), remaining) + "]"
			}
			nodes = nil
		}
		rows = append(rows, row(label, group.Stats))
		for _, index := range nodes {
			rows = append(rows, row("  "+trafficNodeLabel(group, index), group.Nodes[index].Stats))
		}
	}
	configs := []table.ColumnConfig{
		{Number: 1, WidthMax: trafficLabelWidth, WidthMaxEnforcer: truncateTrafficLabel},
	}
	width := getStatusTerminalWidth()
	if mode == trafficVerbose {
		return renderStatusTable(header, rows, configs, width)
	}
	rendered := renderStatusTable(header, rows, configs, 0)
	if width == 0 || text.LongestLineLen(rendered) <= width {
		return rendered
	}
	// Keep both trends and lifetime totals when the rate columns do not fit.
	for i := range rows {
		rows[i] = slices.Delete(rows[i], 3, 5)
	}
	header = slices.Delete(header, 3, 5)
	compactWidth := text.LongestLineLen(renderStatusTable(header, rows, configs, 0))
	if compactWidth > width {
		labelWidth := len("GROUP / DIALER")
		for _, row := range rows {
			labelWidth = max(labelWidth, text.StringWidthWithoutEscSequences(row[0].(string)))
		}
		configs[0].WidthMax = max(len("direct (userspace)"), min(trafficLabelWidth, labelWidth)-(compactWidth-width))
	}
	return renderStatusTable(header, rows, configs, width)
}

func printTraffic(out io.Writer, snapshot *api.StatusSnapshot, mode trafficMode) {
	fmt.Fprintf(out, "\nTraffic:\n%s\n", renderTraffic(snapshot, mode))
}
