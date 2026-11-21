/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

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

func recentTimeline(group api.GroupStatus) string {
	theme := statusTheme(0)
	var timeline strings.Builder
	for _, state := range group.Availability.Recent.States {
		plain, glyph, style := ".", "○", theme.Dim
		switch state {
		case api.GroupHistoryAvailable:
			plain, glyph, style = "+", "●", theme.OK
		case api.GroupHistoryUnavailable:
			plain, glyph, style = "x", "●", theme.Error
		}
		if theme.Color {
			timeline.WriteString(style(glyph))
		} else {
			timeline.WriteString(plain)
		}
	}
	return timeline.String()
}

// Group by identity rather than display name, preserving the wire network order.
// Only confirmed capabilities and live selections need entries in this compact
// view. Unknown/unsupported networks without a selection are omitted.
func recentSelections(group api.GroupStatus) []string {
	if group.Policy == "random" {
		return []string{"random"}
	}
	var visible uint8
	for network, id := range group.SelectedNodeIDs {
		if id != "" || group.NetworkSupport(api.NetworkIndex(network)) == api.NetworkSupportConfirmed {
			visible |= 1 << network
		}
	}
	var selections []string
	remaining := visible
	for network, id := range group.SelectedNodeIDs {
		if remaining&(1<<network) == 0 {
			continue
		}
		var mask uint8
		for i, selected := range group.SelectedNodeIDs {
			if selected == id {
				mask |= 1 << i
			}
		}
		mask &= visible
		remaining &^= mask
		label := emptyDash(terminaltext.Compact(id))
		if index := slices.IndexFunc(group.Nodes, func(node api.NodeStatus) bool { return id != "" && node.ID == id }); index >= 0 {
			label = terminaltext.Compact(nodeLabel(group.Nodes[index], index))
		}
		label = colorSelected(label, id != "")
		if mask != visible {
			label = compactNetworksShort(mask) + ": " + label
		}
		selections = append(selections, label)
	}
	if len(selections) == 0 {
		return []string{"-"}
	}
	return selections
}

func recentSwitches(group api.GroupStatus, theme clitable.Theme) string {
	sw := group.Availability.Switches
	if sw.Recent24h == 0 {
		if !group.Availability.Seen || group.Policy == "fixed" || group.Policy == "random" || group.Policy == "" {
			return "-"
		}
		return theme.Dim("0")
	}
	if sw.Failovers24h > 0 {
		textValue := fmt.Sprintf("%d fail", sw.Failovers24h)
		if sw.Recent24h > sw.Failovers24h {
			textValue = fmt.Sprintf("%d (%d fail)", sw.Recent24h, sw.Failovers24h)
		}
		return theme.Warn(textValue)
	}
	if sw.ManualSwitches24h == sw.Recent24h {
		return fmt.Sprintf("%d manual", sw.ManualSwitches24h)
	}
	return fmt.Sprintf("%d", sw.Recent24h)
}

func renderRecentGroups(groups []api.GroupStatus, total api.PathStats) string {
	width := getStatusTerminalWidth()
	theme := statusTheme(width)
	includeShare := width == 0 || width >= 80
	rows := make([]table.Row, 0, len(groups))
	for _, group := range groups {
		if group.TargetKind == "builtin" {
			continue
		}
		ratio, history := "-", "-"
		if group.ChecksConnectivity {
			history = recentTimeline(group)
			if group.Availability.Seen {
				up := group.Availability.Recent24h.UpRatio
				ratio = colorRatio(up, fmt.Sprintf("%.2f%%", up*100))
			}
		}
		selections := recentSelections(group)
		for i, selection := range selections {
			selections[i] = clitable.Truncate(selection, 32)
		}
		rows = append(rows, table.Row{
			theme.Bold(terminaltext.Compact(group.Name)),
			formatGroupConnectivityState(group),
			ratio,
			history,
			recentSwitches(group, theme),
			connCountsWithShareCell(group.Stats, total, includeShare),
			strings.Join(selections, "; "),
		})
	}
	if len(rows) == 0 {
		return ""
	}
	cols := []clitable.Column{
		{Header: "GROUP", Align: text.AlignLeft, MinWidth: 10, MaxWidth: 20},
		{Header: "STATE", Align: text.AlignLeft},
		{Header: "24H", Align: text.AlignLeft},
		{Header: "1H", Align: text.AlignLeft, DropGroup: 3},
		{Header: "SW 24H", Align: text.AlignLeft, DropGroup: 1},
		{Header: "CONNS", Align: text.AlignLeft, DropGroup: 2},
		{Header: "SELECTED", Align: text.AlignLeft, MinWidth: 14},
	}
	return theme.AdaptiveTable(cols, rows)
}

func PrintRecent(out io.Writer, snapshot *api.StatusSnapshot) {
	theme := statusTheme(getStatusTerminalWidth())
	printHeader(out, snapshot, false, true)
	printTables(out, snapshot.Tables, false)
	if groups := renderRecentGroups(snapshot.Groups, snapshot.Stats); groups != "" {
		fmt.Fprintf(out, "\n%s\n%s\n", theme.Section("Groups"), groups)
	}
	printTraffic(out, snapshot, trafficRecent)
}
