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
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

func truncateStatusCell(value string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	return text.Snip(value, maxWidth, "…")
}

func renderStatusTable(header table.Row, rows []table.Row, configs []table.ColumnConfig, maxWidth int) string {
	writer := clitable.New()
	if maxWidth > 0 {
		writer.Style().Size.WidthMax = maxWidth
		writer.Style().Box.UnfinishedRow = ""
	}
	writer.SetColumnConfigs(configs)
	aligned := clitable.AlignRows(append([]table.Row{header}, rows...))
	if len(header) > 0 {
		writer.AppendHeader(aligned[0])
	}
	writer.AppendRows(aligned[1:])
	return writer.Render()
}

func printTable(out io.Writer, header table.Row, rows []table.Row) {
	fmt.Fprintln(out, renderStatusTable(header, rows, nil, getStatusTerminalWidth()))
}

func tableUsageRow(usage api.TableUsage) table.Row {
	used, limit, ratio := fmt.Sprint(usage.Used), "unlimited", "-"
	if usage.Limit > 0 {
		limit = fmt.Sprint(usage.Limit)
		if usage.Error == "" {
			ratio = formatRatio(float64(usage.Used) / float64(usage.Limit))
		}
	}
	if usage.Error != "" {
		used = "unavailable"
	}
	return table.Row{tableName(usage), fmt.Sprintf("%s/%s", used, limit), ratio, usage.OnFull}
}

func tableName(usage api.TableUsage) string {
	if usage.Alert != nil {
		switch usage.Alert.Level {
		case healthWarning:
			return colorize(usage.Name, text.FgYellow)
		case healthDegraded:
			return colorize(usage.Name, text.FgRed)
		}
	}
	return usage.Name
}

func statusTableHealth(snapshot *api.StatusSnapshot) (healthStatus, []string) {
	health := statusHealth(snapshot.Groups)
	var reasons []string
	for _, usage := range snapshot.Tables {
		alert := usage.Alert
		if alert == nil {
			continue
		}
		reasons = append(reasons, usage.Name+": "+alert.Message)
		if alert.Level == healthDegraded || alert.Level == healthWarning && health == healthHealthy {
			health = alert.Level
		}
	}
	return health, reasons
}

func tableScopeCols() []statusColSpec {
	return []statusColSpec{
		{header: "NAME", align: text.AlignLeft, minWidth: 12},
		{header: "USED/LIMIT", align: text.AlignLeft},
		{header: "USE%", align: text.AlignLeft},
		{header: "ON FULL", align: text.AlignLeft, dropGroup: 1},
	}
}

func renderScopeTable(rows []table.Row, width int) string {
	cols := tableScopeCols()
	if len(rows) >= 6 && width >= 112 {
		mid := (len(rows) + 1) / 2
		left := layoutAdaptiveTable(cols, rows[:mid], 0)
		right := layoutAdaptiveTable(cols, rows[mid:], 0)
		leftW := text.StringWidthWithoutEscSequences(left.header)
		for _, line := range left.rows {
			leftW = max(leftW, text.StringWidthWithoutEscSequences(line))
		}
		rightW := text.StringWidthWithoutEscSequences(right.header)
		for _, line := range right.rows {
			rightW = max(rightW, text.StringWidthWithoutEscSequences(line))
		}
		if leftW+3+rightW <= width {
			sep := dim(" │ ")
			padTo := func(s string, target int) string {
				w := text.StringWidthWithoutEscSequences(s)
				if w >= target {
					return s
				}
				return s + strings.Repeat(" ", target-w)
			}
			var out strings.Builder
			out.WriteString(padTo(left.header, leftW))
			out.WriteString(sep)
			out.WriteString(right.header)
			for i, line := range left.rows {
				out.WriteByte('\n')
				if i < len(right.rows) {
					out.WriteString(padTo(line, leftW))
					out.WriteString(sep)
					out.WriteString(right.rows[i])
				} else {
					out.WriteString(line)
				}
			}
			return out.String()
		}
	}
	return renderAdaptiveTable(cols, rows, width)
}

// printTables lists every table when verbose; otherwise only tables needing
// attention, so a healthy daemon shows none.
func printTables(out io.Writer, usages []api.TableUsage, verbose bool) {
	hasVisible := false
	for _, usage := range usages {
		if verbose || usage.Alert != nil {
			hasVisible = true
			break
		}
	}
	if !hasVisible {
		return
	}
	width := getStatusTerminalWidth()
	fmt.Fprintf(out, "\n%s\n", sectionHeader("Tables", width))

	// Present retained evidence before its kernel projection.
	for _, usage := range usages {
		if usage.Name == "domain-registry" && (verbose || usage.Alert != nil) {
			used := formatIECBytes(usage.Used)
			if usage.Error != "" {
				used = "unavailable"
			}
			limit := "unlimited"
			if usage.Limit > 0 {
				limit = formatIECBytes(usage.Limit)
			}
			var line string
			if usage.Error == "" && usage.Limit > 0 {
				ratio := formatRatio(float64(usage.Used) / float64(usage.Limit))
				line = fmt.Sprintf("%s  %s / %s %s", tableName(usage), used, limit, dim(fmt.Sprintf("(%s, on full: %s)", ratio, usage.OnFull)))
			} else {
				line = fmt.Sprintf("%s  %s / %s %s", tableName(usage), used, limit, dim(fmt.Sprintf("(on full: %s)", usage.OnFull)))
			}
			writeStatusLine(out, line, width)
			if detail := usage.Breakdown; detail != nil {
				parts := []string{
					fmt.Sprintf("pairs %d", detail.Pairs),
					fmt.Sprintf("domains %d", detail.Domains),
					fmt.Sprintf("IPs %d (v4 %d, v6 %d)", detail.IPs, detail.IPv4, detail.IPv6),
					fmt.Sprintf("gc %d", detail.GC),
					fmt.Sprintf("incomplete %d", detail.IncompleteBuckets),
					fmt.Sprintf("omitted %d", detail.OmittedPairs),
				}
				for _, wrapped := range wrapIndentedLine("  ", "  ", parts, " · ", width, dim) {
					fmt.Fprintln(out, wrapped)
				}
			}
			if usage.Error != "" {
				for _, wrapped := range wrapIndentedText("  ", "unavailable: ", usage.Error, width, nil, nil) {
					fmt.Fprintln(out, wrapped)
				}
			}
		}
	}
	for _, scope := range []string{"kernel", "userspace"} {
		var shown []api.TableUsage
		var rows []table.Row
		for _, usage := range usages {
			if usage.Scope == scope && usage.Name != "domain-registry" && (verbose || usage.Alert != nil) {
				shown = append(shown, usage)
				rows = append(rows, tableUsageRow(usage))
			}
		}
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(out, "\n%s tables:\n", strings.ToUpper(scope[:1])+scope[1:])
		fmt.Fprintln(out, renderScopeTable(rows, width))
		for _, usage := range shown {
			if usage.Error != "" {
				for _, wrapped := range wrapIndentedText("  ", usage.Name+": unavailable: ", usage.Error, width, nil, nil) {
					fmt.Fprintln(out, wrapped)
				}
			}
			if usage.Name == "domain-kernel" {
				omitted := "unavailable"
				if usage.Error == "" {
					omitted = fmt.Sprint(max(0, int64(usage.Candidates)-usage.Limit))
				}
				parts := []string{
					fmt.Sprintf("domain-kernel: candidates %d", usage.Candidates),
					"omitted " + omitted,
					fmt.Sprintf("pending %d", usage.Pending),
				}
				for _, wrapped := range wrapIndentedLine("  ", "  ", parts, " · ", width, dim) {
					fmt.Fprintln(out, wrapped)
				}
			}
		}
	}
}

func nodeLabel(status api.NodeStatus, index int) string {
	if status.Name != "" {
		return status.Name
	}
	if status.Address != "" {
		return status.Address
	}
	return fmt.Sprintf("#%d", index)
}

func nodeAnnotationParts(status api.NodeStatus) []string {
	if status.Annotation == nil {
		return nil
	}
	parts := make([]string, 0, 2)
	if status.Annotation.Priority != nil {
		priority := fmt.Sprintf("p=%d", *status.Annotation.Priority)
		if status.Selection != nil {
			priority = fmt.Sprintf("p=%d", status.Selection.Priority)
		}
		if status.Annotation.PriorityConditional {
			priority += "*"
		}
		parts = append(parts, priority)
	}
	if status.Annotation.AddLatency != "" {
		latency := status.Annotation.AddLatency
		if !strings.HasPrefix(latency, "-") {
			latency = "+" + latency
		}
		parts = append(parts, latency)
	}
	return parts
}

func annotatedNodeLabel(status api.NodeStatus, index int) string {
	label := nodeLabel(status, index)
	if selection := status.Selection; selection != nil {
		if selection.Degraded {
			if status.Health == api.NodeHealthHealthy {
				label += fmt.Sprintf(" [recover %s/%s verified]", selection.RecoveryElapsed.Round(time.Millisecond), selection.FailureRecovery)
			} else {
				label += " [degraded]"
			}
		}
	}
	parts := nodeAnnotationParts(status)
	if len(parts) == 0 {
		return label
	}
	return label + " [" + strings.Join(parts, ",") + "]"
}

func compactAnnotatedNodeLabel(status api.NodeStatus, index int) string {
	label := nodeLabel(status, index)
	if selection := status.Selection; selection != nil && selection.Degraded {
		if status.Health == api.NodeHealthHealthy {
			label += fmt.Sprintf(" [recover %s/%s]", selection.RecoveryElapsed.Round(time.Millisecond), selection.FailureRecovery)
		} else if status.Health != api.NodeHealthUnhealthy {
			label += " [degraded]"
		}
	}
	parts := nodeAnnotationParts(status)
	if len(parts) == 0 {
		return label
	}
	return label + " [" + strings.Join(parts, ",") + "]"
}

func networkRouteLabel(group api.GroupStatus, network api.NetworkIndex) (route string, selected bool) {
	support := group.NetworkSupport(network)
	selectedID := group.SelectedNodeIDs[network]
	if selectedID != "" {
		for index, node := range group.Nodes {
			if node.ID == selectedID {
				return colorSelected(nodeLabel(node, index), true), true
			}
		}
		return colorSelected(selectedID, true), true
	}
	if support == api.NetworkSupportConfirmed {
		if group.NetworkRoutable(network) {
			return colorize("available", text.FgGreen), false
		}
		return colorize("down", text.FgRed), false
	}
	return colorNetworkSupport(support), false
}

func networkStatusRow(group api.GroupStatus, network api.NetworkIndex) table.Row {
	route, _ := networkRouteLabel(group, network)
	return table.Row{
		network.String(),
		route,
		formatConnCounts(group.Networks[network]),
	}
}

// sleeping reports a released transport whose last observation did not fail.
// A failed path shows its health and retry schedule even while it sleeps.
func sleeping(status api.NodeStatus) bool {
	return status.Dormant && status.Health != api.NodeHealthUnhealthy
}

func nodeLatency(status api.NodeStatus) string {
	if status.Latency == nil || nodeHealth(status) != nodeHealthHealthy && !sleeping(status) {
		return "-"
	}
	latency := status.Latency
	last := latency.Last.Seconds() * 1000
	average := latency.Avg10.Seconds() * 1000
	moving := latency.MovingAvg.Seconds() * 1000
	formatted := fmt.Sprintf("%.0f/%.0f/%.0f", last, average, moving)
	if sleeping(status) && status.Selection != nil {
		return formatted + " @" + formatAgo(status.Selection.MeasuredAt)
	}
	return colorLatency(moving, formatted)
}

func compactNodeState(status api.NodeStatus, now time.Time) string {
	if sleeping(status) {
		return dim("dormant")
	}
	state := nodeHealth(status)
	if !status.ChecksConnectivity {
		state = nodeSessionState(status)
	}
	var detail string
	recovery := status.Recovery
	if recovery.Phase != "" && recovery.Phase != api.RecoveryReady {
		detail = formatRecoveryCompact(recovery, now)
	}
	if state == nodeHealthConfirming && detail != "" {
		state = "confirming"
	}
	return colorNodeState(state, detail)
}

func verbosePrimaryNodeState(status api.NodeStatus) string {
	if sleeping(status) {
		return dim("dormant")
	}
	if !status.ChecksConnectivity {
		return colorNodeState(nodeSessionState(status), "")
	}
	return colorNodeState(nodeHealth(status), "")
}

func compactUpRatios(status api.NodeStatus) string {
	if nodeHealth(status) == nodeHealthUnknown {
		return "-"
	}
	availability := status.Availability
	formatted := fmt.Sprintf("%.1f/%.1f%%", availability.UpRatio*100, availability.Recent24h.UpRatio*100)
	return colorRatio(min(availability.UpRatio, availability.Recent24h.UpRatio), formatted)
}

func recentFailureEpisode(status api.NodeStatus, now time.Time) bool {
	availability := status.Availability
	startedAt := availability.LastFailureStartedAt
	if !status.ChecksConnectivity || startedAt.IsZero() || startedAt.After(now) {
		return false
	}
	if availability.Recent24h.UpRatio < 1 {
		return true
	}
	cutoff := now.Add(-24 * time.Hour)
	duration := max(availability.LastFailureDuration, 0)
	if duration == 0 {
		return !startedAt.Before(cutoff)
	}
	return startedAt.Add(duration).After(cutoff)
}

func recentNodeFailure(status api.NodeStatus, now time.Time) bool {
	return status.ChecksConnectivity && (status.Availability.Recent24h.ChecksFailed > 0 || recentFailureEpisode(status, now))
}

func compactFailure(status api.NodeStatus, now time.Time) string {
	if !recentNodeFailure(status, now) {
		return "-"
	}
	availability := status.Availability
	if !recentFailureEpisode(status, now) {
		return colorize(fmt.Sprintf("%dchk", availability.Recent24h.ChecksFailed), text.FgYellow)
	}
	formatted := fmt.Sprintf("%s/%s", failureDuration(now.Sub(availability.LastFailureStartedAt)), failureDuration(availability.LastFailureDuration))
	if status.Health == api.NodeHealthUnhealthy {
		return colorize(formatted, text.FgRed)
	}
	return colorize(formatted, text.FgYellow)
}

func hasRecentNodeFailure(nodes []api.NodeStatus, now time.Time) bool {
	for _, node := range nodes {
		if recentNodeFailure(node, now) {
			return true
		}
	}
	return false
}

func pathCellWithGutter(label string, selected bool) string {
	gutter := "  "
	if selected {
		gutter = colorSelected("* ", true)
	}
	return gutter + colorSelected(label, selected)
}

func truncatePathCell(value string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	return text.Snip(value, maxWidth, "…")
}

func compactNodeStatusRow(status api.NodeStatus, index int, selected api.NetworkValues[string], showFailure bool, now time.Time) table.Row {
	networks, isSelected := nodeNetworksClean(status, selected)
	row := table.Row{
		pathCellWithGutter(compactAnnotatedNodeLabel(status, index), isSelected),
		compactProtocol(status.Protocol),
		compactNodeState(status, now),
		networks,
		nodeLatency(status),
		compactUpRatios(status),
	}
	if showFailure {
		row = append(row, compactFailure(status, now))
	}
	return append(row, formatConnCounts(status.Stats))
}

func verboseNodePrimaryRow(status api.NodeStatus, index int, selected api.NetworkValues[string], now time.Time) table.Row {
	networks, isSelected := nodeNetworksClean(status, selected)
	return table.Row{
		pathCellWithGutter(annotatedNodeLabel(status, index), isSelected),
		verbosePrimaryNodeState(status),
		networks,
		nodeLatency(status),
		compactUpRatios(status),
		formatConnCounts(status.Stats),
		formatRecovery(status.Recovery, now),
	}
}

func uncheckedNetworkRows(group api.GroupStatus) []table.Row {
	rows := make([]table.Row, api.NetworkTypeCount)
	for index := range api.NetworkIndex(api.NetworkTypeCount) {
		rows[index] = table.Row{index.String(), formatConnCounts(group.Networks[index])}
	}
	return rows
}

func checkedNetworkRows(group api.GroupStatus, verbose bool) []table.Row {
	rows := make([]table.Row, 0, api.NetworkTypeCount)
	for index := range api.NetworkIndex(api.NetworkTypeCount) {
		support := group.NetworkSupport(index)
		if !verbose && support != api.NetworkSupportConfirmed {
			continue
		}
		rows = append(rows, networkStatusRow(group, index))
	}
	return rows
}

func nodeTable(group api.GroupStatus, verbose bool, now time.Time) (table.Row, []table.Row) {
	if verbose {
		rows := make([]table.Row, 0, len(group.Nodes))
		for index, status := range group.Nodes {
			rows = append(rows, verboseNodePrimaryRow(status, index, group.SelectedNodeIDs, now))
		}
		return table.Row{
			"  PATH", "STATE", "NET", "LAT(ms)", "UP/24H", "CONNS", "RECOVERY",
		}, rows
	}

	showFailure := hasRecentNodeFailure(group.Nodes, now)
	rows := make([]table.Row, 0, len(group.Nodes))
	for index, status := range group.Nodes {
		rows = append(rows, compactNodeStatusRow(status, index, group.SelectedNodeIDs, showFailure, now))
	}
	header := table.Row{"  PATH", "PROTO", "STATE", "NET", "LAT(ms)", "UP/24H"}
	if showFailure {
		header = append(header, "FAIL/DUR")
	}
	header = append(header, "CONNS")
	return header, rows
}

func compactPathColSpecs(showFailure bool) []statusColSpec {
	cols := []statusColSpec{
		{header: "  PATH", align: text.AlignLeft, minWidth: 28, hardMinWidth: 16, maxWidth: 46, truncate: truncatePathCell},
		{header: "PROTO", align: text.AlignLeft, dropGroup: 1},
		{header: "STATE", align: text.AlignLeft, hardMinWidth: 12},
		{header: "NET", align: text.AlignLeft, dropGroup: 4},
		{header: "LAT(ms)", align: text.AlignLeft, dropGroup: 5},
		{header: "UP/24H", align: text.AlignLeft, dropGroup: 3},
	}
	if showFailure {
		cols = append(cols, statusColSpec{header: "FAIL/DUR", align: text.AlignLeft, dropGroup: 2})
	}
	cols = append(cols, statusColSpec{header: "CONNS", align: text.AlignLeft})
	return cols
}

func verbosePathColSpecs() []statusColSpec {
	return []statusColSpec{
		{header: "  PATH", align: text.AlignLeft, minWidth: 24, hardMinWidth: 16, maxWidth: 54, truncate: truncatePathCell},
		{header: "STATE", align: text.AlignLeft, hardMinWidth: 11},
		{header: "NET", align: text.AlignLeft, dropGroup: 3},
		{header: "LAT(ms)", align: text.AlignLeft, dropGroup: 4},
		{header: "UP/24H", align: text.AlignLeft, dropGroup: 2},
		{header: "CONNS", align: text.AlignLeft},
		{header: "RECOVERY", align: text.AlignLeft, minWidth: 14, dropGroup: 1},
	}
}

func groupStatusMetadata(group api.GroupStatus) string {
	policy := group.Policy
	if policy == "" {
		policy = "single path"
	}
	parts := []string{policy}
	if group.TargetKind != "" && group.TargetKind != "group" {
		parts = append(parts, group.TargetKind)
	}
	if group.CheckAsync {
		parts = append(parts, "async")
	}
	if group.Critical {
		parts = append(parts, "critical")
	}
	return strings.Join(parts, ", ")
}

func startupGroupMetadata(group api.GroupStatus) string {
	policy := group.Policy
	if policy == "" {
		policy = "single path"
	}
	metadata := fmt.Sprintf("kind: %s, policy: %s", group.TargetKind, policy)
	if group.CheckAsync {
		metadata += ", check: async"
	}
	return metadata
}

// RenderStartupNodes retains the daemon's untruncated startup table format.
func RenderStartupNodes(groups []api.GroupStatus) string {
	now := time.Now()
	var out strings.Builder
	for _, group := range groups {
		var rows []table.Row
		for index, node := range group.Nodes {
			if !node.ChecksConnectivity || !node.InitialCheckDone || !node.Availability.Seen {
				continue
			}
			networks, _ := nodeNetworks(node, group.SelectedNodeIDs)
			rows = append(rows, table.Row{
				annotatedNodeLabel(node, index), emptyDash(node.Protocol),
				compactNodeState(node, now), networks, nodeLatency(node),
			})
		}
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(&out, "Paths of target %q [%s]\n", group.Name, startupGroupMetadata(group))
		header := table.Row{"PATH", "PROTO", "STATE", "NETWORKS", "LAT L/A/M(ms)"}
		fmt.Fprintln(&out, clitable.RenderLog(header, rows))
	}
	return strings.TrimSuffix(out.String(), "\n")
}

type indexedNode struct {
	index int
	node  api.NodeStatus
}

func orderCompactNodes(group api.GroupStatus) []indexedNode {
	var selected, active, inactive []indexedNode
	for index, node := range group.Nodes {
		isSelected := node.ID != "" && slices.Contains(group.SelectedNodeIDs[:], node.ID)
		if isSelected {
			selected = append(selected, indexedNode{index: index, node: node})
			continue
		}
		sess := nodeSessionState(node)
		isImportant := node.Stats.ActiveConnections > 0 ||
			(node.ChecksConnectivity && node.Health == api.NodeHealthHealthy && !sleeping(node)) ||
			(node.ChecksConnectivity && node.Health == api.NodeHealthConfirming) ||
			node.Recovery.Phase == api.RecoveryBlocked ||
			(!node.ChecksConnectivity && sess != "" && sess != "disconnected" && sess != "closed")
		if isImportant {
			active = append(active, indexedNode{index: index, node: node})
		} else {
			inactive = append(inactive, indexedNode{index: index, node: node})
		}
	}
	ordered := make([]indexedNode, 0, len(group.Nodes))
	ordered = append(ordered, selected...)
	ordered = append(ordered, active...)
	ordered = append(ordered, inactive...)
	return ordered
}

func groupHeaderLine(group api.GroupStatus, total api.PathStats) string {
	connPart := dim("no checks")
	if group.ChecksConnectivity {
		parts := []string{formatGroupConnectivityState(group)}
		if group.Availability.Seen {
			parts = append(parts, colorRatio(group.Availability.UpRatio, formatRatio(group.Availability.UpRatio)))
		}
		var parens []string
		if !group.Availability.AliveSince.IsZero() {
			parens = append(parens, strings.TrimSuffix(formatAgo(group.Availability.AliveSince), " ago"))
		}
		if !group.Availability.LastFailureStartedAt.IsZero() {
			ago := strings.TrimSuffix(formatAgo(group.Availability.LastFailureStartedAt), " ago")
			dur := failureDuration(group.Availability.LastFailureDuration)
			diff := time.Since(group.Availability.LastFailureStartedAt) - group.Availability.LastFailureDuration
			if diff < 0 {
				diff = -diff
			}
			if group.Availability.AliveSince.IsZero() && (ago == dur || diff <= 2*time.Second) {
				parens = append(parens, "fail "+dur)
			} else {
				parens = append(parens, "fail "+ago+"/"+dur)
			}
		}
		if len(parens) > 0 {
			parts = append(parts, dim("("+strings.Join(parens, ", ")+")"))
		}
		connPart = strings.Join(parts, " ")
	}
	connsPart := fmt.Sprintf("%d/%d%s", group.Stats.ActiveConnections, group.Stats.TotalConnections, formatOptionalShare(group.Stats, total))
	return colorize(group.Name, text.Bold) + "  " + connPart + dim(" · ") + dim(groupStatusMetadata(group)) + dim(" · ") + connsPart
}

func printGroupNetworkSubLines(out io.Writer, group api.GroupStatus, verbose bool, width int) {
	if !group.ChecksConnectivity {
		parts := make([]string, api.NetworkTypeCount)
		for index := range api.NetworkIndex(api.NetworkTypeCount) {
			s := group.Networks[index]
			parts[index] = fmt.Sprintf("%s %d/%d", index.String(), s.ActiveConnections, s.TotalConnections)
		}
		for _, line := range wrapIndentedLine("  "+dim("net")+"    ", "         ", parts, dim(" · "), width, nil) {
			fmt.Fprintln(out, line)
		}
		return
	}

	if verbose {
		type key struct {
			route string
			act   int64
			tot   int64
		}
		var keys []key
		masks := make(map[key]uint8)
		for index := range api.NetworkIndex(api.NetworkTypeCount) {
			route, _ := networkRouteLabel(group, index)
			s := group.Networks[index]
			k := key{route: route, act: s.ActiveConnections, tot: s.TotalConnections}
			if masks[k] == 0 {
				keys = append(keys, k)
			}
			masks[k] |= 1 << index
		}
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			netName := compactNetworksShort(masks[k])
			parts = append(parts, fmt.Sprintf("%s: %s (%d/%d)", netName, k.route, k.act, k.tot))
		}
		for _, line := range wrapIndentedLine("  "+dim("net")+"    ", "         ", parts, dim(" · "), width, nil) {
			fmt.Fprintln(out, line)
		}
		return
	}

	// Ordinary mode: print route line only when routes are split or confirmed-unselected.
	var visible uint8
	for index := range api.NetworkIndex(api.NetworkTypeCount) {
		if group.NetworkSupport(index) == api.NetworkSupportConfirmed || group.SelectedNodeIDs[index] != "" {
			visible |= 1 << index
		}
	}
	if visible != 0 {
		type routeKey struct {
			id    string
			route string
		}
		var order []routeKey
		routeMasks := make(map[routeKey]uint8)
		hasUnselected := false
		for index := range api.NetworkIndex(api.NetworkTypeCount) {
			if visible&(1<<index) == 0 {
				continue
			}
			id := group.SelectedNodeIDs[index]
			route, _ := networkRouteLabel(group, index)
			if id == "" {
				hasUnselected = true
			}
			rk := routeKey{id: id, route: route}
			if routeMasks[rk] == 0 {
				order = append(order, rk)
			}
			routeMasks[rk] |= 1 << index
		}
		if len(order) > 1 || hasUnselected {
			parts := make([]string, 0, len(order))
			for _, rk := range order {
				if len(order) == 1 {
					parts = append(parts, rk.route)
				} else {
					parts = append(parts, compactNetworksShort(routeMasks[rk])+": "+rk.route)
				}
			}
			for _, line := range wrapIndentedLine("  "+dim("route")+"  ", "         ", parts, dim(" · "), width, nil) {
				fmt.Fprintln(out, line)
			}
		}
	}

	hasNetworkConns := false
	for index := range api.NetworkIndex(api.NetworkTypeCount) {
		if group.Networks[index].ActiveConnections > 0 || group.Networks[index].TotalConnections > 0 {
			hasNetworkConns = true
			break
		}
	}
	if hasNetworkConns {
		var parts []string
		for index := range api.NetworkIndex(api.NetworkTypeCount) {
			s := group.Networks[index]
			if s.ActiveConnections > 0 || s.TotalConnections > 0 || group.NetworkSupport(index) == api.NetworkSupportConfirmed {
				parts = append(parts, fmt.Sprintf("%s %d/%d", index.String(), s.ActiveConnections, s.TotalConnections))
			}
		}
		for _, line := range wrapIndentedLine("  "+dim("net")+"    ", "         ", parts, dim(" · "), width, nil) {
			fmt.Fprintln(out, line)
		}
	}
}

func verboseNodeMetaParts(node api.NodeStatus, recoveryDropped bool, now time.Time) []string {
	var meta []string
	if node.Protocol != "" {
		meta = append(meta, "proto "+node.Protocol)
	}
	if node.Subtag != "" {
		meta = append(meta, "sub "+node.Subtag)
	}
	if sess := nodeSessionState(node); sess != "" {
		meta = append(meta, "session "+sess)
	}
	if node.ChecksConnectivity && node.Availability.ChecksTotal > 0 {
		chk := fmt.Sprintf("chk %d/%d", node.Availability.ChecksFailed, node.Availability.ChecksTotal)
		if node.Availability.Recent24h.ChecksTotal != node.Availability.ChecksTotal ||
			node.Availability.Recent24h.ChecksFailed != node.Availability.ChecksFailed {
			chk += fmt.Sprintf(" (24h %d/%d)", node.Availability.Recent24h.ChecksFailed, node.Availability.Recent24h.ChecksTotal)
		}
		meta = append(meta, chk)
	}
	if !node.Availability.AliveSince.IsZero() {
		meta = append(meta, "alive "+formatAgoWithChecks(node.Availability.AliveSince, node.Availability.ChecksSinceAlive))
	}
	if !node.Availability.LastFailureStartedAt.IsZero() {
		meta = append(meta, "fail "+formatAgo(node.Availability.LastFailureStartedAt)+" / "+failureDuration(node.Availability.LastFailureDuration))
	}
	if !node.Availability.LastCheckAt.IsZero() {
		meta = append(meta, "last-chk "+formatAgo(node.Availability.LastCheckAt))
	}
	if !node.Availability.LastConnFailAt.IsZero() {
		meta = append(meta, "conn-fail "+formatAgo(node.Availability.LastConnFailAt))
	}
	if recoveryDropped {
		if rec := formatRecovery(node.Recovery, now); rec != "" && rec != "-" {
			meta = append(meta, "recovery "+rec)
		}
	}
	return meta
}

func printGroupStatus(out io.Writer, group api.GroupStatus, total api.PathStats, verbose bool) {
	width := getStatusTerminalWidth()
	now := time.Now()
	writeStatusLine(out, groupHeaderLine(group, total), width)
	printGroupNetworkSubLines(out, group, verbose, width)

	if len(group.Nodes) == 0 {
		if group.ChecksConnectivity {
			fmt.Fprintln(out, "  "+dim("no paths"))
		}
		return
	}

	if verbose {
		cols := verbosePathColSpecs()
		rows := make([]table.Row, 0, len(group.Nodes))
		for index, node := range group.Nodes {
			rows = append(rows, verboseNodePrimaryRow(node, index, group.SelectedNodeIDs, now))
		}
		layout := layoutAdaptiveTable(cols, rows, width)
		fmt.Fprintln(out, layout.header)
		for index, node := range group.Nodes {
			fmt.Fprintln(out, layout.rows[index])
			meta := verboseNodeMetaParts(node, layout.dropped[1], now)
			for _, line := range wrapIndentedLine("    ", "    ", meta, " · ", width, dim) {
				fmt.Fprintln(out, line)
			}
			if node.Failure != nil {
				causeColor := text.FgYellow
				if nodeHealth(node) == nodeHealthUnhealthy {
					causeColor = text.FgRed
				}
				labelStyle := func(s string) string { return colorize(s, causeColor) }
				bodyStyle := func(s string) string { return colorize(s, causeColor) }
				for _, line := range wrapIndentedText("    ", "cause: ", formatRecoveryFailure(node.Failure), width, labelStyle, bodyStyle) {
					fmt.Fprintln(out, line)
				}
			}
		}
		return
	}

	ordered := orderCompactNodes(group)
	showFailure := hasRecentNodeFailure(group.Nodes, now)
	rows := make([]table.Row, 0, len(ordered))
	for _, item := range ordered {
		rows = append(rows, compactNodeStatusRow(item.node, item.index, group.SelectedNodeIDs, showFailure, now))
	}
	fmt.Fprintln(out, renderAdaptiveTable(compactPathColSpecs(showFailure), rows, width))
}

func statusSummary(snapshot *api.StatusSnapshot) string {
	var degradedGroups, warningGroups []string
	for _, group := range snapshot.Groups {
		switch groupHealth(group) {
		case healthDegraded:
			degradedGroups = append(degradedGroups, group.Name)
		case healthWarning:
			warningGroups = append(warningGroups, group.Name)
		}
	}

	var details []string
	if len(degradedGroups) > 0 {
		details = append(details, "degraded groups: "+strings.Join(degradedGroups, ", "))
	}
	if len(warningGroups) > 0 {
		details = append(details, "warning groups: "+strings.Join(warningGroups, ", "))
	}

	health, tableReasons := statusTableHealth(snapshot)
	summary := colorHealth(health)
	if len(details) > 0 {
		summary += " (" + strings.Join(details, "; ") + ")"
	}
	if len(tableReasons) > 0 {
		summary += "\n" + strings.Join(tableReasons, "\n")
	}
	return summary
}

func capitalizeLabel(name string) string {
	if name == "" {
		return ""
	}
	return strings.ToUpper(name[:1]) + name[1:]
}

func printHeader(out io.Writer, snapshot *api.StatusSnapshot, verbose, recent bool) {
	width := getStatusTerminalWidth()
	health, tableReasons := statusTableHealth(snapshot)
	healthColor := text.FgGreen
	switch health {
	case healthWarning:
		healthColor = text.FgYellow
	case healthDegraded:
		healthColor = text.FgRed
	}
	line1 := fmt.Sprintf("dae %s  %s  up %s",
		snapshot.Version,
		colorize(strings.ToUpper(string(health)), healthColor),
		formatUptime(snapshot.Uptime),
	)
	if verbose && !snapshot.StartedAt.IsZero() {
		line1 += dim(fmt.Sprintf(" (since %s)", snapshot.StartedAt.Local().Format("2006-01-02 15:04:05")))
	}
	if !recent && !snapshot.LastReloadAt.IsZero() {
		line1 += dim(" · reload " + formatAgo(snapshot.LastReloadAt))
	}
	writeStatusLine(out, line1, width)

	alertPrefix := "Alerts  "
	firstAlert := true
	emitAlert := func(textLine string, style func(string) string) {
		prefix := alertPrefix
		if !firstAlert {
			prefix = "        "
		}
		firstAlert = false
		for _, wrapped := range wrapIndentedText("", prefix, textLine, width, nil, style) {
			fmt.Fprintln(out, wrapped)
		}
	}

	if !recent {
		var degradedGroups, warningGroups []string
		for _, group := range snapshot.Groups {
			switch groupHealth(group) {
			case healthDegraded:
				degradedGroups = append(degradedGroups, group.Name)
			case healthWarning:
				warningGroups = append(warningGroups, group.Name)
			}
		}
		if len(degradedGroups) > 0 {
			emitAlert("degraded groups: "+strings.Join(degradedGroups, ", "), func(s string) string { return colorize(s, text.FgRed) })
		}
		if len(warningGroups) > 0 {
			emitAlert("warning groups: "+strings.Join(warningGroups, ", "), func(s string) string { return colorize(s, text.FgYellow) })
		}
	}
	for _, reason := range tableReasons {
		emitAlert(reason, nil)
	}

	if recent {
		connParts := []string{fmt.Sprintf("%d/%d userspace", snapshot.Stats.ActiveConnections, snapshot.Stats.TotalConnections)}
		for _, group := range snapshot.Groups {
			if group.TargetKind != "builtin" {
				continue
			}
			part := fmt.Sprintf("%s %d/%d%s", group.Name, group.Stats.ActiveConnections, group.Stats.TotalConnections, formatOptionalShare(group.Stats, snapshot.Stats))
			if group.Name == "direct" && snapshot.DirectFallbackConnections > 0 {
				part += fmt.Sprintf(", fallback %d", snapshot.DirectFallbackConnections)
			}
			connParts = append(connParts, part)
		}
		for _, line := range wrapIndentedLine("Conns   ", "        ", connParts, dim(" · "), width, nil) {
			fmt.Fprintln(out, line)
		}
		return
	}

	perNet := make([]string, api.NetworkTypeCount)
	for index := range api.NetworkIndex(api.NetworkTypeCount) {
		perNet[index] = fmt.Sprintf("%s %d", index.String(), snapshot.Networks[index].ActiveConnections)
	}
	connsSummary := fmt.Sprintf("%d/%d userspace (%s)",
		snapshot.Stats.ActiveConnections,
		snapshot.Stats.TotalConnections,
		strings.Join(perNet, ", "),
	)
	for _, line := range wrapIndentedText("", "Conns   ", connsSummary, width, nil, nil) {
		fmt.Fprintln(out, line)
	}
	printBuiltinStatus(out, snapshot, verbose)
}

func Print(out io.Writer, snapshot *api.StatusSnapshot, verbose bool) {
	printHeader(out, snapshot, verbose, false)
	printTables(out, snapshot.Tables, verbose)

	firstGroup := true
	width := getStatusTerminalWidth()
	for _, group := range snapshot.Groups {
		if group.TargetKind == "builtin" {
			continue
		}
		if firstGroup {
			fmt.Fprintf(out, "\n%s\n", sectionHeader("Groups", width))
			firstGroup = false
		} else {
			fmt.Fprintln(out)
		}
		printGroupStatus(out, group, snapshot.Stats, verbose)
	}

	mode := trafficOrdinary
	if verbose {
		mode = trafficVerbose
	}
	printTraffic(out, snapshot, mode)
}

// Clip complete status lines at display width, preserving ANSI color sequences.
// A zero width means stdout has no known terminal width.
func writeStatusLine(out io.Writer, line string, width int) {
	if width > 0 {
		line = text.Snip(line, width, "")
	}
	fmt.Fprintln(out, line)
}

func printBuiltinStatus(out io.Writer, snapshot *api.StatusSnapshot, verbose bool) {
	width := getStatusTerminalWidth()
	for _, group := range snapshot.Groups {
		if group.TargetKind != "builtin" {
			continue
		}
		label := fmt.Sprintf("%-8s", capitalizeLabel(group.Name))
		if len(label) == len(group.Name) {
			label += " "
		}
		base := fmt.Sprintf("%d/%d%s", group.Stats.ActiveConnections, group.Stats.TotalConnections, formatOptionalShare(group.Stats, snapshot.Stats))
		if group.Name == "direct" && snapshot.DirectFallbackConnections > 0 {
			base += fmt.Sprintf(" · fallback %d", snapshot.DirectFallbackConnections)
		}
		if !verbose {
			writeStatusLine(out, label+base, width)
			continue
		}
		parts := make([]string, 1, 1+api.NetworkTypeCount)
		parts[0] = base
		for index := range api.NetworkIndex(api.NetworkTypeCount) {
			s := group.Networks[index]
			parts = append(parts, fmt.Sprintf("%s %d/%d", index.String(), s.ActiveConnections, s.TotalConnections))
		}
		contPrefix := strings.Repeat(" ", len(label))
		for _, line := range wrapIndentedLine(label, contPrefix, parts, dim(" · "), width, nil) {
			fmt.Fprintln(out, line)
		}
	}
}

func nodeSessionState(status api.NodeStatus) string {
	if status.SessionDetail == nil {
		return ""
	}
	return status.SessionDetail.State
}
