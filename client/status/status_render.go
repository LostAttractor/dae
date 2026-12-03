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
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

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
	return table.Row{tableName(usage), clitable.Slash(used, limit), ratio, terminaltext.Line(usage.OnFull)}
}

type tableAlertReason struct {
	level healthStatus
	text  string
}

func tableName(usage api.TableUsage) string {
	name := terminaltext.Line(usage.Name)
	if usage.Alert != nil {
		theme := statusTheme(0)
		switch usage.Alert.Level {
		case healthWarning:
			return theme.Warn(name)
		case healthDegraded:
			return theme.Error(name)
		}
	}
	return name
}

func statusTableHealth(snapshot *api.StatusSnapshot) (healthStatus, []tableAlertReason) {
	health := statusHealth(snapshot.Groups)
	var reasons []tableAlertReason
	for _, usage := range snapshot.Tables {
		alert := usage.Alert
		if alert == nil {
			continue
		}
		reasons = append(reasons, tableAlertReason{
			level: alert.Level,
			text:  terminaltext.Line(usage.Name) + ": " + terminaltext.Compact(alert.Message),
		})
		if alert.Level == healthDegraded || alert.Level == healthWarning && health == healthHealthy {
			health = alert.Level
		}
	}
	return health, reasons
}

func tableScopeCols() []clitable.Column {
	return []clitable.Column{
		{Header: "NAME", Align: text.AlignLeft, MinWidth: 12},
		{Header: clitable.Slash("USED", "LIMIT"), Align: text.AlignLeft},
		{Header: "USE%", Align: text.AlignLeft},
		{Header: "ON FULL", Align: text.AlignLeft, DropGroup: 1},
	}
}

func renderScopeTable(rows []table.Row, width int) string {
	cols := tableScopeCols()
	if len(rows) >= 6 && width >= 112 {
		mid := (len(rows) + 1) / 2
		unconstrained := statusTheme(0)
		left := unconstrained.LayoutAdaptive(cols, rows[:mid])
		right := unconstrained.LayoutAdaptive(cols, rows[mid:])
		leftW := text.StringWidthWithoutEscSequences(left.Header)
		for _, line := range left.Rows {
			leftW = max(leftW, text.StringWidthWithoutEscSequences(line))
		}
		rightW := text.StringWidthWithoutEscSequences(right.Header)
		for _, line := range right.Rows {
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
			out.WriteString(padTo(left.Header, leftW))
			out.WriteString(sep)
			out.WriteString(right.Header)
			for i, line := range left.Rows {
				out.WriteByte('\n')
				if i < len(right.Rows) {
					out.WriteString(padTo(line, leftW))
					out.WriteString(sep)
					out.WriteString(right.Rows[i])
				} else {
					out.WriteString(line)
				}
			}
			return out.String()
		}
	}
	return statusTheme(width).AdaptiveTable(cols, rows)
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
	theme := statusTheme(width)
	fmt.Fprintf(out, "\n%s\n", theme.Section("Tables"))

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
				line = fmt.Sprintf("%s  %s / %s %s", tableName(usage), used, limit, dim(fmt.Sprintf("(%s, on full: %s)", ratio, terminaltext.Line(usage.OnFull))))
			} else {
				line = fmt.Sprintf("%s  %s / %s %s", tableName(usage), used, limit, dim(fmt.Sprintf("(on full: %s)", terminaltext.Line(usage.OnFull))))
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
				for _, wrapped := range theme.WrapParts("  ", "  ", parts, " · ", dim) {
					fmt.Fprintln(out, wrapped)
				}
			}
			if usage.Error != "" {
				for _, wrapped := range theme.WrapText("  ", "unavailable: ", terminaltext.Compact(usage.Error), nil, nil) {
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
				for _, wrapped := range theme.WrapText("  ", terminaltext.Line(usage.Name)+": unavailable: ", terminaltext.Compact(usage.Error), nil, nil) {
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
				for _, wrapped := range theme.WrapParts("  ", "  ", parts, " · ", dim) {
					fmt.Fprintln(out, wrapped)
				}
			}
		}
	}
}

func nodeLabel(status api.NodeStatus, index int) string {
	if name := terminaltext.Line(status.Name); name != "" {
		return name
	}
	if address := terminaltext.Line(status.Address); address != "" {
		return address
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

func networkRouteLabel(group api.GroupStatus, network api.NetworkIndex) string {
	selectedID := group.SelectedNodeIDs[network]
	if selectedID != "" {
		for index, node := range group.Nodes {
			if node.ID == selectedID {
				return colorSelected(nodeLabel(node, index), true)
			}
		}
		return colorSelected(terminaltext.Line(selectedID), true)
	}
	support := group.NetworkSupport(network)
	if support == api.NetworkSupportConfirmed {
		theme := statusTheme(0)
		if group.NetworkRoutable(network) {
			return theme.OK("available")
		}
		return theme.Error("down")
	}
	return colorNetworkSupport(support)
}

// sleeping reports a released transport whose last observation did not fail.
// A failed path shows its health and retry schedule even while it sleeps.
func sleeping(status api.NodeStatus) bool {
	return status.Dormant && status.Health != api.NodeHealthUnhealthy
}

func nodeLatency(status api.NodeStatus) any {
	if status.Latency == nil || nodeHealth(status) != nodeHealthHealthy && !sleeping(status) {
		return "-"
	}
	latency := status.Latency
	last := latency.Last.Seconds() * 1000
	average := latency.Avg10.Seconds() * 1000
	moving := latency.MovingAvg.Seconds() * 1000
	formatted := clitable.Slash(fmt.Sprintf("%.0f", last), fmt.Sprintf("%.0f", average), fmt.Sprintf("%.0f", moving))
	if sleeping(status) && status.Selection != nil {
		return formatted.WithSuffix(" @" + formatAgo(status.Selection.MeasuredAt))
	}
	return formatted.Decorate(func(value string) string {
		return colorLatency(moving, value)
	})
}

func compactNodeState(status api.NodeStatus, now time.Time) any {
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
	return colorNodeStateCell(state, detail)
}

func verbosePrimaryNodeState(status api.NodeStatus) string {
	if sleeping(status) {
		return dim("dormant")
	}
	if !status.ChecksConnectivity {
		return colorNodeState(nodeSessionState(status))
	}
	return colorNodeState(nodeHealth(status))
}

func compactUpRatios(status api.NodeStatus) any {
	if nodeHealth(status) == nodeHealthUnknown {
		return "-"
	}
	availability := status.Availability
	formatted := clitable.Slash(fmt.Sprintf("%.1f", availability.UpRatio*100), fmt.Sprintf("%.1f%%", availability.Recent24h.UpRatio*100))
	return formatted.Decorate(func(value string) string {
		return colorRatio(min(availability.UpRatio, availability.Recent24h.UpRatio), value)
	})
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

func compactFailure(status api.NodeStatus, now time.Time) any {
	if !recentNodeFailure(status, now) {
		return "-"
	}
	theme := statusTheme(0)
	availability := status.Availability
	if !recentFailureEpisode(status, now) {
		return theme.Warn(fmt.Sprintf("%dchk", availability.Recent24h.ChecksFailed))
	}
	formatted := clitable.Slash(failureDuration(now.Sub(availability.LastFailureStartedAt)), failureDuration(availability.LastFailureDuration))
	style := theme.Warn
	if status.Health == api.NodeHealthUnhealthy {
		style = theme.Error
	}
	return formatted.Decorate(style)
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

func compactNodeStatusRow(status api.NodeStatus, index int, selected api.NetworkValues[string], showFailure bool, now time.Time) table.Row {
	networks, isSelected := nodeNetworksClean(status, selected)
	row := table.Row{
		pathCellWithGutter(compactAnnotatedNodeLabel(status, index), isSelected),
		compactProtocol(terminaltext.Line(status.Protocol)),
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

func compactPathColSpecs(showFailure bool) []clitable.Column {
	cols := []clitable.Column{
		{Header: "  PATH", Align: text.AlignLeft, MinWidth: 28, HardMinWidth: 16, MaxWidth: 46},
		{Header: "PROTO", Align: text.AlignLeft, DropGroup: 1},
		{Header: "STATE", Align: text.AlignLeft, HardMinWidth: 12},
		{Header: "NET", Align: text.AlignLeft, DropGroup: 4},
		{Header: "LAT(ms)", Align: text.AlignLeft, DropGroup: 5},
		{Header: clitable.Slash("UP", "24H"), Align: text.AlignLeft, DropGroup: 3},
	}
	if showFailure {
		cols = append(cols, clitable.Column{Header: clitable.Slash("FAIL", "DUR"), Align: text.AlignLeft, DropGroup: 2})
	}
	cols = append(cols, clitable.Column{Header: "CONNS", Align: text.AlignLeft})
	return cols
}

func verbosePathColSpecs() []clitable.Column {
	return []clitable.Column{
		{Header: "  PATH", Align: text.AlignLeft, MinWidth: 24, HardMinWidth: 16, MaxWidth: 54},
		{Header: "STATE", Align: text.AlignLeft, HardMinWidth: 11},
		{Header: "NET", Align: text.AlignLeft, DropGroup: 3},
		{Header: "LAT(ms)", Align: text.AlignLeft, DropGroup: 4},
		{Header: clitable.Slash("UP", "24H"), Align: text.AlignLeft, DropGroup: 2},
		{Header: "CONNS", Align: text.AlignLeft},
		{Header: "RECOVERY", Align: text.AlignLeft, MinWidth: 14, DropGroup: 1},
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
	theme := statusTheme(0)
	connPart := theme.Dim("no checks")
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
		if sw := group.Availability.Switches; sw.Recent24h > 0 {
			switch {
			case sw.Failovers24h > 0 && sw.Recent24h > sw.Failovers24h:
				parens = append(parens, fmt.Sprintf("24h %d sw/%d fail", sw.Recent24h, sw.Failovers24h))
			case sw.Failovers24h > 0:
				parens = append(parens, fmt.Sprintf("24h %d fail", sw.Failovers24h))
			default:
				parens = append(parens, fmt.Sprintf("24h %d sw", sw.Recent24h))
			}
		}
		if len(parens) > 0 {
			parts = append(parts, theme.Dim("("+strings.Join(parens, ", ")+")"))
		}
		connPart = strings.Join(parts, " ")
	}
	connsPart := fmt.Sprintf("%d/%d%s", group.Stats.ActiveConnections, group.Stats.TotalConnections, formatOptionalShare(group.Stats, total))
	return theme.Bold(terminaltext.Line(group.Name)) + "  " + connPart + theme.Dim(" · ") + theme.Dim(groupStatusMetadata(group)) + theme.Dim(" · ") + connsPart
}

func printGroupNetworkSubLines(out io.Writer, group api.GroupStatus, verbose bool, width int) {
	theme := statusTheme(width)
	if !group.ChecksConnectivity {
		parts := make([]string, api.NetworkTypeCount)
		for index := range api.NetworkIndex(api.NetworkTypeCount) {
			s := group.Networks[index]
			parts[index] = fmt.Sprintf("%s %d/%d", index.String(), s.ActiveConnections, s.TotalConnections)
		}
		for _, line := range theme.WrapParts("  "+dim("net")+"    ", "         ", parts, dim(" · "), nil) {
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
			s := group.Networks[index]
			k := key{route: networkRouteLabel(group, index), act: s.ActiveConnections, tot: s.TotalConnections}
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
		for _, line := range theme.WrapParts("  "+dim("net")+"    ", "         ", parts, dim(" · "), nil) {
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
			if id == "" {
				hasUnselected = true
			}
			rk := routeKey{id: id, route: networkRouteLabel(group, index)}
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
			for _, line := range theme.WrapParts("  "+dim("route")+"  ", "         ", parts, dim(" · "), nil) {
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
		for _, line := range theme.WrapParts("  "+dim("net")+"    ", "         ", parts, dim(" · "), nil) {
			fmt.Fprintln(out, line)
		}
	}
}

func verboseNodeMetaParts(node api.NodeStatus, recoveryDropped bool, now time.Time) []string {
	var meta []string
	if node.Protocol != "" {
		meta = append(meta, "proto "+terminaltext.Line(node.Protocol))
	}
	if node.Subtag != "" {
		meta = append(meta, "sub "+terminaltext.Line(node.Subtag))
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
	theme := statusTheme(width)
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
		layout := theme.LayoutAdaptive(cols, rows)
		fmt.Fprintln(out, layout.Header)
		for index, node := range group.Nodes {
			fmt.Fprintln(out, layout.Rows[index])
			meta := verboseNodeMetaParts(node, layout.Dropped[1], now)
			for _, line := range theme.WrapParts("    ", "    ", meta, " · ", dim) {
				fmt.Fprintln(out, line)
			}
			if node.Failure != nil {
				causeStyle := theme.Warn
				if nodeHealth(node) == nodeHealthUnhealthy {
					causeStyle = theme.Error
				}
				for _, line := range theme.WrapText("    ", "cause: ", formatRecoveryFailure(node.Failure), causeStyle, causeStyle) {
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
	fmt.Fprintln(out, theme.AdaptiveTable(compactPathColSpecs(showFailure), rows))
}

func capitalizeLabel(name string) string {
	if name == "" {
		return ""
	}
	return strings.ToUpper(name[:1]) + name[1:]
}

func printHeader(out io.Writer, snapshot *api.StatusSnapshot, verbose, recent bool) {
	width := getStatusTerminalWidth()
	theme := statusTheme(width)
	health, tableReasons := statusTableHealth(snapshot)
	healthStyle := theme.OK
	switch health {
	case healthWarning:
		healthStyle = theme.Warn
	case healthDegraded:
		healthStyle = theme.Error
	}
	line1 := fmt.Sprintf("dae %s  %s  up %s",
		terminaltext.Line(snapshot.Version),
		healthStyle(strings.ToUpper(string(health))),
		formatUptime(snapshot.Uptime),
	)
	if verbose && !snapshot.StartedAt.IsZero() {
		line1 += theme.Dim(fmt.Sprintf(" (since %s)", snapshot.StartedAt.Local().Format("2006-01-02 15:04:05")))
	}
	if !recent && !snapshot.LastReloadAt.IsZero() {
		line1 += theme.Dim(" · reload " + formatAgo(snapshot.LastReloadAt))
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
		for _, wrapped := range theme.WrapText("", prefix, textLine, nil, style) {
			fmt.Fprintln(out, wrapped)
		}
	}

	if !recent {
		var degradedGroups, warningGroups []string
		for _, group := range snapshot.Groups {
			switch groupHealth(group) {
			case healthDegraded:
				degradedGroups = append(degradedGroups, terminaltext.Line(group.Name))
			case healthWarning:
				warningGroups = append(warningGroups, terminaltext.Line(group.Name))
			}
		}
		if len(degradedGroups) > 0 {
			emitAlert("degraded groups: "+strings.Join(degradedGroups, ", "), theme.Error)
		}
		if len(warningGroups) > 0 {
			emitAlert("warning groups: "+strings.Join(warningGroups, ", "), theme.Warn)
		}
	}
	for _, reason := range tableReasons {
		var style func(string) string
		switch reason.level {
		case healthDegraded:
			style = theme.Error
		case healthWarning:
			style = theme.Warn
		}
		emitAlert(reason.text, style)
	}

	if recent {
		connParts := []string{fmt.Sprintf("%d/%d userspace", snapshot.Stats.ActiveConnections, snapshot.Stats.TotalConnections)}
		for _, group := range snapshot.Groups {
			if group.TargetKind != "builtin" {
				continue
			}
			part := fmt.Sprintf("%s %d/%d%s", terminaltext.Line(group.Name), group.Stats.ActiveConnections, group.Stats.TotalConnections, formatOptionalShare(group.Stats, snapshot.Stats))
			if group.Name == "direct" && snapshot.DirectFallbackConnections > 0 {
				part += fmt.Sprintf(", fallback %d", snapshot.DirectFallbackConnections)
			}
			connParts = append(connParts, part)
		}
		for _, line := range theme.WrapParts("Conns   ", "        ", connParts, theme.Dim(" · "), nil) {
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
	for _, line := range theme.WrapText("", "Conns   ", connsSummary, nil, nil) {
		fmt.Fprintln(out, line)
	}
	printBuiltinStatus(out, snapshot, verbose)
}

func Print(out io.Writer, snapshot *api.StatusSnapshot, verbose bool) {
	printHeader(out, snapshot, verbose, false)
	printTables(out, snapshot.Tables, verbose)

	firstGroup := true
	theme := statusTheme(getStatusTerminalWidth())
	for _, group := range snapshot.Groups {
		if group.TargetKind == "builtin" {
			continue
		}
		if firstGroup {
			fmt.Fprintf(out, "\n%s\n", theme.Section("Groups"))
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
		line = clitable.Truncate(line, width)
	}
	fmt.Fprintln(out, line)
}

func printBuiltinStatus(out io.Writer, snapshot *api.StatusSnapshot, verbose bool) {
	width := getStatusTerminalWidth()
	theme := statusTheme(width)
	for _, group := range snapshot.Groups {
		if group.TargetKind != "builtin" {
			continue
		}
		name := capitalizeLabel(terminaltext.Line(group.Name))
		pad := max(2, 8-text.StringWidthWithoutEscSequences(name))
		label := name + strings.Repeat(" ", pad)
		base := fmt.Sprintf("%d/%d%s", group.Stats.ActiveConnections, group.Stats.TotalConnections, formatOptionalShare(group.Stats, snapshot.Stats))
		if group.Name == "direct" && snapshot.DirectFallbackConnections > 0 {
			base += theme.Dim(" · ") + fmt.Sprintf("fallback %d", snapshot.DirectFallbackConnections)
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
		contPrefix := strings.Repeat(" ", text.StringWidthWithoutEscSequences(label))
		for _, line := range theme.WrapParts(label, contPrefix, parts, theme.Dim(" · "), nil) {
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
