/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package status

import (
	"fmt"
	"io"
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
	return table.Row{tableName(usage), used, limit, ratio, usage.OnFull}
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

// printTables lists every table when verbose; otherwise only tables needing
// attention, so a healthy daemon shows none.
func printTables(out io.Writer, usages []api.TableUsage, verbose bool) {
	// Present retained evidence before its kernel projection.
	for _, usage := range usages {
		if usage.Name == "domain-registry" && (verbose || usage.Alert != nil) {
			fmt.Fprintf(out, "\n%s (on full: %s):\n", tableName(usage), usage.OnFull)
			used := formatIECBytes(usage.Used)
			if usage.Error != "" {
				used = "unavailable"
			}
			fmt.Fprintf(out, "ESTIMATED MEMORY: %s / %s\n", used, formatIECBytes(usage.Limit))
			if detail := usage.Breakdown; detail != nil {
				printTable(out, table.Row{"PAIRS", "DOMAINS", "IPs", "IPv4", "IPv6", "GC (PAIRS)"}, []table.Row{
					{detail.Pairs, detail.Domains, detail.IPs, detail.IPv4, detail.IPv6, detail.GC},
				})
				fmt.Fprintf(out, "INCOMPLETE BUCKETS: %d; PAIR OMISSIONS: %d\n", detail.IncompleteBuckets, detail.OmittedPairs)
			}
			if usage.Error != "" {
				fmt.Fprintf(out, "%s: unavailable: %s\n", usage.Name, usage.Error)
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
		printTable(out, table.Row{"NAME", "USED", "LIMIT", "USAGE%", "ON FULL"}, rows)
		for _, usage := range shown {
			if usage.Error != "" {
				fmt.Fprintf(out, "%s: unavailable: %s\n", usage.Name, usage.Error)
			}
			if usage.Name == "domain-kernel" {
				omitted := "unavailable"
				if usage.Error == "" {
					omitted = fmt.Sprint(max(0, int64(usage.Candidates)-usage.Limit))
				}
				fmt.Fprintf(out, "%s: CANDIDATES %d; OMITTED %s; PENDING %d\n", usage.Name, usage.Candidates, omitted, usage.Pending)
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
	if status.Annotation == nil {
		return label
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
	if len(parts) == 0 {
		return label
	}
	return label + " [" + strings.Join(parts, ",") + "]"
}

func networkStatusRow(group api.GroupStatus, network api.NetworkIndex) table.Row {
	support := group.NetworkSupport(network)
	route := colorNetworkSupport(support)
	selectedID := group.SelectedNodeIDs[network]
	for index, node := range group.Nodes {
		if selectedID != "" && node.ID == selectedID {
			route = colorSelected(nodeLabel(node, index), true)
			break
		}
	}
	if selectedID == "" && support == api.NetworkSupportConfirmed {
		if group.NetworkRoutable(network) {
			route = colorize("available", text.FgGreen)
		} else {
			route = colorize("down", text.FgRed)
		}
	}
	return table.Row{
		network.String(),
		route,
		formatConnCounts(group.Networks[network]),
	}
}

type verboseNodeHealthCells struct {
	state        string
	latency      any
	upRatio      any
	upRatio24h   any
	healthySince string
	failure      any
	lastCheck    string
}

func verboseNodeHealth(status api.NodeStatus) verboseNodeHealthCells {
	cells := verboseNodeHealthCells{
		state:        "-",
		latency:      nodeLatency(status),
		upRatio:      "-",
		upRatio24h:   "-",
		healthySince: "-",
		failure:      "-",
		lastCheck:    "-",
	}
	if status.ChecksConnectivity {
		availability := status.Availability
		cells.state = colorNodeState(nodeHealth(status), "")
		if sleeping(status) {
			cells.state = "dormant"
		}
		cells.upRatio = availabilityCell(availability.UpRatio, availability.ChecksFailed, availability.ChecksTotal).Decorate(func(value string) string { return colorRatio(availability.UpRatio, value) })
		cells.upRatio24h = availabilityCell(availability.Recent24h.UpRatio, availability.Recent24h.ChecksFailed, availability.Recent24h.ChecksTotal).Decorate(func(value string) string { return colorRatio(availability.Recent24h.UpRatio, value) })
		cells.healthySince = formatAgoWithChecks(availability.AliveSince, availability.ChecksSinceAlive)
		cells.failure = failureCell(availability.LastFailureStartedAt, availability.LastFailureDuration)
		cells.lastCheck = formatAgo(availability.LastCheckAt)
	}
	return cells
}

func nodeStatusRow(status api.NodeStatus, index int, selected api.NetworkValues[string], now time.Time) table.Row {
	networks, isSelected := nodeNetworks(status, selected)
	health := verboseNodeHealth(status)
	return table.Row{
		colorSelected(annotatedNodeLabel(status, index), isSelected),
		emptyDash(status.Subtag),
		emptyDash(status.Protocol),
		emptyDash(nodeSessionState(status)),
		health.state,
		networks,
		health.latency,
		health.upRatio,
		health.upRatio24h,
		health.failure,
		health.healthySince,
		health.lastCheck,
		formatAgo(status.Availability.LastConnFailAt),
		formatConnCounts(status.Stats),
		formatRecovery(status.Recovery, now),
		formatRecoveryFailure(status.Failure),
	}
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
	formatted := clitable.Parts(fmt.Sprintf("%.0f", last), "/", fmt.Sprintf("%.0f", average), "/", fmt.Sprintf("%.0f", moving))
	if sleeping(status) && status.Selection != nil {
		return formatted.Decorate(func(value string) string { return value + " @" + formatAgo(status.Selection.MeasuredAt) })
	}
	return formatted.Decorate(func(value string) string { return colorLatency(moving, value) })
}

func compactNodeState(status api.NodeStatus, now time.Time) string {
	if sleeping(status) {
		return "dormant"
	}
	state := nodeHealth(status)
	if !status.ChecksConnectivity {
		state = nodeSessionState(status)
	}
	var detail string
	recovery := status.Recovery
	if recovery.Phase != "" && recovery.Phase != api.RecoveryReady {
		detail = formatRecovery(recovery, now)
	}
	return colorNodeState(state, detail)
}

func compactUpRatios(status api.NodeStatus) any {
	if nodeHealth(status) == nodeHealthUnknown {
		return "-"
	}
	availability := status.Availability
	formatted := clitable.Parts(fmt.Sprintf("%.1f", availability.UpRatio*100), "/", fmt.Sprintf("%.1f%%", availability.Recent24h.UpRatio*100))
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
	availability := status.Availability
	if !recentFailureEpisode(status, now) {
		return colorize(fmt.Sprintf("%dchk", availability.Recent24h.ChecksFailed), text.FgYellow)
	}
	formatted := clitable.Parts(failureDuration(now.Sub(availability.LastFailureStartedAt)), "/", failureDuration(availability.LastFailureDuration))
	if nodeHealth(status) == nodeHealthUnhealthy {
		return formatted.Decorate(func(value string) string { return colorize(value, text.FgRed) })
	}
	return formatted.Decorate(func(value string) string { return colorize(value, text.FgYellow) })
}

func hasRecentNodeFailure(nodes []api.NodeStatus, now time.Time) bool {
	for _, node := range nodes {
		if recentNodeFailure(node, now) {
			return true
		}
	}
	return false
}

func compactNodeStatusRow(status api.NodeStatus, index int, selected api.NetworkValues[string], showFailure bool, now time.Time) table.Row {
	networks, isSelected := nodeNetworks(status, selected)
	row := table.Row{
		colorSelected(annotatedNodeLabel(status, index), isSelected),
		emptyDash(status.Protocol),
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
	rows := make([]table.Row, 0, len(group.Nodes))
	if verbose {
		for index, status := range group.Nodes {
			rows = append(rows, nodeStatusRow(status, index, group.SelectedNodeIDs, now))
		}
		return table.Row{
			"PATH", "SUB", "PROTO", "SESSION", "HEALTH", "NETWORKS",
			"LATENCY last/avg10/mov(ms)", "UP% (FAIL/CHK)", "24H UP% (FAIL/CHK)", "FAILURE (START/DURATION)",
			"HEALTHY-SINCE", "LAST-CHECK", "LAST-CONN-FAIL", "CONNS(A/T)",
			"RECOVERY", "CAUSE",
		}, rows
	}

	showFailure := hasRecentNodeFailure(group.Nodes, now)
	for index, status := range group.Nodes {
		rows = append(rows, compactNodeStatusRow(status, index, group.SelectedNodeIDs, showFailure, now))
	}
	header := table.Row{"PATH", "PROTO", "STATE", "NETWORKS", "LAT L/A/M(ms)", clitable.Parts("UP", "/", "24H")}
	if showFailure {
		header = append(header, "FAIL A/D")
	}
	header = append(header, "CONNS")
	return header, rows
}

func groupStatusMetadata(group api.GroupStatus) string {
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
		fmt.Fprintf(&out, "Paths of target %q [%s]\n", group.Name, groupStatusMetadata(group))
		header := table.Row{"PATH", "PROTO", "STATE", "NETWORKS", "LAT L/A/M(ms)"}
		fmt.Fprintln(&out, clitable.RenderLog(header, rows))
	}
	return strings.TrimSuffix(out.String(), "\n")
}

func printGroupStatus(out io.Writer, group api.GroupStatus, total api.PathStats, verbose bool) {
	fmt.Fprintf(out, "\nGroup '%s' [%s]\n", group.Name, groupStatusMetadata(group))
	status := "no connectivity checks"
	if group.ChecksConnectivity {
		upRatio := "-"
		if group.Availability.Seen {
			upRatio = colorRatio(group.Availability.UpRatio, formatRatio(group.Availability.UpRatio))
		}
		status = fmt.Sprintf(
			"%s · up %s · since %s · failure %s",
			formatGroupConnectivityState(group),
			upRatio,
			formatAgo(group.Availability.AliveSince),
			formatFailure(group.Availability.LastFailureStartedAt, group.Availability.LastFailureDuration),
		)
	}
	fmt.Fprintf(out, "Status: %s\n", status)
	writeStatusLine(out, fmt.Sprintf("Connections: %d active / %d total%s", group.Stats.ActiveConnections,
		group.Stats.TotalConnections, connectionShare(group.Stats, total)), getStatusTerminalWidth())
	if !group.ChecksConnectivity {
		printTable(out, table.Row{"NETWORK", "CONNS(A/T)"}, uncheckedNetworkRows(group))
		return
	}
	if rows := checkedNetworkRows(group, verbose); len(rows) > 0 {
		printTable(out, table.Row{"NETWORK", "ROUTE", "CONNS(A/T)"}, rows)
	}

	fmt.Fprintf(out, "\nPaths of target '%s':\n", group.Name)
	header, rows := nodeTable(group, verbose, time.Now())
	printTable(out, header, rows)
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

func Print(out io.Writer, snapshot *api.StatusSnapshot, verbose bool) {
	fmt.Fprintf(out,
		"Daemon:      %s up %s (since %s)",
		snapshot.Version,
		formatUptime(snapshot.Uptime),
		snapshot.StartedAt.Local().Format("2006-01-02 15:04:05"),
	)
	if !snapshot.LastReloadAt.IsZero() {
		fmt.Fprintf(out, ", last reload %s", formatAgo(snapshot.LastReloadAt))
	}
	fmt.Fprintln(out)
	fmt.Fprintf(out, "Status:      %s\n", statusSummary(snapshot))
	perNet := make([]string, api.NetworkTypeCount)
	for index := range api.NetworkIndex(api.NetworkTypeCount) {
		perNet[index] = fmt.Sprintf("%s %d", index.String(), snapshot.Networks[index].ActiveConnections)
	}
	fmt.Fprintf(out,
		"Connections (userspace): %d active (%s), %d total",
		snapshot.Stats.ActiveConnections,
		strings.Join(perNet, ", "),
		snapshot.Stats.TotalConnections,
	)
	fmt.Fprintln(out)

	printTables(out, snapshot.Tables, verbose)

	printBuiltinStatus(out, snapshot, verbose)
	for _, group := range snapshot.Groups {
		if group.TargetKind != "builtin" {
			printGroupStatus(out, group, snapshot.Stats, verbose)
		}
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
	for _, group := range snapshot.Groups {
		if group.TargetKind != "builtin" {
			continue
		}
		fmt.Fprintln(out)
		line := fmt.Sprintf("%s: %d active · %d total", colorize(group.Name, text.Bold),
			group.Stats.ActiveConnections, group.Stats.TotalConnections)
		line += connectionShare(group.Stats, snapshot.Stats)
		if group.Name == "direct" && snapshot.DirectFallbackConnections > 0 {
			line += fmt.Sprintf(" · Fallback Total %d", snapshot.DirectFallbackConnections)
		}
		writeStatusLine(out, line, getStatusTerminalWidth())
		if verbose {
			printTable(out, table.Row{"NETWORK", "CONNS(A/T)"}, uncheckedNetworkRows(group))
		}
	}
}

func nodeSessionState(status api.NodeStatus) string {
	if status.SessionDetail == nil {
		return ""
	}
	return status.SessionDetail.State
}
