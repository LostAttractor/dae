// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"encoding/json/v2"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

func colorPluginState(state string) text.Color {
	switch strings.ToLower(state) {
	case "active", "running", "loaded", "ready":
		return text.FgGreen
	case "disabled", "inactive", "stopped":
		return text.FgHiBlack
	case "error", "failed", "degraded", "unavailable":
		return text.FgRed
	default:
		return text.FgYellow
	}
}

func colorPluginHTTP(theme clitable.Theme, httpState string, active bool) string {
	if active {
		return theme.OK(httpState)
	}
	if httpState == "-" || strings.EqualFold(httpState, "disabled") {
		return theme.Dim(httpState)
	}
	return theme.Warn(httpState)
}

func RenderPlugins(snapshot api.PluginStatus, withSummary bool) string {
	termWidth := getStatusTerminalWidth()
	wrapWidth := 100
	if termWidth > 0 {
		wrapWidth = min(termWidth, 120)
	}
	theme := statusTheme(termWidth)
	wrapTheme := statusTheme(wrapWidth)

	instances := snapshot.Plugins
	memory := snapshot.BufferMemory
	compiledParts := make([]string, 0, len(snapshot.CompiledPlugins))
	for _, name := range snapshot.CompiledPlugins {
		if clean := terminaltext.Line(name); clean != "" {
			compiledParts = append(compiledParts, clean)
		}
	}
	if len(compiledParts) == 0 {
		compiledParts = []string{"none"}
	}
	pluginsHeader := strings.Join(wrapTheme.WrapParts("Plugins  ", "         ", compiledParts, ", ", nil), "\n")
	deniedText := fmt.Sprintf("denied %d", memory.Denied)
	if memory.Denied > 0 {
		deniedText = theme.Warn(deniedText)
	}
	buffersHeader := fmt.Sprintf("Buffers  %.2f / %.2f MiB (peak %.2f MiB, %s)",
		float64(memory.Used)/(1<<20), float64(memory.Limit)/(1<<20), float64(memory.Peak)/(1<<20), deniedText,
	)
	if termWidth > 0 {
		buffersHeader = clitable.Truncate(buffersHeader, termWidth)
	}
	header := pluginsHeader + "\n" + buffersHeader
	if len(instances) == 0 {
		return header + "\n\nPlugins: no configured instances"
	}

	rows := make([]table.Row, 0, len(instances))
	var details strings.Builder
	for _, instance := range instances {
		httpState := "active"
		if !instance.HTTPActive {
			httpState = emptyDash(terminaltext.Line(instance.HTTPReason))
		}
		stateText := terminaltext.Line(instance.State)
		var state any
		if !instance.Enabled {
			if stateText == "" || stateText == "disabled" {
				state = theme.Dim("disabled")
			} else {
				color := colorPluginState(stateText)
				state = clitable.WithParen(stateText, "disabled").Decorate(func(value string) string {
					return theme.Style(value, color)
				})
			}
		} else {
			if stateText == "" {
				state = "-"
			} else {
				state = theme.Style(stateText, colorPluginState(stateText))
			}
		}
		rows = append(rows, table.Row{
			terminaltext.Line(instance.ID),
			terminaltext.Line(instance.Type),
			state,
			colorPluginHTTP(theme, httpState, instance.HTTPActive),
			clitable.Slash(fmt.Sprint(instance.Scopes), fmt.Sprint(instance.DeclaredScopes)),
			fmt.Sprint(instance.DestinationRules),
		})
		if withSummary {
			if summary := pluginReportSummary(instance); len(summary) > 0 {
				label := terminaltext.Line(instance.ID) + ": "
				cont := strings.Repeat(" ", text.StringWidthWithoutEscSequences(label))
				for _, line := range wrapTheme.WrapParts(label, cont, summary, " · ", theme.Dim) {
					fmt.Fprintf(&details, "\n%s", line)
				}
			}
		}
	}
	cols := []clitable.Column{
		{Header: "INSTANCE", Align: text.AlignLeft, MinWidth: 10, HardMinWidth: 8},
		{Header: "TYPE", Align: text.AlignLeft, DropGroup: 2},
		{Header: "STATE", Align: text.AlignLeft, HardMinWidth: 8},
		{Header: "HTTP", Align: text.AlignLeft, MinWidth: 10, HardMinWidth: 8},
		{Header: "SCOPES", Align: text.AlignLeft},
		{Header: "DNAT", Align: text.AlignLeft, DropGroup: 1},
	}
	tableText := theme.AdaptiveTable(cols, rows)
	if details.Len() == 0 {
		return header + "\n\n" + tableText
	}
	return header + "\n\n" + tableText + "\n" + details.String()
}

func formatSummaryNumber(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}

func summarizeOperationList(raw any) ([]string, bool) {
	items, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	if len(items) == 0 {
		return []string{"no recorded operations"}, true
	}
	var parts []string
	for _, entry := range items {
		m, ok := entry.(map[string]any)
		if !ok {
			return nil, false
		}
		op, _ := m["operation"].(string)
		unit, _ := m["unit"].(string)
		rawOutcomes, ok := m["outcomes"].([]any)
		if op == "" || !ok {
			return nil, false
		}
		var outcomes []string
		for _, ro := range rawOutcomes {
			om, ok := ro.(map[string]any)
			if !ok {
				return nil, false
			}
			name, _ := om["outcome"].(string)
			count, hasCount := om["count"].(float64)
			if name == "" || !hasCount {
				return nil, false
			}
			outcomes = append(outcomes, fmt.Sprintf("%s=%s", terminaltext.Compact(name), formatSummaryNumber(count)))
		}
		if len(outcomes) == 0 {
			continue
		}
		label := terminaltext.Compact(op)
		if cleanUnit := terminaltext.Compact(unit); cleanUnit != "" {
			label += "/" + cleanUnit
		}
		parts = append(parts, label+": "+strings.Join(outcomes, ", "))
	}
	if len(parts) == 0 {
		return []string{"no recorded operations"}, true
	}
	return parts, true
}

// Nested reports stay available through --verbose, --json or the plugin's status command.
func pluginReportSummary(instance api.PluginInstanceStatus) []string {
	var fields map[string]any
	if json.Unmarshal(instance.Details, &fields) != nil {
		return nil
	}
	type entry struct {
		name  string
		value any
	}
	var scalars []entry
	for name, value := range fields {
		switch v := value.(type) {
		case bool:
			if name == "enabled" && v == instance.Enabled {
				continue
			}
			scalars = append(scalars, entry{name: name, value: v})
		case float64:
			scalars = append(scalars, entry{name: name, value: v})
		case string:
			scalars = append(scalars, entry{name: name, value: terminaltext.Compact(v)})
		}
	}
	var parts []string
	if len(scalars) > 0 {
		slices.SortFunc(scalars, func(a, b entry) int {
			return strings.Compare(a.name, b.name)
		})
		filterZeros := len(scalars) > 4
		hiddenZero := 0
		parts = make([]string, 0, len(scalars)+1)
		for _, item := range scalars {
			if num, ok := item.value.(float64); ok {
				if filterZeros && num == 0 {
					hiddenZero++
					continue
				}
				parts = append(parts, fmt.Sprintf("%s=%s", terminaltext.Line(item.name), formatSummaryNumber(num)))
				continue
			}
			parts = append(parts, fmt.Sprintf("%s=%v", terminaltext.Line(item.name), item.value))
		}
		if hiddenZero > 0 {
			parts = append(parts, fmt.Sprintf("(%d zero counters hidden; -v for full)", hiddenZero))
		}
	}
	if rawOps, ok := fields["operations"]; ok {
		if opParts, valid := summarizeOperationList(rawOps); valid {
			parts = append(parts, opParts...)
		}
	}
	return parts
}
