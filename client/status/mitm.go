// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

func RenderMITM(snapshot api.PluginStatus, withSummary bool) string {
	instances := snapshot.Plugins
	memory := snapshot.BufferMemory
	compiled := strings.Join(snapshot.CompiledPlugins, ", ")
	if compiled == "" {
		compiled = "none"
	}
	header := fmt.Sprintf("Plugins  %s\nBuffers  %.2f / %.2f MiB (peak %.2f MiB, denied %d)",
		compiled,
		float64(memory.Used)/(1<<20), float64(memory.Limit)/(1<<20), float64(memory.Peak)/(1<<20), memory.Denied,
	)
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
		state := terminaltext.Line(instance.State)
		if !instance.Enabled {
			if state == "" || state == "disabled" {
				state = "disabled"
			} else {
				state += " (disabled)"
			}
		}
		rows = append(rows, table.Row{
			terminaltext.Line(instance.ID),
			terminaltext.Line(instance.Type),
			state,
			httpState,
			fmt.Sprintf("%d/%d", instance.Scopes, instance.DeclaredScopes),
			fmt.Sprint(instance.DestinationRules),
		})
		if withSummary {
			if summary := mitmReportSummary(instance); len(summary) > 0 {
				label := terminaltext.Line(instance.ID) + ": "
				cont := strings.Repeat(" ", text.StringWidthWithoutEscSequences(label))
				for _, line := range wrapIndentedLine(label, cont, summary, " · ", 100, nil) {
					fmt.Fprintf(&details, "\n%s", line)
				}
			}
		}
	}
	tableText := clitable.RenderLog(table.Row{"INSTANCE", "TYPE", "STATE", "HTTP", "SCOPES", "DNAT"}, rows)
	if details.Len() == 0 {
		return header + "\n\n" + tableText
	}
	return header + "\n\n" + tableText + "\n" + details.String()
}

// Nested reports stay available through --verbose, --json or the plugin's status command.
func mitmReportSummary(instance api.PluginInstanceStatus) []string {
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
		case float64, string:
			scalars = append(scalars, entry{name: name, value: v})
		}
	}
	if len(scalars) == 0 {
		return nil
	}
	slices.SortFunc(scalars, func(a, b entry) int {
		return strings.Compare(a.name, b.name)
	})
	filterZeros := len(scalars) > 4
	hiddenZero := 0
	parts := make([]string, 0, len(scalars)+1)
	for _, item := range scalars {
		if filterZeros {
			if num, ok := item.value.(float64); ok && num == 0 {
				hiddenZero++
				continue
			}
		}
		parts = append(parts, fmt.Sprintf("%s=%v", item.name, item.value))
	}
	if hiddenZero > 0 {
		parts = append(parts, fmt.Sprintf("(%d zero counters hidden; -v for full)", hiddenZero))
	}
	return parts
}
