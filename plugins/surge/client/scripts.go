// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"fmt"

	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

// SurgeScriptTask associates one daemon task with its unambiguous CLI selectors.
// The embedded name is the script argument accepted by run.
type SurgeScriptTask struct {
	Instance string `json:"instance"`
	Module   string `json:"module"`
	surgeapi.ScriptTaskStatus
}

func RenderSurgeScriptTasks(tasks []SurgeScriptTask) string {
	return renderSurgeScriptTasksTheme(tasks, clitable.PlainTheme(0))
}

func renderSurgeScriptTasksTheme(tasks []SurgeScriptTask, theme clitable.Theme) string {
	if len(tasks) == 0 {
		return "No configured Surge script tasks match this selection."
	}
	singleInst := ""
	if tasks[0].Instance != "" {
		singleInst = tasks[0].Instance
		for _, task := range tasks[1:] {
			if task.Instance != singleInst {
				singleInst = ""
				break
			}
		}
	}

	var cols []clitable.Column
	if singleInst == "" {
		cols = append(cols, clitable.Column{Header: "INSTANCE", Align: text.AlignLeft, MinWidth: 8, HardMinWidth: 6})
	}
	cols = append(cols,
		clitable.Column{Header: "MODULE", Align: text.AlignLeft, MinWidth: 10, HardMinWidth: 8},
		clitable.Column{Header: "SCRIPT", Align: text.AlignLeft, MinWidth: 12, HardMinWidth: 8},
		clitable.Column{Header: "SCOPE", Align: text.AlignLeft, DropGroup: 2},
		clitable.Column{Header: "TYPE", Align: text.AlignLeft, DropGroup: 3},
		clitable.Column{Header: "STATE", Align: text.AlignLeft, HardMinWidth: 8},
		clitable.Column{Header: "EXPRESSION", Align: text.AlignLeft, DropGroup: 1},
	)

	rows := make([]table.Row, 0, len(tasks))
	for _, task := range tasks {
		expr := terminaltext.Line(task.CronExp)
		if expr == "" {
			expr = theme.Dim("-")
		} else if task.Timezone != "" && task.Timezone != "Local" {
			expr += " " + terminaltext.Line(task.Timezone)
		}
		var row table.Row
		if singleInst == "" {
			row = append(row, terminaltext.Line(task.Instance))
		}
		row = append(row,
			terminaltext.Line(task.Module),
			terminaltext.Line(task.Name),
			surgeScopeLabel(task.Scope, task.MAC),
			terminaltext.Line(task.Type),
			styleTaskState(theme, terminaltext.Line(task.State)),
			expr,
		)
		rows = append(rows, row)
	}

	title := "Surge scripts"
	if singleInst != "" {
		title = fmt.Sprintf("Surge scripts (%s)", terminaltext.Line(singleInst))
	}
	return theme.Section(title) + "\n" + theme.AdaptiveTable(cols, rows)
}

func surgeScopeLabel(scope, mac string) string {
	switch scope {
	case "local":
		return "local"
	case "device":
		return "device MAC " + terminaltext.Line(mac)
	default:
		return "unknown"
	}
}
