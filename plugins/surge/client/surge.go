// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

func styleModuleState(theme clitable.Theme, state string) string {
	switch strings.ToLower(state) {
	case "loaded", "active", "ready":
		return theme.OK(state)
	case "disabled", "inactive":
		return theme.Dim(state)
	case "failed", "error", "not loaded":
		return theme.Error(state)
	default:
		return theme.Warn(state)
	}
}

func styleTaskState(theme clitable.Theme, state string) string {
	switch strings.ToLower(state) {
	case "scheduled", "ready", "running", "active":
		return theme.OK(state)
	case "disabled", "paused", "stopped":
		return theme.Dim(state)
	case "failed", "error":
		return theme.Error(state)
	default:
		return theme.Warn(state)
	}
}

func formatZeroDot(theme clitable.Theme, v int) string {
	if v == 0 {
		return theme.Dim("·")
	}
	return fmt.Sprint(v)
}

func RenderSurge(status surgeapi.SurgeStatus, verbose bool) string {
	return renderSurgeTheme(status, verbose, clitable.PlainTheme(0))
}

func renderSurgeTheme(status surgeapi.SurgeStatus, verbose bool, theme clitable.Theme) string {
	if !status.Enabled {
		return "Surge modules: disabled"
	}
	if len(status.Modules) == 0 && len(status.Notifications) == 0 {
		return strings.TrimSpace("Surge modules: no modules configured\n\n" + renderSurgeRuntimesTheme(status.Runtimes, theme))
	}

	var sections []string
	var errors, warnings []string
	type moduleJob struct {
		instance string
		module   string
		job      surgeapi.ScriptTaskStatus
	}
	var allJobs []moduleJob

	if len(status.Modules) > 0 {
		singleModInst := ""
		if status.Modules[0].Instance != "" {
			singleModInst = status.Modules[0].Instance
			for _, m := range status.Modules[1:] {
				if m.Instance != singleModInst {
					singleModInst = ""
					break
				}
			}
		}

		type countCol struct {
			label string
			value func(surgeapi.ModuleStatus, int) int
			warn  bool
		}
		countCols := []countCol{
			{"SCR", func(m surgeapi.ModuleStatus, _ int) int { return m.Scripts }, false},
			{"TASK", func(_ surgeapi.ModuleStatus, tasks int) int { return tasks }, false},
			{"HOST", func(m surgeapi.ModuleStatus, _ int) int { return m.Hostnames }, false},
			{"MAP", func(m surgeapi.ModuleStatus, _ int) int { return m.HostMappings }, false},
			{"URL", func(m surgeapi.ModuleStatus, _ int) int { return m.URLRewrites }, false},
			{"HDR", func(m surgeapi.ModuleStatus, _ int) int { return m.HeaderRewrites }, false},
			{"BODY", func(m surgeapi.ModuleStatus, _ int) int { return m.BodyRewrites }, false},
			{"LOCAL", func(m surgeapi.ModuleStatus, _ int) int { return m.MapLocals }, false},
			{"RULE", func(m surgeapi.ModuleStatus, _ int) int { return m.Rules }, false},
			{"WARN", func(m surgeapi.ModuleStatus, _ int) int { return len(m.Warnings) }, true},
		}

		taskCounts := make([]int, len(status.Modules))
		activeCountCol := make([]bool, len(countCols))
		anyActiveCol := false
		for i, module := range status.Modules {
			definitions := make(map[string]struct{})
			for _, task := range module.Tasks {
				definitions[task.Name] = struct{}{}
			}
			taskCounts[i] = len(definitions)
			for c, col := range countCols {
				if col.value(module, taskCounts[i]) != 0 {
					activeCountCol[c] = true
					anyActiveCol = true
				}
			}
		}
		if !anyActiveCol {
			activeCountCol[0] = true
		}

		var modCols []clitable.Column
		if singleModInst == "" {
			modCols = append(modCols, clitable.Column{Header: "INSTANCE", Align: text.AlignLeft, MinWidth: 8, HardMinWidth: 6})
		}
		modCols = append(modCols,
			clitable.Column{Header: "MODULE", Align: text.AlignLeft, MinWidth: 12, HardMinWidth: 8},
			clitable.Column{Header: "STATE", Align: text.AlignLeft, HardMinWidth: 8},
		)
		for c, col := range countCols {
			if activeCountCol[c] {
				modCols = append(modCols, clitable.Column{Header: col.label, Align: text.AlignLeft})
			}
		}

		rows := make([]table.Row, 0, len(status.Modules))
		for i, module := range status.Modules {
			var row table.Row
			if singleModInst == "" {
				row = append(row, terminaltext.Line(module.Instance))
			}
			row = append(row, terminaltext.Line(module.Name), styleModuleState(theme, terminaltext.Line(module.State)))
			for c, col := range countCols {
				if activeCountCol[c] {
					v := col.value(module, taskCounts[i])
					cell := formatZeroDot(theme, v)
					if col.warn && v > 0 {
						cell = theme.Warn(cell)
					}
					row = append(row, cell)
				}
			}
			rows = append(rows, row)

			for _, job := range module.Tasks {
				allJobs = append(allJobs, moduleJob{instance: module.Instance, module: module.Name, job: job})
			}

			identity := module.Name
			if module.Instance != "" {
				identity = module.Instance + "/" + identity
			}
			identity = terminaltext.Line(identity)
			if module.Error != "" {
				errors = append(errors, theme.Error(identity+": "+terminaltext.Line(module.Error)))
			}
			for _, warning := range module.Warnings {
				warnings = append(warnings, theme.Warn(identity+": "+terminaltext.Line(warning)))
			}
		}

		modTitle := "Surge modules"
		if singleModInst != "" {
			modTitle = fmt.Sprintf("Surge modules (%s)", terminaltext.Line(singleModInst))
		}
		sections = append(sections, theme.Section(modTitle)+"\n"+theme.AdaptiveTable(modCols, rows))
	}

	if len(allJobs) > 0 {
		singleTaskInst := ""
		if allJobs[0].instance != "" {
			singleTaskInst = allJobs[0].instance
			for _, item := range allJobs[1:] {
				if item.instance != singleTaskInst {
					singleTaskInst = ""
					break
				}
			}
		}
		var taskCols []clitable.Column
		if singleTaskInst == "" {
			taskCols = append(taskCols, clitable.Column{Header: "INSTANCE", Align: text.AlignLeft, MinWidth: 8, HardMinWidth: 6})
		}
		taskCols = append(taskCols,
			clitable.Column{Header: "TASK", Align: text.AlignLeft, MinWidth: 14, HardMinWidth: 10},
			clitable.Column{Header: "SCOPE", Align: text.AlignLeft, DropGroup: 2},
			clitable.Column{Header: "SCHEDULE", Align: text.AlignLeft, MinWidth: 14, DropGroup: 3},
			clitable.Column{Header: "STATE", Align: text.AlignLeft, HardMinWidth: 8},
			clitable.Column{Header: "NEXT RUN", Align: text.AlignLeft, DropGroup: 1},
			clitable.Column{Header: "LAST RUN", Align: text.AlignLeft, MinWidth: 18, HardMinWidth: 12},
		)

		taskRows := make([]table.Row, 0, len(allJobs))
		for _, item := range allJobs {
			job := item.job
			var row table.Row
			if singleTaskInst == "" {
				row = append(row, terminaltext.Line(item.instance))
			}
			schedule := formatTaskSchedule(job)
			nextRun := surgeTaskTimestamp(job.NextRun, verbose)
			lastRun := formatTaskLastRun(job, verbose, theme)
			row = append(row,
				terminaltext.Line(item.module)+"/"+terminaltext.Line(job.Name),
				surgeScopeLabel(job.Scope, job.MAC),
				schedule,
				styleTaskState(theme, terminaltext.Line(job.State)),
				nextRun,
				lastRun,
			)
			taskRows = append(taskRows, row)
		}
		taskTitle := "Surge tasks"
		if singleTaskInst != "" {
			taskTitle = fmt.Sprintf("Surge tasks (%s)", terminaltext.Line(singleTaskInst))
		}
		sections = append(sections, theme.Section(taskTitle)+"\n"+theme.AdaptiveTable(taskCols, taskRows))

		var outputs strings.Builder
		for _, item := range allJobs {
			if item.job.LastOutput == "" {
				continue
			}
			if outputs.Len() > 0 {
				outputs.WriteByte('\n')
			}
			identity := item.job.Name
			if item.module != "" {
				identity = item.module + "/" + identity
			}
			if item.instance != "" {
				identity = item.instance + "/" + identity
			}
			scope := fmt.Sprintf("[%s]", surgeScopeLabel(item.job.Scope, item.job.MAC))
			fmt.Fprintf(&outputs, "\n%s  %s %s",
				theme.Dim(surgeTimestamp(item.job.LastFinishedAt)),
				theme.Bold(strings.ReplaceAll(notificationDisplayText(identity), "\n", " ")),
				theme.Dim(scope),
			)
			if item.job.LastOutputTruncated {
				outputs.WriteString(" " + theme.Warn("[truncated]"))
			}
			fmt.Fprintf(&outputs, "\n  %s %s",
				theme.Dim("Output:"),
				strings.ReplaceAll(notificationDisplayText(item.job.LastOutput), "\n", "\n    "),
			)
		}
		if outputs.Len() > 0 {
			sections = append(sections, theme.Section("Surge task outputs")+outputs.String())
		}
	}

	if len(errors) > 0 {
		sections = append(sections, theme.Section("Errors")+"\n"+strings.Join(errors, "\n"))
	}
	if len(warnings) > 0 {
		sections = append(sections, theme.Section("Warnings")+"\n"+strings.Join(warnings, "\n"))
	}
	if len(status.Notifications) > 0 {
		sections = append(sections, renderSurgeNotificationsTheme(status.Notifications, verbose, theme))
	}
	if runtime := renderSurgeRuntimesTheme(status.Runtimes, theme); runtime != "" {
		sections = append(sections, runtime)
	}
	return strings.Join(sections, "\n\n")
}

func formatTaskSchedule(job surgeapi.ScriptTaskStatus) any {
	var schedule string
	if job.Type == "cron" {
		schedule = "cron " + terminaltext.Line(job.CronExp)
		if job.Timezone != "" && job.Timezone != "Local" {
			schedule += " " + terminaltext.Line(job.Timezone)
		}
	} else {
		schedule = terminaltext.Line(job.Type)
	}
	if job.TimeoutSeconds > 0 {
		return clitable.WithParen(schedule, fmt.Sprintf("%gs", job.TimeoutSeconds))
	}
	return schedule
}

func formatTaskLastRun(job surgeapi.ScriptTaskStatus, verbose bool, theme clitable.Theme) any {
	if job.Runs == 0 && job.LastStartedAt.IsZero() && job.LastFinishedAt.IsZero() && job.LastResult == "" && job.LastError == "" {
		return theme.Dim("-")
	}
	result := terminaltext.Line(job.LastResult)
	if result == "" {
		result = "-"
	}
	if job.LastError != "" {
		result += "/" + terminaltext.Line(job.LastError)
	}
	styledResult := result
	switch {
	case job.LastError != "" || strings.EqualFold(job.LastResult, "failed") || strings.EqualFold(job.LastResult, "error"):
		styledResult = theme.Error(result)
	case strings.EqualFold(job.LastResult, "success") || strings.EqualFold(job.LastResult, "ok"):
		styledResult = theme.OK(result)
	case result != "-":
		styledResult = theme.Warn(result)
	}
	counts := []string{fmt.Sprintf("%dr", job.Runs)}
	if job.Failures > 0 {
		counts = append(counts, fmt.Sprintf("%df", job.Failures))
	}
	if job.Skipped > 0 {
		counts = append(counts, fmt.Sprintf("%ds", job.Skipped))
	}
	cell := clitable.Parts(styledResult, " ", fmt.Sprintf("%dms", job.LastDurationMS)).WithParen(strings.Join(counts, ", "))
	if job.LastTrigger != "" {
		cell = cell.WithSuffix(theme.Dim(" [" + terminaltext.Line(job.LastTrigger) + "]"))
	}
	if !job.LastFinishedAt.IsZero() {
		cell = cell.WithSuffix(theme.Dim(" @" + surgeTaskTimestamp(job.LastFinishedAt, verbose)))
	} else if !job.LastStartedAt.IsZero() {
		cell = cell.WithSuffix(theme.Dim(" @" + surgeTaskTimestamp(job.LastStartedAt, verbose)))
	}
	return cell
}

func surgeTaskTimestamp(timestamp time.Time, verbose bool) string {
	if timestamp.IsZero() {
		return "-"
	}
	if verbose {
		return timestamp.Format(time.RFC3339)
	}
	return timestamp.Format("2006-01-02 15:04")
}

func surgeTimestamp(timestamp time.Time) string {
	if timestamp.IsZero() {
		return "-"
	}
	return timestamp.Format(time.RFC3339)
}

const displayedNotificationsPerScript = 3

func renderSurgeNotificationsTheme(notifications []surgeapi.SurgeNotification, verbose bool, theme clitable.Theme) string {
	var output strings.Builder
	output.WriteString(theme.Section("Recent Surge notifications"))
	counts := make(map[[6]string]int)
	shown := 0
	hidden := 0
	for _, notification := range notifications {
		if !verbose {
			key := [6]string{notification.Instance, notification.Scope, notification.MAC, notification.Module, notification.Script, notification.ScriptType}
			if counts[key] >= displayedNotificationsPerScript {
				hidden++
				continue
			}
			counts[key]++
		}
		if shown > 0 {
			output.WriteByte('\n')
		}
		shown++
		identity := notification.Script
		if notification.Module != "" {
			identity = notification.Module + "/" + identity
		}
		if notification.Instance != "" {
			identity = notification.Instance + "/" + identity
		}
		meta := fmt.Sprintf("(#%d, %s)", notification.ID, strings.ReplaceAll(notificationDisplayText(notification.ScriptType), "\n", " "))
		scope := fmt.Sprintf("[%s]", surgeScopeLabel(notification.Scope, notification.MAC))
		fmt.Fprintf(&output, "\n%s  %s %s %s",
			theme.Dim(surgeTimestamp(notification.CreatedAt)),
			theme.Bold(strings.ReplaceAll(notificationDisplayText(identity), "\n", " ")),
			theme.Dim(meta),
			theme.Dim(scope),
		)
		if notification.Truncated {
			output.WriteString(" " + theme.Warn("[truncated]"))
		}
		for _, field := range []struct{ label, value string }{
			{"Title", notification.Title}, {"Subtitle", notification.Subtitle}, {"Body", notification.Body},
		} {
			if field.value != "" {
				fmt.Fprintf(&output, "\n  %s %s", theme.Dim(field.label+":"), strings.ReplaceAll(notificationDisplayText(field.value), "\n", "\n    "))
			}
		}
	}
	if hidden > 0 {
		hint := fmt.Sprintf("Showing the latest %d per scope and script; %d older notifications hidden. Use --verbose to show all retained notifications.", displayedNotificationsPerScript, hidden)
		output.WriteByte('\n')
		for _, line := range theme.WrapText("", "", hint, nil, theme.Dim) {
			output.WriteByte('\n')
			output.WriteString(line)
		}
	}
	return output.String()
}

// Keep notification line breaks while preventing script text from controlling
// the terminal. JSON reports retain the original text.
func notificationDisplayText(value string) string {
	return strings.ReplaceAll(terminaltext.Plain(value), "\t", " ")
}

// Surge combines the plugin reports carried by a status snapshot.
func Surge(instances []api.PluginInstanceStatus) (surgeapi.SurgeStatus, error) {
	decoded := make([]plugincli.DecodedInstance[surgeapi.SurgeStatus], 0, len(instances))
	for _, instance := range instances {
		if instance.Type != "surge" || !instance.Enabled && len(instance.Details) == 0 {
			continue
		}
		if len(instance.Details) == 0 {
			return surgeapi.SurgeStatus{}, fmt.Errorf("plugins.%s: Surge status unavailable; plugin details require administrator access", instance.ID)
		}
		var detail *surgeapi.SurgeStatus
		if err := json.Unmarshal(instance.Details, &detail); err != nil {
			return surgeapi.SurgeStatus{}, fmt.Errorf("plugins.%s: invalid Surge status: %w", instance.ID, err)
		}
		if detail == nil {
			return surgeapi.SurgeStatus{}, fmt.Errorf("plugins.%s: missing Surge status", instance.ID)
		}
		decoded = append(decoded, plugincli.DecodedInstance[surgeapi.SurgeStatus]{
			Status: instance, Report: *detail, HasDetails: true,
		})
	}
	return combineSurgeReports(decoded)
}

func combineSurgeReports(instances []plugincli.DecodedInstance[surgeapi.SurgeStatus]) (surgeapi.SurgeStatus, error) {
	var status surgeapi.SurgeStatus
	for _, entry := range instances {
		instance := entry.Status
		if instance.Type != "surge" || !instance.Enabled && !entry.HasDetails {
			continue
		}
		if !entry.HasDetails {
			return status, fmt.Errorf("plugins.%s: Surge status unavailable; plugin details require administrator access", instance.ID)
		}
		detail := entry.Report
		status.Enabled = status.Enabled || detail.Enabled
		for _, runtime := range detail.Runtimes {
			runtime.Instance = instance.ID
			status.Runtimes = append(status.Runtimes, runtime)
		}
		for _, module := range detail.Modules {
			module.Instance = instance.ID
			status.Modules = append(status.Modules, module)
		}
		for _, notification := range detail.Notifications {
			notification.Instance = instance.ID
			status.Notifications = append(status.Notifications, notification)
		}
	}
	slices.SortStableFunc(status.Notifications, func(a, b surgeapi.SurgeNotification) int {
		return b.CreatedAt.Compare(a.CreatedAt)
	})
	return status, nil
}
