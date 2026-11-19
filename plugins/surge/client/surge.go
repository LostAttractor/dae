// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

func surgeSection(title string) string {
	const width = 72
	title = terminaltext.Line(title)
	titleW := text.StringWidthWithoutEscSequences(title)
	if titleW+6 >= width {
		return "── " + title
	}
	return "── " + title + " " + strings.Repeat("─", width-titleW-4)
}

func formatZeroDot(v int) string {
	if v == 0 {
		return "·"
	}
	return fmt.Sprint(v)
}

func RenderSurge(status surgeapi.SurgeStatus, verbose bool) string {
	if !status.Enabled {
		return "Surge modules: disabled"
	}
	if len(status.Modules) == 0 && len(status.Notifications) == 0 {
		return strings.TrimSpace("Surge modules: no modules configured\n\n" + renderSurgeRuntimes(status.Runtimes))
	}

	singleModInst := ""
	if len(status.Modules) > 0 && status.Modules[0].Instance != "" {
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
	}
	countCols := []countCol{
		{"SCR", func(m surgeapi.ModuleStatus, _ int) int { return m.Scripts }},
		{"TASK", func(_ surgeapi.ModuleStatus, tasks int) int { return tasks }},
		{"HOST", func(m surgeapi.ModuleStatus, _ int) int { return m.Hostnames }},
		{"MAP", func(m surgeapi.ModuleStatus, _ int) int { return m.HostMappings }},
		{"URL", func(m surgeapi.ModuleStatus, _ int) int { return m.URLRewrites }},
		{"HDR", func(m surgeapi.ModuleStatus, _ int) int { return m.HeaderRewrites }},
		{"BODY", func(m surgeapi.ModuleStatus, _ int) int { return m.BodyRewrites }},
		{"LOCAL", func(m surgeapi.ModuleStatus, _ int) int { return m.MapLocals }},
		{"RULE", func(m surgeapi.ModuleStatus, _ int) int { return m.Rules }},
		{"WARN", func(m surgeapi.ModuleStatus, _ int) int { return len(m.Warnings) }},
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

	var modHeader table.Row
	if singleModInst == "" {
		modHeader = append(modHeader, "INSTANCE")
	}
	modHeader = append(modHeader, "MODULE", "STATE")
	for c, col := range countCols {
		if activeCountCol[c] {
			modHeader = append(modHeader, col.label)
		}
	}

	rows := make([]table.Row, 0, len(status.Modules))
	var errors, warnings []string
	type moduleJob struct {
		instance string
		module   string
		job      api.ScriptTaskStatus
	}
	var allJobs []moduleJob
	for i, module := range status.Modules {
		var row table.Row
		if singleModInst == "" {
			row = append(row, module.Instance)
		}
		row = append(row, module.Name, module.State)
		for c, col := range countCols {
			if activeCountCol[c] {
				row = append(row, formatZeroDot(col.value(module, taskCounts[i])))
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
			errors = append(errors, identity+": "+terminaltext.Line(module.Error))
		}
		for _, warning := range module.Warnings {
			warnings = append(warnings, identity+": "+terminaltext.Line(warning))
		}
	}

	modTitle := "Surge modules"
	if singleModInst != "" {
		modTitle = fmt.Sprintf("Surge modules (%s)", singleModInst)
	}
	sections := []string{surgeSection(modTitle) + "\n" + clitable.RenderLog(modHeader, rows)}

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
		var taskHeader table.Row
		if singleTaskInst == "" {
			taskHeader = append(taskHeader, "INSTANCE")
		}
		taskHeader = append(taskHeader, "TASK", "SCOPE", "SCHEDULE", "STATE", "NEXT RUN", "LAST RUN")

		taskRows := make([]table.Row, 0, len(allJobs))
		for _, item := range allJobs {
			job := item.job
			var row table.Row
			if singleTaskInst == "" {
				row = append(row, item.instance)
			}
			schedule := formatTaskSchedule(job)
			nextRun := surgeTaskTimestamp(job.NextRun, verbose)
			lastRun := formatTaskLastRun(job, verbose)
			row = append(row, item.module+"/"+job.Name, surgeScopeLabel(job.Scope, job.MAC), schedule, job.State, nextRun, lastRun)
			taskRows = append(taskRows, row)
		}
		taskTitle := "Surge tasks"
		if singleTaskInst != "" {
			taskTitle = fmt.Sprintf("Surge tasks (%s)", singleTaskInst)
		}
		sections = append(sections, surgeSection(taskTitle)+"\n"+clitable.RenderLog(taskHeader, taskRows))
	}

	if len(errors) > 0 {
		sections = append(sections, surgeSection("Errors")+"\n"+strings.Join(errors, "\n"))
	}
	if len(warnings) > 0 {
		sections = append(sections, surgeSection("Warnings")+"\n"+strings.Join(warnings, "\n"))
	}
	if len(status.Notifications) > 0 {
		sections = append(sections, renderSurgeNotifications(status.Notifications, verbose))
	}
	if runtime := renderSurgeRuntimes(status.Runtimes); runtime != "" {
		sections = append(sections, runtime)
	}
	return strings.Join(sections, "\n\n")
}

func formatTaskSchedule(job api.ScriptTaskStatus) string {
	var schedule string
	if job.Type == "cron" {
		schedule = "cron " + job.CronExp
		if job.Timezone != "" && job.Timezone != "Local" {
			schedule += " " + job.Timezone
		}
	} else {
		schedule = job.Type
	}
	if job.TimeoutSeconds > 0 {
		schedule += fmt.Sprintf(" (%gs)", job.TimeoutSeconds)
	}
	return schedule
}

func formatTaskLastRun(job api.ScriptTaskStatus, verbose bool) string {
	if job.Runs == 0 && job.LastStartedAt.IsZero() && job.LastFinishedAt.IsZero() && job.LastResult == "" && job.LastError == "" {
		return "-"
	}
	result := job.LastResult
	if result == "" {
		result = "-"
	}
	if job.LastError != "" {
		result += "/" + job.LastError
	}
	counts := []string{fmt.Sprintf("%dr", job.Runs)}
	if job.Failures > 0 {
		counts = append(counts, fmt.Sprintf("%df", job.Failures))
	}
	if job.Skipped > 0 {
		counts = append(counts, fmt.Sprintf("%ds", job.Skipped))
	}
	summary := fmt.Sprintf("%s %dms (%s)", result, job.LastDurationMS, strings.Join(counts, ", "))
	if job.LastTrigger != "" {
		summary += " [" + job.LastTrigger + "]"
	}
	if !job.LastFinishedAt.IsZero() {
		summary += " @" + surgeTaskTimestamp(job.LastFinishedAt, verbose)
	} else if !job.LastStartedAt.IsZero() {
		summary += " @" + surgeTaskTimestamp(job.LastStartedAt, verbose)
	}
	return summary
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

func renderSurgeNotifications(notifications []surgeapi.SurgeNotification, verbose bool) string {
	var output strings.Builder
	output.WriteString(surgeSection("Recent Surge notifications"))
	counts := make(map[[6]string]int)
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
		identity := notification.Script
		if notification.Module != "" {
			identity = notification.Module + "/" + identity
		}
		if notification.Instance != "" {
			identity = notification.Instance + "/" + identity
		}
		fmt.Fprintf(&output, "\n%s  %s (#%d, %s)", surgeTimestamp(notification.CreatedAt),
			strings.ReplaceAll(notificationDisplayText(identity), "\n", " "), notification.ID,
			strings.ReplaceAll(notificationDisplayText(notification.ScriptType), "\n", " "))
		fmt.Fprintf(&output, " [%s]", surgeScopeLabel(notification.Scope, notification.MAC))
		if notification.Truncated {
			output.WriteString(" [truncated]")
		}
		for _, field := range []struct{ label, value string }{
			{"Title", notification.Title}, {"Subtitle", notification.Subtitle}, {"Body", notification.Body},
		} {
			if field.value != "" {
				fmt.Fprintf(&output, "\n  %s: %s", field.label, strings.ReplaceAll(notificationDisplayText(field.value), "\n", "\n    "))
			}
		}
	}
	if hidden > 0 {
		fmt.Fprintf(&output, "\nShowing the latest %d per scope and script; %d older notifications hidden. Use --verbose to show all retained notifications.", displayedNotificationsPerScript, hidden)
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
	var status surgeapi.SurgeStatus
	for _, instance := range instances {
		if instance.Type != "surge" || !instance.Enabled && len(instance.Details) == 0 {
			continue
		}
		if len(instance.Details) == 0 {
			return status, fmt.Errorf("plugins.%s: Surge status unavailable; plugin details require administrator access", instance.ID)
		}
		var detail *surgeapi.SurgeStatus
		if err := json.Unmarshal(instance.Details, &detail); err != nil {
			return status, fmt.Errorf("plugins.%s: invalid Surge status: %w", instance.ID, err)
		}
		if detail == nil {
			return status, fmt.Errorf("plugins.%s: missing Surge status", instance.ID)
		}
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
