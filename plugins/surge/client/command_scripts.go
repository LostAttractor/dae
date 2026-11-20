// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/daeuniverse/dae/client/cli"
	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	"github.com/spf13/cobra"
)

// NewSurgeListCommand requires a non-nil daemon status source.
func NewSurgeListCommand(fetch plugincli.StatusSource) *cobra.Command {
	var module string
	var raw bool
	var colorMode string
	command := &cobra.Command{
		Use: "list", Short: "List configured cron and generic scripts.",
		Long: `List manually runnable scripts from the daemon, including their instance, module, type and current state.
Use --instance and --module to narrow the list, then run a script by its SCRIPT name.`,
		Example: `  dae plugins surge list
  dae plugins surge list --module tools
  dae plugins --instance personal surge list --json`,
		Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
			if err != nil {
				return err
			}
			tasks, err := cli.WithProgress(cmd, "Fetching script tasks...", func() ([]SurgeScriptTask, error) {
				return surgeScriptTasks(cmd.Context(), fetch, module)
			})
			if err != nil {
				return err
			}
			if raw {
				return plugincli.WriteJSON(cmd.OutOrStdout(), tasks)
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), renderSurgeScriptTasksTheme(tasks, theme)); err != nil {
				return err
			}
			if len(tasks) != 0 {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "\nRun a script with:\n  %srun <SCRIPT> [--instance <INSTANCE>] [--module <MODULE>] [--mac <MAC>]\n",
					strings.TrimSuffix(cmd.CommandPath(), "list"))
			}
			return err
		},
	}
	command.Flags().StringVar(&module, "module", "", "List only scripts in this module")
	command.Flags().BoolVar(&raw, "json", false, "Print the task list as JSON")
	plugincli.BindColorFlag(command, &colorMode)
	return command
}

// NewSurgeRunCommand requires non-nil daemon status and action callbacks.
func NewSurgeRunCommand(fetch plugincli.StatusSource, action plugincli.ActionInvoker) *cobra.Command {
	var module, mac string
	var raw bool
	command := &cobra.Command{
		Use: "run <script>", Short: "Trigger one configured cron or generic script in the daemon.",
		Long: `Trigger an existing cron or generic script in the running daemon and return its acceptance.
Use list to discover script names and status to inspect completion.
--module and --instance select ambiguous names. Without --mac, execution is always local.
--mac selects a MITM-enabled device only for scripts with LAN isolation enabled.`,
		Example: `  dae plugins surge run daily-checkin
  dae plugins surge run daily-checkin --module tools --mac 02:00:00:00:00:50`,
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return fmt.Errorf("script name is required; use %q to list configured script tasks", strings.TrimSuffix(cmd.CommandPath(), "run")+"list")
			}
			return cobra.ExactArgs(1)(cmd, args)
		},
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			listCmd := strings.TrimSuffix(cmd.CommandPath(), "run") + "list"
			response, err := cli.WithProgress(cmd, "Submitting script run...", func() (*surgeapi.ScriptRunResponse, error) {
				return triggerSurgeScript(cmd.Context(), fetch, action, surgeapi.ScriptRunRequest{Module: module, Script: args[0], MAC: mac}, listCmd)
			})
			if err != nil {
				return err
			}
			if raw {
				return plugincli.WriteJSON(cmd.OutOrStdout(), response)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Accepted %s %s/%s/%s (%s, run %d).\n", terminaltext.Line(response.Status.Type), terminaltext.Line(response.Instance), terminaltext.Line(response.Module), terminaltext.Line(response.Status.Name), surgeScopeLabel(response.Status.Scope, response.Status.MAC), response.Run)
			return err
		},
	}
	command.Flags().StringVar(&module, "module", "", "Select a module when the script name is not unique")
	command.Flags().StringVar(&mac, "mac", "", "Select a MITM-enabled device for an isolated script; omit for local execution")
	command.Flags().BoolVar(&raw, "json", false, "Print the acceptance snapshot as JSON")
	return command
}

// triggerSurgeScript resolves a unique task from reports before issuing one API mutation.
func triggerSurgeScript(ctx context.Context, fetch plugincli.StatusSource, action plugincli.ActionInvoker, request surgeapi.ScriptRunRequest, listCmd string) (*surgeapi.ScriptRunResponse, error) {
	if fetch == nil || action == nil {
		return nil, fmt.Errorf("script execution is unavailable")
	}
	tasks, err := surgeScriptTasks(ctx, fetch, request.Module)
	if err != nil {
		return nil, err
	}
	var selected *SurgeScriptTask
	var matches []string
	seen := make(map[string]struct{})
	for i := range tasks {
		task := &tasks[i]
		if task.Name != request.Script {
			continue
		}
		candidate := terminaltext.Line(task.Module)
		if task.Instance != "" {
			candidate = terminaltext.Line(task.Instance) + "/" + candidate
		}
		if _, ok := seen[candidate]; !ok {
			seen[candidate] = struct{}{}
			matches = append(matches, candidate)
		}
		if selected == nil {
			selected = task
		}
	}
	// Scope rows for one definition are not ambiguous; the daemon validates device selection.
	if len(matches) > 1 {
		slices.Sort(matches)
		return nil, fmt.Errorf("script task %q is ambiguous (matches: %s); specify --instance and --module", request.Script, strings.Join(matches, ", "))
	}
	if selected == nil {
		if listCmd == "" {
			listCmd = "surge list"
		}
		return nil, fmt.Errorf("script task %q not found; use %q to see configured tasks", request.Script, listCmd)
	}
	request.Module = selected.Module
	var response surgeapi.ScriptRunResponse
	if err := action(ctx, selected.Instance, "scripts/run", request, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// Both list and run discover tasks from the same scoped daemon snapshot.
func surgeScriptTasks(ctx context.Context, fetch plugincli.StatusSource, module string) ([]SurgeScriptTask, error) {
	if fetch == nil {
		return nil, fmt.Errorf("plugin status source is unavailable")
	}
	instances, err := fetch(ctx)
	if err != nil {
		return nil, err
	}
	report, err := Surge(instances.Plugins)
	if err != nil {
		return nil, err
	}
	tasks := make([]SurgeScriptTask, 0)
	for _, m := range report.Modules {
		if module != "" && module != m.Name {
			continue
		}
		for _, job := range m.Tasks {
			tasks = append(tasks, SurgeScriptTask{Instance: m.Instance, Module: m.Name, ScriptTaskStatus: job})
		}
	}
	return tasks, nil
}
