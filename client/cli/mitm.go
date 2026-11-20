// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/status"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/spf13/cobra"
)

type MITMSource func(context.Context) (api.PluginStatus, error)

// MITMCommandFactory builds a fresh plugin command group from a scoped snapshot.
// The bool reports whether the group has a runnable custom status command.
// Command registration stays with the caller; no runtime plugin is prepared.
type MITMCommandFactory func(kind string, fetch MITMSource) (*cobra.Command, bool)

// SelectMITM scopes both built-in status commands and plugin-provided commands.
// The instance flag is read at execution time, after Cobra parses arguments.
func SelectMITM(fetch MITMSource, kind string, instance *string) MITMSource {
	return func(ctx context.Context) (api.PluginStatus, error) {
		instances, err := fetch(ctx)
		if err != nil {
			return api.PluginStatus{}, err
		}
		selected := make([]api.PluginInstanceStatus, 0)
		for _, value := range instances.Plugins {
			if (kind == "" || value.Type == kind) && (*instance == "" || value.ID == *instance) {
				selected = append(selected, value)
			}
		}
		if *instance != "" && len(selected) == 0 {
			return api.PluginStatus{}, missingInstanceError(instances.Plugins, kind, *instance)
		}
		instances.Plugins = selected
		return instances, nil
	}
}

func missingInstanceError(plugins []api.PluginInstanceStatus, kind, want string) error {
	var available []string
	var otherType string
	for _, value := range plugins {
		if kind == "" || value.Type == kind {
			if id := terminaltext.Compact(value.ID); id != "" {
				available = append(available, id)
			}
		} else if value.ID == want && otherType == "" {
			otherType = terminaltext.Compact(value.Type)
		}
	}
	slices.Sort(available)
	available = slices.Compact(available)
	base := fmt.Sprintf("plugin instance %q is not configured for this command", want)
	var detail string
	switch {
	case otherType != "" && len(available) > 0:
		detail = fmt.Sprintf("it has type %q, not %q; available %s instances: %s", otherType, kind, kind, strings.Join(available, ", "))
	case otherType != "":
		detail = fmt.Sprintf("it has type %q, not %q; no %s instances configured", otherType, kind, kind)
	case len(available) > 0:
		detail = fmt.Sprintf("available: %s", strings.Join(available, ", "))
	case kind != "":
		detail = fmt.Sprintf("no %s instances configured", kind)
	default:
		detail = "no plugin instances configured"
	}
	return fmt.Errorf("%s (%s)", base, detail)
}

// ScriptTrigger invokes the host's optional task execution capability.
type ScriptTrigger func(context.Context, string, api.ScriptRunRequest) (*api.ScriptRunResponse, error)

// MITMCommands registers a plugin's client commands without runtime resources.
type MITMCommands func(MITMSource, ScriptTrigger, ScriptStoreMigrator) []*cobra.Command

// ScriptStoreMigrator invokes the host's optional device storage capability.
type ScriptStoreMigrator func(context.Context, string, api.ScriptStoreMigrateRequest) (*api.ScriptStoreMigrateResponse, error)

// NewMITMCommand exposes opaque reports and explicitly registered client commands.
func NewMITMCommand(commands map[string]MITMCommands) *cobra.Command {
	command := &cobra.Command{
		Use:          "plugins",
		Short:        "Manage plugins and inspect their reports.",
		Example:      "  plugins status\n  plugins status -v\n  plugins status --instance <name>\n  plugins <type> status",
		SilenceUsage: true,
	}
	var connection Connection
	connection.Bind(command.PersistentFlags())
	var instance string
	command.PersistentFlags().StringVar(&instance, "instance", "", "Query only this plugin instance")
	registerFor := func(kind string) func(MITMSource) []*cobra.Command {
		create := commands[kind]
		if create == nil {
			return nil
		}
		return func(scoped MITMSource) []*cobra.Command {
			return create(scoped, connection.TriggerScript, connection.MigrateScriptStore)
		}
	}
	factory := func(kind string, fetch MITMSource) (*cobra.Command, bool) {
		return NewMITMPluginCommand(kind, fetch, registerFor(kind))
	}
	command.AddCommand(NewMITMStatusCommand(SelectMITM(connection.MITM, "", &instance), factory))
	for _, kind := range slices.Sorted(maps.Keys(commands)) {
		group, _ := NewMITMPluginCommandWithInstance(kind, connection.MITM, &instance, registerFor(kind))
		command.AddCommand(group)
	}
	return command
}

// NewMITMPluginCommand scopes a fresh command group and supplies a generic
// status command when the plugin has no custom renderer.
func NewMITMPluginCommand(name string, fetch MITMSource, commands func(MITMSource) []*cobra.Command) (*cobra.Command, bool) {
	return NewMITMPluginCommandWithInstance(name, fetch, nil, commands)
}

// NewMITMPluginCommandWithInstance builds a plugin subgroup. When instance is
// non-nil, the subgroup shares the caller's persistent --instance flag instead
// of defining a shadowing flag on the subgroup.
func NewMITMPluginCommandWithInstance(name string, fetch MITMSource, instance *string, commands func(MITMSource) []*cobra.Command) (*cobra.Command, bool) {
	group := &cobra.Command{Use: name, SilenceUsage: true}
	if instance == nil {
		var id string
		group.PersistentFlags().StringVar(&id, "instance", "", "Query only this plugin instance")
		instance = &id
	}
	scoped := SelectMITM(fetch, name, instance)
	if commands != nil {
		group.AddCommand(commands(scoped)...)
	}
	var statusCmd *cobra.Command
	for _, child := range group.Commands() {
		if child.Name() == "status" {
			statusCmd = child
			break
		}
	}
	customStatus := false
	if statusCmd != nil {
		customStatus = statusCmd.Runnable()
	} else {
		statusCmd = NewMITMStatusCommand(scoped, nil)
		group.AddCommand(statusCmd)
	}
	if len(group.Commands()) == 1 {
		group.Short = "Inspect " + name + " plugin status."
	} else {
		group.Short = "Inspect and manage " + name + " plugins."
	}
	examples := []string{fmt.Sprintf("  plugins %s status", name)}
	if hasCommandFlag(group, statusCmd, "verbose", "bool") {
		examples = append(examples, fmt.Sprintf("  plugins %s status -v", name))
	}
	examples = append(examples, fmt.Sprintf("  plugins %s status --instance <name>", name))
	group.Example = strings.Join(examples, "\n")
	return group, customStatus
}

func NewMITMStatusCommand(fetch MITMSource, commands MITMCommandFactory) *cobra.Command {
	var verbose bool
	command := NewReportCommand(fetch, func(cmd *cobra.Command, instances api.PluginStatus, theme clitable.Theme) error {
		resolved := "never"
		if theme.Color {
			resolved = "always"
		}
		if err := status.SetColorMode(resolved); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), status.RenderMITM(instances, !verbose)); err != nil {
			return err
		}
		if verbose && len(instances.Plugins) > 0 {
			return renderMITMReports(cmd, commands, instances, theme)
		}
		return nil
	})
	if commands != nil {
		command.Example = "  plugins status\n  plugins status -v\n  plugins status --instance <name>\n  plugins status --json"
		command.Flags().BoolVarP(&verbose, "verbose", "v", false, "Include each plugin's full status output")
	} else {
		command.Example = "  status\n  status -v\n  status --instance <name>\n  status --json"
		command.Flags().BoolVarP(&verbose, "verbose", "v", false, "Include full plugin report details")
	}
	return command
}

// NewReportCommand preserves process statistics and opaque reports for JSON
// output, binds --json and --color, validates --color before calling fetch,
// and supplies a resolved clitable.Theme to render.
func NewReportCommand(fetch MITMSource, render func(*cobra.Command, api.PluginStatus, clitable.Theme) error) *cobra.Command {
	var raw bool
	var colorMode string
	command := &cobra.Command{
		Use: "status", Short: "Show plugin instances and their reports.", Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
			if err != nil {
				return err
			}
			instances, err := WithProgress(cmd, "Fetching plugin status...", func() (api.PluginStatus, error) {
				return fetch(cmd.Context())
			})
			if err != nil {
				return err
			}
			if raw {
				return WriteJSON(cmd.OutOrStdout(), instances)
			}
			return render(cmd, instances, theme)
		},
	}
	command.Flags().BoolVar(&raw, "json", false, "Print full plugin reports as JSON")
	BindColorFlag(command, &colorMode)
	return command
}

func hasCommandFlag(group, cmd *cobra.Command, name, flagType string) bool {
	for _, flags := range []*cobra.Command{cmd, group} {
		if flags == nil {
			continue
		}
		if flag := flags.Flags().Lookup(name); flag != nil && flag.Value.Type() == flagType {
			return true
		}
		if flag := flags.PersistentFlags().Lookup(name); flag != nil && flag.Value.Type() == flagType {
			return true
		}
	}
	return false
}

// Use fresh commands and one daemon snapshot, preserving each plugin's command
// lifecycle without sharing flags or invoking runtime Setup.
func renderMITMReports(cmd *cobra.Command, commands MITMCommandFactory, statuses api.PluginStatus, theme clitable.Theme) error {
	byType := make(map[string][]api.PluginInstanceStatus)
	for _, status := range statuses.Plugins {
		byType[status.Type] = append(byType[status.Type], status)
	}
	var failures error
	for _, name := range slices.Sorted(maps.Keys(byType)) {
		if err := cmd.Context().Err(); err != nil {
			return errors.Join(failures, err)
		}
		instances := byType[name]
		var group *cobra.Command
		var custom bool
		if commands != nil {
			group, custom = commands(name, func(ctx context.Context) (api.PluginStatus, error) {
				snapshot := statuses
				snapshot.Plugins = instances
				return snapshot, ctx.Err()
			})
		}
		var output bytes.Buffer
		var err error
		if custom {
			group.SilenceErrors, group.SilenceUsage = true, true
			group.SetIn(cmd.InOrStdin())
			group.SetOut(&output)
			group.SetErr(&output)
			args := []string{"status"}
			if statusCommand, _, findErr := group.Find(args); findErr == nil {
				if hasCommandFlag(group, statusCommand, "verbose", "bool") {
					args = append(args, "--verbose")
				}
				if hasCommandFlag(group, statusCommand, "color", "string") {
					if theme.Color {
						args = append(args, "--color", "always")
					} else {
						args = append(args, "--color", "never")
					}
				}
			}
			if instance, _ := cmd.Flags().GetString("instance"); instance != "" {
				args = append(args, "--instance", instance)
			}
			group.SetArgs(args)
			err = group.ExecuteContext(cmd.Context())
			if err != nil {
				failures = errors.Join(failures, fmt.Errorf("%s status: %w", name, err))
			}
		}
		if !custom || err != nil || output.Len() == 0 {
			// Keep unknown reports and reports rejected by an older renderer
			// visible, and continue displaying the other plugin types.
			for _, inst := range instances {
				if !custom && err == nil && !HasDetails(inst.Details) {
					continue
				}
				if output.Len() > 0 {
					fmt.Fprintln(&output)
				}
				title := terminaltext.Compact(name)
				if id := terminaltext.Compact(inst.ID); id != "" {
					title = fmt.Sprintf("%s (%s)", title, id)
				}
				fmt.Fprintln(&output, theme.Section(title))
				if !HasDetails(inst.Details) {
					fmt.Fprintln(&output, theme.Dim("(no details reported)"))
					continue
				}
				trimmed := bytes.TrimSpace(inst.Details)
				var pretty bytes.Buffer
				if indentErr := jsonv1.Indent(&pretty, trimmed, "", "  "); indentErr == nil {
					output.Write(pretty.Bytes())
					output.WriteByte('\n')
				} else {
					fmt.Fprintln(&output, terminaltext.Plain(string(trimmed)))
				}
			}
		}
		if output.Len() == 0 {
			continue
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "\n%s\n", strings.TrimRight(output.String(), "\n")); err != nil {
			return errors.Join(failures, err)
		}
	}
	return failures
}
