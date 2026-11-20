// SPDX-License-Identifier: AGPL-3.0-only

// Package plugincli defines lightweight, daemon-free CLI command registration
// and report rendering helpers shared by dae, dae-client, and plugins.
package plugincli

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/progress"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/spf13/cobra"
)

// StatusSource fetches the daemon's current plugin status snapshot.
type StatusSource func(context.Context) (api.PluginStatus, error)

// ActionInvoker calls an admin-gated plugin action on a running daemon instance.
// resp may be nil if the caller ignores the response body.
type ActionInvoker func(ctx context.Context, instance, action string, req, resp any) error

// Services provides host CLI capabilities to plugin command builders.
// Status is scoped by plugin type and --instance. BaseDir resolves local data.
// Any callback may be nil when running offline or in a restricted client.
type Services struct {
	BaseDir string
	Status  StatusSource
	Action  ActionInvoker
}

// CommandBuilder constructs fresh subcommands mounted under `plugins <type>`.
// Builders must not perform I/O or initialize runtime resources during construction.
type CommandBuilder func(Services) []*cobra.Command

// DecodedInstance pairs host-owned instance status with a plugin's decoded report.
type DecodedInstance[Report any] struct {
	Status     api.PluginInstanceStatus
	Report     Report
	HasDetails bool
}

var colorModeCompletions = []string{"auto", "always", "never"}

var startProgress = func(w io.Writer, message string) func() {
	spinner := progress.Start(w, message)
	return spinner.Stop
}

// WriteJSON marshals value as compact JSON followed by a trailing newline.
func WriteJSON(w io.Writer, value any, opts ...json.Options) error {
	if err := json.MarshalWrite(w, value, opts...); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

// HasDetails reports whether a plugin status Details payload is non-empty and
// not JSON null.
func HasDetails(raw jsonv1.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

// BindColorFlag binds a local --color flag ("auto"|"always"|"never") and
// registers shell completions on cmd.
func BindColorFlag(cmd *cobra.Command, mode *string) {
	cmd.Flags().StringVar(mode, "color", "auto", "When to use colors: auto, always, or never")
	_ = cmd.RegisterFlagCompletionFunc("color", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return colorModeCompletions, cobra.ShellCompDirectiveNoFileComp
	})
}

// Select scopes a StatusSource by plugin type and an optional --instance flag
// pointer evaluated at execution time.
func Select(fetch StatusSource, kind string, instance *string) StatusSource {
	if fetch == nil {
		return nil
	}
	return func(ctx context.Context) (api.PluginStatus, error) {
		instances, err := fetch(ctx)
		if err != nil {
			return api.PluginStatus{}, err
		}
		want := ""
		if instance != nil {
			want = *instance
		}
		selected := make([]api.PluginInstanceStatus, 0, len(instances.Plugins))
		for _, value := range instances.Plugins {
			if (kind == "" || value.Type == kind) && (want == "" || value.ID == want) {
				selected = append(selected, value)
			}
		}
		if want != "" && len(selected) == 0 {
			return api.PluginStatus{}, missingInstanceError(instances.Plugins, kind, want)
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

// NewReportCommand builds a generic `status` command that validates --color,
// guards nil fetch callbacks, shows a transient terminal progress indicator on
// slow non-JSON fetches, handles --json raw snapshot output, and passes the
// snapshot to render.
func NewReportCommand(fetch StatusSource, render func(*cobra.Command, api.PluginStatus, clitable.Theme) error) *cobra.Command {
	var raw bool
	var colorMode string
	command := &cobra.Command{
		Use:          "status",
		Short:        "Show plugin instances and their reports.",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
			if err != nil {
				return err
			}
			if fetch == nil {
				return errors.New("plugin status source is unavailable")
			}
			instances, err := fetchStatusWithProgress(cmd, raw, fetch)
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

func fetchStatusWithProgress(cmd *cobra.Command, raw bool, fetch StatusSource) (api.PluginStatus, error) {
	if !raw {
		stop := startProgress(cmd.ErrOrStderr(), "Fetching plugin status...")
		defer stop()
	}
	return fetch(cmd.Context())
}

// NewStatusCommand builds a typed `status` subcommand for a plugin.
// It handles --json, --color, nil-source checks, terminal wait feedback, and
// decoding each instance's Details payload into Report before calling render.
// Plugins with a verbose view should register -v/--verbose on the returned
// command.
func NewStatusCommand[Report any](
	fetch StatusSource,
	render func(cmd *cobra.Command, snapshot api.PluginStatus, instances []DecodedInstance[Report], theme clitable.Theme) error,
) *cobra.Command {
	return NewReportCommand(fetch, func(cmd *cobra.Command, snapshot api.PluginStatus, theme clitable.Theme) error {
		decoded := make([]DecodedInstance[Report], len(snapshot.Plugins))
		for i, inst := range snapshot.Plugins {
			entry := DecodedInstance[Report]{Status: inst, HasDetails: HasDetails(inst.Details)}
			if entry.HasDetails {
				if err := json.Unmarshal(inst.Details, &entry.Report); err != nil {
					return fmt.Errorf("decode %s (%s) report: %w", terminaltext.Compact(inst.Type), terminaltext.Compact(inst.ID), err)
				}
			}
			decoded[i] = entry
		}
		return render(cmd, snapshot, decoded, theme)
	})
}

// CommandFactory constructs a fresh plugin command group bound to fetch and
// reports whether the group defines a custom runnable `status` subcommand.
type CommandFactory func(kind string, fetch StatusSource) (*cobra.Command, bool)

// NewPluginGroup builds a `plugins <name>` subgroup. When instance is non-nil,
// the subgroup shares the caller's persistent --instance flag.
func NewPluginGroup(name string, services Services, instance *string, builder CommandBuilder, fallbackStatus func(StatusSource) *cobra.Command) (*cobra.Command, bool) {
	group := &cobra.Command{Use: name, SilenceUsage: true}
	if instance == nil {
		var id string
		group.PersistentFlags().StringVar(&id, "instance", "", "Query only this plugin instance")
		instance = &id
	}
	scoped := Select(services.Status, name, instance)
	if builder != nil {
		local := services
		local.Status = scoped
		group.AddCommand(builder(local)...)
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
		if fallbackStatus != nil {
			statusCmd = fallbackStatus(scoped)
		} else {
			statusCmd = NewReportCommand(scoped, renderFallbackStatus)
		}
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

// NewPluginsCommand builds the root `plugins` command group, mounting the
// aggregate `status` command and each registered plugin type's subgroup.
func NewPluginsCommand(commands map[string]CommandBuilder, services Services, statusCommand func(StatusSource, CommandFactory) *cobra.Command) *cobra.Command {
	command := &cobra.Command{
		Use:          "plugins",
		Short:        "Manage plugins and inspect their reports.",
		Example:      "  plugins status\n  plugins status -v\n  plugins status --instance <name>\n  plugins <type> status",
		SilenceUsage: true,
	}
	var instance string
	command.PersistentFlags().StringVar(&instance, "instance", "", "Query only this plugin instance")
	fallback := func(fetch StatusSource) *cobra.Command {
		if statusCommand != nil {
			return statusCommand(fetch, nil)
		}
		return NewReportCommand(fetch, renderFallbackStatus)
	}
	factory := func(kind string, fetch StatusSource) (*cobra.Command, bool) {
		local := services
		local.Status = fetch
		return NewPluginGroup(kind, local, nil, commands[kind], fallback)
	}
	if statusCommand != nil {
		command.AddCommand(statusCommand(Select(services.Status, "", &instance), factory))
	} else {
		command.AddCommand(NewReportCommand(Select(services.Status, "", &instance), renderFallbackStatus))
	}
	for _, kind := range slices.Sorted(maps.Keys(commands)) {
		group, _ := NewPluginGroup(kind, services, &instance, commands[kind], fallback)
		command.AddCommand(group)
	}
	return command
}

func renderFallbackStatus(cmd *cobra.Command, snapshot api.PluginStatus, theme clitable.Theme) error {
	if len(snapshot.Plugins) == 0 {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), "Plugins: no configured instances")
		return err
	}
	for i, inst := range snapshot.Plugins {
		if i > 0 {
			fmt.Fprintln(cmd.OutOrStdout())
		}
		title := terminaltext.Compact(inst.Type)
		if id := terminaltext.Compact(inst.ID); id != "" {
			title = fmt.Sprintf("%s (%s)", title, id)
		}
		fmt.Fprintln(cmd.OutOrStdout(), theme.Section(title))
		if !HasDetails(inst.Details) {
			fmt.Fprintln(cmd.OutOrStdout(), theme.Dim("(no details reported)"))
			continue
		}
		trimmed := bytes.TrimSpace(inst.Details)
		var pretty bytes.Buffer
		if err := jsonv1.Indent(&pretty, trimmed, "", "  "); err == nil {
			_, _ = cmd.OutOrStdout().Write(pretty.Bytes())
			fmt.Fprintln(cmd.OutOrStdout())
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), terminaltext.Plain(string(trimmed)))
		}
	}
	return nil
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

// RenderPluginReports runs each active plugin type's `status` command against a
// single snapshot, falling back to pretty-printed JSON on missing or failing renderers.
func RenderPluginReports(cmd *cobra.Command, factory CommandFactory, statuses api.PluginStatus, theme clitable.Theme) error {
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
		if factory != nil {
			group, custom = factory(name, func(ctx context.Context) (api.PluginStatus, error) {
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
