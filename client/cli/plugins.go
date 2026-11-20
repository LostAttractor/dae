// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/client/status"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/spf13/cobra"
)

// NewPluginsCommand exposes opaque plugin reports and explicitly registered
// client commands backed by the daemon API flags.
func NewPluginsCommand(commands map[string]plugincli.CommandBuilder) *cobra.Command {
	var connection Connection
	command := NewPluginsCommandWithServices(commands, plugincli.Services{
		Status: connection.Plugins,
		Action: connection.InvokePluginAction,
	})
	connection.Bind(command.PersistentFlags())
	return command
}

// NewPluginsCommandWithServices builds the `plugins` command group with
// caller-supplied CLI services (for example, adding a local cache directory or
// custom test hooks).
func NewPluginsCommandWithServices(commands map[string]plugincli.CommandBuilder, services plugincli.Services) *cobra.Command {
	return plugincli.NewPluginsCommand(commands, services, NewPluginStatusCommand)
}

// NewPluginStatusCommand renders the host plugin summary table and optionally
// delegates per-plugin detailed reports via plugincli.RenderPluginReports.
func NewPluginStatusCommand(fetch plugincli.StatusSource, commands plugincli.CommandFactory) *cobra.Command {
	var verbose bool
	command := plugincli.NewReportCommand(fetch, func(cmd *cobra.Command, instances api.PluginStatus, theme clitable.Theme) error {
		resolved := "never"
		if theme.Color {
			resolved = "always"
		}
		if err := status.SetColorMode(resolved); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), status.RenderPlugins(instances, !verbose)); err != nil {
			return err
		}
		if verbose && len(instances.Plugins) > 0 {
			return plugincli.RenderPluginReports(cmd, commands, instances, theme)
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
