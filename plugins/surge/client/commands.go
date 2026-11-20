// SPDX-License-Identifier: AGPL-3.0-only

// Package client provides Surge commands and report rendering without loading
// the script runtime. Command entry points register Commands explicitly.
package client

import (
	"fmt"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/cli"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/spf13/cobra"
)

func Commands(fetch cli.MITMSource, trigger cli.ScriptTrigger, migrate cli.ScriptStoreMigrator) []*cobra.Command {
	return []*cobra.Command{NewSurgeStatusCommand(fetch), NewSurgeListCommand(fetch), NewSurgeRunCommand(fetch, trigger), NewSurgeStoreCommand(fetch, migrate)}
}

func NewSurgeStatusCommand(fetch cli.MITMSource) *cobra.Command {
	var verbose bool
	command := cli.NewReportCommand(fetch, func(cmd *cobra.Command, instances api.PluginStatus, theme clitable.Theme) error {
		report, err := Surge(instances.Plugins)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), renderSurgeTheme(report, verbose, theme))
		return err
	})
	command.Short = "Show Surge modules, tasks, notifications, and runtime status."
	command.Example = `  dae plugins surge status
  dae plugins surge status -v
  dae plugins --instance personal surge status --json`
	command.Flags().BoolVarP(&verbose, "verbose", "v", false, "Show all retained notifications and full RFC3339 task timestamps")
	return command
}
