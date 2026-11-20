// SPDX-License-Identifier: AGPL-3.0-only

// Package client provides Surge commands and report rendering without loading
// the script runtime. Command entry points register Commands explicitly.
package client

import (
	"fmt"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/pkg/clitable"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	"github.com/spf13/cobra"
)

var _ plugincli.CommandBuilder = Commands

func Commands(services plugincli.Services) []*cobra.Command {
	return []*cobra.Command{
		NewSurgeStatusCommand(services.Status),
		NewSurgeListCommand(services.Status),
		NewSurgeRunCommand(services.Status, services.Action),
		NewSurgeStoreCommand(services.Status, services.Action),
	}
}

func NewSurgeStatusCommand(fetch plugincli.StatusSource) *cobra.Command {
	var verbose bool
	command := plugincli.NewStatusCommand(fetch, func(cmd *cobra.Command, _ api.PluginStatus, instances []plugincli.DecodedInstance[surgeapi.SurgeStatus], theme clitable.Theme) error {
		report, err := combineSurgeReports(instances)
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
