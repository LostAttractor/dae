// SPDX-License-Identifier: AGPL-3.0-only

// Package cli contains API-only commands shared by dae and dae-client.
package cli

import (
	jsonv1 "encoding/json"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/status"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/spf13/cobra"
)

func NewStatusCommand() *cobra.Command {
	var connection Connection
	var verbose, recent, raw bool
	var colorMode string
	command := &cobra.Command{
		Use:          "status",
		Short:        "Show the status of the running dae daemon through its API.",
		Example:      "  status\n  status -v\n  status --recent\n  status --json",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
			if err != nil {
				return err
			}
			resolved := "never"
			if theme.Color {
				resolved = "always"
			}
			if err := status.SetColorMode(resolved); err != nil {
				return err
			}
			snapshot, err := WithProgress(cmd, "Fetching status...", func() (*api.StatusSnapshot, error) {
				return connection.Status(cmd.Context())
			})
			if err != nil {
				return err
			}
			if raw {
				return WriteJSON(cmd.OutOrStdout(), snapshot, jsonv1.FormatDurationAsNano(true))
			}
			if recent {
				status.PrintRecent(cmd.OutOrStdout(), snapshot)
			} else {
				status.Print(cmd.OutOrStdout(), snapshot, verbose)
			}
			return nil
		},
	}
	connection.Bind(command.Flags())
	BindColorFlag(command, &colorMode)
	command.Flags().BoolVar(&raw, "json", false, "Print the API snapshot as JSON")
	command.Flags().BoolVarP(&verbose, "verbose", "v", false, "Show detailed network and path health")
	command.Flags().BoolVar(&recent, "recent", false, "Show group selections, recent connectivity and traffic")
	command.MarkFlagsMutuallyExclusive("verbose", "recent", "json")
	return command
}
