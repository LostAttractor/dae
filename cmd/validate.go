/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"fmt"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/internal/daemon"

	"github.com/spf13/cobra"
)

func newValidateCommand(definitions map[string]plugin.Definition) *cobra.Command {
	var configFile string
	command := &cobra.Command{
		Use:   "validate [config-file]",
		Short: "Validate a dae configuration file and plugin settings.",
		Args:  cobra.MaximumNArgs(1),
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return []string{"dae"}, cobra.ShellCompDirectiveFilterFileExt
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				if cmd.Flags().Changed("config") {
					return fmt.Errorf("specify the configuration file via either --config/-c or a positional argument, not both")
				}
				configFile = args[0]
			}
			if configFile == "" {
				return fmt.Errorf("argument --config or -c is required (or pass a config file path)")
			}
			cmd.SilenceUsage = true
			conf, includes, err := loadConfig(cmd.Context(), cmd, &configFile)
			if err != nil {
				return err
			}
			if err := daemon.ValidateConfig(cmd.Context(), conf, definitions); err != nil {
				return err
			}
			if len(includes) > 1 {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Configuration valid: %s (%d files)\n", configFile, len(includes))
			} else {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Configuration valid: %s\n", configFile)
			}
			return err
		},
	}
	command.PersistentFlags().StringVarP(&configFile, "config", "c", "", "Path to dae configuration file")
	_ = command.MarkPersistentFlagFilename("config", "dae")
	return command
}
