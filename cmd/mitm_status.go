// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"slices"

	"github.com/daeuniverse/dae/client/cli"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/spf13/cobra"
)

func newPluginsCommand(definitions map[string]plugin.Definition, services plugin.CommandServices) *cobra.Command {
	command := &cobra.Command{
		Use:          "plugins",
		Short:        "Manage plugins and inspect their reports.",
		Example:      "  dae plugins status\n  dae plugins status -v\n  dae plugins status --instance <name>\n  dae plugins <type> status",
		SilenceUsage: true,
	}
	addMITMCommands(command, definitions, services)
	return command
}

func addMITMCommands(command *cobra.Command, definitions map[string]plugin.Definition, services plugin.CommandServices) {
	var instance string
	command.PersistentFlags().StringVar(&instance, "instance", "", "Query only this plugin instance")
	aggregate := cli.NewMITMStatusCommand(cli.SelectMITM(services.Status, "", &instance), func(name string, fetch cli.MITMSource) (*cobra.Command, bool) {
		local := services
		local.Status = fetch
		return newMITMPluginCommand(name, definitions[name], local)
	})
	command.AddCommand(aggregate)
	names := make([]string, 0, len(definitions))
	for name := range definitions {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		group, _ := newMITMPluginCommandWithInstance(name, definitions[name], services, &instance)
		command.AddCommand(group)
	}
}

func newMITMPluginCommand(name string, definition plugin.Definition, services plugin.CommandServices) (*cobra.Command, bool) {
	return newMITMPluginCommandWithInstance(name, definition, services, nil)
}

func newMITMPluginCommandWithInstance(name string, definition plugin.Definition, services plugin.CommandServices, instance *string) (*cobra.Command, bool) {
	return cli.NewMITMPluginCommandWithInstance(name, services.Status, instance, func(fetch cli.MITMSource) []*cobra.Command {
		if definition.Commands == nil {
			return nil
		}
		services.Status = fetch
		return definition.Commands(services)
	})
}
