// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"github.com/daeuniverse/dae/client/cli"
	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/spf13/cobra"
)

func newPluginsCommand(definitions map[string]plugin.Definition, services plugincli.Services) *cobra.Command {
	commands := make(map[string]plugincli.CommandBuilder, len(definitions))
	for name, definition := range definitions {
		commands[name] = definition.Commands
	}
	command := cli.NewPluginsCommandWithServices(commands, services)
	command.Example = "  dae plugins status\n  dae plugins status -v\n  dae plugins status --instance <name>\n  dae plugins <type> status"
	return command
}
