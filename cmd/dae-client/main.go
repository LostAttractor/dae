// SPDX-License-Identifier: AGPL-3.0-only

// dae-client can be built with CGO_ENABLED=0, without eBPF generation.
package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/daeuniverse/dae/client/cli"
	"github.com/daeuniverse/dae/client/plugincli"
	surgeclient "github.com/daeuniverse/dae/plugins/surge/client"
	"github.com/spf13/cobra"
)

var Version = "unknown"

func newRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:           "dae-client",
		Short:         "Independent client for the dae API.",
		SilenceErrors: true,
		Version: strings.Join([]string{
			Version,
			fmt.Sprintf("go runtime %v %v/%v", runtime.Version(), runtime.GOOS, runtime.GOARCH),
		}, "\n"),
	}
	root.AddGroup(
		&cobra.Group{ID: "inspect", Title: "Inspect & Control:"},
		&cobra.Group{ID: "diagnostics", Title: "Diagnostics & Tools:"},
	)
	inspect := []*cobra.Command{
		cli.NewStatusCommand(),
		cli.NewObserveCommand(),
		cli.NewSelectorCommand(),
		cli.NewPluginsCommand(map[string]plugincli.CommandBuilder{"surge": surgeclient.Commands}),
		cli.NewClientCommand(),
		cli.NewOperationCommand(),
	}
	for _, cmd := range inspect {
		cmd.GroupID = "inspect"
		root.AddCommand(cmd)
	}
	diagnostics := []*cobra.Command{
		cli.NewExplainCommand(),
		cli.NewCertificateCommand(),
		cli.NewPprofCommand(),
	}
	for _, cmd := range diagnostics {
		cmd.GroupID = "diagnostics"
		root.AddCommand(cmd)
	}
	return root
}

func main() {
	if err := newRootCommand().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
