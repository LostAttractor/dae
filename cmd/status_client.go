// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import "github.com/daeuniverse/dae/client/cli"

func init() {
	rootCmd.AddCommand(cli.NewStatusCommand(), cli.NewObserveCommand(), cli.NewSelectorCommand(), cli.NewExplainCommand(), cli.NewClientCommand(), cli.NewCertificateCommand(), cli.NewPprofCommand(), cli.NewOperationCommand())
}
