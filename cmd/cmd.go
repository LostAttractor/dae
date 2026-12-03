/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/daeuniverse/dae/client/cli"
	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/internal/compiledplugins"
	"github.com/spf13/cobra"
)

var (
	Version = "unknown"
	rootCmd = &cobra.Command{
		Use:     "dae",
		Short:   "dae is a high-performance transparent proxy solution.",
		Long:    `dae is a high-performance transparent proxy solution.`,
		Version: Version,
		CompletionOptions: cobra.CompletionOptions{
			DisableDefaultCmd: true,
		},
	}
)

const (
	groupDaemon      = "daemon"
	groupControl     = "control"
	groupDiagnostics = "diagnostics"
)

func assignCommandGroups(root *cobra.Command) {
	if !root.ContainsGroup(groupDaemon) {
		root.AddGroup(
			&cobra.Group{ID: groupDaemon, Title: "Daemon & Config:"},
			&cobra.Group{ID: groupControl, Title: "Inspect & Control:"},
			&cobra.Group{ID: groupDiagnostics, Title: "Diagnostics & Tools:"},
		)
	}
	groups := map[string]string{
		"run":          groupDaemon,
		"reload":       groupDaemon,
		"suspend":      groupDaemon,
		"validate":     groupDaemon,
		"check-kernel": groupDaemon,
		"ca":           groupDaemon,
		"status":       groupControl,
		"observe":      groupControl,
		"selector":     groupControl,
		"client":       groupControl,
		"plugins":      groupControl,
		"operation":    groupControl,
		"explain":      groupDiagnostics,
		"certificate":  groupDiagnostics,
		"pprof":        groupDiagnostics,
		"benchmark":    groupDiagnostics,
		"registry":     groupDiagnostics,
		"sysdump":      groupDiagnostics,
		"trace":        groupDiagnostics,
		"completion":   groupDiagnostics,
	}
	for _, child := range root.Commands() {
		if id, ok := groups[child.Name()]; ok {
			child.GroupID = id
		}
	}
}

func init() {
	config.Version = Version
	rootCmd.Version = strings.Join([]string{
		Version,
		fmt.Sprintf("go runtime %v %v/%v", runtime.Version(), runtime.GOOS, runtime.GOARCH),
		"Copyright (c) 2022-2025 @daeuniverse",
		"License GNU AGPLv3 <https://github.com/LostAttractor/dae/blob/next/LICENSE>",
	}, "\n")
}

// Execute runs the process CLI. Plugin selection is captured by its run command
// and carried through startup and reload, without a global plugin registry.
func Execute() error {
	definitions := compiledplugins.Definitions()
	var connection cli.Connection
	services := plugincli.Services{BaseDir: common.CacheDirectory(), Status: connection.Plugins, Action: connection.InvokePluginAction}
	ca := newCACommand()
	plugins := newPluginsCommand(definitions, services)
	connection.Bind(plugins.PersistentFlags())
	rootCmd.AddCommand(newRunCommand(definitions), newValidateCommand(definitions), newReloadCommand(false), newReloadCommand(true), newRegistryCommand(), newBenchmarkCommand(definitions["surge"]), ca, plugins)
	assignCommandGroups(rootCmd)
	return rootCmd.Execute()
}
