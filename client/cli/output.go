// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"io"

	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/spf13/cobra"
)

var colorModeCompletions = []string{"auto", "always", "never"}

// WriteJSON marshals value as compact JSON followed by a trailing newline.
func WriteJSON(w io.Writer, value any, opts ...json.Options) error {
	return plugincli.WriteJSON(w, value, opts...)
}

// HasDetails reports whether a plugin status Details payload is non-empty and
// not JSON null.
func HasDetails(raw jsonv1.RawMessage) bool {
	return plugincli.HasDetails(raw)
}

// BindColorFlag binds a local --color flag ("auto"|"always"|"never") and
// registers shell completions on cmd.
func BindColorFlag(cmd *cobra.Command, mode *string) {
	cmd.Flags().StringVar(mode, "color", "auto", "When to use colors: auto, always, or never")
	registerColorCompletion(cmd)
}

// bindPersistentColorFlag binds a persistent --color flag ("auto"|"always"|"never")
// and registers shell completions on cmd.
func bindPersistentColorFlag(cmd *cobra.Command, mode *string) {
	cmd.PersistentFlags().StringVar(mode, "color", "auto", "When to use colors: auto, always, or never")
	registerColorCompletion(cmd)
}

func registerColorCompletion(cmd *cobra.Command) {
	_ = cmd.RegisterFlagCompletionFunc("color", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return colorModeCompletions, cobra.ShellCompDirectiveNoFileComp
	})
}
