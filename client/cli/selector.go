// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/status"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"
)

// NewSelectorCommand manages daemon-owned choices over the same API as the UI.
func NewSelectorCommand() *cobra.Command {
	var connection Connection
	var raw bool
	var colorMode string
	command := &cobra.Command{
		Use:          "selector [GROUP]",
		Short:        "List selector choices and candidates.",
		Example:      "  selector\n  selector proxy\n  selector set proxy \"HK 01\"\n  selector reset proxy",
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			response, err := WithProgress(cmd, "Fetching selectors...", func() (*api.SelectorsResponse, error) {
				return remote.Selectors(cmd.Context())
			})
			if err != nil {
				return connection.wrapError(err)
			}
			if len(args) != 0 {
				index := slices.IndexFunc(response.Selectors, func(group api.SelectorState) bool { return group.Name == args[0] })
				if index == -1 {
					return fmt.Errorf("selector %q not found", args[0])
				}
				return printSelector(cmd.OutOrStdout(), response.Selectors[index], raw, theme)
			}
			if raw {
				return WriteJSON(cmd.OutOrStdout(), response)
			}
			if len(response.Selectors) == 0 {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "No active selector groups.")
				return err
			}
			for i, group := range response.Selectors {
				if i > 0 {
					if _, err := fmt.Fprintln(cmd.OutOrStdout()); err != nil {
						return err
					}
				}
				if err := printSelector(cmd.OutOrStdout(), group, false, theme); err != nil {
					return err
				}
			}
			return nil
		},
	}
	connection.Bind(command.PersistentFlags())
	command.PersistentFlags().BoolVar(&raw, "json", false, "Print the API response as JSON")
	bindPersistentColorFlag(command, &colorMode)
	set := &cobra.Command{
		Use:          "set GROUP NODE",
		Short:        "Save a choice by exact node name or node ID.",
		Example:      "  selector set proxy \"HK 01\"\n  selector set proxy node-id-1",
		Args:         cobra.ExactArgs(2),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			spinner := startProgress(cmd, "Selecting node...")
			defer spinner.Stop()
			response, err := remote.Selectors(cmd.Context())
			if err != nil {
				spinner.Stop()
				return connection.wrapError(err)
			}
			index := slices.IndexFunc(response.Selectors, func(group api.SelectorState) bool { return group.Name == args[0] })
			if index == -1 {
				return fmt.Errorf("selector %q not found", args[0])
			}
			nodes := response.Selectors[index].Nodes
			id := ""
			if i := slices.IndexFunc(nodes, func(node api.SelectorNode) bool { return node.ID == args[1] }); i != -1 {
				id = nodes[i].ID
			} else {
				var matches []string
				for _, node := range nodes {
					if node.Name == args[1] {
						matches = append(matches, node.ID)
					}
				}
				switch len(matches) {
				case 1:
					id = matches[0]
				case 0:
				default:
					return fmt.Errorf("node name %q is ambiguous in selector %q (matching IDs: %s); specify a node ID", args[1], args[0], terminaltext.Compact(strings.Join(matches, ", ")))
				}
			}
			if id == "" {
				return fmt.Errorf("node %q not found in selector %q", args[1], args[0])
			}
			state, err := remote.SelectNode(cmd.Context(), args[0], id)
			spinner.Stop()
			if err != nil {
				return connection.wrapError(err)
			}
			return printSelector(cmd.OutOrStdout(), *state, raw, theme)
		},
	}
	reset := &cobra.Command{
		Use:          "reset GROUP",
		Short:        "Clear a saved choice and restore the configured default.",
		Example:      "  selector reset proxy",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			state, err := WithProgress(cmd, "Resetting selector...", func() (*api.SelectorState, error) {
				return remote.ResetSelector(cmd.Context(), args[0])
			})
			if err != nil {
				return connection.wrapError(err)
			}
			return printSelector(cmd.OutOrStdout(), *state, raw, theme)
		},
	}
	command.AddCommand(set, reset)
	return command
}

func printSelector(w io.Writer, group api.SelectorState, raw bool, theme clitable.Theme) error {
	if raw {
		return WriteJSON(w, group)
	}
	var output strings.Builder
	title := terminaltext.Compact(group.Name)
	if group.Overridden {
		title += " (overridden)"
	}
	fmt.Fprintln(&output, theme.Section(title))
	if saved := group.SavedSelection; saved != nil {
		fmt.Fprintf(&output, "Saved: %s (%s)\n", terminaltext.Compact(saved.Name), terminaltext.Compact(saved.Status))
		if saved.Status != "matched" {
			fmt.Fprintln(&output, theme.Warn("Using the startup choice temporarily; the saved choice is retained."))
		}
	}
	showLatency := slices.ContainsFunc(group.Nodes, func(node api.SelectorNode) bool { return node.LatencyMS != nil })
	header := table.Row{"", "ID", "NAME", "STATE"}
	if showLatency {
		header = append(header, "LATENCY")
	}
	rows := make([]table.Row, 0, len(group.Nodes))
	for _, node := range group.Nodes {
		selected := node.ID == group.NodeID
		marker := ""
		if selected {
			marker = theme.Highlight("*")
		}
		id := terminaltext.Compact(node.ID)
		name := terminaltext.Compact(node.Name)
		if selected {
			id = theme.Highlight(id)
			name = theme.Highlight(name)
		}
		stateCell := selectorStateCell(node, node.ID == group.DefaultNodeID, theme)
		row := table.Row{marker, id, name, stateCell}
		if showLatency {
			latency := "-"
			if node.LatencyMS != nil {
				latency = fmt.Sprintf("%.0fms", *node.LatencyMS)
			}
			row = append(row, latency)
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		fmt.Fprintln(&output, theme.Dim("No candidate nodes."))
	} else {
		fmt.Fprintln(&output, theme.Table(header, rows))
	}
	_, err := io.WriteString(w, output.String())
	return err
}

func selectorStateCell(node api.SelectorNode, isDefault bool, theme clitable.Theme) any {
	label := status.NodeHealthLabel(node.Health)
	var notes []string
	if node.Checking {
		notes = append(notes, "checking")
	}
	if isDefault {
		notes = append(notes, "default")
	}
	colorFn := func(v string) string {
		switch node.Health {
		case api.NodeHealthHealthy:
			return theme.OK(v)
		case api.NodeHealthUnhealthy:
			return theme.Error(v)
		default:
			return theme.Warn(v)
		}
	}
	if len(notes) == 0 {
		return colorFn(label)
	}
	return clitable.WithParen(label, strings.Join(notes, ", ")).Decorate(colorFn)
}
