// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/tui"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/spf13/cobra"
)

func newObserveTUICommand(connection *Connection, colorMode *string) *cobra.Command {
	var flowFlags observeFlowFlags
	var viewName string
	cmd := &cobra.Command{
		Use:          "ui",
		Aliases:      []string{"tui", "live", "top", "console"},
		Short:        "Launch the interactive Hubble + mitmproxy inspired Moon terminal UI.",
		Example:      "  observe ui\n  observe ui --view l7\n  observe ui --verdict proxy --window 15m\n  dae moon ui --api https://router:9443",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), *colorMode)
			if err != nil {
				return err
			}
			view, err := parseTUIView(viewName)
			if err != nil {
				return err
			}
			filter, err := flowFlags.toFilter()
			if err != nil {
				return err
			}
			return runObserveTUI(cmd, connection, theme.Color, view, filter, &flowFlags)
		},
	}
	flowFlags.bindFilters(cmd.Flags(), 50)
	cmd.Flags().StringVar(&viewName, "view", "flows", "Initial workspace tab: flows, l7, dns, or stats")
	return cmd
}

func parseTUIView(raw string) (tui.ViewMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "flows", "flow":
		return tui.ViewFlows, nil
	case "l7", "http":
		return tui.ViewL7, nil
	case "dns":
		return tui.ViewDNS, nil
	case "stats", "stat":
		return tui.ViewStats, nil
	default:
		return tui.ViewFlows, fmt.Errorf("invalid --view %q (expected flows, l7, dns, or stats)", raw)
	}
}

func runObserveTUI(cmd *cobra.Command, connection *Connection, color bool, view tui.ViewMode, filter api.FlowFilter, flags *observeFlowFlags) error {
	remote, err := connection.Open()
	if err != nil {
		return err
	}
	defer remote.Close()

	ctx, stopSig := withInterruptContext(cmd.Context())
	defer stopSig()

	cfg := tui.Config{
		Endpoint:    connection.endpoint,
		InitialView: view,
		FlowFilter:  filter,
		Window:      filter.Window,
		SortBy:      flags.sortBy,
		Order:       flags.order,
		Color:       color,
	}
	if cmd.Flags().Changed("limit") {
		cfg.FlowQueryLimit = flags.limit
	}
	return connection.wrapError(tui.Run(ctx, cmd.InOrStdin(), cmd.OutOrStdout(), tui.ClientBackend{Client: remote}, cfg))
}
