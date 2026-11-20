// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/daeuniverse/dae/client/cli"
	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	"github.com/spf13/cobra"
)

func NewSurgeStoreCommand(fetch plugincli.StatusSource, action plugincli.ActionInvoker) *cobra.Command {
	group := &cobra.Command{Use: "store", Short: "Manage device script storage in the daemon.", SilenceUsage: true}
	var raw bool
	command := &cobra.Command{
		Use: "migrate OLD_MAC NEW_MAC", Short: "Move a device's entire script storage partition to another MAC.",
		Long: `Move all persistentStore keys for one device in one Surge instance, without merging or overwriting.
Stop traffic and background tasks for the old MAC first. Device authorization is not changed.
A timeout or connection failure does not prove the move was not published; do not automatically retry.`,
		Example: `  dae plugins surge store migrate 02:00:00:00:00:aa 02:00:00:00:00:bb
  dae plugins --instance personal surge store migrate 02:00:00:00:00:aa 02:00:00:00:00:bb --json`,
		Args: cobra.ExactArgs(2), SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			from, fromErr := net.ParseMAC(args[0])
			to, toErr := net.ParseMAC(args[1])
			if fromErr != nil {
				return fmt.Errorf("invalid OLD_MAC %q: store migration requires two distinct nonzero unicast Ethernet MACs", args[0])
			}
			if toErr != nil {
				return fmt.Errorf("invalid NEW_MAC %q: store migration requires two distinct nonzero unicast Ethernet MACs", args[1])
			}
			if len(from) != 6 || len(to) != 6 || [6]byte(from) == [6]byte{} || [6]byte(to) == [6]byte{} || from[0]&1 != 0 || to[0]&1 != 0 {
				return fmt.Errorf("store migration requires two distinct nonzero unicast Ethernet MACs")
			}
			if [6]byte(from) == [6]byte(to) {
				return fmt.Errorf("OLD_MAC and NEW_MAC are identical (%s): store migration requires two distinct nonzero unicast Ethernet MACs", from.String())
			}
			if fetch == nil || action == nil {
				return fmt.Errorf("script storage migration is unavailable")
			}
			response, err := cli.WithProgress(cmd, "Migrating script storage...", func() (*surgeapi.ScriptStoreMigrateResponse, error) {
				instances, err := fetch(cmd.Context())
				if err != nil {
					return nil, err
				}
				if len(instances.Plugins) == 0 {
					return nil, fmt.Errorf("store migration requires exactly one Surge instance; found 0")
				}
				if len(instances.Plugins) > 1 {
					ids := make([]string, 0, len(instances.Plugins))
					for _, inst := range instances.Plugins {
						ids = append(ids, terminaltext.Line(inst.ID))
					}
					slices.Sort(ids)
					return nil, fmt.Errorf("store migration requires exactly one Surge instance; found %d (%s); specify --instance", len(instances.Plugins), strings.Join(ids, ", "))
				}
				var result surgeapi.ScriptStoreMigrateResponse
				if err := action(cmd.Context(), instances.Plugins[0].ID, "store/migrate", surgeapi.ScriptStoreMigrateRequest{
					FromMAC: from.String(), ToMAC: to.String(),
				}, &result); err != nil {
					return nil, err
				}
				return &result, nil
			})
			if err != nil {
				return err
			}
			if raw {
				return plugincli.WriteJSON(cmd.OutOrStdout(), response)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Moved %d keys in %s from %s to %s.\n", response.KeysMoved,
				terminaltext.Line(response.Instance), terminaltext.Line(response.FromMAC), terminaltext.Line(response.ToMAC))
			return err
		},
	}
	command.Flags().BoolVar(&raw, "json", false, "Print the migration result as JSON")
	group.AddCommand(command)
	return group
}
