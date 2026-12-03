// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"cmp"
	"fmt"
	"io"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func NewClientCommand() *cobra.Command {
	var connection Connection
	var raw bool
	var colorMode string
	root := &cobra.Command{
		Use:          "client",
		Short:        "Manage client MAC memberships and inspect their routing effects.",
		Example:      "  client list\n  client device --mac 02:00:00:00:00:10\n  client join work --mac 02:00:00:00:00:10\n  client impact work --self --target example.com:443",
		SilenceUsage: true,
	}
	connection.Bind(root.PersistentFlags())
	root.PersistentFlags().BoolVar(&raw, "json", false, "Print the API response as JSON")
	bindPersistentColorFlag(root, &colorMode)

	specs := []struct {
		op, use, short, example string
		args                    cobra.PositionalArgs
		requireIdentity         bool
		allowMAC                bool
		impactFlags             bool
		progress                string
	}{
		{
			op: "list", use: "list", args: cobra.NoArgs,
			short:    "List configured client groups, or this device's client sets with --self.",
			example:  "  client list\n  client list --self",
			progress: "Fetching client groups...",
		},
		{
			op: "show", use: "show GROUP", args: cobra.ExactArgs(1),
			short:    "Show members and firewall sets for a client group.",
			example:  "  client show work\n  client show work --self",
			progress: "Fetching client group...",
		},
		{
			op: "device", use: "device", args: cobra.NoArgs,
			short:           "Show client group memberships and MITM override for a device.",
			example:         "  client device --self\n  client device --mac 02:00:00:00:00:10",
			requireIdentity: true,
			allowMAC:        true,
			progress:        "Fetching device state...",
		},
		{
			op: "join", use: "join GROUP", args: cobra.ExactArgs(1),
			short:           "Add a device to a client group.",
			example:         "  client join work --mac 02:00:00:00:00:10\n  client join work --self",
			requireIdentity: true,
			allowMAC:        true,
			progress:        "Updating client membership...",
		},
		{
			op: "leave", use: "leave GROUP", args: cobra.ExactArgs(1),
			short:           "Remove a device from a client group.",
			example:         "  client leave work --mac 02:00:00:00:00:10\n  client leave work --self",
			requireIdentity: true,
			allowMAC:        true,
			progress:        "Updating client membership...",
		},
		{
			op: "impact", use: "impact GROUP", args: cobra.ExactArgs(1),
			short:           "Preview routing rules affected by joining or leaving a client group.",
			example:         "  client impact work --mac 02:00:00:00:00:10\n  client impact work --self --joined=false --target example.com:443",
			requireIdentity: true,
			allowMAC:        true,
			impactFlags:     true,
			progress:        "Computing client impact...",
		},
	}

	for _, spec := range specs {
		var flags diagnosticFlags
		var joined bool
		command := &cobra.Command{
			Use:          spec.use,
			Args:         spec.args,
			Short:        spec.short,
			Example:      spec.example,
			SilenceUsage: true,
			RunE: func(cmd *cobra.Command, args []string) error {
				theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
				if err != nil {
					return err
				}
				if spec.requireIdentity && flags.self == (flags.mac != "") {
					return fmt.Errorf("specify exactly one of --self or --mac")
				}
				name := ""
				if len(args) != 0 {
					name = args[0]
				}
				var impact api.ClientImpactRequest
				if spec.op == "impact" {
					request, err := flags.request(cmd, "flow", flags.target)
					if err != nil {
						return err
					}
					impact = api.ClientImpactRequest{Joined: new(joined), Context: request.Context, Resolve: request.Resolve}
					if flags.target != "" || flags.input != "" {
						impact.Flow = &request.Flow
					}
				}
				remote, err := connection.Open()
				if err != nil {
					return err
				}
				defer remote.Close()
				progressMsg := spec.progress
				if spec.op == "list" && flags.self {
					progressMsg = "Fetching device state..."
				}
				response, err := WithProgress(cmd, progressMsg, func() (any, error) {
					switch spec.op {
					case "list":
						if flags.self {
							return remote.Device(cmd.Context())
						}
						return remote.ClientGroups(cmd.Context())
					case "show":
						if flags.self {
							device, err := remote.Device(cmd.Context())
							if err != nil {
								return nil, err
							}
							for _, set := range device.Sets {
								if set.Name == name {
									device.Sets = []api.ClientSetState{set}
									return device, nil
								}
							}
							return nil, fmt.Errorf("client set %q not found", name)
						}
						return remote.ClientGroup(cmd.Context(), name)
					case "device":
						if flags.self {
							return remote.Device(cmd.Context())
						}
						return remote.ManagedDevice(cmd.Context(), flags.mac)
					case "join", "leave":
						if flags.self {
							return remote.SetMembership(cmd.Context(), name, spec.op == "join")
						}
						return remote.SetClientMember(cmd.Context(), name, flags.mac, spec.op == "join")
					case "impact":
						return remote.ClientImpact(cmd.Context(), name, impact, flags.self)
					default:
						return nil, fmt.Errorf("unknown client operation %q", spec.op)
					}
				})
				if err != nil {
					return connection.wrapError(err)
				}
				return printClient(cmd.OutOrStdout(), response, raw, theme)
			},
		}
		if spec.impactFlags {
			flags.bindContext(command.Flags(), false)
			flags.bindFlow(command.Flags(), true)
			command.Flags().BoolVar(&joined, "joined", true, "Desired membership for impact preview")
		} else {
			bindClientIdentityFlags(command.Flags(), &flags.self, &flags.mac, spec.allowMAC)
		}
		root.AddCommand(command)
	}

	var mitmSelf bool
	var mitmMAC string
	mitm := &cobra.Command{
		Use:          "mitm",
		Short:        "Manage a device's HTTPS module override.",
		Example:      "  client mitm enable --self\n  client mitm disable --mac 02:00:00:00:00:10\n  client mitm reset --mac 02:00:00:00:00:10",
		SilenceUsage: true,
	}
	bindClientIdentityFlags(mitm.PersistentFlags(), &mitmSelf, &mitmMAC, true)
	for _, spec := range []struct{ action, short string }{
		{"enable", "Enable HTTPS modules for a device."},
		{"disable", "Disable HTTPS modules for a device."},
		{"reset", "Reset a device's HTTPS module override to the router default."},
	} {
		mitm.AddCommand(&cobra.Command{
			Use:          spec.action,
			Short:        spec.short,
			Args:         cobra.NoArgs,
			SilenceUsage: true,
			RunE: func(cmd *cobra.Command, _ []string) error {
				theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
				if err != nil {
					return err
				}
				if mitmSelf == (mitmMAC != "") {
					return fmt.Errorf("specify exactly one of --self or --mac")
				}
				remote, err := connection.Open()
				if err != nil {
					return err
				}
				defer remote.Close()
				response, err := WithProgress(cmd, "Updating client MITM settings...", func() (any, error) {
					certificate, err := remote.Certificate(cmd.Context())
					if err != nil {
						return nil, err
					}
					var enabled *bool
					if spec.action != "reset" {
						enabled = new(spec.action == "enable")
					}
					if mitmSelf {
						if enabled == nil {
							return remote.ResetMITM(cmd.Context(), certificate.Fingerprint)
						}
						return remote.SetMITM(cmd.Context(), *enabled, certificate.Fingerprint)
					}
					return remote.SetManagedMITM(cmd.Context(), mitmMAC, enabled, certificate.Fingerprint)
				})
				if err != nil {
					return connection.wrapError(err)
				}
				return printClient(cmd.OutOrStdout(), response, raw, theme)
			},
		})
	}
	root.AddCommand(mitm)
	return root
}

func bindClientIdentityFlags(flags *pflag.FlagSet, self *bool, mac *string, allowMAC bool) {
	flags.BoolVar(self, "self", false, "Act on the verified LAN device visiting the API")
	if allowMAC {
		flags.StringVar(mac, "mac", "", "Target device MAC address")
	}
}

func printClient(w io.Writer, value any, raw bool, theme clitable.Theme) error {
	if raw {
		return WriteJSON(w, value)
	}
	var output strings.Builder
	writeGroup := func(g api.ClientGroup) {
		fmt.Fprintln(&output, theme.Section(terminaltext.Compact(g.Name)))
		if desc := terminaltext.Compact(g.Description); desc != "" {
			fmt.Fprintln(&output, desc)
		}
		var meta [][2]string
		if len(g.Members) == 0 {
			meta = append(meta, [2]string{"Members", theme.Dim("none")})
		} else {
			meta = append(meta, [2]string{"Members", terminaltext.Compact(strings.Join(g.Members, ", "))})
		}
		if g.IPSet != "" {
			meta = append(meta, [2]string{"IPSet", terminaltext.Compact(g.IPSet)})
		}
		if g.NFTSet != "" {
			meta = append(meta, [2]string{"NFTSet", terminaltext.Compact(g.NFTSet)})
		}
		fmt.Fprintln(&output, theme.KV(meta))
	}
	writeSets := func(mac, mitmLine string, values []api.ClientSetState) {
		fmt.Fprintln(&output, theme.Section("Device "+terminaltext.Compact(mac)))
		if mitmLine != "" {
			fmt.Fprintln(&output, mitmLine)
		}
		if len(values) == 0 {
			fmt.Fprintln(&output, theme.Dim("No client sets configured."))
			return
		}
		if mitmLine != "" {
			fmt.Fprintln(&output)
		}
		rows := make([]table.Row, 0, len(values))
		for _, set := range values {
			joinedText := theme.Dim("no")
			if set.Joined {
				joinedText = theme.OK("yes")
			}
			desc := cmp.Or(terminaltext.Compact(set.Description), "-")
			rows = append(rows, table.Row{terminaltext.Compact(set.Name), joinedText, desc})
		}
		fmt.Fprintln(&output, theme.Table(table.Row{"SET", "JOINED", "DESCRIPTION"}, rows))
	}
	switch result := value.(type) {
	case *api.ClientGroups:
		if len(result.Groups) == 0 {
			fmt.Fprintln(&output, "No client groups configured.")
			break
		}
		for i, entry := range result.Groups {
			if i > 0 {
				fmt.Fprintln(&output)
			}
			writeGroup(entry)
		}
	case *api.ClientGroup:
		writeGroup(*result)
	case *api.DeviceState:
		mitmLine := ""
		if result.MITM != nil {
			state := theme.Dim("disabled")
			if result.MITM.Enabled {
				state = theme.OK("enabled")
			}
			source := "default"
			if result.MITM.Override != nil {
				source = "override"
			}
			mitmLine = theme.Dim("MITM:") + " " + state + " " + theme.Dim("("+source+")")
		}
		writeSets(result.MAC, mitmLine, result.Sets)
	case *api.ManagedDevice:
		var mitmValue string
		switch {
		case !result.MITMAvailable:
			mitmValue = theme.Dim("unavailable")
		case result.MITMOverride == nil:
			mitmValue = "default " + theme.Dim("(depends on source IP)")
		case *result.MITMOverride:
			mitmValue = theme.OK("enabled") + " " + theme.Dim("(override)")
		default:
			mitmValue = theme.Dim("disabled (override)")
		}
		writeSets(result.MAC, theme.Dim("MITM:")+" "+mitmValue, result.Sets)
	case *api.ClientImpact:
		fmt.Fprintln(&output, theme.Section("Impact: "+terminaltext.Compact(result.Name)))
		before, after := "not joined", "not joined"
		if result.JoinedBefore {
			before = "joined"
		}
		if result.JoinedAfter {
			after = "joined"
		}
		fmt.Fprintln(&output, theme.KV([][2]string{
			{"Membership", fmt.Sprintf("%s → %s", before, after)},
			{"Existing connections", cmp.Or(terminaltext.Compact(result.ConnectionBehavior), "-")},
		}))
		if len(result.Rules) == 0 && len(result.Exports) == 0 {
			fmt.Fprintln(&output, theme.Dim("No routing rules reference this client set."))
		}
		for _, rule := range result.Rules {
			fmt.Fprintf(&output, "  [%s] %s\n", terminaltext.Compact(rule.Parent), terminaltext.Compact(rule.Expression))
			for _, condition := range rule.Conditions {
				fmt.Fprintf(&output, "    %s: %s → %s\n", terminaltext.Compact(condition.Expression), terminaltext.Compact(condition.Actual), terminaltext.Compact(condition.Expected))
			}
		}
		for _, export := range result.Exports {
			fmt.Fprintf(&output, "  Export: %s %s\n", terminaltext.Compact(export), theme.Dim("(external firewall rules are not evaluated)"))
		}
		if _, err := io.WriteString(w, output.String()); err != nil {
			return err
		}
		if result.Trace != nil {
			if _, err := io.WriteString(w, "\n"); err != nil {
				return err
			}
			return printExplanation(w, result.Trace, theme)
		}
		return nil
	default:
		return fmt.Errorf("unexpected client response %T", value)
	}
	_, err := io.WriteString(w, output.String())
	return err
}
