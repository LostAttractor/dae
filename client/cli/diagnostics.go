// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

type diagnosticFlags struct {
	self, resolve                                                                              bool
	mac, source, iface, policy, origin, protocol, sni, targetIP, target, input, network, qtype string
	sport, dscp                                                                                int
	join, leave                                                                                []string
}

func (f *diagnosticFlags) bind(flags *pflag.FlagSet) {
	f.bindContext(flags, true)
	f.bindFlow(flags, true)
	f.bindDNS(flags)
	f.bindOutbound(flags)
}

func (f *diagnosticFlags) bindContext(flags *pflag.FlagSet, withCompare bool) {
	flags.BoolVar(&f.self, "self", false, "Inherit the verified LAN device visiting the API")
	flags.StringVar(&f.mac, "mac", "", "Source MAC and its current memberships")
	flags.StringVar(&f.source, "source-ip", "", "Source IP")
	flags.IntVar(&f.sport, "source-port", 0, "Source port (omitted means unknown)")
	flags.StringVar(&f.iface, "interface", "", "Ingress interface")
	flags.StringVar(&f.policy, "policy", "", "Override the selected active routing policy")
	flags.StringVar(&f.origin, "origin", "lan", "Flow origin: lan, local or daemon")
	flags.IntVar(&f.dscp, "dscp", 0, "DSCP (omitted means unknown)")
	flags.StringVar(&f.input, "input", "", "Read the complete request JSON from a file, or - for stdin")
	if withCompare {
		flags.StringSliceVar(&f.join, "join", nil, "Compare with membership in these client sets")
		flags.StringSliceVar(&f.leave, "leave", nil, "Compare without membership in these client sets")
	}
}

func (f *diagnosticFlags) bindFlow(flags *pflag.FlagSet, withSNI bool) {
	flags.StringVar(&f.protocol, "protocol", "tcp", "Transport protocol: tcp or udp")
	if withSNI {
		flags.StringVar(&f.sni, "sni", "", "TLS hostname (an explicit empty value means absent)")
	}
	flags.StringVar(&f.targetIP, "dst-ip", "", "Destination IP, without resolving a hostname")
	flags.BoolVar(&f.resolve, "resolve", false, "Auto-fill missing destination IP from cached domain records or DNS")
	flags.StringVar(&f.target, "target", "", "Optional IP:port, domain:port or HTTP(S) URL")
}

func (f *diagnosticFlags) bindDNS(flags *pflag.FlagSet) {
	flags.StringVar(&f.qtype, "qtype", "A", "DNS question type")
}

func (f *diagnosticFlags) bindOutbound(flags *pflag.FlagSet) {
	flags.StringVar(&f.network, "network", "", "Outbound network: tcp4, tcp6, udp4 or udp6")
}

func (f *diagnosticFlags) request(cmd *cobra.Command, kind, target string) (api.ExplainRequest, error) {
	protocol := f.protocol
	if protocol == "" {
		protocol = "tcp"
	}
	origin := f.origin
	if origin == "" {
		origin = "lan"
	}
	request := api.ExplainRequest{
		Kind:    kind,
		Context: api.DiagnosticContext{MAC: f.mac, SourceIP: f.source, Interface: f.iface, Policy: f.policy, Origin: origin},
		Flow:    api.DiagnosticFlow{Protocol: protocol},
		Network: f.network,
		Detail:  "predicates",
		Resolve: f.resolve,
	}
	if f.input != "" {
		request = api.ExplainRequest{}
		var reader io.Reader = cmd.InOrStdin()
		if f.input != "-" {
			file, err := os.Open(f.input)
			if err != nil {
				return request, err
			}
			defer file.Close()
			reader = file
		}
		data, err := io.ReadAll(io.LimitReader(reader, (64<<10)+1))
		if err != nil {
			return request, err
		}
		if len(data) > 64<<10 {
			return request, fmt.Errorf("input exceeds 64 KiB")
		}
		if err := json.Unmarshal(data, &request, json.RejectUnknownMembers(true)); err != nil {
			return request, err
		}
		return request, nil
	}
	if f.self {
		if f.mac != "" || f.source != "" || f.iface != "" || f.policy != "" || cmd.Flags().Changed("origin") {
			return request, fmt.Errorf("--self inherits identity and cannot be combined with source identity overrides")
		}
		request.Context.Origin = ""
	}
	if cmd.Flags().Changed("source-port") {
		request.Context.SourcePort = new(f.sport)
	}
	if cmd.Flags().Changed("dscp") {
		request.Context.DSCP = new(f.dscp)
	}
	if cmd.Flags().Changed("sni") {
		request.Flow.SNI = new(f.sni)
	}
	if kind == "outbound" {
		request.Outbound = target
		target = f.target
	}
	if kind == "dns" {
		qtype := f.qtype
		if qtype == "" {
			qtype = "A"
		}
		request.DNS = &api.DiagnosticDNS{Name: target, Type: qtype}
		target = f.target
		if !cmd.Flags().Changed("protocol") {
			request.Flow.Protocol = "udp"
		}
	}
	if target == "" {
		target = f.target
	}
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		request.Flow.HTTP = &api.DiagnosticHTTP{URL: target, Method: "GET"}
	} else if target != "" {
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			if kind != "domain" && kind != "plugins" {
				return request, fmt.Errorf("target requires IP:port, domain:port or an HTTP(S) URL")
			}
			host = target
		} else {
			parsedPort, err := strconv.Atoi(port)
			if err != nil || parsedPort < 1 || parsedPort > 65535 {
				return request, fmt.Errorf("invalid port %q in target %q (expected 1-65535)", port, target)
			}
			request.Flow.Destination.Port = parsedPort
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			request.Flow.Destination.IP = ip.String()
		} else {
			request.Flow.Destination.Domain = host
		}
	}
	if f.targetIP != "" {
		request.Flow.Destination.IP = f.targetIP
	}
	if len(f.join)+len(f.leave) > 0 {
		request.Compare = &api.DiagnosticAssumptions{ClientSets: make(map[string]bool)}
		for _, name := range f.join {
			request.Compare.ClientSets[name] = true
		}
		for _, name := range f.leave {
			if request.Compare.ClientSets[name] {
				return request, fmt.Errorf("client set %q appears in both --join and --leave", name)
			}
			request.Compare.ClientSets[name] = false
		}
	}
	return request, nil
}

func NewExplainCommand() *cobra.Command {
	var connection Connection
	var flags diagnosticFlags
	var raw bool
	var colorMode string
	root := &cobra.Command{
		Use:          "explain",
		Short:        "Explain routing and subsystem decisions without sending traffic.",
		Example:      "  explain route example.com:443 --resolve\n  explain dns example.com --qtype AAAA\n  explain outbound proxy --network tcp4\n  explain route 198.51.100.1:443 --self --join work",
		SilenceUsage: true,
	}
	connection.Bind(root.PersistentFlags())
	flags.bindContext(root.PersistentFlags(), true)
	root.PersistentFlags().BoolVar(&raw, "json", false, "Print the complete structured explanation")
	bindPersistentColorFlag(root, &colorMode)

	specs := []struct {
		name, kind, use, short, example string
		bindFlags                       func(*pflag.FlagSet)
	}{
		{
			name: "route", kind: "flow", use: "route [TARGET]",
			short:   "Explain routing decisions for a flow (IP:port, domain:port, or HTTP(S) URL).",
			example: "  explain route example.com:443 --resolve\n  explain route https://example.com --self --join work",
			bindFlags: func(fs *pflag.FlagSet) {
				flags.bindFlow(fs, true)
			},
		},
		{
			name: "dns", kind: "dns", use: "dns [DOMAIN]",
			short:   "Explain DNS upstream and routing decisions for a domain.",
			example: "  explain dns example.com\n  explain dns example.com --qtype AAAA",
			bindFlags: func(fs *pflag.FlagSet) {
				flags.bindDNS(fs)
				flags.bindFlow(fs, false)
			},
		},
		{
			name: "domain", kind: "domain", use: "domain [DOMAIN]",
			short:   "Explain domain matching and cached DNS evidence.",
			example: "  explain domain example.com",
			bindFlags: func(fs *pflag.FlagSet) {
				flags.bindFlow(fs, true)
			},
		},
		{
			name: "outbound", kind: "outbound", use: "outbound [OUTBOUND]",
			short:   "Explain outbound group and node selection.",
			example: "  explain outbound proxy\n  explain outbound proxy --network tcp4",
			bindFlags: func(fs *pflag.FlagSet) {
				flags.bindOutbound(fs)
				flags.bindFlow(fs, false)
			},
		},
		{
			name: "plugins", kind: "plugins", use: "plugins [TARGET]",
			short:   "Explain MITM and plugin matching for a flow.",
			example: "  explain plugins https://example.com --self",
			bindFlags: func(fs *pflag.FlagSet) {
				flags.bindFlow(fs, true)
			},
		},
	}
	for _, spec := range specs {
		child := &cobra.Command{
			Use:          spec.use,
			Short:        spec.short,
			Example:      spec.example,
			Args:         cobra.MaximumNArgs(1),
			SilenceUsage: true,
			RunE: func(cmd *cobra.Command, args []string) error {
				theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
				if err != nil {
					return err
				}
				target := ""
				if len(args) != 0 {
					target = args[0]
				}
				request, err := flags.request(cmd, spec.kind, target)
				if err != nil {
					return err
				}
				remote, err := connection.Open()
				if err != nil {
					return err
				}
				defer remote.Close()
				response, err := WithProgress(cmd, "Explaining "+spec.name+"...", func() (*api.ExplainResponse, error) {
					return remote.Explain(cmd.Context(), request, flags.self)
				})
				if err != nil {
					return connection.wrapError(err)
				}
				if raw {
					return WriteJSON(cmd.OutOrStdout(), response)
				}
				return printExplanation(cmd.OutOrStdout(), response, theme)
			},
		}
		if spec.bindFlags != nil {
			spec.bindFlags(child.Flags())
		}
		root.AddCommand(child)
	}
	return root
}

func printExplanation(w io.Writer, response *api.ExplainResponse, theme clitable.Theme) error {
	var output strings.Builder
	fmt.Fprintf(&output, "Generation %d · %s\n", response.Generation, theme.Dim(response.ObservedAt.Format("2006-01-02T15:04:05Z07:00")))
	if len(response.Context) > 0 {
		fmt.Fprintf(&output, "\n%s\n", theme.Section("Context"))
		rows := make([]table.Row, 0, len(response.Context))
		for _, field := range response.Context {
			rows = append(rows, table.Row{
				terminaltext.Compact(field.Name),
				terminaltext.Compact(field.Value),
				theme.Dim(terminaltext.Compact(field.Source)),
			})
		}
		fmt.Fprintln(&output, theme.Table(table.Row{"FIELD", "VALUE", "SOURCE"}, rows))
	}

	if response.Compared != nil {
		fmt.Fprintf(&output, "\n%s\n", formatExplainDelta(response.Current.Decision, response.Compared.Decision, theme))
	}

	printResult := func(label string, result api.ExplainResult) {
		d := result.Decision
		fmt.Fprintf(&output, "\n%s\n", theme.Section(label))
		fmt.Fprintln(&output, formatExplainDecision(d, theme))
		if len(d.Missing) != 0 {
			fmt.Fprintf(&output, "  %s %s\n", theme.Warn("Required context:"), terminaltext.Compact(strings.Join(d.Missing, ", ")))
		}
		for _, step := range result.Steps {
			matchStyled := styleExplainMatch(step.Match, theme)
			detail := matchStyled
			if reason := terminaltext.Compact(step.Reason); reason != "" {
				detail += "; " + reason
			}
			fmt.Fprintf(&output, "  [%s] %s: %s (%s)\n", terminaltext.Compact(step.Status), terminaltext.Compact(step.Stage), terminaltext.Compact(step.Expression), detail)
			for _, source := range step.Sources {
				fmt.Fprintf(&output, "    %s\n", theme.Dim(formatDiagnosticSource(source)))
			}
			for _, condition := range step.Conditions {
				var line strings.Builder
				fmt.Fprintf(&line, "    [%s/%s] %s", styleExplainMatch(condition.Match, theme), terminaltext.Compact(condition.Status), terminaltext.Compact(condition.Expression))
				if reason := terminaltext.Compact(condition.Reason); reason != "" {
					fmt.Fprintf(&line, ": %s", reason)
				}
				if actual := terminaltext.Compact(condition.Actual); actual != "" {
					fmt.Fprintf(&line, " %s", theme.Dim("(actual: "+actual+")"))
				}
				fmt.Fprintln(&output, line.String())
			}
		}
		for _, evidence := range result.Domains {
			resident := ""
			if evidence.Resident {
				resident = " " + theme.Dim("resident")
			}
			fmt.Fprintf(&output, "  DNS %s → %s%s %s\n", terminaltext.Compact(evidence.Domain), terminaltext.Compact(evidence.IP), resident, theme.Dim("["+terminaltext.Compact(evidence.Source)+"]"))
		}
		for _, outbound := range result.Outbounds {
			avail := theme.OK("available")
			if !outbound.Available {
				avail = theme.Error("unavailable")
			}
			extra := ""
			if outbound.Random {
				extra = ", random"
			}
			fmt.Fprintf(&output, "  Outbound %s (%s, %s) %s%s\n", terminaltext.Compact(outbound.Name), terminaltext.Compact(outbound.Policy), terminaltext.Compact(outbound.Network), avail, extra)
			for _, node := range outbound.Nodes {
				marker := "  "
				name := terminaltext.Compact(node.Name)
				if node.Selected {
					marker = theme.Highlight("* ")
					name = theme.Highlight(name)
				}
				reason := terminaltext.Compact(node.Reason)
				switch {
				case reason == "" && node.Usable:
					reason = theme.OK("usable")
				case reason == "" && !node.Usable:
					reason = theme.Error("unusable")
				case !node.Usable:
					reason = theme.Error(reason)
				}
				fmt.Fprintf(&output, "    %s%s: %s\n", marker, name, reason)
			}
		}
		for _, note := range result.Notes {
			fmt.Fprintf(&output, "  %s\n", theme.Dim(terminaltext.Compact(note)))
		}
	}
	printResult("Current", response.Current)
	if response.Compared != nil {
		printResult("Comparison", *response.Compared)
	}
	_, err := io.WriteString(w, output.String())
	return err
}

func formatExplainDecision(d api.ExplainDecision, theme clitable.Theme) string {
	parts := []string{styleExplainVerdict(d.Verdict, theme)}
	if d.Outbound != "" || d.OriginalOutbound != "" {
		out := terminaltext.Compact(d.Outbound)
		orig := terminaltext.Compact(d.OriginalOutbound)
		if orig != "" && orig != out {
			parts = append(parts, fmt.Sprintf("outbound=%s → %s", orig, out))
		} else if out != "" {
			parts = append(parts, "outbound="+out)
		}
	}
	targets := terminaltext.Compact(strings.Join(d.Targets, ", "))
	origTarget := terminaltext.Compact(d.OriginalTarget)
	if origTarget != "" && origTarget != targets {
		parts = append(parts, fmt.Sprintf("target=%s → %s", origTarget, targets))
	} else if targets != "" {
		parts = append(parts, "target="+targets)
	}
	if d.Policy != "" {
		parts = append(parts, "policy="+terminaltext.Compact(d.Policy))
	}
	if d.RuleID != "" {
		parts = append(parts, "rule="+terminaltext.Compact(d.RuleID))
	}
	if d.Mark != 0 {
		parts = append(parts, fmt.Sprintf("mark=%d", d.Mark))
	}
	if d.Must {
		parts = append(parts, "must")
	}
	if !d.Complete {
		parts = append(parts, theme.Warn("incomplete"))
	}
	if len(d.Capture) > 0 {
		parts = append(parts, "capture="+terminaltext.Compact(strings.Join(d.Capture, ", ")))
	}
	return strings.Join(parts, " · ")
}

func formatExplainDelta(before, after api.ExplainDecision, theme clitable.Theme) string {
	var diffs []string
	if before.Verdict != after.Verdict {
		diffs = append(diffs, fmt.Sprintf("verdict %s → %s", styleExplainVerdict(before.Verdict, theme), styleExplainVerdict(after.Verdict, theme)))
	}
	if before.Outbound != after.Outbound {
		diffs = append(diffs, fmt.Sprintf("outbound %s → %s", cmp.Or(terminaltext.Compact(before.Outbound), "-"), cmp.Or(terminaltext.Compact(after.Outbound), "-")))
	}
	beforeTargets := terminaltext.Compact(strings.Join(before.Targets, ", "))
	afterTargets := terminaltext.Compact(strings.Join(after.Targets, ", "))
	if beforeTargets != afterTargets {
		diffs = append(diffs, fmt.Sprintf("target %s → %s", cmp.Or(beforeTargets, "-"), cmp.Or(afterTargets, "-")))
	}
	if len(diffs) == 0 {
		return theme.Dim("Comparison: no routing decision change")
	}
	return theme.Bold("Comparison:") + " " + strings.Join(diffs, " · ")
}

func formatDiagnosticSource(source api.DiagnosticSource) string {
	file := terminaltext.Compact(source.File)
	expr := terminaltext.Compact(source.Expression)
	var loc string
	switch {
	case file != "" && source.Line > 0 && source.Column > 0:
		loc = fmt.Sprintf("%s:%d:%d", file, source.Line, source.Column)
	case file != "" && source.Line > 0:
		loc = fmt.Sprintf("%s:%d", file, source.Line)
	case file != "":
		loc = file
	case source.Line > 0 && source.Column > 0:
		loc = fmt.Sprintf("%d:%d", source.Line, source.Column)
	case source.Line > 0:
		loc = fmt.Sprintf("line %d", source.Line)
	}
	if loc == "" {
		return expr
	}
	if expr == "" {
		return loc
	}
	return loc + " " + expr
}

func styleExplainVerdict(verdict string, theme clitable.Theme) string {
	switch verdict {
	case "kernel_direct":
		return theme.OK(verdict)
	case "drop":
		return theme.Error(verdict)
	case "userspace":
		return theme.Accent(verdict)
	case "unknown":
		return theme.Warn(verdict)
	default:
		return theme.Bold(terminaltext.Compact(verdict))
	}
}

func styleExplainMatch(match string, theme clitable.Theme) string {
	switch match {
	case "match":
		return theme.OK(match)
	case "miss":
		return theme.Dim(match)
	case "ambiguous", "unknown":
		return theme.Warn(match)
	default:
		return terminaltext.Compact(match)
	}
}
