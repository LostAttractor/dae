// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/tui"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

type observeTimeFlags struct {
	window string
	since  string
	until  string
}

func (t *observeTimeFlags) bind(flags *pflag.FlagSet, defaultWindow, windowUsage string) {
	flags.StringVar(&t.window, "window", defaultWindow, windowUsage)
	flags.StringVar(&t.since, "since", "", "Include records at or after this RFC3339 timestamp or relative duration (e.g. 5m, 1h30m, 2d)")
	flags.StringVar(&t.until, "until", "", "Include records at or before this RFC3339 timestamp or relative duration (e.g. 5m)")
}

// parseObserveTimeFlag parses RFC3339 timestamps as well as Hubble-style
// relative lookback durations like "30s", "5m", "1h30m", or "2d".
func parseObserveTimeFlag(name, raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, nil
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts, nil
	}
	if d, ok := parseRelativeDuration(s); ok {
		return time.Now().UTC().Add(-d), nil
	}
	return time.Time{}, fmt.Errorf("invalid %s %q (expected RFC3339 timestamp or relative duration like 5m, 1h, 2d)", name, raw)
}

func parseRelativeDuration(s string) (time.Duration, bool) {
	if s == "" || s[0] == '-' || s[0] == '+' {
		return 0, false
	}
	if daysStr, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.ParseFloat(daysStr, 64)
		if err != nil || days <= 0 {
			return 0, false
		}
		return time.Duration(days * float64(24*time.Hour)), true
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, false
	}
	return d, true
}

func (t *observeTimeFlags) parse(defaultWindow string) (window string, since, until time.Time, err error) {
	rawWin := strings.TrimSpace(t.window)
	if rawWin == "" {
		window = defaultWindow
	} else {
		win, _, _, _, normErr := api.NormalizeObserveWindow(rawWin)
		if normErr != nil {
			return "", time.Time{}, time.Time{}, fmt.Errorf("invalid --window %q (expected 1m, 15m, 1h, 24h, or all)", t.window)
		}
		window = win
	}
	since, err = parseObserveTimeFlag("--since", t.since)
	if err != nil {
		return "", time.Time{}, time.Time{}, err
	}
	until, err = parseObserveTimeFlag("--until", t.until)
	if err != nil {
		return "", time.Time{}, time.Time{}, err
	}
	if !since.IsZero() && !until.IsZero() && until.Before(since) {
		return "", time.Time{}, time.Time{}, fmt.Errorf("--until must not be before --since")
	}
	return window, since, until, nil
}

// resolveObserveOutput resolves -o/--output together with --json and --wide.
func resolveObserveOutput(output string, rawJSON, wide, follow bool) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(output))
	if rawJSON {
		if mode == "jsonl" {
			return "jsonl", nil
		}
		return "json", nil
	}
	if mode == "" || mode == "auto" {
		if wide {
			return "wide", nil
		}
		if follow {
			return "compact", nil
		}
		return "table", nil
	}
	if !slices.Contains([]string{"compact", "table", "wide", "dict", "json", "jsonl"}, mode) {
		return "", fmt.Errorf("invalid --output %q (expected compact, table, wide, dict, json, or jsonl)", output)
	}
	return mode, nil
}

type observeFlowFlags struct {
	follow, activeOnly, mitmOnly, wide bool
	interactive, noInitial, reconnect  bool
	expr, search, sortBy, order        string
	output                             string
	limit                              int
	verdicts, datapaths, protocols     []string
	directions                         []string
	ingressIfaces, bridgePorts         []string
	egressIfaces                       []string
	l7Protocols, closeReasons          []string
	outbounds, nodes, countries, asns  []string
	domains, macs, processes           []string
	srcIPs, dstIPs, ports, dports      []string
	hasDomain, hasMAC                  string
	hasError, hasKeylog                string
	minBytes                           uint64
	minDurationMS                      int64
	timeRange                          observeTimeFlags
}

func (f *observeFlowFlags) bindFilters(flags *pflag.FlagSet, defaultLimit int) {
	flags.SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		switch name {
		case "proto":
			return "protocol"
		case "dir":
			return "direction"
		case "in-if", "in_if", "ingress", "ingress_interface":
			return "ingress-interface"
		case "port-if", "port_if", "bport", "bridge_port":
			return "bridge-port"
		case "out-if", "out_if", "egress", "egress_interface":
			return "egress-interface"
		case "from-ip":
			return "src-ip"
		case "to-ip":
			return "dst-ip"
		case "to-port":
			return "dport"
		case "last":
			return "limit"
		default:
			return pflag.NormalizedName(name)
		}
	})
	flags.StringVarP(&f.expr, "expr", "e", "", "Server-side routing-style filter expression")
	flags.StringSliceVar(&f.directions, "direction", nil, "Filter by direction (outbound, inbound; alias --dir; prefix '!' to exclude)")
	flags.StringSliceVar(&f.ingressIfaces, "ingress-interface", nil, "Filter by ingress interface (alias --in-if, --ingress; prefix '!' to exclude)")
	flags.StringSliceVar(&f.bridgePorts, "bridge-port", nil, "Filter by Linux bridge member port (alias --port-if, --bport; prefix '!' to exclude)")
	flags.StringSliceVar(&f.egressIfaces, "egress-interface", nil, "Filter by egress interface (alias --out-if, --egress; prefix '!' to exclude)")
	flags.StringSliceVar(&f.verdicts, "verdict", nil, "Filter by verdict (direct, proxy, block, mitm; prefix '!' to exclude)")
	flags.StringSliceVar(&f.datapaths, "datapath", nil, "Filter by datapath (kernel, userspace, mitm; prefix '!' to exclude)")
	flags.StringSliceVar(&f.protocols, "protocol", nil, "Filter by L4 protocol (tcp, udp; alias --proto; prefix '!' to exclude)")
	flags.StringSliceVar(&f.l7Protocols, "l7", nil, "Filter by L7 protocol (http, h2, h3, ws, grpc; prefix '!' to exclude)")
	flags.StringSliceVar(&f.outbounds, "outbound", nil, "Filter by outbound name (prefix '!' to exclude)")
	flags.StringSliceVar(&f.nodes, "node", nil, "Filter by node name or ID (prefix '!' to exclude)")
	flags.StringSliceVar(&f.countries, "country", nil, "Filter by destination ISO country code (prefix '!' to exclude)")
	flags.StringSliceVar(&f.asns, "asn", nil, "Filter by destination ASN number (prefix '!' to exclude)")
	flags.StringSliceVar(&f.domains, "domain", nil, "Filter by destination domain or SNI (prefix '!' to exclude)")
	flags.StringSliceVar(&f.srcIPs, "src-ip", nil, "Filter by source IP/CIDR (alias --from-ip; prefix '!' to exclude)")
	flags.StringSliceVar(&f.dstIPs, "dst-ip", nil, "Filter by destination IP/CIDR (alias --to-ip; prefix '!' to exclude)")
	flags.StringSliceVar(&f.ports, "port", nil, "Filter by source or destination port (prefix '!' to exclude)")
	flags.StringSliceVar(&f.dports, "dport", nil, "Filter by destination port (alias --to-port; prefix '!' to exclude)")
	flags.StringSliceVar(&f.macs, "mac", nil, "Filter by source MAC address (prefix '!' to exclude)")
	flags.StringSliceVar(&f.processes, "pname", nil, "Filter by process name (prefix '!' to exclude)")
	flags.StringVar(&f.hasDomain, "has-domain", "", "Filter flows by whether a domain/SNI is known (true or false)")
	flags.StringVar(&f.hasMAC, "has-mac", "", "Filter flows by whether a source MAC is known (true or false)")
	flags.StringVar(&f.hasError, "has-error", "", "Filter flows by whether an error occurred (true or false)")
	flags.StringVar(&f.hasKeylog, "has-keylog", "", "Filter flows by whether TLS keylog secrets exist (true or false)")
	flags.StringSliceVar(&f.closeReasons, "close-reason", nil, "Filter by close reason (fin, rst, udp_timeout, error, evicted, state_lost; prefix '!' to exclude)")
	flags.Uint64Var(&f.minBytes, "min-bytes", 0, "Filter flows with at least this many total bytes")
	flags.Int64Var(&f.minDurationMS, "min-duration-ms", 0, "Filter flows lasting at least this many milliseconds")
	flags.BoolVar(&f.activeOnly, "active", false, "Show only currently active flows")
	flags.BoolVar(&f.mitmOnly, "mitm", false, "Show only MITM-intercepted flows")
	flags.StringVar(&f.search, "search", "", "Substring search across domains, endpoints, processes, and rules")
	f.timeRange.bind(flags, "", "Rolling time window: 1m, 15m, 1h, 24h, or all")
	flags.IntVar(&f.limit, "limit", defaultLimit, "Maximum number of flows (alias --last; zero uses the server default)")
	flags.StringVar(&f.sortBy, "sort", "updated_at", "Sort field: updated_at, started_at, bytes, upload_bytes, download_bytes, duration_ms")
	flags.StringVar(&f.order, "order", "desc", "Sort order: desc or asc")
}

func (f *observeFlowFlags) bind(flags *pflag.FlagSet) {
	f.bindFilters(flags, 50)
	flags.BoolVarP(&f.follow, "follow", "f", false, "Stream live flow events via SSE")
	flags.BoolVarP(&f.interactive, "interactive", "i", false, "Launch the interactive Moon terminal UI")
	flags.StringVarP(&f.output, "output", "o", "auto", "Output format: compact, table, wide, dict, json, or jsonl")
	flags.BoolVar(&f.noInitial, "no-initial", false, "Skip printing initial historical flows when using --follow")
	flags.BoolVar(&f.reconnect, "reconnect", true, "Automatically reconnect --follow stream on transient errors")
	flags.BoolVar(&f.wide, "wide", false, "Show additional columns (datapath, process, rule, flow ID)")
}

func splitNegatedFilterValues(values []string) (include, exclude []string) {
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if rest, neg := strings.CutPrefix(v, "!"); neg {
			if rest = strings.TrimSpace(rest); rest != "" {
				exclude = append(exclude, rest)
			}
			continue
		}
		include = append(include, v)
	}
	return include, exclude
}

func splitNegatedPorts(flagName string, values []string) (include, exclude []int, err error) {
	incStr, excStr := splitNegatedFilterValues(values)
	parseOne := func(s string) (int, error) {
		p, err := strconv.Atoi(s)
		if err != nil || p < 1 || p > 65535 {
			return 0, fmt.Errorf("invalid %s %q (expected 1-65535)", flagName, s)
		}
		return p, nil
	}
	for _, s := range incStr {
		p, err := parseOne(s)
		if err != nil {
			return nil, nil, err
		}
		include = append(include, p)
	}
	for _, s := range excStr {
		p, err := parseOne(s)
		if err != nil {
			return nil, nil, err
		}
		exclude = append(exclude, p)
	}
	return include, exclude, nil
}

func splitNegatedASNs(values []string) (include, exclude []uint32, err error) {
	incStr, excStr := splitNegatedFilterValues(values)
	parseOne := func(s string) (uint32, error) {
		s = strings.TrimPrefix(strings.ToUpper(s), "AS")
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil || n == 0 {
			return 0, fmt.Errorf("invalid --asn %q (expected positive ASN integer)", s)
		}
		return uint32(n), nil
	}
	for _, s := range incStr {
		n, err := parseOne(s)
		if err != nil {
			return nil, nil, err
		}
		include = append(include, n)
	}
	for _, s := range excStr {
		n, err := parseOne(s)
		if err != nil {
			return nil, nil, err
		}
		exclude = append(exclude, n)
	}
	return include, exclude, nil
}

func parseOptionalBoolFlag(flagName, raw string) (*bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	v, err := strconv.ParseBool(s)
	if err != nil {
		return nil, fmt.Errorf("invalid %s %q (expected true or false)", flagName, raw)
	}
	return new(v), nil
}

func nonEmptyFlowFilterExclude(ex api.FlowFilterExclude) *api.FlowFilterExclude {
	if len(ex.Verdicts) == 0 && len(ex.Datapaths) == 0 && len(ex.Protocols) == 0 &&
		len(ex.Outbounds) == 0 && len(ex.Nodes) == 0 && len(ex.MACs) == 0 &&
		len(ex.SourceIPs) == 0 && len(ex.DestIPs) == 0 && len(ex.Ports) == 0 &&
		len(ex.DestPorts) == 0 && len(ex.Domains) == 0 && len(ex.Processes) == 0 &&
		len(ex.Countries) == 0 && len(ex.ASNs) == 0 && len(ex.L7Protocols) == 0 &&
		len(ex.CloseReasons) == 0 && len(ex.Directions) == 0 &&
		len(ex.IngressInterfaces) == 0 && len(ex.BridgePorts) == 0 &&
		len(ex.EgressInterfaces) == 0 && ex.HasDomain == nil && ex.HasMAC == nil &&
		ex.HasError == nil && ex.HasKeylog == nil && ex.Search == "" {
		return nil
	}
	return &ex
}

func (f *observeFlowFlags) toFilter() (api.FlowFilter, error) {
	if f.limit < 0 {
		return api.FlowFilter{}, fmt.Errorf("--limit must not be negative")
	}
	window, since, until, err := f.timeRange.parse("")
	if err != nil {
		return api.FlowFilter{}, err
	}
	var filter api.FlowFilter
	var ex api.FlowFilterExclude
	filter.Directions, ex.Directions = splitNegatedFilterValues(f.directions)
	filter.IngressInterfaces, ex.IngressInterfaces = splitNegatedFilterValues(f.ingressIfaces)
	filter.BridgePorts, ex.BridgePorts = splitNegatedFilterValues(f.bridgePorts)
	filter.EgressInterfaces, ex.EgressInterfaces = splitNegatedFilterValues(f.egressIfaces)
	filter.Verdicts, ex.Verdicts = splitNegatedFilterValues(f.verdicts)
	filter.Datapaths, ex.Datapaths = splitNegatedFilterValues(f.datapaths)
	filter.Protocols, ex.Protocols = splitNegatedFilterValues(f.protocols)
	filter.L7Protocols, ex.L7Protocols = splitNegatedFilterValues(f.l7Protocols)
	filter.CloseReasons, ex.CloseReasons = splitNegatedFilterValues(f.closeReasons)
	filter.Outbounds, ex.Outbounds = splitNegatedFilterValues(f.outbounds)
	filter.Nodes, ex.Nodes = splitNegatedFilterValues(f.nodes)
	filter.Countries, ex.Countries = splitNegatedFilterValues(f.countries)
	filter.Domains, ex.Domains = splitNegatedFilterValues(f.domains)
	filter.SourceIPs, ex.SourceIPs = splitNegatedFilterValues(f.srcIPs)
	filter.DestIPs, ex.DestIPs = splitNegatedFilterValues(f.dstIPs)
	filter.MACs, ex.MACs = splitNegatedFilterValues(f.macs)
	filter.Processes, ex.Processes = splitNegatedFilterValues(f.processes)

	if filter.Ports, ex.Ports, err = splitNegatedPorts("--port", f.ports); err != nil {
		return api.FlowFilter{}, err
	}
	if filter.DestPorts, ex.DestPorts, err = splitNegatedPorts("--dport", f.dports); err != nil {
		return api.FlowFilter{}, err
	}
	if filter.ASNs, ex.ASNs, err = splitNegatedASNs(f.asns); err != nil {
		return api.FlowFilter{}, err
	}
	if filter.HasDomain, err = parseOptionalBoolFlag("--has-domain", f.hasDomain); err != nil {
		return api.FlowFilter{}, err
	}
	if filter.HasMAC, err = parseOptionalBoolFlag("--has-mac", f.hasMAC); err != nil {
		return api.FlowFilter{}, err
	}
	if filter.HasError, err = parseOptionalBoolFlag("--has-error", f.hasError); err != nil {
		return api.FlowFilter{}, err
	}
	if filter.HasKeylog, err = parseOptionalBoolFlag("--has-keylog", f.hasKeylog); err != nil {
		return api.FlowFilter{}, err
	}
	if f.minDurationMS < 0 {
		return api.FlowFilter{}, fmt.Errorf("--min-duration-ms must not be negative")
	}

	filter.ActiveOnly = f.activeOnly
	filter.MITMOnly = f.mitmOnly
	filter.MinBytes = f.minBytes
	filter.MinDurationMS = f.minDurationMS
	filter.Search = f.search
	filter.Expr = f.expr
	filter.Window = window
	filter.Since = since
	filter.Until = until
	filter.Exclude = nonEmptyFlowFilterExclude(ex)
	return filter, nil
}

// NewObserveCommand builds the administrator-only Moon observability command tree
// shared by dae and dae-client.
func NewObserveCommand() *cobra.Command {
	var connection Connection
	var raw bool
	var colorMode string
	var flowFlags observeFlowFlags

	runFlows := func(cmd *cobra.Command, _ []string) error {
		theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
		if err != nil {
			return err
		}
		filter, err := flowFlags.toFilter()
		if err != nil {
			return err
		}
		if flowFlags.interactive {
			return runObserveTUI(cmd, &connection, theme.Color, tui.ViewFlows, filter, &flowFlags)
		}
		outMode, err := resolveObserveOutput(flowFlags.output, raw, flowFlags.wide, flowFlags.follow)
		if err != nil {
			return err
		}
		remote, err := connection.Open()
		if err != nil {
			return err
		}
		defer remote.Close()

		req := api.FlowQueryRequest{
			Filter: filter,
			SortBy: flowFlags.sortBy,
			Order:  flowFlags.order,
			Limit:  flowFlags.limit,
		}
		if flowFlags.follow {
			return connection.wrapError(followObserveFlows(cmd, remote, req, outMode, flowFlags.noInitial, flowFlags.reconnect, theme))
		}

		resp, err := WithProgress(cmd, "Querying observed flows...", func() (*api.FlowQueryResponse, error) {
			return remote.QueryFlows(cmd.Context(), req)
		})
		if err != nil {
			return connection.wrapError(err)
		}
		return printFlowQueryResponse(cmd.OutOrStdout(), resp, outMode, theme)
	}

	root := &cobra.Command{
		Use:          "observe",
		Aliases:      []string{"moon"},
		Short:        "Observe live flows, DNS queries, traffic statistics, topology, L7 exchanges, and TLS keylogs.",
		Long:         "Query, stream, or interactively explore observations from Moon (alias: moon). Administrator access is required.",
		Example:      "  observe ui\n  observe flows -f --verdict proxy --dport 443\n  observe flows --since 5m -o dict\n  observe flow 42 --explain\n  observe l7 -f --host example.com --status 4xx\n  observe dns -f --qname example.com\n  observe stats -f --window 15m\n  observe keylog pull -o sslkeylog.log --auto-enable\n  observe export flows --format jsonl -o flows.jsonl",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE:         runFlows,
	}
	connection.Bind(root.PersistentFlags())
	root.PersistentFlags().BoolVar(&raw, "json", false, "Print the API response as JSON")
	bindPersistentColorFlag(root, &colorMode)
	flowFlags.bind(root.Flags())

	flowsCmd := &cobra.Command{
		Use:          "flows",
		Short:        "List or stream observed L3/L4 flows.",
		Example:      "  observe flows --window 15m --limit 100\n  observe flows -f -o compact --verdict proxy --dport 443\n  observe flows -f -e 'domain(example.com) && verdict(proxy)'",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE:         runFlows,
	}
	flowFlags.bind(flowsCmd.Flags())

	root.AddCommand(
		newObserveTUICommand(&connection, &colorMode),
		flowsCmd,
		newObserveFlowCommand(&connection, &raw, &colorMode),
		newObserveL7QueryCommand("l7", nil, &connection, &raw, &colorMode),
		newObserveDNSCommand(&connection, &raw, &colorMode),
		newObserveStatsCommand(&connection, &raw, &colorMode),
		newObserveTopologyCommand(&connection, &raw, &colorMode),
		newObserveExplainCommand(&connection, &raw, &colorMode),
		newObserveInspectCommand(&connection, &raw, &colorMode),
		newObserveKeylogCommand(&connection, &raw, &colorMode),
		newObserveExportCommand(&connection, &colorMode),
		newObserveClearCommand(&connection, &raw, &colorMode),
		newObserveCapabilitiesCommand(&connection, &raw, &colorMode),
	)
	return root
}

func formatBytes(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1fGiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1fMiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1fKiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%dB", b)
	}
}

func formatDurationMS(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return (time.Duration(ms) * time.Millisecond).Round(100 * time.Millisecond).String()
}

func writeJSONLItem(w io.Writer, v any) error {
	return WriteJSON(w, v)
}
