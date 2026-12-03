// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"
)

func newObserveStatsCommand(connection *Connection, raw *bool, colorMode *string) *cobra.Command {
	var by string
	var topK int
	var follow bool
	var verdicts, outbounds, countries, domains, macs, processes []string
	var directions, ingressIfaces, bridgePorts, egressIfaces []string
	var expr string
	var timeRange observeTimeFlags
	cmd := &cobra.Command{
		Use:          "stats",
		Short:        "Show multi-window traffic statistics, GeoIP breakdown, DNS summary, and top-K tables.",
		Example:      "  observe stats\n  observe stats -f --window 1m\n  observe stats --window 1h --by country\n  observe stats --window 15m --by rule\n  observe stats --window all --by node --json",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			window, since, until, err := timeRange.parse("15m")
			if err != nil {
				return err
			}
			if by != "" && !slices.Contains([]string{"country", "node", "device", "domain", "outbound", "process", "rule", "dns"}, by) {
				return fmt.Errorf("invalid --by %q (expected country, node, device, domain, outbound, process, rule, or dns)", by)
			}
			if topK < 1 {
				return fmt.Errorf("--top must be at least 1")
			}
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), *colorMode)
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()

			var filter api.FlowFilter
			var ex api.FlowFilterExclude
			filter.Directions, ex.Directions = splitNegatedFilterValues(directions)
			filter.IngressInterfaces, ex.IngressInterfaces = splitNegatedFilterValues(ingressIfaces)
			filter.BridgePorts, ex.BridgePorts = splitNegatedFilterValues(bridgePorts)
			filter.EgressInterfaces, ex.EgressInterfaces = splitNegatedFilterValues(egressIfaces)
			filter.Verdicts, ex.Verdicts = splitNegatedFilterValues(verdicts)
			filter.Outbounds, ex.Outbounds = splitNegatedFilterValues(outbounds)
			filter.Countries, ex.Countries = splitNegatedFilterValues(countries)
			filter.Domains, ex.Domains = splitNegatedFilterValues(domains)
			filter.MACs, ex.MACs = splitNegatedFilterValues(macs)
			filter.Processes, ex.Processes = splitNegatedFilterValues(processes)
			filter.Expr = expr
			filter.Since = since
			filter.Until = until
			filter.Exclude = nonEmptyFlowFilterExclude(ex)

			if follow {
				ctx, stopSig := withInterruptContext(cmd.Context())
				defer stopSig()
				stream, err := remote.StreamObserve(ctx, api.ObserveStreamRequest{
					Channels: []string{"stats"},
					Filter:   filter,
					Window:   window,
					TopK:     topK,
					Snapshot: true,
				})
				if err != nil {
					return connection.wrapError(err)
				}
				defer stream.Close()
				for {
					ev, err := stream.Next()
					if errors.Is(err, io.EOF) || ctx.Err() != nil {
						return nil
					}
					if err != nil {
						return connection.wrapError(err)
					}
					if ev.Stats == nil {
						continue
					}
					if *raw {
						if err := WriteJSON(cmd.OutOrStdout(), ev.Stats); err != nil {
							return err
						}
						continue
					}
					if theme.Color && theme.Width > 0 {
						_, _ = io.WriteString(cmd.OutOrStdout(), "\x1b[2J\x1b[H")
					}
					if err := printObserveStats(cmd.OutOrStdout(), ev.Stats, by, theme); err != nil {
						return err
					}
				}
			}

			resp, err := WithProgress(cmd, "Fetching observability stats...", func() (*api.ObserveStatsResponse, error) {
				return remote.ObserveStats(cmd.Context(), api.ObserveStatsRequest{
					Window: window,
					TopK:   topK,
					Filter: filter,
				})
			})
			if err != nil {
				return connection.wrapError(err)
			}
			if *raw {
				return WriteJSON(cmd.OutOrStdout(), resp)
			}
			return printObserveStats(cmd.OutOrStdout(), resp, by, theme)
		},
	}
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "Stream live traffic statistics via SSE")
	timeRange.bind(cmd.Flags(), "15m", "Aggregation window: 1m, 15m, 1h, 24h, or all")
	cmd.Flags().StringVar(&by, "by", "", "Focus breakdown: country, node, device, domain, outbound, process, rule, or dns")
	cmd.Flags().IntVar(&topK, "top", 10, "Maximum entries per top-K breakdown")
	cmd.Flags().StringSliceVar(&directions, "direction", nil, "Filter by direction (outbound, inbound; prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&ingressIfaces, "ingress-interface", nil, "Filter by ingress interface (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&bridgePorts, "bridge-port", nil, "Filter by Linux bridge member port (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&egressIfaces, "egress-interface", nil, "Filter by egress interface (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&verdicts, "verdict", nil, "Filter by verdict (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&outbounds, "outbound", nil, "Filter by outbound (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&countries, "country", nil, "Filter by country code (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&domains, "domain", nil, "Filter by domain (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&macs, "mac", nil, "Filter by source MAC (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&processes, "pname", nil, "Filter by process name (prefix '!' to exclude)")
	cmd.Flags().StringVarP(&expr, "expr", "e", "", "Server-side routing-style filter expression")
	return cmd
}

func newObserveTopologyCommand(connection *Connection, raw *bool, colorMode *string) *cobra.Command {
	var macs, outbounds, verdicts []string
	var directions, ingressIfaces, bridgePorts, egressIfaces []string
	var maxNodes int
	var follow, reconnect bool
	var timeRange observeTimeFlags
	cmd := &cobra.Command{
		Use:          "topology",
		Short:        "Show the current 4-column traffic topology snapshot.",
		Example:      "  observe topology\n  observe topology --outbound proxy --window 15m\n  observe topology --window all",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			window, since, until, err := timeRange.parse("1m")
			if err != nil {
				return err
			}
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), *colorMode)
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			var filter api.FlowFilter
			var ex api.FlowFilterExclude
			filter.Directions, ex.Directions = splitNegatedFilterValues(directions)
			filter.IngressInterfaces, ex.IngressInterfaces = splitNegatedFilterValues(ingressIfaces)
			filter.BridgePorts, ex.BridgePorts = splitNegatedFilterValues(bridgePorts)
			filter.EgressInterfaces, ex.EgressInterfaces = splitNegatedFilterValues(egressIfaces)
			filter.MACs, ex.MACs = splitNegatedFilterValues(macs)
			filter.Outbounds, ex.Outbounds = splitNegatedFilterValues(outbounds)
			filter.Verdicts, ex.Verdicts = splitNegatedFilterValues(verdicts)
			filter.Since = since
			filter.Until = until
			filter.Exclude = nonEmptyFlowFilterExclude(ex)

			if follow {
				return connection.wrapError(followObserveEvents(cmd, remote, api.ObserveStreamRequest{
					Channels:         []string{"topology"},
					Filter:           filter,
					Window:           window,
					TopologyMaxNodes: maxNodes,
					Snapshot:         true,
				}, reconnect, nil, func(ev api.ObserveStreamEvent) error {
					if ev.Topology == nil {
						return nil
					}
					w := cmd.OutOrStdout()
					if *raw {
						return WriteJSON(w, ev.Topology)
					}
					if theme.Color && theme.Width > 0 {
						if _, err := io.WriteString(w, "\x1b[2J\x1b[H"); err != nil {
							return err
						}
					}
					return printObserveTopology(w, ev.Topology, theme)
				}))
			}

			resp, err := WithProgress(cmd, "Fetching traffic topology...", func() (*api.TopologyResponse, error) {
				return remote.ObserveTopology(cmd.Context(), api.TopologyRequest{
					Window:   window,
					MaxNodes: maxNodes,
					Filter:   filter,
				})
			})
			if err != nil {
				return connection.wrapError(err)
			}
			if *raw {
				return WriteJSON(cmd.OutOrStdout(), resp)
			}
			return printObserveTopology(cmd.OutOrStdout(), resp, theme)
		},
	}
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "Stream live topology updates via SSE")
	cmd.Flags().BoolVar(&reconnect, "reconnect", true, "Automatically reconnect --follow stream on transient errors")
	timeRange.bind(cmd.Flags(), "1m", "Topology window: 1m, 15m, 1h, 24h, or all")
	cmd.Flags().StringSliceVar(&directions, "direction", nil, "Filter by direction (outbound, inbound; prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&ingressIfaces, "ingress-interface", nil, "Filter by ingress interface (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&bridgePorts, "bridge-port", nil, "Filter by Linux bridge member port (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&egressIfaces, "egress-interface", nil, "Filter by egress interface (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&macs, "mac", nil, "Filter by source MAC address (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&outbounds, "outbound", nil, "Filter by outbound name (prefix '!' to exclude)")
	cmd.Flags().StringSliceVar(&verdicts, "verdict", nil, "Filter by verdict (direct, proxy, block, mitm; prefix '!' to exclude)")
	cmd.Flags().IntVar(&maxNodes, "max-nodes", 0, "Maximum nodes per topology column before collapsing")
	return cmd
}

func newObserveClearCommand(connection *Connection, raw *bool, colorMode *string) *cobra.Command {
	return &cobra.Command{
		Use:          "clear",
		Short:        "Clear completed flow history and DNS query history (leaves active flows untouched).",
		Example:      "  observe clear\n  observe clear --json",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), *colorMode)
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			resp, err := WithProgress(cmd, "Clearing flow and DNS history...", func() (*api.FlowClearResponse, error) {
				return remote.ClearFlows(cmd.Context())
			})
			if err != nil {
				return connection.wrapError(err)
			}
			if *raw {
				return WriteJSON(cmd.OutOrStdout(), resp)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), theme.KV([][2]string{
				{"Cleared flows", strconv.Itoa(resp.ClearedFlows)},
				{"Cleared DNS", strconv.Itoa(resp.ClearedDNS)},
			}))
			return err
		},
	}
}

func newObserveCapabilitiesCommand(connection *Connection, raw *bool, colorMode *string) *cobra.Command {
	var setKernelEvents string
	cmd := &cobra.Command{
		Use:          "capabilities",
		Short:        "Show active observability capabilities or toggle kernel flow telemetry.",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), *colorMode)
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			var caps *api.ObserveCapabilities
			if setKernelEvents != "" {
				enabled, parseErr := strconv.ParseBool(setKernelEvents)
				if parseErr != nil {
					return fmt.Errorf("invalid --kernel-flow-events %q (expected true or false)", setKernelEvents)
				}
				caps, err = WithProgress(cmd, "Updating observability settings...", func() (*api.ObserveCapabilities, error) {
					return remote.UpdateObserveSettings(cmd.Context(), api.ObserveSettingsRequest{KernelFlowEvents: &enabled})
				})
			} else {
				caps, err = WithProgress(cmd, "Fetching observability capabilities...", func() (*api.ObserveCapabilities, error) {
					return remote.ObserveCapabilities(cmd.Context())
				})
			}
			if err != nil {
				return connection.wrapError(err)
			}
			if *raw {
				return WriteJSON(cmd.OutOrStdout(), caps)
			}
			return printObserveCapabilities(cmd.OutOrStdout(), caps, theme)
		},
	}
	cmd.Flags().StringVar(&setKernelEvents, "kernel-flow-events", "", "Toggle eBPF kernel flow events at runtime (true or false)")
	return cmd
}

func newObserveExportCommand(connection *Connection, _ *string) *cobra.Command {
	root := &cobra.Command{
		Use:          "export",
		Short:        "Export observed flows (JSONL/CSV) or captured L7 exchanges (HAR 1.2/JSONL).",
		Example:      "  observe export flows --format jsonl -o flows.jsonl\n  observe export flows --format csv --verdict proxy -o flows.csv\n  observe export l7 --format har --include-bodies -o capture.har",
		SilenceUsage: true,
	}

	var flowFlags observeFlowFlags
	var flowFormat, flowOut string
	flowsCmd := &cobra.Command{
		Use:          "flows",
		Short:        "Export matching flows as JSONL or CSV via POST /api/moon/flows/export.",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format := strings.ToLower(strings.TrimSpace(flowFormat))
			if format != "jsonl" && format != "csv" {
				return fmt.Errorf("invalid --format %q (expected jsonl or csv)", flowFormat)
			}
			filter, err := flowFlags.toFilter()
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			req := &api.FlowExportRequest{
				Filter: filter,
				SortBy: flowFlags.sortBy,
				Order:  flowFlags.order,
				Limit:  flowFlags.limit,
				Format: format,
			}
			_, err = WithProgress(cmd, "Exporting flows ("+format+")...", func() (struct{}, error) {
				return struct{}{}, downloadOutput(flowOut, 0600, cmd.OutOrStdout(), func(w io.Writer) error {
					return remote.ExportFlows(cmd.Context(), req, w)
				})
			})
			return connection.wrapError(err)
		},
	}
	flowFlags.bindFilters(flowsCmd.Flags(), 0)
	flowsCmd.Flags().StringVar(&flowFormat, "format", "jsonl", "Export format: jsonl or csv")
	flowsCmd.Flags().StringVarP(&flowOut, "output", "o", "", "Output file written with mode 0600 (default stdout)")

	var l7Format, l7Out, l7Search string
	var l7Hosts, l7Methods, l7Protocols, l7Outbounds []string
	var l7Limit int
	var includeBodies, l7Mutated bool
	var l7Time observeTimeFlags
	l7Cmd := &cobra.Command{
		Use:          "l7",
		Short:        "Export captured L7 exchanges as HAR 1.2 or JSONL via POST /api/moon/l7/export.",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format := strings.ToLower(strings.TrimSpace(l7Format))
			if format != "jsonl" && format != "har" {
				return fmt.Errorf("invalid --format %q (expected har or jsonl)", l7Format)
			}
			window, since, until, err := l7Time.parse("")
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			req := &api.L7ExportRequest{
				Filter: api.L7Filter{
					Hosts:       l7Hosts,
					Methods:     l7Methods,
					Protocols:   l7Protocols,
					Outbounds:   l7Outbounds,
					MutatedOnly: l7Mutated,
					Search:      l7Search,
					Window:      window,
					Since:       since,
					Until:       until,
				},
				Limit:         l7Limit,
				IncludeBodies: includeBodies,
				Format:        format,
			}
			_, err = WithProgress(cmd, "Exporting L7 exchanges ("+format+")...", func() (struct{}, error) {
				return struct{}{}, downloadOutput(l7Out, 0600, cmd.OutOrStdout(), func(w io.Writer) error {
					return remote.ExportL7(cmd.Context(), req, w)
				})
			})
			return connection.wrapError(err)
		},
	}
	l7Cmd.Flags().StringVar(&l7Format, "format", "har", "Export format: har or jsonl")
	l7Cmd.Flags().StringVarP(&l7Out, "output", "o", "", "Output file written with mode 0600 (default stdout)")
	l7Cmd.Flags().BoolVar(&includeBodies, "include-bodies", false, "Include captured request/response bodies in HAR export")
	l7Cmd.Flags().StringSliceVar(&l7Hosts, "host", nil, "Filter by host")
	l7Cmd.Flags().StringSliceVar(&l7Methods, "method", nil, "Filter by HTTP method")
	l7Cmd.Flags().StringSliceVar(&l7Protocols, "protocol", nil, "Filter by L7 protocol")
	l7Cmd.Flags().StringSliceVar(&l7Outbounds, "outbound", nil, "Filter by upstream outbound")
	l7Cmd.Flags().BoolVar(&l7Mutated, "mutated", false, "Export only plugin-mutated exchanges")
	l7Cmd.Flags().StringVar(&l7Search, "search", "", "Substring search")
	l7Time.bind(l7Cmd.Flags(), "", "Rolling time window: 1m, 15m, 1h, 24h, or all")
	l7Cmd.Flags().IntVar(&l7Limit, "limit", 500, "Maximum exchanges to export")

	root.AddCommand(flowsCmd, l7Cmd)
	return root
}

func printObserveStats(w io.Writer, resp *api.ObserveStatsResponse, by string, theme clitable.Theme) error {
	var out strings.Builder
	s := resp.Summary
	fmt.Fprintf(&out, "Window %s · Generation %d · %s\n", terminaltext.Compact(resp.Window), resp.Generation, theme.Dim(resp.ObservedAt.Format(time.RFC3339)))
	if resp.WindowBytesIncomplete {
		fmt.Fprintln(&out, theme.Warn("Some flow or byte observations for this window are no longer retained."))
	}
	var byteLabel, byteValue string
	switch {
	case resp.SeriesScoped:
		byteLabel = "Observed bytes"
		byteValue = fmt.Sprintf("↑%s ↓%s", formatBytes(s.UploadBytes), formatBytes(s.DownloadBytes))
	case resp.GlobalBytes != nil:
		global := resp.GlobalBytes
		byteLabel = "Process bytes"
		byteValue = fmt.Sprintf("↑%s ↓%s", formatBytes(global.UploadBytes), formatBytes(global.DownloadBytes))
		if !global.Until.IsZero() {
			byteLabel = "Sampled global bytes"
			byteValue += fmt.Sprintf(" (%s to %s)", global.Since.Format(time.RFC3339), global.Until.Format(time.RFC3339))
		} else if !global.Since.IsZero() {
			byteValue += " (since " + global.Since.Format(time.RFC3339) + ")"
		}
		if global.Incomplete {
			fmt.Fprintln(&out, theme.Warn("Some global byte counters are unavailable in the reported range."))
		}
	default:
		byteLabel, byteValue = "Sampled global bytes", "Waiting for samples"
	}
	flowSummary := fmt.Sprintf("%d (direct %d · proxy %d · block %d · mitm %d", s.TotalFlows, s.DirectFlows, s.ProxyFlows, s.BlockedFlows, s.MITMFlows)
	if s.ErrorFlows > 0 {
		flowSummary += fmt.Sprintf(" · err %d", s.ErrorFlows)
	}
	flowSummary += ")"

	pairs := [][2]string{
		{"Active connections", strconv.FormatInt(s.ActiveConnections, 10)},
		{"Retained flows", flowSummary},
		{byteLabel, byteValue},
		{"Transfer rate", fmt.Sprintf("↑%s/s ↓%s/s", formatBytes(s.UploadRateBPS), formatBytes(s.DownloadRateBPS))},
		{"Scope", fmt.Sprintf("%d devices · %d countries", s.ActiveDevices, s.Countries)},
	}
	if s.InboundFlows > 0 || s.InboundActiveFlows > 0 {
		pairs = append(pairs, [2]string{
			"Inbound",
			fmt.Sprintf("%d flows (%d active) · ↑%s ↓%s (↑%s/s ↓%s/s)",
				s.InboundFlows, s.InboundActiveFlows,
				formatBytes(s.InboundUploadBytes), formatBytes(s.InboundDownloadBytes),
				formatBytes(s.InboundUploadRateBPS), formatBytes(s.InboundDownloadRateBPS)),
		})
	}
	if probeDesc := formatInboundProbesSummary(resp.InboundProbes); probeDesc != "" {
		pairs = append(pairs, [2]string{"Inbound probes", probeDesc})
	}
	if s.AvgDialMS > 0 || s.AvgDNSMS > 0 {
		pairs = append(pairs, [2]string{"Avg latency", fmt.Sprintf("dns %.1fms · dial %.1fms", s.AvgDNSMS, s.AvgDialMS)})
	}
	if s.DNSQueries > 0 {
		pairs = append(pairs, [2]string{"DNS", fmt.Sprintf("%d queries · %d errors · %d cache hits", s.DNSQueries, s.DNSErrors, s.DNSCacheHits)})
	}
	fmt.Fprintln(&out, theme.KV(pairs))

	printTop := func(title string, entries []api.ObserveTopEntry, showEmpty bool) {
		if len(entries) == 0 {
			if !showEmpty {
				return
			}
			fmt.Fprintf(&out, "\n%s\n%s\n", theme.Section(title), theme.Dim("No matching entries in this window."))
			return
		}
		fmt.Fprintf(&out, "\n%s\n", theme.Section(title))
		rows := make([]table.Row, 0, len(entries))
		for _, e := range entries {
			rows = append(rows, table.Row{
				terminaltext.Compact(e.Label),
				strconv.FormatUint(e.Flows, 10),
				strconv.FormatInt(e.ActiveFlows, 10),
				formatBytes(e.UploadBytes),
				formatBytes(e.DownloadBytes),
			})
		}
		fmt.Fprintln(&out, theme.Table(table.Row{"NAME", "FLOWS", "ACTIVE", "UP", "DOWN"}, rows))
	}

	printGeo := func(showEmpty bool) {
		if len(resp.Geo) == 0 {
			if !showEmpty {
				return
			}
			fmt.Fprintf(&out, "\n%s\n%s\n", theme.Section("Top Countries"), theme.Dim("No matching country data in this window."))
			return
		}
		fmt.Fprintf(&out, "\n%s\n", theme.Section("Top Countries"))
		rows := make([]table.Row, 0, len(resp.Geo))
		for _, g := range resp.Geo {
			rows = append(rows, table.Row{
				fmt.Sprintf("%s (%s)", terminaltext.Compact(g.CountryName), terminaltext.Compact(g.CountryCode)),
				strconv.FormatUint(g.Flows, 10),
				strconv.FormatUint(g.DirectFlows, 10),
				strconv.FormatUint(g.ProxyFlows, 10),
				formatBytes(g.UploadBytes),
				formatBytes(g.DownloadBytes),
			})
		}
		fmt.Fprintln(&out, theme.Table(table.Row{"COUNTRY", "FLOWS", "DIRECT", "PROXY", "UP", "DOWN"}, rows))
	}

	printDNS := func(showEmpty bool) {
		if resp.DNS == nil || resp.DNS.Queries == 0 {
			if !showEmpty {
				return
			}
			fmt.Fprintf(&out, "\n%s\n%s\n", theme.Section("DNS Summary"), theme.Dim("No DNS queries observed in this window."))
			return
		}
		d := resp.DNS
		fmt.Fprintf(&out, "\n%s\n", theme.Section("DNS Summary"))
		hitRate := float64(d.CacheHits) * 100 / float64(d.Queries)
		dnsPairs := [][2]string{
			{"Queries", fmt.Sprintf("%d (errors %d · cache %.1f%%)", d.Queries, d.Errors, hitRate)},
			{"Latency", fmt.Sprintf("avg %.1fms · p95 %.1fms", d.AvgMS, d.P95MS)},
		}
		if len(d.ByRCode) > 0 {
			keys := slices.Sorted(maps.Keys(d.ByRCode))
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				parts = append(parts, fmt.Sprintf("%s=%d", k, d.ByRCode[k]))
			}
			dnsPairs = append(dnsPairs, [2]string{"RCodes", strings.Join(parts, " · ")})
		}
		fmt.Fprintln(&out, theme.KV(dnsPairs))
	}

	switch by {
	case "country":
		printGeo(true)
	case "node":
		printTop("Top Nodes", resp.TopNodes, true)
	case "device":
		printTop("Top Devices", resp.TopDevices, true)
	case "domain":
		printTop("Top Domains", resp.TopDomains, true)
	case "outbound":
		printTop("Top Outbounds", resp.TopOutbounds, true)
	case "process":
		printTop("Top Processes", resp.TopProcesses, true)
	case "rule":
		printTop("Top Rules", resp.TopRules, true)
	case "dns":
		printDNS(true)
	default:
		printGeo(false)
		printTop("Top Outbounds", resp.TopOutbounds, false)
		printTop("Top Nodes", resp.TopNodes, false)
		printTop("Top Devices", resp.TopDevices, false)
		printTop("Top Domains", resp.TopDomains, false)
		printTop("Top Rules", resp.TopRules, false)
		printDNS(false)
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func formatInboundProbesSummary(p *api.InboundProbeSummary) string {
	if p == nil || (p.TCPSYNNoLocalListener == 0 && p.UDPNoLocalListener == 0 && p.BudgetDropped == 0 && len(p.ByInterface) == 0) {
		return ""
	}
	parts := []string{
		fmt.Sprintf("tcp_syn_no_local_listener=%d", p.TCPSYNNoLocalListener),
		fmt.Sprintf("udp_no_local_listener=%d", p.UDPNoLocalListener),
	}
	if p.BudgetDropped > 0 {
		parts = append(parts, fmt.Sprintf("budget_dropped=%d", p.BudgetDropped))
	}
	if len(p.ByInterface) > 0 {
		ifaces := slices.Sorted(maps.Keys(p.ByInterface))
		byIf := make([]string, 0, len(ifaces))
		for _, name := range ifaces {
			byIf = append(byIf, fmt.Sprintf("%s=%d", terminaltext.Compact(name), p.ByInterface[name]))
		}
		parts = append(parts, "by_iface["+strings.Join(byIf, ", ")+"]")
	}
	return strings.Join(parts, " · ")
}

func printObserveTopology(w io.Writer, resp *api.TopologyResponse, theme clitable.Theme) error {
	var out strings.Builder
	fmt.Fprintf(&out, "Topology (%s) · Generation %d · %d nodes · %d edges\n", terminaltext.Compact(resp.Window), resp.Generation, len(resp.Nodes), len(resp.Edges))
	if probeDesc := formatInboundProbesSummary(resp.InboundProbes); probeDesc != "" {
		fmt.Fprintf(&out, "Inbound probes: %s\n", probeDesc)
	}
	if len(resp.Interfaces) > 0 {
		fmt.Fprintf(&out, "\n%s\n", theme.Section("Interfaces"))
		rows := make([]table.Row, 0, len(resp.Interfaces))
		for _, iface := range resp.Interfaces {
			state := "down"
			if iface.Up {
				state = "up"
			}
			flows := strconv.FormatUint(iface.TotalFlows, 10)
			if iface.InboundFlows > 0 {
				flows = fmt.Sprintf("%d (in %d)", iface.TotalFlows, iface.InboundFlows)
			}
			rows = append(rows, table.Row{
				terminaltext.Compact(iface.Name),
				terminaltext.Compact(iface.Kind),
				cmp.Or(terminaltext.Compact(iface.Role), "-"),
				cmp.Or(terminaltext.Compact(iface.MasterName), "-"),
				state,
				strconv.FormatInt(iface.ActiveFlows, 10),
				flows,
				fmt.Sprintf("↑%s ↓%s", formatBytes(iface.UploadBytes), formatBytes(iface.DownloadBytes)),
			})
		}
		fmt.Fprintln(&out, theme.Table(table.Row{"INTERFACE", "KIND", "ROLE", "MASTER", "STATE", "ACTIVE", "FLOWS", "BYTES"}, rows))
	}
	if len(resp.Nodes) > 0 {
		fmt.Fprintf(&out, "\n%s\n", theme.Section("Nodes"))
		rows := make([]table.Row, 0, len(resp.Nodes))
		for _, n := range resp.Nodes {
			iface := terminaltext.Compact(n.Interface)
			if n.BridgePort != "" {
				bp := terminaltext.Compact(n.BridgePort)
				if n.BridgeVLAN > 0 {
					bp = fmt.Sprintf("%s.%d", bp, n.BridgeVLAN)
				}
				if iface != "" && iface != bp {
					iface += "/" + bp
				} else {
					iface = bp
				}
			}
			if n.EgressInterface != "" {
				eg := terminaltext.Compact(n.EgressInterface)
				if iface != "" {
					iface += "->" + eg
				} else {
					iface = "->" + eg
				}
			}
			rows = append(rows, table.Row{
				terminaltext.Compact(n.Column),
				terminaltext.Compact(n.Kind),
				cmp.Or(terminaltext.Compact(n.Direction), "-"),
				cmp.Or(iface, "-"),
				terminaltext.Compact(n.Label),
				strconv.FormatInt(n.ActiveFlows, 10),
				strconv.FormatUint(n.TotalFlows, 10),
				fmt.Sprintf("↑%s ↓%s", formatBytes(n.UploadBytes), formatBytes(n.DownloadBytes)),
			})
		}
		fmt.Fprintln(&out, theme.Table(table.Row{"COLUMN", "KIND", "DIR", "IFACE", "LABEL", "ACTIVE", "FLOWS", "LIFETIME BYTES"}, rows))
	}
	if len(resp.Edges) > 0 {
		fmt.Fprintf(&out, "\n%s\n", theme.Section("Edges"))
		rows := make([]table.Row, 0, len(resp.Edges))
		for _, e := range resp.Edges {
			rows = append(rows, table.Row{
				terminaltext.Compact(e.Source),
				terminaltext.Compact(e.Target),
				cmp.Or(terminaltext.Compact(e.Verdict), "-"),
				strconv.FormatInt(e.ActiveFlows, 10),
				fmt.Sprintf("↑%s ↓%s", formatBytes(e.UploadBytes), formatBytes(e.DownloadBytes)),
			})
		}
		fmt.Fprintln(&out, theme.Table(table.Row{"SOURCE", "TARGET", "VERDICT", "ACTIVE", "LIFETIME BYTES"}, rows))
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func printObserveCapabilities(w io.Writer, caps *api.ObserveCapabilities, theme clitable.Theme) error {
	geoDesc := "unavailable"
	if caps.GeoIP.Available {
		geoDesc = fmt.Sprintf("%s (%s, city=%v, coords=%v, asn=%v)", terminaltext.Compact(caps.GeoIP.Source), cmp.Or(terminaltext.Compact(caps.GeoIP.DatabaseType), "default"), caps.GeoIP.HasCity, caps.GeoIP.HasCoords, caps.GeoIP.HasASN)
	}
	pairs := [][2]string{
		{"Generation", strconv.FormatUint(uint64(caps.Generation), 10)},
		{"GeoIP", geoDesc},
		{"Kernel flow events", fmt.Sprintf("configured=%v enabled=%v (supported=%v)", caps.KernelFlowEventsConfigured, caps.KernelFlowEventsEnabled, caps.KernelFlowEventsSupported)},
		{"Flow history size", strconv.Itoa(caps.FlowHistorySize)},
		{"MITM / Inspect", fmt.Sprintf("mitm=%v · inspect=%v", caps.MITMEnabled, caps.InspectEnabled)},
		{"TLS Keylog", strconv.FormatBool(caps.KeylogEnabled)},
		{"Windows", terminaltext.Compact(strings.Join(caps.Windows, ", "))},
	}
	if caps.KernelFlowEventsError != "" {
		pairs = append(pairs, [2]string{"Kernel capture error", terminaltext.Compact(caps.KernelFlowEventsError)})
	}
	_, err := fmt.Fprintln(w, theme.KV(pairs))
	return err
}
