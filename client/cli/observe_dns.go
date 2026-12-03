// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"cmp"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"
)

func newObserveDNSCommand(connection *Connection, raw *bool, colorMode *string) *cobra.Command {
	var follow, reconnect bool
	var qname, ip, mac, rcode, qtype, upstream, protocol, outbound, search, output string
	var limit int
	var timeRange observeTimeFlags
	cmd := &cobra.Command{
		Use:          "dns",
		Short:        "Query or stream observed DNS queries and answers.",
		Example:      "  observe dns --window 15m --limit 50\n  observe dns --qname github.com --rcode NOERROR\n  observe dns -f --mac aa:bb:cc:dd:ee:ff",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), *colorMode)
			if err != nil {
				return err
			}
			if limit < 0 {
				return fmt.Errorf("--limit must not be negative")
			}
			outMode, err := resolveObserveOutput(output, *raw, false, follow)
			if err != nil {
				return err
			}
			window, since, until, err := timeRange.parse("")
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()

			filter := api.DNSFilter{
				QName:    qname,
				IP:       ip,
				MAC:      mac,
				RCode:    rcode,
				QType:    qtype,
				Upstream: upstream,
				Protocol: protocol,
				Outbound: outbound,
				Search:   search,
				Window:   window,
				Since:    since,
				Until:    until,
			}
			if follow {
				return connection.wrapError(followObserveMetadata(cmd, remote, api.ObserveStreamRequest{
					Channels:  []string{"dns"},
					DNSFilter: &filter,
					Window:    window,
				}, reconnect, outMode, theme))
			}

			resp, err := WithProgress(cmd, "Querying observed DNS records...", func() (*api.DNSQueryResponse, error) {
				return remote.QueryDNS(cmd.Context(), api.DNSQueryRequest{
					Filter: filter,
					Limit:  limit,
				})
			})
			if err != nil {
				return connection.wrapError(err)
			}
			switch outMode {
			case "json":
				return WriteJSON(cmd.OutOrStdout(), resp)
			case "jsonl":
				for _, q := range resp.Queries {
					if err := writeJSONLItem(cmd.OutOrStdout(), q); err != nil {
						return err
					}
				}
				return nil
			case "dict":
				return printDNSDict(cmd.OutOrStdout(), resp, theme)
			default:
				return printDNSTable(cmd.OutOrStdout(), resp, theme)
			}
		},
	}
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "Stream live DNS query events via SSE")
	cmd.Flags().BoolVar(&reconnect, "reconnect", true, "Automatically reconnect --follow stream on transient errors")
	cmd.Flags().StringVarP(&output, "output", "o", "auto", "Output format: compact, table, dict, json, or jsonl")
	cmd.Flags().StringVar(&qname, "qname", "", "Filter by queried domain name or CNAME")
	cmd.Flags().StringVar(&ip, "ip", "", "Filter by answer IP or client IP/CIDR")
	cmd.Flags().StringVar(&mac, "mac", "", "Filter by client MAC address")
	cmd.Flags().StringVar(&rcode, "rcode", "", "Filter by DNS response code (e.g. NOERROR, NXDOMAIN, SERVFAIL)")
	cmd.Flags().StringVar(&qtype, "qtype", "", "Filter by query type (e.g. A, AAAA, HTTPS, CNAME)")
	cmd.Flags().StringVar(&upstream, "upstream", "", "Filter by upstream resolver substring")
	cmd.Flags().StringVar(&protocol, "protocol", "", "Filter by DNS protocol (udp, tcp, doh, dot, doq, plugin)")
	cmd.Flags().StringVar(&outbound, "outbound", "", "Filter by outbound name")
	cmd.Flags().StringVar(&search, "search", "", "Substring search across query, answers, client, and upstream")
	timeRange.bind(cmd.Flags(), "", "Rolling time window: 1m, 15m, 1h, 24h, or all")
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum number of DNS queries to return")
	return cmd
}

func printDNSTable(w io.Writer, resp *api.DNSQueryResponse, theme clitable.Theme) error {
	if len(resp.Queries) == 0 {
		_, err := fmt.Fprintln(w, theme.Dim("No matching DNS queries."))
		return err
	}
	rows := make([]table.Row, 0, len(resp.Queries))
	for _, q := range resp.Queries {
		rows = append(rows, dnsTableRow(q))
	}
	var out strings.Builder
	fmt.Fprintf(&out, "%d DNS queries\n", resp.Total)
	fmt.Fprintln(&out, theme.Table(table.Row{"TIME", "CLIENT", "QNAME", "TYPE", "RCODE", "ANSWERS", "UPSTREAM", "DUR"}, rows))
	_, err := io.WriteString(w, out.String())
	return err
}

func printDNSDict(w io.Writer, resp *api.DNSQueryResponse, theme clitable.Theme) error {
	if len(resp.Queries) == 0 {
		_, err := fmt.Fprintln(w, theme.Dim("No matching DNS queries."))
		return err
	}
	for i, q := range resp.Queries {
		if i > 0 {
			if _, err := fmt.Fprintln(w, theme.Dim(strings.Repeat("─", 48))); err != nil {
				return err
			}
		}
		if err := printDNSDictItem(w, q, theme); err != nil {
			return err
		}
	}
	return nil
}

func printDNSDictItem(w io.Writer, q api.DNSQueryRecord, theme clitable.Theme) error {
	pairs := [][2]string{
		{"TIMESTAMP", q.Timestamp.Format(time.RFC3339)},
		{"CLIENT", terminaltext.Compact(cmp.Or(q.Hostname, q.ClientIP, q.ClientMAC, "-"))},
		{"QUERY", fmt.Sprintf("%s (%s) → %s (%.1fms)", terminaltext.Compact(q.QName), terminaltext.Compact(q.QType), terminaltext.Compact(q.RCode), q.DurationMS)},
		{"ANSWERS", terminaltext.Compact(cmp.Or(strings.Join(q.AnswerIPs, ", "), q.Error, "-"))},
		{"UPSTREAM", fmt.Sprintf("%s (%s · cache=%v)", cmp.Or(terminaltext.Compact(q.Upstream), "-"), terminaltext.Compact(q.Protocol), q.CacheHit)},
	}
	_, err := fmt.Fprintln(w, theme.KV(pairs))
	return err
}

func dnsTableRow(q api.DNSQueryRecord) table.Row {
	client := terminaltext.Compact(cmp.Or(q.Hostname, q.ClientIP, q.ClientMAC, "-"))
	ans := strings.Join(q.AnswerIPs, ", ")
	if ans == "" && len(q.Answers) > 0 {
		parts := make([]string, 0, min(len(q.Answers), 3))
		for _, a := range q.Answers[:min(len(q.Answers), 3)] {
			parts = append(parts, a.Type+"="+a.Value)
		}
		ans = strings.Join(parts, ", ")
	}
	if ans == "" {
		ans = cmp.Or(q.Error, "-")
	}
	up := cmp.Or(q.Upstream, q.Protocol, "-")
	if q.CacheHit {
		up += " (cache)"
	}
	return table.Row{
		q.Timestamp.Format("15:04:05"),
		client,
		terminaltext.Compact(q.QName),
		terminaltext.Compact(q.QType),
		terminaltext.Compact(q.RCode),
		terminaltext.Compact(ans),
		terminaltext.Compact(up),
		fmt.Sprintf("%.1fms", q.DurationMS),
	}
}
