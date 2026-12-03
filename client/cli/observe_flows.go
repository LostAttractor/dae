// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	apiclient "github.com/daeuniverse/dae/api/client"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"
)

func followObserveFlows(cmd *cobra.Command, remote *apiclient.Client, query api.FlowQueryRequest, outMode string, noInitial, reconnect bool, theme clitable.Theme) error {
	streamReq := api.ObserveStreamRequest{
		Channels: []string{"flows"},
		Filter:   query.Filter,
		Snapshot: !noInitial,
	}

	printEvent := func(ev api.ObserveStreamEvent) error {
		switch outMode {
		case "json", "jsonl":
			return WriteJSON(cmd.OutOrStdout(), ev)
		case "dict":
			return printObserveStreamEventDict(cmd.OutOrStdout(), ev, theme)
		default:
			return printObserveStreamEvent(cmd.OutOrStdout(), ev, outMode == "wide", theme)
		}
	}

	machineOutput := outMode == "json" || outMode == "jsonl"
	var initialRows map[string]*api.FlowRecord
	var watermark time.Time
	initialize := func(ctx context.Context, stream *apiclient.ObserveStream) error {
		if noInitial {
			watermark = stream.StartedAt()
			return nil
		}
		initial, err := remote.QueryFlows(ctx, query)
		if err != nil {
			return err
		}
		watermark = initial.ObservedAt
		if len(initial.Flows) != 0 {
			if !machineOutput {
				initialRows = make(map[string]*api.FlowRecord, len(initial.Flows))
				for i := range initial.Flows {
					f := &initial.Flows[i]
					initialRows[f.ID] = f
				}
			}
			if err := printEvent(api.ObserveStreamEvent{
				Type: "flow_snapshot", Timestamp: initial.ObservedAt, Generation: initial.Generation,
				Flows: initial.Flows,
			}); err != nil {
				return err
			}
		}
		return nil
	}

	// Live frames can already be queued when the initial REST page is read.
	coveredByInitial := func(flow api.FlowRecord) bool {
		initial := initialRows[flow.ID]
		if initial == nil {
			return false
		}
		if flow.UpdatedAt.Before(initial.UpdatedAt) || reflect.DeepEqual(*initial, flow) {
			return true
		}
		delete(initialRows, flow.ID)
		return false
	}

	// Snapshot events repair missing stream rows without reprinting the initial history.
	seen := make(map[string]time.Time)
	return followObserveEvents(cmd, remote, streamReq, reconnect, initialize, func(ev api.ObserveStreamEvent) error {
		if noInitial && watermark.IsZero() {
			watermark = ev.Timestamp
		}
		switch {
		case machineOutput:
			// Forward complete stream frames, including authoritative empty snapshots.
		case ev.Type == "flow_snapshot":
			ev.Flows = slices.DeleteFunc(ev.Flows, func(flow api.FlowRecord) bool {
				return !flow.UpdatedAt.After(watermark) || !flow.UpdatedAt.After(seen[flow.ID])
			})
			if ev.Timestamp.After(watermark) {
				watermark = ev.Timestamp
			}
			clear(seen)
			if len(ev.Flows) == 0 {
				return nil
			}
		case ev.Type == "flow_batch":
			ev.Flows = slices.DeleteFunc(ev.Flows, coveredByInitial)
			if len(ev.Flows) == 0 && len(ev.RemovedFlowIDs) == 0 {
				return nil
			}
			for _, f := range ev.Flows {
				if f.UpdatedAt.After(watermark) {
					if len(seen) >= 32768 {
						clear(seen)
					}
					if f.UpdatedAt.After(seen[f.ID]) {
						seen[f.ID] = f.UpdatedAt
					}
				}
			}
			for _, id := range ev.RemovedFlowIDs {
				delete(seen, id)
				delete(initialRows, id)
			}
		case ev.Type == "flow_open" || ev.Type == "flow_update" || ev.Type == "flow_close":
			if ev.Flow != nil && coveredByInitial(*ev.Flow) {
				return nil
			}
			if ev.Flow != nil && ev.Flow.UpdatedAt.After(watermark) {
				if len(seen) >= 32768 {
					clear(seen)
				}
				if ev.Flow.UpdatedAt.After(seen[ev.Flow.ID]) {
					seen[ev.Flow.ID] = ev.Flow.UpdatedAt
				}
			}
		case ev.Type == "flow_remove":
			delete(seen, ev.FlowID)
			delete(initialRows, ev.FlowID)
		}
		return printEvent(ev)
	})
}

func followObserveMetadata(cmd *cobra.Command, remote *apiclient.Client, req api.ObserveStreamRequest, reconnect bool, output string, theme clitable.Theme) error {
	w := cmd.OutOrStdout()
	return followObserveEvents(cmd, remote, req, reconnect, nil, func(event api.ObserveStreamEvent) error {
		switch {
		case output == "json" || output == "jsonl":
			return WriteJSON(w, event)
		case output == "dict" && event.DNS != nil:
			return printDNSDictItem(w, *event.DNS, theme)
		case output == "dict" && event.L7 != nil:
			return printL7Dict(w, &api.L7QueryResponse{Exchanges: []api.L7Exchange{*event.L7}}, theme)
		default:
			return printObserveStreamEvent(w, event, false, theme)
		}
	})
}

func retryObserveStream(err error) bool {
	if e, ok := errors.AsType[*apiclient.Error](err); ok {
		return e.StatusCode >= 500 || e.StatusCode == http.StatusRequestTimeout || e.StatusCode == http.StatusTooManyRequests
	}
	return errors.Is(err, apiclient.ErrStreamInterrupted) || errors.Is(err, io.EOF)
}

func followObserveEvents(cmd *cobra.Command, remote *apiclient.Client, req api.ObserveStreamRequest, reconnect bool, initialize func(context.Context, *apiclient.ObserveStream) error, render func(api.ObserveStreamEvent) error) error {
	ctx, stop := withInterruptContext(cmd.Context())
	defer stop()
	lastID := ""
	backoff := observeReconnectInitialBackoff
	for {
		stream, err := remote.StreamObserveWithLastID(ctx, req, lastID)
		if err == nil {
			if initialize != nil {
				// Open SSE before querying the initial page so events during the query are queued.
				if err = initialize(ctx, stream); err == nil {
					initialize = nil
				}
			}
			for err == nil {
				var event api.ObserveStreamEvent
				event, err = stream.Next()
				if err != nil {
					break
				}
				lastID = stream.LastEventID()
				backoff = observeReconnectInitialBackoff
				if err := render(event); err != nil {
					_ = stream.Close()
					return err
				}
			}
			_ = stream.Close()
		}
		if ctx.Err() != nil || (stream != nil && initialize == nil && !reconnect && errors.Is(err, io.EOF)) {
			return nil
		}
		if !reconnect || !retryObserveStream(err) {
			return err
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "Observe stream interrupted (%s); retrying in %s...\n", terminaltext.Compact(err.Error()), backoff)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, observeReconnectMaxBackoff)
	}
}

func newObserveFlowCommand(connection *Connection, raw *bool, colorMode *string) *cobra.Command {
	var withExplain, withBody bool
	var output string
	cmd := &cobra.Command{
		Use:          "flow FLOW-ID",
		Aliases:      []string{"show"},
		Short:        "Inspect a single flow with correlated DNS, DomainRegistry evidence, network context, keylog metadata, L7 exchanges, and related flows.",
		Example:      "  observe flow 42\n  observe show flow-42 --explain\n  observe flow 42 --json",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), *colorMode)
			if err != nil {
				return err
			}
			outMode, err := resolveObserveOutput(output, *raw, false, false)
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			resp, err := WithProgress(cmd, "Fetching flow "+args[0]+"...", func() (*api.FlowDetailResponse, error) {
				return remote.Flow(cmd.Context(), args[0])
			})
			if err != nil {
				return connection.wrapError(err)
			}
			var explainResp *api.FlowExplainResponse
			if withExplain {
				explainResp, err = remote.ExplainFlow(cmd.Context(), args[0], &api.FlowExplainRequest{Detail: "predicates"})
				if err != nil {
					return connection.wrapError(err)
				}
			}
			type flowL7Bundle struct {
				detail *api.L7ExchangeDetail
				body   *api.L7BodyResponse
			}
			var l7Bundles []flowL7Bundle
			var l7Bodies map[string]*api.L7BodyResponse
			if withBody && len(resp.L7Exchanges) > 0 {
				l7Bodies = make(map[string]*api.L7BodyResponse, len(resp.L7Exchanges))
				for _, ex := range resp.L7Exchanges {
					body, bodyErr := remote.L7Body(cmd.Context(), ex.ID)
					if bodyErr != nil {
						return fmt.Errorf("fetch body for exchange %s: %w", terminaltext.Compact(ex.ID), connection.wrapError(bodyErr))
					}
					if body != nil {
						l7Bodies[ex.ID] = body
					}
					if outMode != "json" && outMode != "jsonl" {
						detail, detailErr := remote.L7Exchange(cmd.Context(), ex.ID)
						if detailErr != nil {
							return fmt.Errorf("fetch detail for exchange %s: %w", terminaltext.Compact(ex.ID), connection.wrapError(detailErr))
						}
						l7Bundles = append(l7Bundles, flowL7Bundle{detail: detail, body: body})
					}
				}
			}
			if outMode == "json" || outMode == "jsonl" {
				if explainResp != nil || withBody {
					return WriteJSON(cmd.OutOrStdout(), struct {
						Detail   *api.FlowDetailResponse        `json:"detail"`
						Explain  *api.FlowExplainResponse       `json:"explain,omitempty"`
						L7Bodies map[string]*api.L7BodyResponse `json:"l7_bodies,omitempty"`
					}{Detail: resp, Explain: explainResp, L7Bodies: l7Bodies})
				}
				return WriteJSON(cmd.OutOrStdout(), resp)
			}
			if err := printFlowDetail(cmd.OutOrStdout(), resp, theme); err != nil {
				return err
			}
			for _, item := range l7Bundles {
				_, _ = io.WriteString(cmd.OutOrStdout(), "\n")
				if err := printL7Detail(cmd.OutOrStdout(), item.detail, item.body, theme); err != nil {
					return err
				}
			}
			if explainResp != nil {
				_, _ = io.WriteString(cmd.OutOrStdout(), "\n")
				return printFlowExplain(cmd.OutOrStdout(), explainResp, theme)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&withExplain, "explain", false, "Also run live routing Explain for this flow")
	cmd.Flags().BoolVar(&withBody, "body", false, "Also fetch and display L7 bodies for captured exchanges on this flow")
	cmd.Flags().StringVarP(&output, "output", "o", "auto", "Output format: table, dict, json")
	return cmd
}

func newObserveExplainCommand(connection *Connection, raw *bool, colorMode *string) *cobra.Command {
	var join, leave []string
	var detail string
	cmd := &cobra.Command{
		Use:          "explain FLOW-ID",
		Short:        "Explain an observed flow alongside its originally matched rule.",
		Example:      "  observe explain flow-42\n  observe explain flow-42 --join work",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), *colorMode)
			if err != nil {
				return err
			}
			req := &api.FlowExplainRequest{Detail: detail}
			if len(join)+len(leave) > 0 {
				req.Compare = &api.DiagnosticAssumptions{ClientSets: make(map[string]bool)}
				for _, name := range join {
					req.Compare.ClientSets[name] = true
				}
				for _, name := range leave {
					if req.Compare.ClientSets[name] {
						return fmt.Errorf("client set %q appears in both --join and --leave", name)
					}
					req.Compare.ClientSets[name] = false
				}
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			resp, err := WithProgress(cmd, "Explaining flow "+args[0]+"...", func() (*api.FlowExplainResponse, error) {
				return remote.ExplainFlow(cmd.Context(), args[0], req)
			})
			if err != nil {
				return connection.wrapError(err)
			}
			if *raw {
				return WriteJSON(cmd.OutOrStdout(), resp)
			}
			return printFlowExplain(cmd.OutOrStdout(), resp, theme)
		},
	}
	cmd.Flags().StringSliceVar(&join, "join", nil, "Compare with membership in these client sets")
	cmd.Flags().StringSliceVar(&leave, "leave", nil, "Compare without membership in these client sets")
	cmd.Flags().StringVar(&detail, "detail", "predicates", "Trace detail level: rules or predicates")
	return cmd
}

func printFlowQueryResponse(w io.Writer, resp *api.FlowQueryResponse, outMode string, theme clitable.Theme) error {
	switch outMode {
	case "json":
		return WriteJSON(w, resp)
	case "jsonl":
		for _, f := range resp.Flows {
			if err := writeJSONLItem(w, f); err != nil {
				return err
			}
		}
		return nil
	case "compact":
		if len(resp.Flows) == 0 {
			_, err := fmt.Fprintln(w, theme.Dim("No matching flows."))
			return err
		}
		for _, f := range resp.Flows {
			ts := f.UpdatedAt
			if ts.IsZero() {
				ts = f.StartedAt
			}
			if err := printObserveStreamEvent(w, api.ObserveStreamEvent{
				Type: "flow_update", Timestamp: ts, Flow: &f,
			}, false, theme); err != nil {
				return err
			}
		}
		return nil
	case "dict":
		if len(resp.Flows) == 0 {
			_, err := fmt.Fprintln(w, theme.Dim("No matching flows."))
			return err
		}
		for i, f := range resp.Flows {
			if i > 0 {
				if _, err := fmt.Fprintln(w, theme.Dim(strings.Repeat("─", 48))); err != nil {
					return err
				}
			}
			if err := printFlowDict(w, f, theme); err != nil {
				return err
			}
		}
		return nil
	default:
		return printFlowTable(w, resp, outMode == "wide", theme)
	}
}

func formatFlowInterfaces(f api.FlowRecord) string {
	inIf := terminaltext.Compact(cmp.Or(f.IngressInterface, f.Interface))
	if f.BridgePort != "" {
		port := terminaltext.Compact(f.BridgePort)
		if f.BridgeVLAN > 0 {
			port = fmt.Sprintf("%s.%d", port, f.BridgeVLAN)
		}
		if inIf != "" && inIf != port {
			inIf += "/" + port
		} else {
			inIf = port
		}
	}
	outIf := terminaltext.Compact(f.EgressInterface)
	switch {
	case inIf != "" && outIf != "":
		return inIf + "->" + outIf
	case inIf != "":
		return inIf
	case outIf != "":
		return "->" + outIf
	default:
		return "-"
	}
}

func formatFlowDirectionShort(dir string) string {
	switch dir {
	case "inbound":
		return "IN"
	case "outbound":
		return "OUT"
	default:
		return "-"
	}
}

func printFlowDict(w io.Writer, f api.FlowRecord, theme clitable.Theme) error {
	ts := f.UpdatedAt
	if ts.IsZero() {
		ts = f.StartedAt
	}
	pairs := [][2]string{
		{"TIMESTAMP", ts.Format(time.RFC3339)},
		{"FLOW_ID", terminaltext.Compact(f.ID)},
		{"STATE", fmt.Sprintf("%s (%s · %s)", terminaltext.Compact(f.State), terminaltext.Compact(f.Protocol), terminaltext.Compact(f.Datapath))},
	}
	if f.Direction != "" {
		pairs = append(pairs, [2]string{"DIRECTION", terminaltext.Compact(f.Direction)})
	}
	pairs = append(pairs,
		[2]string{"SOURCE", fmt.Sprintf("%s:%d (%s)", terminaltext.Compact(f.SourceIP), f.SourcePort, formatFlowSource(f))},
		[2]string{"DESTINATION", fmt.Sprintf("%s:%d (%s)", terminaltext.Compact(f.DestIP), f.DestPort, formatFlowDest(f))},
		[2]string{"VERDICT", formatFlowVerdict(f, theme)},
		[2]string{"TRAFFIC", fmt.Sprintf("↑%s ↓%s (%s)", formatBytes(f.UploadBytes), formatBytes(f.DownloadBytes), formatDurationMS(f.DurationMS))},
	)
	if iface := formatFlowInterfaces(f); iface != "-" {
		pairs = append(pairs, [2]string{"INTERFACES", iface})
	}
	if f.NATDestIP != "" {
		natDst := terminaltext.Compact(f.NATDestIP)
		if f.NATDestPort > 0 {
			natDst = fmt.Sprintf("%s:%d", natDst, f.NATDestPort)
		}
		pairs = append(pairs, [2]string{"DNAT", fmt.Sprintf("%s -> %s:%d", natDst, terminaltext.Compact(f.DestIP), f.DestPort)})
	}
	if f.ProcessName != "" {
		pairs = append(pairs, [2]string{"PROCESS", fmt.Sprintf("%s (pid %d)", terminaltext.Compact(f.ProcessName), f.PID)})
	}
	if f.Rule != nil && f.Rule.Expression != "" {
		pairs = append(pairs, [2]string{"RULE", terminaltext.Compact(f.Rule.Expression)})
	}
	if f.MITM || f.L7Protocol != "" || f.HasKeylog || f.TLSVersion != "" {
		tlsInfo := ""
		if f.TLSVersion != "" {
			tlsInfo = " tls=" + terminaltext.Compact(f.TLSVersion)
			if f.TLSCipher != "" {
				tlsInfo += "/" + terminaltext.Compact(f.TLSCipher)
			}
		}
		pairs = append(pairs, [2]string{"L7/TLS", fmt.Sprintf("mitm=%v l7=%s keylog=%v%s", f.MITM, cmp.Or(terminaltext.Compact(f.L7Protocol), "-"), f.HasKeylog, tlsInfo)})
	}
	if f.DialMS > 0 || f.DNSMS > 0 || f.TTFBMS > 0 {
		pairs = append(pairs, [2]string{"LATENCY", fmt.Sprintf("dns=%.1fms dial=%.1fms ttfb=%.1fms", f.DNSMS, f.DialMS, f.TTFBMS)})
	}
	if f.CloseReason != "" {
		pairs = append(pairs, [2]string{"CLOSE_REASON", terminaltext.Compact(f.CloseReason)})
	}
	if f.Error != "" {
		pairs = append(pairs, [2]string{"ERROR", theme.Error(terminaltext.Compact(f.Error))})
	}
	_, err := fmt.Fprintln(w, theme.KV(pairs))
	return err
}

func printObserveStreamEventDict(w io.Writer, ev api.ObserveStreamEvent, theme clitable.Theme) error {
	switch ev.Type {
	case "flow_open", "flow_update", "flow_close":
		if ev.Flow == nil {
			return nil
		}
		if _, err := fmt.Fprintf(w, "%s %s\n", theme.Dim(ev.Timestamp.Format("15:04:05")), theme.Bold(strings.ToUpper(strings.TrimPrefix(ev.Type, "flow_")))); err != nil {
			return err
		}
		return printFlowDict(w, *ev.Flow, theme)
	case "flow_snapshot", "flow_batch":
		for _, f := range ev.Flows {
			if err := printFlowDict(w, f, theme); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(w, theme.Dim(strings.Repeat("─", 48))); err != nil {
				return err
			}
		}
		return nil
	default:
		return printObserveStreamEvent(w, ev, false, theme)
	}
}

func printFlowTable(w io.Writer, resp *api.FlowQueryResponse, wide bool, theme clitable.Theme) error {
	if len(resp.Flows) == 0 {
		_, err := fmt.Fprintln(w, theme.Dim("No matching flows."))
		return err
	}
	header := table.Row{"TIME", "SOURCE", "DESTINATION", "PROTO", "VERDICT", "TRAFFIC", "DUR"}
	if wide {
		header = table.Row{"ID", "TIME", "DIR", "SOURCE", "PROCESS", "DESTINATION", "GEO", "PROTO", "PATH", "IFACE", "VERDICT", "RULE", "TRAFFIC", "DUR"}
	}
	rows := make([]table.Row, 0, len(resp.Flows))
	for _, f := range resp.Flows {
		rows = append(rows, flowTableRow(f, wide, theme))
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Generation %d · %d flows (%d active)\n", resp.Generation, resp.Total, resp.Active)
	fmt.Fprintln(&out, theme.Table(header, rows))
	_, err := io.WriteString(w, out.String())
	return err
}

func printObserveStreamEvent(w io.Writer, ev api.ObserveStreamEvent, wide bool, theme clitable.Theme) error {
	switch ev.Type {
	case "flow_remove":
		_, err := fmt.Fprintf(w, "%s REMOVE %s (no longer matches)\n", ev.Timestamp.Format("15:04:05"), terminaltext.Compact(ev.FlowID))
		return err
	case "flow_open", "flow_update", "flow_close":
		if ev.Flow == nil {
			return nil
		}
		f := *ev.Flow
		tag := strings.TrimPrefix(ev.Type, "flow_")
		line := fmt.Sprintf("%s %-6s %-22s -> %-28s %-4s %-18s %s/%s",
			ev.Timestamp.Format("15:04:05"),
			strings.ToUpper(tag),
			formatFlowSource(f),
			formatFlowDest(f),
			terminaltext.Compact(f.Protocol),
			formatFlowVerdict(f, theme),
			formatBytes(f.UploadBytes),
			formatBytes(f.DownloadBytes),
		)
		if wide {
			meta := f.ID + " " + f.Datapath
			if f.Direction != "" {
				meta += " " + f.Direction
			}
			if iface := formatFlowInterfaces(f); iface != "-" {
				meta += " " + iface
			}
			line += fmt.Sprintf(" [%s]", terminaltext.Compact(meta))
		}
		_, err := fmt.Fprintln(w, line)
		return err
	case "flow_snapshot", "flow_batch":
		for _, f := range ev.Flows {
			if err := printObserveStreamEvent(w, api.ObserveStreamEvent{
				Seq:       ev.Seq,
				Type:      "flow_update",
				Timestamp: ev.Timestamp,
				Flow:      &f,
			}, wide, theme); err != nil {
				return err
			}
		}
		for _, id := range ev.RemovedFlowIDs {
			if err := printObserveStreamEvent(w, api.ObserveStreamEvent{
				Seq:       ev.Seq,
				Type:      "flow_remove",
				Timestamp: ev.Timestamp,
				FlowID:    id,
			}, wide, theme); err != nil {
				return err
			}
		}
		return nil
	case "l7":
		if ev.L7 == nil {
			return nil
		}
		ex := *ev.L7
		statusText := formatL7Status(ex.Status, ex.Outcome, theme)
		_, err := fmt.Fprintf(w, "%s L7     %-6s %-6s %-7s %-36s %s (%.1fms)\n",
			ev.Timestamp.Format("15:04:05"),
			terminaltext.Compact(ex.Method),
			statusText,
			terminaltext.Compact(ex.Protocol),
			terminaltext.Compact(ex.Host+ex.Path),
			formatBytes(uint64(max(0, ex.ResponseBytes))),
			ex.DurationMS,
		)
		return err
	case "dns":
		if ev.DNS == nil {
			return nil
		}
		q := *ev.DNS
		ans := strings.Join(q.AnswerIPs, ",")
		if ans == "" && len(q.Answers) > 0 {
			ans = q.Answers[0].Value
		}
		if ans == "" {
			ans = cmp.Or(q.Error, "-")
		}
		_, err := fmt.Fprintf(w, "%s DNS    %-18s %-28s %-6s %-8s %-22s %s (%.1fms)\n",
			ev.Timestamp.Format("15:04:05"),
			cmp.Or(terminaltext.Compact(q.Hostname), terminaltext.Compact(q.ClientIP), "-"),
			terminaltext.Compact(q.QName),
			terminaltext.Compact(q.QType),
			terminaltext.Compact(q.RCode),
			terminaltext.Compact(ans),
			terminaltext.Compact(cmp.Or(q.Upstream, q.Protocol)),
			q.DurationMS,
		)
		return err
	case "reload":
		_, err := fmt.Fprintf(w, "%s %s\n", ev.Timestamp.Format("15:04:05"), theme.Warn(fmt.Sprintf("reloaded (generation %d)", ev.Generation)))
		return err
	case "dropped":
		_, err := fmt.Fprintf(w, "%s %s\n", ev.Timestamp.Format("15:04:05"), theme.Warn(fmt.Sprintf("dropped %d events", ev.Dropped)))
		return err
	default:
		return nil
	}
}

func flowTableRow(f api.FlowRecord, wide bool, theme clitable.Theme) table.Row {
	ts := f.UpdatedAt.Format("15:04:05")
	if f.UpdatedAt.IsZero() && !f.StartedAt.IsZero() {
		ts = f.StartedAt.Format("15:04:05")
	}
	src := formatFlowSource(f)
	dst := formatFlowDest(f)
	traffic := fmt.Sprintf("↑%s ↓%s", formatBytes(f.UploadBytes), formatBytes(f.DownloadBytes))
	dur := formatDurationMS(f.DurationMS)
	verdict := formatFlowVerdict(f, theme)
	if !wide {
		return table.Row{ts, src, dst, terminaltext.Compact(f.Protocol), verdict, traffic, dur}
	}
	geo := "-"
	if f.DestGeo != nil && f.DestGeo.CountryCode != "" {
		geo = terminaltext.Compact(f.DestGeo.CountryCode)
	}
	rule := "-"
	if f.Rule != nil && f.Rule.Expression != "" {
		rule = terminaltext.Compact(f.Rule.Expression)
	}
	proc := cmp.Or(terminaltext.Compact(f.ProcessName), "-")
	return table.Row{terminaltext.Compact(f.ID), ts, formatFlowDirectionShort(f.Direction), src, proc, dst, geo, terminaltext.Compact(f.Protocol), terminaltext.Compact(f.Datapath), formatFlowInterfaces(f), verdict, rule, traffic, dur}
}

func formatFlowSource(f api.FlowRecord) string {
	host := cmp.Or(terminaltext.Compact(f.Hostname), terminaltext.Compact(f.SourceIP))
	if f.ProcessName != "" {
		return fmt.Sprintf("%s (%s)", host, terminaltext.Compact(f.ProcessName))
	}
	return host
}

func formatFlowDest(f api.FlowRecord) string {
	host := cmp.Or(terminaltext.Compact(f.Domain), terminaltext.Compact(f.SNI), terminaltext.Compact(f.DestIP))
	if f.DestPort > 0 {
		host = fmt.Sprintf("%s:%d", host, f.DestPort)
	}
	if f.DestGeo != nil && f.DestGeo.CountryCode != "" {
		host += " [" + terminaltext.Compact(f.DestGeo.CountryCode) + "]"
	}
	return host
}

func formatFlowVerdict(f api.FlowRecord, theme clitable.Theme) string {
	label := terminaltext.Compact(f.Verdict)
	if f.Direction == "inbound" {
		label = "in/" + label
	}
	if f.Outbound != "" && f.Outbound != f.Verdict {
		label += " " + terminaltext.Compact(f.Outbound)
	}
	if f.NodeName != "" {
		label += "/" + terminaltext.Compact(f.NodeName)
	}
	switch f.Verdict {
	case "direct":
		return theme.OK(label)
	case "block":
		return theme.Error(label)
	case "proxy":
		return theme.Accent(label)
	case "mitm":
		return theme.Warn(label)
	default:
		return label
	}
}

func printFlowDetail(w io.Writer, resp *api.FlowDetailResponse, theme clitable.Theme) error {
	var out strings.Builder
	f := resp.Flow
	fmt.Fprintf(&out, "%s\n", theme.Section("Observed Flow "+terminaltext.Compact(f.ID)))
	pairs := [][2]string{
		{"State", fmt.Sprintf("%s (%s · %s)", terminaltext.Compact(f.State), terminaltext.Compact(f.Protocol), terminaltext.Compact(f.Datapath))},
	}
	if f.Direction != "" {
		pairs = append(pairs, [2]string{"Direction", terminaltext.Compact(f.Direction)})
	}
	pairs = append(pairs,
		[2]string{"Source", formatFlowSource(f)},
		[2]string{"Destination", formatFlowDest(f)},
		[2]string{"Verdict", formatFlowVerdict(f, theme)},
		[2]string{"Traffic", fmt.Sprintf("↑%s ↓%s (%s)", formatBytes(f.UploadBytes), formatBytes(f.DownloadBytes), formatDurationMS(f.DurationMS))},
	)
	if iface := formatFlowInterfaces(f); iface != "-" {
		pairs = append(pairs, [2]string{"Interfaces", iface})
	}
	if f.NATDestIP != "" {
		natDst := terminaltext.Compact(f.NATDestIP)
		if f.NATDestPort > 0 {
			natDst = fmt.Sprintf("%s:%d", natDst, f.NATDestPort)
		}
		pairs = append(pairs, [2]string{"DNAT Original", natDst})
	}
	if f.Rule != nil && f.Rule.Expression != "" {
		pairs = append(pairs, [2]string{"Rule", fmt.Sprintf("%s (gen %d)", terminaltext.Compact(f.Rule.Expression), f.Rule.Generation)})
	}
	if f.DNSCount > 0 {
		pairs = append(pairs, [2]string{"DNS Summary", fmt.Sprintf("%d matched · %s · %s", f.DNSCount, cmp.Or(terminaltext.Compact(f.DNSRCode), "-"), cmp.Or(terminaltext.Compact(f.DNSUpstream), "-"))})
	}
	if f.DialMS > 0 || f.DNSMS > 0 || f.TTFBMS > 0 {
		pairs = append(pairs, [2]string{"Latencies", fmt.Sprintf("dns %.1fms · dial %.1fms · ttfb %.1fms", f.DNSMS, f.DialMS, f.TTFBMS)})
	}
	if f.TLSVersion != "" || f.ALPN != "" {
		pairs = append(pairs, [2]string{"TLS", fmt.Sprintf("%s · %s · alpn=%s", cmp.Or(terminaltext.Compact(f.TLSVersion), "-"), cmp.Or(terminaltext.Compact(f.TLSCipher), "-"), cmp.Or(terminaltext.Compact(f.ALPN), "-"))})
	}
	if f.Error != "" {
		pairs = append(pairs, [2]string{"Error", theme.Error(terminaltext.Compact(f.Error))})
	}
	fmt.Fprintln(&out, theme.KV(pairs))

	if resp.Network != nil {
		n := resp.Network
		netPairs := [][2]string{
			{"Origin / IP", fmt.Sprintf("%s · IPv%d", cmp.Or(terminaltext.Compact(n.Origin), "-"), n.IPVersion)},
		}
		if n.Direction != "" {
			netPairs = append(netPairs, [2]string{"Direction", terminaltext.Compact(n.Direction)})
		}
		if n.InInterface != "" || n.IfIndex > 0 {
			netPairs = append(netPairs, [2]string{"Ingress Interface", fmt.Sprintf("%s (ifindex %d)", cmp.Or(terminaltext.Compact(n.InInterface), "-"), n.IfIndex)})
		}
		if n.PhysInInterface != "" || n.PhysInIf > 0 {
			netPairs = append(netPairs, [2]string{"Phys Interface", fmt.Sprintf("%s (physinif %d)", cmp.Or(terminaltext.Compact(n.PhysInInterface), "-"), n.PhysInIf)})
		}
		if n.BridgePort != "" || n.BridgePortIfIndex > 0 {
			bp := fmt.Sprintf("%s (ifindex %d)", cmp.Or(terminaltext.Compact(n.BridgePort), "-"), n.BridgePortIfIndex)
			if n.BridgeVLAN > 0 {
				bp += fmt.Sprintf(" · vlan %d", n.BridgeVLAN)
			}
			netPairs = append(netPairs, [2]string{"Bridge Port", bp})
		}
		if n.EgressInterface != "" || n.EgressIfIndex > 0 {
			netPairs = append(netPairs, [2]string{"Egress Interface", fmt.Sprintf("%s (ifindex %d)", cmp.Or(terminaltext.Compact(n.EgressInterface), "-"), n.EgressIfIndex)})
		}
		if n.NATDestIP != "" {
			natDst := terminaltext.Compact(n.NATDestIP)
			if n.NATDestPort > 0 {
				natDst = fmt.Sprintf("%s:%d", natDst, n.NATDestPort)
			}
			netPairs = append(netPairs, [2]string{"DNAT Original", natDst})
		}
		if n.Mark > 0 || n.DSCP > 0 {
			netPairs = append(netPairs, [2]string{"Mark / DSCP", fmt.Sprintf("0x%x / %d", n.Mark, n.DSCP)})
		}
		if n.DialTarget != "" {
			netPairs = append(netPairs, [2]string{"Dial Target", terminaltext.Compact(n.DialTarget)})
		}
		if n.OriginalOutbound != "" {
			fo := n.OriginalOutbound
			if n.Failover {
				fo += " (failover)"
			}
			netPairs = append(netPairs, [2]string{"Original Outbound", terminaltext.Compact(fo)})
		}
		fmt.Fprintf(&out, "\n%s\n", theme.Section("Network Context"))
		fmt.Fprintln(&out, theme.KV(netPairs))
	}

	if len(resp.DNSQueries) > 0 {
		fmt.Fprintf(&out, "\n%s\n", theme.Section("Correlated DNS Queries"))
		rows := make([]table.Row, 0, len(resp.DNSQueries))
		for _, q := range resp.DNSQueries {
			rows = append(rows, dnsTableRow(q))
		}
		fmt.Fprintln(&out, theme.Table(table.Row{"TIME", "CLIENT", "QNAME", "TYPE", "RCODE", "ANSWERS", "UPSTREAM", "DUR"}, rows))
	}

	if len(resp.DomainEvidence) > 0 {
		fmt.Fprintf(&out, "\n%s\n", theme.Section("Domain Registry Evidence"))
		rows := make([]table.Row, 0, len(resp.DomainEvidence))
		for _, ev := range resp.DomainEvidence {
			state := "active"
			if ev.Stale {
				state = "stale"
			}
			rows = append(rows, table.Row{
				terminaltext.Compact(ev.Domain),
				terminaltext.Compact(ev.IP),
				fmt.Sprintf("%ds", ev.TTLSeconds),
				state,
				terminaltext.Compact(strings.Join(ev.Sources, ",")),
				ev.LastSeen.Format("15:04:05"),
			})
		}
		fmt.Fprintln(&out, theme.Table(table.Row{"DOMAIN", "IP", "TTL", "STATE", "SOURCES", "LAST SEEN"}, rows))
	}

	if resp.Keylog != nil && resp.Keylog.Available {
		fmt.Fprintf(&out, "\n%s\n", theme.Section("TLS Keylog Metadata"))
		klPairs := [][2]string{
			{"Handshakes", strconv.Itoa(resp.Keylog.HandshakeCount)},
			{"Legs", cmp.Or(terminaltext.Compact(strings.Join(resp.Keylog.Legs, ", ")), "-")},
			{"Client Randoms", cmp.Or(terminaltext.Compact(strings.Join(resp.Keylog.ClientRandoms, ", ")), "-")},
		}
		fmt.Fprintln(&out, theme.KV(klPairs))
	}

	if len(resp.L7Exchanges) > 0 {
		fmt.Fprintf(&out, "\n%s\n", theme.Section("L7 Exchanges"))
		if err := printL7Table(&out, &api.L7QueryResponse{Exchanges: resp.L7Exchanges}, theme); err != nil {
			return err
		}
	}

	if len(resp.RelatedFlows) > 0 {
		fmt.Fprintf(&out, "\n%s\n", theme.Section("Related Flows"))
		rows := make([]table.Row, 0, len(resp.RelatedFlows))
		for _, rf := range resp.RelatedFlows {
			rows = append(rows, flowTableRow(rf, false, theme))
		}
		fmt.Fprintln(&out, theme.Table(table.Row{"TIME", "SOURCE", "DESTINATION", "PROTO", "VERDICT", "TRAFFIC", "DUR"}, rows))
	}

	_, err := io.WriteString(w, out.String())
	return err
}

func printFlowExplain(w io.Writer, resp *api.FlowExplainResponse, theme clitable.Theme) error {
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n", theme.Section("Observed Flow "+terminaltext.Compact(resp.FlowID)))
	pairs := [][2]string{
		{"Source", formatFlowSource(resp.Flow)},
		{"Destination", formatFlowDest(resp.Flow)},
		{"Protocol", fmt.Sprintf("%s (%s)", terminaltext.Compact(resp.Flow.Protocol), terminaltext.Compact(resp.Flow.Datapath))},
		{"Verdict", formatFlowVerdict(resp.Flow, theme)},
		{"Generation", fmt.Sprintf("captured %d · current %d", resp.OriginalGeneration, resp.CurrentGeneration)},
	}
	if resp.OriginalRule != nil && resp.OriginalRule.Expression != "" {
		pairs = append(pairs, [2]string{"Original rule", terminaltext.Compact(resp.OriginalRule.Expression)})
	}
	fmt.Fprintln(&out, theme.KV(pairs))
	if resp.Drifted {
		fmt.Fprintln(&out, theme.Warn("Configuration changed since this flow was captured; live replay reflects current rules."))
	}
	if len(resp.L7PluginSteps) > 0 {
		fmt.Fprintf(&out, "\n%s\n", theme.Section("L7 Plugin Steps"))
		rows := make([]table.Row, 0, len(resp.L7PluginSteps))
		for _, step := range resp.L7PluginSteps {
			rows = append(rows, table.Row{
				terminaltext.Compact(step.InstanceID),
				terminaltext.Compact(step.Type),
				terminaltext.Compact(step.Action),
				fmt.Sprintf("%.1fms", step.DurationMS),
				terminaltext.Compact(cmp.Or(step.RewrittenURL, step.Error, "-")),
			})
		}
		fmt.Fprintln(&out, theme.Table(table.Row{"INSTANCE", "TYPE", "ACTION", "DUR", "DETAIL"}, rows))
	}
	if _, err := io.WriteString(w, out.String()); err != nil {
		return err
	}
	if resp.Explain != nil {
		if _, err := io.WriteString(w, "\n"); err != nil {
			return err
		}
		return printExplanation(w, resp.Explain, theme)
	}
	return nil
}
