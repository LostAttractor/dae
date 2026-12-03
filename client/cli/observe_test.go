// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/spf13/cobra"
)

func TestObserveCLIFlowsQueryAndStream(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	sampleFlow := api.FlowRecord{
		ID: "flow-42", FlowID: 42, State: "active", Datapath: "userspace", Verdict: "proxy",
		Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now, DurationMS: 1250,
		SourceIP: "192.0.2.10", SourcePort: 50000, DestIP: "198.51.100.1", DestPort: 443,
		Domain: "example.com", Hostname: "laptop", ProcessName: "curl",
		Outbound: "proxy", NodeName: "hk-01",
		DestGeo:       &api.GeoLocation{CountryCode: "US"},
		Rule:          &api.FlowRuleAttribution{Generation: 5, Expression: "domain(example.com) -> proxy"},
		UploadBytes:   2048,
		DownloadBytes: 8192,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			t.Errorf("forbidden query params on %s: %s", r.URL.Path, r.URL.RawQuery)
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/moon/flows/query":
			var req api.FlowQueryRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil {
				t.Fatal(err)
			}
			if req.Filter.Expr != "verdict(proxy)" || len(req.Filter.Countries) != 1 || req.Filter.Countries[0] != "US" {
				t.Errorf("unexpected flow filter: %+v", req.Filter)
			}
			_ = json.MarshalWrite(w, api.FlowQueryResponse{
				Schema: api.ObserveSchemaVersion, Generation: 5, ObservedAt: now,
				Total: 1, Active: 1, Flows: []api.FlowRecord{sampleFlow},
			})
		case "POST /api/moon/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			ev, _ := json.Marshal(api.ObserveStreamEvent{
				Seq: 1, Type: "flow_open", Timestamp: now, Flow: &sampleFlow,
			})
			_, _ = io.WriteString(w, "id: 1\ndata: "+string(ev)+"\n\n")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	// Query mode (--wide)
	cmd := NewObserveCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"flows", "--api", server.URL, "-e", "verdict(proxy)", "--country", "US", "--wide", "--color", "never"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"flow-42", "example.com:443 [US]", "proxy/hk-01", "domain(example.com) -> proxy"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("flows output missing %q:\n%s", want, out.String())
		}
	}

	// Follow SSE streaming mode
	out.Reset()
	cmd = NewObserveCommand()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"-f", "--reconnect=false", "--no-initial", "--api", server.URL, "-e", "verdict(proxy)", "--country", "US", "--color", "never"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "OPEN") || !strings.Contains(out.String(), "example.com:443 [US]") {
		t.Fatalf("follow output unexpected:\n%s", out.String())
	}
}

func TestObserveCLIFollowPrintsInitialPageAndNewSnapshotRecords(t *testing.T) {
	now := time.Now()
	old := api.FlowRecord{ID: "1", Domain: "initial.example", UpdatedAt: now.Add(-time.Second)}
	unselected := api.FlowRecord{ID: "2", Domain: "unselected.example", UpdatedAt: now.Add(-time.Second)}
	live := api.FlowRecord{ID: "3", Domain: "live.example", UpdatedAt: now.Add(time.Second)}
	repaired := api.FlowRecord{ID: "4", Domain: "repaired.example", UpdatedAt: now.Add(time.Second)}
	corrected := old
	corrected.Domain = "corrected.example"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/moon/flows/query":
			var req api.FlowQueryRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil {
				t.Error(err)
			}
			if req.Filter.Window != "15m" || req.SortBy != "bytes" || req.Order != "asc" || req.Limit != 1 {
				t.Errorf("initial page request = %+v", req)
			}
			_ = json.MarshalWrite(w, api.FlowQueryResponse{
				Schema: api.ObserveSchemaVersion, ObservedAt: now, Flows: []api.FlowRecord{old},
			})
		case "/api/moon/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			for _, event := range []api.ObserveStreamEvent{
				{Type: "flow_snapshot", Timestamp: now, Flows: []api.FlowRecord{old, unselected}},
				{Type: "flow_open", Timestamp: old.UpdatedAt, Flow: &old},
				{Type: "flow_batch", Timestamp: now.Add(time.Second), Flows: []api.FlowRecord{old, live}},
				{Type: "flow_update", Timestamp: now.Add(time.Second), Flow: &corrected},
				{Type: "flow_snapshot", Timestamp: now.Add(2 * time.Second), Flows: []api.FlowRecord{old, live, repaired}},
				{Type: "flow_snapshot", Timestamp: now.Add(3 * time.Second), Flows: []api.FlowRecord{old, live, repaired}},
				{Type: "flow_remove", Timestamp: now.Add(4 * time.Second), FlowID: old.ID},
				{Type: "flow_snapshot", Timestamp: now.Add(5 * time.Second)},
			} {
				data, _ := json.Marshal(event)
				_, _ = io.WriteString(w, "data: "+string(data)+"\n\n")
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	cmd := NewObserveCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"-f", "--reconnect=false", "--api", server.URL, "--color", "never", "--window", "15m", "--limit", "1", "--sort", "bytes", "--order", "asc"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"initial.example", "live.example", "repaired.example", "corrected.example"} {
		if count := strings.Count(out.String(), domain); count != 1 {
			t.Errorf("expected one row for %s, got %d:\n%s", domain, count, out.String())
		}
	}
	if strings.Contains(out.String(), "unselected.example") {
		t.Fatalf("snapshot bypassed initial limit:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "REMOVE 1 (no longer matches)") {
		t.Fatalf("missing removal of the reattributed flow:\n%s", out.String())
	}

}

func TestObserveCLIFollowPreservesReconnectSnapshots(t *testing.T) {
	now := time.Now()
	a := api.FlowRecord{ID: "a", State: "active", UpdatedAt: now}
	b := api.FlowRecord{ID: "b", State: "active", UpdatedAt: now.Add(time.Second)}
	for _, mode := range []string{"json", "jsonl"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/moon/flows/query" {
					_ = json.MarshalWrite(w, api.FlowQueryResponse{Schema: api.ObserveSchemaVersion, ObservedAt: now, Flows: []api.FlowRecord{a}})
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				send := func(id string, at time.Time, rows ...api.FlowRecord) {
					data, err := json.Marshal(api.ObserveStreamEvent{Type: "flow_snapshot", Timestamp: at, ActiveComplete: true, Flows: rows})
					if err != nil {
						t.Error(err)
						return
					}
					_, _ = io.WriteString(w, "id: "+id+"\ndata: "+string(data)+"\n\n")
				}
				switch id := r.Header.Get("Last-Event-ID"); id {
				case "":
					send("1", now, a)
				case "1":
					send("2", b.UpdatedAt, a, b)
					send("3", b.UpdatedAt.Add(time.Second))
				case "3":
					cancel()
				default:
					t.Errorf("unexpected resume ID %q", id)
					cancel()
				}
			}))
			defer server.Close()
			cmd := NewObserveCommand()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"flows", "-f", "-o", mode, "--api", server.URL})
			if err := cmd.ExecuteContext(ctx); err != nil {
				t.Fatal(err)
			}
			var snapshots [][]string
			for line := range bytes.Lines(out.Bytes()) {
				var event api.ObserveStreamEvent
				if err := json.Unmarshal(line, &event); err != nil {
					t.Fatal(err)
				}
				if event.ActiveComplete {
					var ids []string
					for _, row := range event.Flows {
						ids = append(ids, row.ID)
					}
					snapshots = append(snapshots, ids)
				}
			}
			if len(snapshots) != 3 || !slices.Equal(snapshots[0], []string{"a"}) || !slices.Equal(snapshots[1], []string{"a", "b"}) || len(snapshots[2]) != 0 {
				t.Fatalf("complete snapshots = %v", snapshots)
			}
		})
	}
}

func TestObserveCLIExportTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/moon/flows/export" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		_, _ = io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "last\n")
	}))
	defer server.Close()
	for _, explicit := range []bool{false, true} {
		cmd := NewObserveCommand()
		// Shorten the default without marking the Cobra flag as supplied.
		if err := cmd.PersistentFlags().Lookup("timeout").Value.Set("1ns"); err != nil {
			t.Fatal(err)
		}
		args := []string{"export", "flows", "--api", server.URL}
		if explicit {
			args = append(args, "--timeout=1ns")
		}
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		err := cmd.Execute()
		if explicit {
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("explicit export deadline: %v", err)
			}
		} else if err != nil || out.String() != "first\nlast\n" {
			t.Fatalf("default export: %q, %v", out.String(), err)
		}
	}
}

func TestObserveCLIStatsTopologyExplainInspectKeylog(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /api/moon/stats":
			_ = json.MarshalWrite(w, api.ObserveStatsResponse{
				Schema: api.ObserveSchemaVersion, Generation: 5, Window: "15m", StepSeconds: 10, ObservedAt: now,
				Summary: api.ObserveStatsSummary{ActiveConnections: 3, TotalFlows: 10, ProxyFlows: 7, DirectFlows: 3, Countries: 1},
				Geo:     []api.ObserveGeoStat{{CountryCode: "JP", CountryName: "Japan", Flows: 7, ProxyFlows: 7, UploadBytes: 1024, DownloadBytes: 4096}},
			})
		case "POST /api/moon/topology":
			_ = json.MarshalWrite(w, api.TopologyResponse{
				Schema: api.ObserveSchemaVersion, Generation: 5, Window: "1m", ObservedAt: now,
				Nodes: []api.TopologyNode{{ID: "src:laptop", Column: "source", Kind: "device", Label: "laptop", ActiveFlows: 2, TotalFlows: 5}},
				Edges: []api.TopologyEdge{{ID: "e1", Source: "src:laptop", Target: "out:proxy", Verdict: "proxy", ActiveFlows: 2}},
			})
		case "POST /api/moon/flows/flow-42/explain":
			_ = json.MarshalWrite(w, api.FlowExplainResponse{
				Schema: api.ObserveSchemaVersion, FlowID: "flow-42", OriginalGeneration: 4, CurrentGeneration: 5, Drifted: true,
				OriginalRule: &api.FlowRuleAttribution{Generation: 4, Expression: "domain(example.com) -> proxy"},
				Flow: api.FlowRecord{
					ID: "flow-42", FlowID: 42, State: "closed", Datapath: "mitm", Verdict: "proxy",
					Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now,
					SourceIP: "192.0.2.10", SourcePort: 50000, DestIP: "198.51.100.1", DestPort: 443, Domain: "example.com",
				},
				L7PluginSteps: []api.L7PluginStep{{InstanceID: "surge", Type: "surge", Action: "rewrite", DurationMS: 1.5, RewrittenURL: "https://rewritten.example.com/"}},
				Explain: &api.ExplainResponse{
					Schema: api.DiagnosticsSchemaVersion, Generation: 5, ObservedAt: now,
					Current: api.ExplainResult{Decision: api.ExplainDecision{Complete: true, Verdict: "userspace", Outbound: "proxy"}},
				},
			})
		case "PUT /api/moon/inspect":
			var cfg api.InspectConfig
			if err := json.UnmarshalRead(r.Body, &cfg); err != nil {
				t.Fatal(err)
			}
			_ = json.MarshalWrite(w, api.InspectStatus{
				Schema: api.ObserveSchemaVersion, MITMEnabled: true, Active: cfg.Enabled, Config: cfg,
			})
		case "PUT /api/moon/keylog":
			_ = json.MarshalWrite(w, api.KeylogStatus{
				Schema: api.ObserveSchemaVersion, Enabled: true, Legs: []string{"proxy_outbound"}, RingCapacity: 4096,
			})
		case "POST /api/moon/keylog/export":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "# dae keylog export\nCLIENT_RANDOM 0011 2233\n")
		case "PUT /api/moon/settings":
			_ = json.MarshalWrite(w, api.ObserveCapabilities{
				Schema: api.ObserveSchemaVersion, Generation: 5, KernelFlowEventsSupported: true, KernelFlowEventsEnabled: true,
				GeoIP: api.ObserveGeoIPCapability{Available: true, Source: "mmdb", DatabaseType: "Geo\x00Lite"}, Windows: []string{"1m", "15m", "1h", "24h"},
			})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	run := func(args ...string) string {
		t.Helper()
		cmd := NewObserveCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append(args, "--api", server.URL, "--color", "never"))
		if err := cmd.Execute(); err != nil {
			t.Fatalf("observe %v failed: %v", args, err)
		}
		return out.String()
	}

	if out := run("stats", "--window", "15m", "--by", "country"); !strings.Contains(out, "Japan (JP)") {
		t.Fatalf("stats output:\n%s", out)
	}
	if out := run("topology", "--outbound", "proxy"); !strings.Contains(out, "src:laptop") {
		t.Fatalf("topology output:\n%s", out)
	}
	if out := run("explain", "flow-42"); !strings.Contains(out, "Configuration changed") || !strings.Contains(out, "rewritten.example.com") {
		t.Fatalf("explain output:\n%s", out)
	}
	if out := run("inspect", "enable", "--host", "*.example.com", "--capture-body"); !strings.Contains(out, "active") {
		t.Fatalf("inspect enable output:\n%s", out)
	}
	if out := run("keylog", "enable", "--legs", "proxy_outbound"); !strings.Contains(out, "proxy_outbound") {
		t.Fatalf("keylog enable output:\n%s", out)
	}

	keylogFile := filepath.Join(t.TempDir(), "sslkeylog.txt")
	run("keylog", "dump", "--flow-id", "42", "-o", keylogFile)
	info, err := os.Stat(keylogFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("keylog file mode = %o, want 0600", info.Mode().Perm())
	}
	content, err := os.ReadFile(keylogFile)
	if err != nil || !strings.Contains(string(content), "CLIENT_RANDOM 0011 2233") {
		t.Fatalf("keylog file content = %q err=%v", content, err)
	}

	if out := run("capabilities", "--kernel-flow-events", "true"); !strings.Contains(out, "enabled=true") || !strings.Contains(out, "GeoLite") {
		t.Fatalf("capabilities output:\n%s", out)
	}
}

func TestObserveCLISubcommandsHaveDescriptionsAndNoSelfFlag(t *testing.T) {
	root := NewObserveCommand()
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		if strings.TrimSpace(cmd.Short) == "" {
			t.Errorf("command %q missing Short description", cmd.CommandPath())
		}
		if cmd.Flags().Lookup("self") != nil || cmd.PersistentFlags().Lookup("self") != nil {
			t.Errorf("admin-only command %q must not expose --self", cmd.CommandPath())
		}
		for _, child := range cmd.Commands() {
			walk(child)
		}
	}
	walk(root)
}

func TestPrintL7DetailStripsTerminalEscapeSequences(t *testing.T) {
	var buf bytes.Buffer
	detail := &api.L7ExchangeDetail{
		Exchange: api.L7Exchange{
			ID: "ex-esc", FlowID: 7, Method: "POST\x1b[2J", URL: "https://example.com/api", Protocol: "HTTP/2.0\x1b[0m", Status: 200, Outcome: "ok\x07",
		},
	}
	body := &api.L7BodyResponse{
		Request: &api.L7BodyPayload{
			Encoding: "utf8", CapturedBytes: 30, RawBytes: 30,
			Data: "\x1b[31mred\x1b[0m\n\tline2\x1b]52;c;ZXZpbA==\x07",
		},
		Response: &api.L7BodyPayload{
			Encoding: "utf8", CapturedBytes: 30, RawBytes: 30,
			Data: "ok\x1b[1mbold\x1b[0m\nbody\x00tail\x1b[2J",
		},
	}
	theme, err := clitable.NewTheme(&buf, "never")
	if err != nil {
		t.Fatalf("clitable.NewTheme failed: %v", err)
	}
	if err := printL7Detail(&buf, detail, body, theme); err != nil {
		t.Fatalf("printL7Detail failed: %v", err)
	}
	out := buf.String()
	if strings.ContainsRune(out, '\x1b') || strings.ContainsRune(out, '\x07') || strings.ContainsRune(out, '\x00') {
		t.Fatalf("terminal escape or control byte leaked into L7 body output: %q", out)
	}
	if !strings.Contains(out, "red\n\tline2") || !strings.Contains(out, "okbold\nbodytail") {
		t.Fatalf("sanitized body content unexpected: %q", out)
	}
}

func TestObserveCLIFlowDetailAndDNS(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	dnsRec := api.DNSQueryRecord{
		ID:         "dns-7",
		Timestamp:  now,
		DurationMS: 4.2,
		Protocol:   "doh",
		QName:      "api.example.com",
		QType:      "A",
		RCode:      "NOERROR",
		AnswerIPs:  []string{"198.51.100.10"},
		Upstream:   "https://1.1.1.1/dns-query",
		Hostname:   "laptop",
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/moon/flows/42":
			_ = json.MarshalWrite(w, api.FlowDetailResponse{
				Schema: api.ObserveSchemaVersion, Generation: 5, ObservedAt: now,
				Flow: api.FlowRecord{
					ID: "42", FlowID: 42, State: "active", Datapath: "userspace", Verdict: "proxy",
					Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now,
					SourceIP: "192.0.2.10", SourcePort: 50000, DestIP: "198.51.100.10", DestPort: 443,
					Domain: "api.example.com", Hostname: "laptop", Outbound: "backup", OriginalOutbound: "primary",
					DNSCount: 1, DNSUpstream: "https://1.1.1.1/dns-query", DNSRCode: "NOERROR",
				},
				DNSQueries: []api.DNSQueryRecord{dnsRec},
				DomainEvidence: []api.DomainEvidenceRecord{
					{Domain: "api.example.com", IP: "198.51.100.10", LastSeen: now, TTLSeconds: 50, Sources: []string{"dns", "kernel"}},
					{Domain: "cdn.example.com", IP: "198.51.100.10", LastSeen: now, TTLSeconds: 20, Sources: []string{"dns"}},
				},
				Network: &api.FlowNetworkContext{
					InInterface: "br-lan", PhysInInterface: "eth0", IfIndex: 7, PhysInIf: 8,
					Mark: 0x42, DSCP: 46, IPVersion: 4, Origin: "lan",
					OriginalOutbound: "primary", DialTarget: "api.example.com:443", Failover: true,
				},
				Keylog: &api.FlowKeylogSummary{
					Available: true, HandshakeCount: 1, Legs: []string{"proxy_outbound"}, ClientRandoms: []string{strings.Repeat("11", 32)},
				},
				RelatedFlows: []api.FlowRecord{{
					ID: "41", FlowID: 41, State: "closed", Datapath: "userspace", Verdict: "proxy",
					Protocol: "tcp", IPVersion: 4, StartedAt: now.Add(-time.Second), UpdatedAt: now,
					SourceIP: "192.0.2.10", SourcePort: 49999, DestIP: "198.51.100.10", DestPort: 443,
					Domain: "api.example.com", Hostname: "laptop", Outbound: "primary",
				}},
			})
		case "POST /api/moon/dns/query":
			_ = json.MarshalWrite(w, api.DNSQueryResponse{
				Schema: api.ObserveSchemaVersion, ObservedAt: now, Total: 1,
				Queries: []api.DNSQueryRecord{dnsRec},
			})
		case "POST /api/moon/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			ev, _ := json.Marshal(api.ObserveStreamEvent{
				Seq: 1, Type: "dns", Timestamp: now, DNS: &dnsRec,
			})
			_, _ = io.WriteString(w, "id: 1\ndata: "+string(ev)+"\n\n")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	run := func(args ...string) string {
		t.Helper()
		cmd := NewObserveCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append(args, "--api", server.URL, "--color", "never"))
		if err := cmd.Execute(); err != nil {
			t.Fatalf("observe %v failed: %v", args, err)
		}
		return out.String()
	}

	flowOut := run("flow", "42")
	for _, want := range []string{
		"Network Context", "br-lan", "eth0", "failover", "api.example.com:443",
		"Correlated DNS Queries", "https://1.1.1.1/dns-query",
		"Domain Registry Evidence", "cdn.example.com",
		"TLS Keylog Metadata", "proxy_outbound",
		"Related Flows",
	} {
		if !strings.Contains(flowOut, want) {
			t.Fatalf("observe flow output missing %q:\n%s", want, flowOut)
		}
	}

	dnsOut := run("dns", "--qname", "example.com")
	if !strings.Contains(dnsOut, "api.example.com") || !strings.Contains(dnsOut, "198.51.100.10") {
		t.Fatalf("observe dns output unexpected:\n%s", dnsOut)
	}

	streamOut := run("dns", "-f", "--reconnect=false")
	if !strings.Contains(streamOut, "DNS") || !strings.Contains(streamOut, "api.example.com") {
		t.Fatalf("observe dns -f output unexpected:\n%s", streamOut)
	}
}

func TestObserveCLIFlowFilterNegationFlags(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	var gotFlowFilter api.FlowFilter
	var gotTopoFilter api.FlowFilter

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /api/moon/flows/query":
			var req api.FlowQueryRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil {
				t.Fatal(err)
			}
			gotFlowFilter = req.Filter
			_ = json.MarshalWrite(w, api.FlowQueryResponse{
				Schema: api.ObserveSchemaVersion, Generation: 5, ObservedAt: now,
				Total: 0, Active: 0, Flows: []api.FlowRecord{},
			})
		case "POST /api/moon/topology":
			var req api.TopologyRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil {
				t.Fatal(err)
			}
			gotTopoFilter = req.Filter
			_ = json.MarshalWrite(w, api.TopologyResponse{
				Schema: api.ObserveSchemaVersion, Generation: 5, Window: "1m", ObservedAt: now,
				Nodes: []api.TopologyNode{}, Edges: []api.TopologyEdge{},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	// Flows command with mixed include + '!' exclude flags (including --proto alias and -e DSL).
	cmd := NewObserveCommand()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{
		"flows", "--api", server.URL, "--color", "never",
		"--mac", "!bc:24:11:22:33:44",
		"--outbound", "proxy,!direct",
		"--country", "US,!CN",
		"--domain", "!apple.com",
		"--verdict", "!block",
		"--node", "!hk-01",
		"--pname", "!mosdns",
		"--proto", "!udp",
		"--datapath", "!kernel",
		"-e", "!mac(00:11:22:33:44:55)",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("observe flows negation failed: %v", err)
	}
	if len(gotFlowFilter.Outbounds) != 1 || gotFlowFilter.Outbounds[0] != "proxy" ||
		len(gotFlowFilter.Countries) != 1 || gotFlowFilter.Countries[0] != "US" ||
		len(gotFlowFilter.MACs) != 0 || gotFlowFilter.Expr != "!mac(00:11:22:33:44:55)" {
		t.Fatalf("unexpected include fields: %+v", gotFlowFilter)
	}
	if gotFlowFilter.Exclude == nil {
		t.Fatal("expected non-nil Exclude on flow filter")
	}
	ex := gotFlowFilter.Exclude
	checkSingle := func(name string, got []string, want string) {
		t.Helper()
		if len(got) != 1 || got[0] != want {
			t.Errorf("Exclude.%s = %v, want [%s]", name, got, want)
		}
	}
	checkSingle("MACs", ex.MACs, "bc:24:11:22:33:44")
	checkSingle("Outbounds", ex.Outbounds, "direct")
	checkSingle("Countries", ex.Countries, "CN")
	checkSingle("Domains", ex.Domains, "apple.com")
	checkSingle("Verdicts", ex.Verdicts, "block")
	checkSingle("Nodes", ex.Nodes, "hk-01")
	checkSingle("Processes", ex.Processes, "mosdns")
	checkSingle("Protocols", ex.Protocols, "udp")
	checkSingle("Datapaths", ex.Datapaths, "kernel")

	// Include-only flow query must leave Exclude nil.
	cmd = NewObserveCommand()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"flows", "--api", server.URL, "--color", "never", "--country", "JP"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("observe flows include-only failed: %v", err)
	}
	if gotFlowFilter.Exclude != nil {
		t.Fatalf("expected nil Exclude for include-only query, got %+v", gotFlowFilter.Exclude)
	}

	// Topology command with '!' negation flags.
	cmd = NewObserveCommand()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{
		"topology", "--api", server.URL, "--color", "never",
		"--outbound", "!direct", "--mac", "!bc:24:11:22:33:44", "--verdict", "proxy,!block",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("observe topology negation failed: %v", err)
	}
	if len(gotTopoFilter.Verdicts) != 1 || gotTopoFilter.Verdicts[0] != "proxy" || gotTopoFilter.Exclude == nil {
		t.Fatalf("unexpected topology filter: %+v", gotTopoFilter)
	}
	checkSingle("Topo.Outbounds", gotTopoFilter.Exclude.Outbounds, "direct")
	checkSingle("Topo.MACs", gotTopoFilter.Exclude.MACs, "bc:24:11:22:33:44")
	checkSingle("Topo.Verdicts", gotTopoFilter.Exclude.Verdicts, "block")
}

func TestObserveCLITimeWindowAndL7Flags(t *testing.T) {
	sinceTS := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	untilTS := time.Date(2026, 11, 23, 11, 0, 0, 0, time.UTC)

	var (
		gotFlowReq api.FlowQueryRequest
		gotL7Req   api.L7QueryRequest
		gotDNSReq  api.DNSQueryRequest
		gotStatReq api.ObserveStatsRequest
		gotTopoReq api.TopologyRequest
		hits       int
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.Method + " " + r.URL.Path {
		case "POST /api/moon/flows/query":
			if err := json.UnmarshalRead(r.Body, &gotFlowReq); err != nil {
				t.Fatal(err)
			}
			_ = json.MarshalWrite(w, api.FlowQueryResponse{Schema: api.ObserveSchemaVersion, ObservedAt: untilTS, Flows: []api.FlowRecord{}})
		case "POST /api/moon/l7/query":
			if err := json.UnmarshalRead(r.Body, &gotL7Req); err != nil {
				t.Fatal(err)
			}
			_ = json.MarshalWrite(w, api.L7QueryResponse{Schema: api.ObserveSchemaVersion, ObservedAt: untilTS, Exchanges: []api.L7Exchange{}})
		case "POST /api/moon/dns/query":
			if err := json.UnmarshalRead(r.Body, &gotDNSReq); err != nil {
				t.Fatal(err)
			}
			_ = json.MarshalWrite(w, api.DNSQueryResponse{Schema: api.ObserveSchemaVersion, ObservedAt: untilTS, Queries: []api.DNSQueryRecord{}})
		case "POST /api/moon/stats":
			if err := json.UnmarshalRead(r.Body, &gotStatReq); err != nil {
				t.Fatal(err)
			}
			_ = json.MarshalWrite(w, api.ObserveStatsResponse{Schema: api.ObserveSchemaVersion, Window: gotStatReq.Window, ObservedAt: untilTS})
		case "POST /api/moon/topology":
			if err := json.UnmarshalRead(r.Body, &gotTopoReq); err != nil {
				t.Fatal(err)
			}
			_ = json.MarshalWrite(w, api.TopologyResponse{Schema: api.ObserveSchemaVersion, Window: gotTopoReq.Window, ObservedAt: untilTS})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	run := func(args ...string) error {
		cmd := NewObserveCommand()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append(args, "--api", server.URL, "--color", "never"))
		return cmd.Execute()
	}

	if err := run("flows", "--window", "15m", "--since", sinceTS.Format(time.RFC3339), "--until", untilTS.Format(time.RFC3339)); err != nil {
		t.Fatalf("flows --window failed: %v", err)
	}
	if gotFlowReq.Filter.Window != "15m" || !gotFlowReq.Filter.Since.Equal(sinceTS) || !gotFlowReq.Filter.Until.Equal(untilTS) {
		t.Fatalf("unexpected flows time filter: %+v", gotFlowReq.Filter)
	}

	if err := run("l7", "--window", "1h", "--host", "example.com", "--since", sinceTS.Format(time.RFC3339)); err != nil {
		t.Fatalf("observe l7 failed: %v", err)
	}
	if gotL7Req.Filter.Window != "1h" || !gotL7Req.Filter.Since.Equal(sinceTS) || len(gotL7Req.Filter.Hosts) != 1 {
		t.Fatalf("unexpected l7 time filter: %+v", gotL7Req.Filter)
	}

	if err := run("dns", "--window", "24h", "--until", untilTS.Format(time.RFC3339)); err != nil {
		t.Fatalf("observe dns --window failed: %v", err)
	}
	if gotDNSReq.Filter.Window != "24h" || !gotDNSReq.Filter.Until.Equal(untilTS) {
		t.Fatalf("unexpected dns time filter: %+v", gotDNSReq.Filter)
	}

	if err := run("stats", "--window", "all", "--since", sinceTS.Format(time.RFC3339), "--until", untilTS.Format(time.RFC3339)); err != nil {
		t.Fatalf("observe stats --window all failed: %v", err)
	}
	if gotStatReq.Window != "all" || !gotStatReq.Filter.Since.Equal(sinceTS) || !gotStatReq.Filter.Until.Equal(untilTS) {
		t.Fatalf("unexpected stats request: %+v", gotStatReq)
	}

	if err := run("topology", "--window", "all", "--since", sinceTS.Format(time.RFC3339)); err != nil {
		t.Fatalf("observe topology --window all failed: %v", err)
	}
	if gotTopoReq.Window != "all" || !gotTopoReq.Filter.Since.Equal(sinceTS) {
		t.Fatalf("unexpected topology request: %+v", gotTopoReq)
	}

	// Client-side validation rejects invalid --window, malformed --since, and inverted --until < --since before hitting the API.
	hitsBefore := hits
	for _, bad := range [][]string{
		{"flows", "--window", "5m"},
		{"l7", "--window", "7d"},
		{"dns", "--since", "not-a-timestamp"},
		{"stats", "--since", untilTS.Format(time.RFC3339), "--until", sinceTS.Format(time.RFC3339)},
		{"topology", "--window", "invalid"},
	} {
		if err := run(bad...); err == nil {
			t.Errorf("expected error for %v", bad)
		}
	}
	if hits != hitsBefore {
		t.Fatalf("invalid CLI flags still made %d server requests", hits-hitsBefore)
	}
}
