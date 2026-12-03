// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
)

func TestObserveCLIHubbleFiltersFormatsAndMoonAlias(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	var gotFlowReq api.FlowQueryRequest
	sampleFlow := api.FlowRecord{
		ID: "flow-99", FlowID: 99, State: "closed", Datapath: "mitm", Verdict: "proxy",
		Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now, DurationMS: 420,
		CloseReason: "error", DialMS: 18.5, TTFBMS: 42.0, DNSMS: 4.1,
		Error: "upstream dial timeout", TLSVersion: "TLS 1.3", TLSCipher: "TLS_AES_128_GCM_SHA256",
		SourceIP: "10.0.0.5", SourcePort: 54321, DestIP: "1.1.1.1", DestPort: 443,
		Domain: "api.github.com", Hostname: "workstation", ProcessName: "curl",
		Outbound: "proxy", NodeName: "jp-01", DestGeo: &api.GeoLocation{CountryCode: "JP"},
		UploadBytes: 4096, DownloadBytes: 16384, MITM: true, L7Protocol: "h2", HasKeylog: true,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /api/moon/flows/query":
			if err := json.UnmarshalRead(r.Body, &gotFlowReq); err != nil {
				t.Fatal(err)
			}
			_ = json.MarshalWrite(w, api.FlowQueryResponse{
				Schema: api.ObserveSchemaVersion, Generation: 9, ObservedAt: now,
				Total: 1, Active: 0, Flows: []api.FlowRecord{sampleFlow},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	// Verify moon alias is registered on observe command.
	root := NewObserveCommand()
	if len(root.Aliases) == 0 || root.Aliases[0] != "moon" {
		t.Fatalf("expected 'moon' alias on observe command, got %v", root.Aliases)
	}

	// Verify Hubble-style filters + relative --since + dict output format.
	var out bytes.Buffer
	cmd := NewObserveCommand()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{
		"flows", "--api", server.URL, "--color", "never",
		"--from-ip", "10.0.0.5,!10.0.0.99",
		"--to-ip", "1.1.1.1",
		"--to-port", "443,!80",
		"--l7", "h2",
		"--asn", "AS13335,!AS15169",
		"--close-reason", "error,!fin",
		"--has-error", "true",
		"--has-keylog", "true",
		"--min-bytes", "1024",
		"--min-duration-ms", "100",
		"--since", "5m",
		"--last", "25",
		"-o", "dict",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("observe flows Hubble filters failed: %v", err)
	}

	f := gotFlowReq.Filter
	if gotFlowReq.Limit != 25 {
		t.Errorf("--last alias limit = %d, want 25", gotFlowReq.Limit)
	}
	if len(f.SourceIPs) != 1 || f.SourceIPs[0] != "10.0.0.5" || len(f.DestIPs) != 1 || f.DestIPs[0] != "1.1.1.1" {
		t.Errorf("unexpected IP filters: src=%v dst=%v", f.SourceIPs, f.DestIPs)
	}
	if len(f.DestPorts) != 1 || f.DestPorts[0] != 443 || len(f.L7Protocols) != 1 || f.L7Protocols[0] != "h2" {
		t.Errorf("unexpected port/l7 filters: dports=%v l7=%v", f.DestPorts, f.L7Protocols)
	}
	if len(f.ASNs) != 1 || f.ASNs[0] != 13335 || f.HasError == nil || !*f.HasError || f.HasKeylog == nil || !*f.HasKeylog {
		t.Errorf("unexpected asn/error/keylog filters: %+v", f)
	}
	if f.MinBytes != 1024 || f.MinDurationMS != 100 || f.Since.IsZero() {
		t.Errorf("unexpected min/since filters: minBytes=%d minDur=%d since=%v", f.MinBytes, f.MinDurationMS, f.Since)
	}
	if f.Exclude == nil || len(f.Exclude.SourceIPs) != 1 || f.Exclude.SourceIPs[0] != "10.0.0.99" ||
		len(f.Exclude.DestPorts) != 1 || f.Exclude.DestPorts[0] != 80 ||
		len(f.Exclude.ASNs) != 1 || f.Exclude.ASNs[0] != 15169 ||
		len(f.Exclude.CloseReasons) != 1 || f.Exclude.CloseReasons[0] != "fin" {
		t.Errorf("unexpected Exclude: %+v", f.Exclude)
	}
	for _, want := range []string{"FLOW_ID:", "flow-99", "TLS 1.3", "dns=4.1ms dial=18.5ms ttfb=42.0ms", "upstream dial timeout"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("dict output missing %q:\n%s", want, out.String())
		}
	}

	// Verify jsonl output emits one JSON object per line.
	out.Reset()
	cmd = NewObserveCommand()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"flows", "--api", server.URL, "--color", "never", "-o", "jsonl"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("observe flows -o jsonl failed: %v", err)
	}
	var decoded api.FlowRecord
	if err := json.Unmarshal([]byte(strings.TrimSpace(out.String())), &decoded); err != nil {
		t.Fatalf("jsonl line failed to unmarshal: %v\n%s", err, out.String())
	}
	if decoded.ID != "flow-99" {
		t.Fatalf("decoded ID = %q, want flow-99", decoded.ID)
	}
}

func TestObserveCLIKeylogPullAutoEnableDedupAndWiresharkHints(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	line1 := "CLIENT_RANDOM " + strings.Repeat("aa", 32) + " " + strings.Repeat("bb", 48)
	line2 := "CLIENT_RANDOM " + strings.Repeat("cc", 32) + " " + strings.Repeat("dd", 48)

	var putCount atomic.Int32
	var gotStreamReq api.KeylogStreamRequest

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			t.Errorf("forbidden query params on %s", r.URL.Path)
		}
		switch r.Method + " " + r.URL.Path {
		case "PUT /api/moon/keylog":
			putCount.Add(1)
			w.WriteHeader(http.StatusOK)
		case "POST /api/moon/keylog/stream":
			if err := json.UnmarshalRead(r.Body, &gotStreamReq); err != nil {
				t.Fatal(err)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			for _, ev := range []api.KeylogStreamEvent{
				{Seq: 1, Epoch: "ep1", Type: "keylog", Timestamp: now, Leg: "mitm_downstream", Host: "example.com", Line: line1},
				// Duplicate line must be deduplicated cleanly.
				{Seq: 2, Epoch: "ep1", Type: "keylog", Timestamp: now, Leg: "mitm_downstream", Host: "example.com", Line: line1},
				{Seq: 3, Epoch: "ep1", Type: "keylog", Timestamp: now, Leg: "proxy_outbound", Host: "example.com", Line: line2},
			} {
				b, _ := json.Marshal(ev)
				_, _ = io.WriteString(w, "id: ep1:"+string(rune('0'+ev.Seq))+"\nevent: keylog\ndata: "+string(b)+"\n\n")
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	outPath := filepath.Join(t.TempDir(), "sub", "sslkeylog.log")
	var stdout, stderr bytes.Buffer
	cmd := NewObserveCommand()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{
		"sslkeylog", "pull", "--api", server.URL,
		"-o", outPath,
		"--reconnect=false",
		"--auto-enable", "--purge-on-exit",
		"--legs", "mitm_downstream,proxy_outbound",
		"--host", "example.com",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("keylog pull failed: %v", err)
	}

	// Verify 0600 permissions and deduplicated NSS lines.
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("keylog file mode = %o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 || lines[0] != line1 || lines[1] != line2 {
		t.Fatalf("unexpected keylog lines (%d): %q", len(lines), string(data))
	}

	// Verify --auto-enable / --purge-on-exit are sent via daemon-managed stream lease (zero client PUTs).
	if putCount.Load() != 0 {
		t.Fatalf("expected 0 client-side PUT /api/moon/keylog calls, got %d", putCount.Load())
	}
	if !gotStreamReq.AutoEnable || !gotStreamReq.PurgeOnExit {
		t.Fatalf("expected AutoEnable=true PurgeOnExit=true on stream request, got %+v", gotStreamReq)
	}
	if len(gotStreamReq.Hosts) != 1 || gotStreamReq.Hosts[0] != "example.com" || gotStreamReq.Backfill == nil || !*gotStreamReq.Backfill {
		t.Fatalf("unexpected keylog stream request: %+v", gotStreamReq)
	}
	if !strings.Contains(stderr.String(), "wireshark -o tls.keylog_file:") || !strings.Contains(stderr.String(), "2 line(s) written (1 duplicate(s) skipped") {
		t.Fatalf("stderr missing Wireshark hint or stats:\n%s", stderr.String())
	}
}

func TestKeylogPullRejectsMultilineTextEvent(t *testing.T) {
	const comment = "# fixture\tcomment\r\n"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, line := range []string{comment, "incomplete\nrecord"} {
			event, _ := json.Marshal(api.KeylogStreamEvent{Type: "keylog", Line: line})
			_, _ = io.WriteString(w, "event: keylog\ndata: "+string(event)+"\n\n")
		}
	}))
	defer server.Close()

	var out bytes.Buffer
	cmd := NewObserveCommand()
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"keylog", "pull", "--api", server.URL, "--stdout", "--reconnect=false"})
	err := cmd.ExecuteContext(t.Context())
	if err == nil || strings.Contains(err.Error(), "incomplete") || out.String() != comment {
		t.Fatalf("pull returned %v, wrote %q", err, out.String())
	}
}

func TestObserveCLIKeylogPurgingLeaseEndsOnDisconnect(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
	}))
	defer server.Close()
	for _, tc := range []struct {
		flags    []string
		want     string
		attempts int32
	}{
		{[]string{"--auto-enable", "--purge-on-exit"}, "lease disconnected", 1},
		{[]string{"--auto-enable", "--purge-on-exit", "--reconnect=true"}, "cannot be combined", 0},
		{[]string{"--purge-on-exit"}, "requires --auto-enable", 0},
	} {
		attempts.Store(0)
		cmd := NewObserveCommand()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(append([]string{"keylog", "pull", "--api", server.URL, "--stdout", "-q"}, tc.flags...))
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), tc.want) || attempts.Load() != tc.attempts {
			t.Fatalf("%v: attempts=%d, err=%v", tc.flags, attempts.Load(), err)
		}
	}
}

func TestObserveCLIExportClearAndInspectIncremental(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	var gotInspectUpdate api.InspectUpdateRequest
	var gotFlowExport api.FlowExportRequest
	var gotL7Export api.L7ExportRequest
	var clearedL7, clearedFlows bool

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "PUT /api/moon/inspect":
			_ = json.UnmarshalRead(r.Body, &gotInspectUpdate)
			_ = json.MarshalWrite(w, api.InspectStatus{
				Schema: api.ObserveSchemaVersion, MITMEnabled: true, Active: true,
				Config: api.InspectConfig{Enabled: true, Hosts: []string{"api.example.com"}},
			})
		case "DELETE /api/moon/l7":
			clearedL7 = true
			_ = json.MarshalWrite(w, api.InspectStatus{Schema: api.ObserveSchemaVersion, MITMEnabled: true})
		case "DELETE /api/moon/flows":
			clearedFlows = true
			_ = json.MarshalWrite(w, api.FlowClearResponse{Schema: api.ObserveSchemaVersion, ClearedFlows: 12, ClearedDNS: 5})
		case "POST /api/moon/flows/export":
			_ = json.UnmarshalRead(r.Body, &gotFlowExport)
			w.Header().Set("Content-Type", "text/csv")
			_, _ = io.WriteString(w, "id,verdict\nflow-1,proxy\n")
		case "POST /api/moon/l7/export":
			_ = json.UnmarshalRead(r.Body, &gotL7Export)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"log":{"version":"1.2","entries":[]}}`+"\n")
		case "POST /api/moon/stats":
			_ = json.MarshalWrite(w, api.ObserveStatsResponse{
				Schema: api.ObserveSchemaVersion, Window: "15m", ObservedAt: now,
				Summary:  api.ObserveStatsSummary{TotalFlows: 4, ErrorFlows: 1, DNSQueries: 10, DNSErrors: 1, AvgDNSMS: 3.5, AvgDialMS: 12.2},
				TopRules: []api.ObserveTopEntry{{Key: "r1", Label: "domain(github.com) -> proxy", Flows: 3}},
				DNS:      &api.ObserveDNSSummary{Queries: 10, Errors: 1, CacheHits: 4, AvgMS: 3.5, P95MS: 9.1, ByRCode: map[string]uint64{"NOERROR": 9, "NXDOMAIN": 1}},
			})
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

	run("inspect", "enable", "--add-host", "api.example.com", "--remove-host", "old.example.com")
	if len(gotInspectUpdate.AddHosts) != 1 || gotInspectUpdate.AddHosts[0] != "api.example.com" ||
		len(gotInspectUpdate.RemoveHosts) != 1 || gotInspectUpdate.RemoveHosts[0] != "old.example.com" {
		t.Fatalf("unexpected inspect update: %+v", gotInspectUpdate)
	}

	run("inspect", "clear")
	if !clearedL7 {
		t.Fatal("expected DELETE /api/moon/l7")
	}

	clearOut := run("clear")
	if !clearedFlows || !strings.Contains(clearOut, "12") || !strings.Contains(clearOut, "5") {
		t.Fatalf("unexpected observe clear output: %q", clearOut)
	}

	csvOut := run("export", "flows", "-o", "-", "--format", "csv", "--verdict", "proxy")
	if gotFlowExport.Limit != 0 || gotFlowExport.Format != "csv" || !strings.Contains(csvOut, "flow-1,proxy") {
		t.Fatalf("unexpected flows CSV export: req=%+v out=%q", gotFlowExport, csvOut)
	}

	exportPath := filepath.Join(t.TempDir(), "nested", "flows.csv")
	run("export", "flows", "--format", "csv", "--limit", "21", "-o", exportPath)
	data, err := os.ReadFile(exportPath)
	if err != nil || gotFlowExport.Limit != 21 || string(data) != csvOut {
		t.Fatalf("limited export: %+v %q %v", gotFlowExport, data, err)
	}

	harOut := run("export", "l7", "--format", "har", "--include-bodies", "--host", "example.com")
	if gotL7Export.Format != "har" || !gotL7Export.IncludeBodies || !strings.Contains(harOut, `"version":"1.2"`) {
		t.Fatalf("unexpected L7 HAR export: req=%+v out=%q", gotL7Export, harOut)
	}

	statsOut := run("stats", "--by", "rule")
	if !strings.Contains(statsOut, "domain(github.com) -> proxy") || !strings.Contains(statsOut, "err 1") {
		t.Fatalf("unexpected stats --by rule output:\n%s", statsOut)
	}
	dnsStatsOut := run("stats", "--by", "dns")
	if !strings.Contains(dnsStatsOut, "p95 9.1ms") || !strings.Contains(dnsStatsOut, "NOERROR=9") {
		t.Fatalf("unexpected stats --by dns output:\n%s", dnsStatsOut)
	}
}

func TestObserveCLIKeylogPullEnvFallbackSymlinkRejectionAndReconnect(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	line1 := "CLIENT_RANDOM " + strings.Repeat("11", 32) + " " + strings.Repeat("22", 48)
	line2 := "CLIENT_RANDOM " + strings.Repeat("33", 32) + " " + strings.Repeat("44", 48)

	origBackoff := observeReconnectInitialBackoff
	observeReconnectInitialBackoff = 5 * time.Millisecond
	t.Cleanup(func() { observeReconnectInitialBackoff = origBackoff })

	var attempts atomic.Int32
	var gotLastID string
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/moon/keylog/stream" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		n := attempts.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		if n == 1 {
			b, _ := json.Marshal(api.KeylogStreamEvent{Seq: 10, Type: "keylog", Timestamp: now, Line: line1})
			_, _ = io.WriteString(w, "id: 10\nevent: keylog\ndata: "+string(b)+"\n\n")
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			// Simulate abrupt disconnect via hijack close so client triggers reconnect with Last-Event-ID.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			return
		}
		gotLastID = r.Header.Get("Last-Event-ID")
		b1, _ := json.Marshal(api.KeylogStreamEvent{Seq: 10, Type: "keylog", Timestamp: now, Line: line1})
		b2, _ := json.Marshal(api.KeylogStreamEvent{Seq: 11, Type: "keylog", Timestamp: now, Line: line2})
		_, _ = io.WriteString(w, "id: 10\nevent: keylog\ndata: "+string(b1)+"\n\n")
		_, _ = io.WriteString(w, "id: 11\nevent: keylog\ndata: "+string(b2)+"\n\n")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		// Keep stream open briefly then cancel ctx so reconnect loop exits cleanly.
		go func() {
			time.Sleep(15 * time.Millisecond)
			cancel()
		}()
		<-r.Context().Done()
	}))
	defer server.Close()

	// 1. $SSLKEYLOGFILE fallback + reconnect with Last-Event-ID + dedup.
	envFile := filepath.Join(t.TempDir(), "env-keylog.log")
	t.Setenv("SSLKEYLOGFILE", envFile)
	cmd := NewObserveCommand()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"keylog", "pull", "--api", server.URL, "-q"})
	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("keylog pull via SSLKEYLOGFILE failed: %v", err)
	}
	content, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 2 || lines[0] != line1 || lines[1] != line2 {
		t.Fatalf("unexpected reconnected keylog lines: %q", string(content))
	}
	if attempts.Load() < 2 || gotLastID != "10" {
		t.Fatalf("expected >=2 attempts with Last-Event-ID=10 on reconnect, got attempts=%d lastID=%q", attempts.Load(), gotLastID)
	}

	// 2. --stdout overrides $SSLKEYLOGFILE and writes raw JSONL with --json.
	eofServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		b, _ := json.Marshal(api.KeylogStreamEvent{Seq: 1, Type: "keylog", Timestamp: now, Line: line1})
		_, _ = io.WriteString(w, "id: 1\nevent: keylog\ndata: "+string(b)+"\n\n")
	}))
	defer eofServer.Close()

	var out bytes.Buffer
	cmd = NewObserveCommand()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"keylog", "pull", "--api", eofServer.URL, "--reconnect=false", "--stdout", "--json", "-q"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("keylog pull --stdout --json failed: %v", err)
	}
	if !strings.Contains(out.String(), `"type":"keylog"`) {
		t.Fatalf("expected JSON event output, got %q", out.String())
	}

	// 3. Symlink output target must be rejected (O_NOFOLLOW).
	dir := t.TempDir()
	realTarget := filepath.Join(dir, "real.log")
	_ = os.WriteFile(realTarget, nil, 0600)
	symPath := filepath.Join(dir, "link.log")
	if err := os.Symlink(realTarget, symPath); err == nil {
		cmd = NewObserveCommand()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"keylog", "pull", "--api", server.URL, "-o", symPath, "-q"})
		if err := cmd.Execute(); err == nil {
			t.Fatal("expected symlink target to be rejected by O_NOFOLLOW")
		}
	}
}

func TestObserveCLIL7FollowAndUIValidation(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	var gotStreamReq api.ObserveStreamRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /api/moon/stream":
			_ = json.UnmarshalRead(r.Body, &gotStreamReq)
			w.Header().Set("Content-Type", "text/event-stream")
			ev, _ := json.Marshal(api.ObserveStreamEvent{
				Seq: 1, Type: "l7", Timestamp: now,
				L7: &api.L7Exchange{
					ID: "l7-1", Method: "POST", Status: 404, Protocol: "HTTP/2.0",
					Host: "api.example.com", Path: "/v1/missing", DurationMS: 12.3, ResponseBytes: 128,
				},
			})
			_, _ = io.WriteString(w, "id: 1\ndata: "+string(ev)+"\n\n")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	var out bytes.Buffer
	cmd := NewObserveCommand()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"l7", "-f", "--reconnect=false", "--api", server.URL, "--status", "4xx", "--color", "never"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("observe l7 -f failed: %v", err)
	}
	if gotStreamReq.L7Filter == nil || gotStreamReq.L7Filter.StatusMin != 400 || gotStreamReq.L7Filter.StatusMax != 499 {
		t.Fatalf("unexpected L7 stream filter: %+v", gotStreamReq.L7Filter)
	}
	if !strings.Contains(out.String(), "POST") || !strings.Contains(out.String(), "api.example.com/v1/missing") {
		t.Fatalf("unexpected l7 -f output:\n%s", out.String())
	}

	// observe ui rejects invalid --view and non-TTY stdin/stdout cleanly.
	cmd = NewObserveCommand()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"ui", "--view", "bogus"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error for invalid --view")
	}
}

func TestObserveCLIStatsEmptyByDNSPrintsEmptySection(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/moon/stats" {
			_ = json.MarshalWrite(w, api.ObserveStatsResponse{
				Schema: api.ObserveSchemaVersion, Window: "15m", ObservedAt: now,
				Summary: api.ObserveStatsSummary{ActiveConnections: 2, TotalFlows: 5},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	var out bytes.Buffer
	cmd := NewObserveCommand()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"stats", "--by", "dns", "--api", server.URL, "--color", "never"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("observe stats --by dns failed: %v", err)
	}
	if !strings.Contains(out.String(), "DNS Summary") || !strings.Contains(out.String(), "No DNS queries observed in this window.") {
		t.Fatalf("expected empty-state DNS section, got:\n%s", out.String())
	}

	// Default unfiltered stats without --by should still omit empty DNS section.
	out.Reset()
	cmd = NewObserveCommand()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"stats", "--api", server.URL, "--color", "never"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("observe stats failed: %v", err)
	}
	if strings.Contains(out.String(), "No DNS queries observed") {
		t.Fatalf("default stats should omit empty DNS section, got:\n%s", out.String())
	}
}

func TestObserveCLITopologyRecoversFromReload(t *testing.T) {
	initialBackoff := observeReconnectInitialBackoff
	observeReconnectInitialBackoff = 5 * time.Millisecond
	t.Cleanup(func() { observeReconnectInitialBackoff = initialBackoff })
	var attempts atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch attempts.Add(1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			panic(http.ErrAbortHandler) // Reset before the headers arrive.
		case 3:
			if r.ProtoMajor != 2 {
				t.Errorf("stream protocol = %s", r.Proto)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler) // Reset just this HTTP/2 stream.
		case 4:
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"type\":\"heartbeat\"}\n\nid: 4\ndata: {\"type\":\"topology\",\"topology\":{\"generation\":7}}\n\nid: 5\ndata: {")
		default:
			if id := r.Header.Get("Last-Event-ID"); id != "4" {
				t.Errorf("resume ID = %q, want 4", id)
			}
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	cmd := NewObserveCommand()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"topology", "-f", "--json", "--api", server.URL, "--api-ca", caFile})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := cmd.ExecuteContext(ctx); err == nil || attempts.Load() != 5 {
		t.Fatalf("expected denial after recovery, got attempts=%d err=%v", attempts.Load(), err)
	}
	var snapshot api.TopologyResponse
	if err := json.Unmarshal(out.Bytes(), &snapshot); err != nil || snapshot.Generation != 7 {
		t.Fatalf("unexpected topology output %q, err=%v", out.Bytes(), err)
	}
}

func TestObserveCLIFollowRetriesTransientErrorsAndReportsMalformedFrames(t *testing.T) {
	backoff := observeReconnectInitialBackoff
	observeReconnectInitialBackoff = 5 * time.Millisecond
	t.Cleanup(func() { observeReconnectInitialBackoff = backoff })
	for _, args := range [][]string{
		{"flows", "-f", "--no-initial"}, {"l7", "-f"}, {"keylog", "pull", "--stdout", "-q"},
	} {
		t.Run(args[0], func(t *testing.T) {
			var attempts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch attempts.Add(1) {
				case 1:
					w.WriteHeader(http.StatusServiceUnavailable)
				case 2:
					w.WriteHeader(http.StatusTooManyRequests)
				default:
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, "data: {\n\n")
				}
			}))
			defer server.Close()
			cmd := NewObserveCommand()
			cmd.SetErr(io.Discard)
			cmd.SetArgs(append(args, "--api", server.URL))
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if err := cmd.ExecuteContext(ctx); err == nil || !strings.Contains(err.Error(), "decode ") || attempts.Load() != 3 {
				t.Fatalf("expected 503, 429, then a terminal decode error, attempts=%d err=%v", attempts.Load(), err)
			}
		})
	}
}

func TestObserveCLIFollowReportsDisconnectBeforeHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	defer server.Close()
	cmd := NewObserveCommand()
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"topology", "-f", "--reconnect=false", "--api", server.URL})
	if err := cmd.ExecuteContext(t.Context()); err == nil {
		t.Fatal("expected the initial connection failure")
	}
}

func TestObserveCLIFlowsDNSKeylogReconnectSequence(t *testing.T) {
	origInit, origMax := observeReconnectInitialBackoff, observeReconnectMaxBackoff
	observeReconnectInitialBackoff = 5 * time.Millisecond
	observeReconnectMaxBackoff = 20 * time.Millisecond
	t.Cleanup(func() {
		observeReconnectInitialBackoff = origInit
		observeReconnectMaxBackoff = origMax
	})

	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

	// Subtest: stream break (clean EOF) -> first reconnect fails (503) -> next reconnect succeeds -> cancel cleanly.
	for _, tc := range []struct {
		name string
		path string
		args []string
		want string
	}{
		{name: "flows", path: "/api/moon/stream", args: []string{"flows", "-f", "--no-initial", "--color", "never"}, want: "reconnected.example"},
		{name: "l7", path: "/api/moon/stream", args: []string{"l7", "-f", "--color", "never"}, want: "reconnected.l7.example"},
		{name: "dns", path: "/api/moon/stream", args: []string{"dns", "-f", "--color", "never"}, want: "reconnected.dns.example"},
		{name: "keylog", path: "/api/moon/keylog/stream", args: []string{"keylog", "pull", "--stdout", "-q"}, want: "CLIENT_RANDOM " + strings.Repeat("ee", 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts atomic.Int32
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.path {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				switch attempts.Add(1) {
				case 1:
					// Emit 1 event then close cleanly (clean EOF must trigger reconnect).
					w.Header().Set("Content-Type", "text/event-stream")
					switch tc.name {
					case "flows":
						w.Header().Set(api.ObserveStreamStartHeader, now.Format(time.RFC3339Nano))
						b, _ := json.Marshal(api.ObserveStreamEvent{
							Seq: 1, Type: "flow_open", Timestamp: now.Add(time.Second),
							Flow: &api.FlowRecord{ID: "f1", Domain: "first.example", Protocol: "tcp", Verdict: "proxy", UpdatedAt: now.Add(time.Second)},
						})
						_, _ = io.WriteString(w, "id: 1\ndata: "+string(b)+"\n\n")
					case "l7":
						b, _ := json.Marshal(api.ObserveStreamEvent{Seq: 1, Type: "l7", Timestamp: now, L7: &api.L7Exchange{Host: "first.l7.example"}})
						_, _ = io.WriteString(w, "id: 1\ndata: "+string(b)+"\n\n")
					case "dns":
						b, _ := json.Marshal(api.ObserveStreamEvent{
							Seq: 1, Type: "dns", Timestamp: now,
							DNS: &api.DNSQueryRecord{ID: "d1", Timestamp: now, QName: "first.dns.example", QType: "A", RCode: "NOERROR"},
						})
						_, _ = io.WriteString(w, "id: 1\ndata: "+string(b)+"\n\n")
					case "keylog":
						b, _ := json.Marshal(api.KeylogStreamEvent{
							Seq: 1, Type: "keylog", Timestamp: now,
							Line: "CLIENT_RANDOM " + strings.Repeat("aa", 32) + " " + strings.Repeat("bb", 48),
						})
						_, _ = io.WriteString(w, "id: 1\nevent: keylog\ndata: "+string(b)+"\n\n")
					}
				case 2:
					// First reconnect fails with transient 503 (must NOT panic on nil stream!).
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"error":"reloading"}`)
				default:
					// Second reconnect succeeds with Last-Event-ID=1 and emits the second record.
					if r.Header.Get("Last-Event-ID") != "1" {
						t.Errorf("%s reconnect Last-Event-ID = %q, want 1", tc.name, r.Header.Get("Last-Event-ID"))
					}
					w.Header().Set("Content-Type", "text/event-stream")
					switch tc.name {
					case "flows":
						w.Header().Set(api.ObserveStreamStartHeader, now.Add(2*time.Second).Format(time.RFC3339Nano))
						b, _ := json.Marshal(api.ObserveStreamEvent{
							Seq: 2, Type: "flow_snapshot", Timestamp: now.Add(2 * time.Second),
							Flows: []api.FlowRecord{
								{ID: "old", Domain: "history.example", UpdatedAt: now.Add(-time.Nanosecond)},
								{ID: "f2", Domain: "reconnected.example", UpdatedAt: now.Add(time.Nanosecond)},
							},
						})
						_, _ = io.WriteString(w, "id: 2\ndata: "+string(b)+"\n\n")
					case "l7":
						b, _ := json.Marshal(api.ObserveStreamEvent{Seq: 2, Type: "l7", Timestamp: now, L7: &api.L7Exchange{Host: "reconnected.l7.example"}})
						_, _ = io.WriteString(w, "id: 2\ndata: "+string(b)+"\n\n")
					case "dns":
						b, _ := json.Marshal(api.ObserveStreamEvent{
							Seq: 2, Type: "dns", Timestamp: now,
							DNS: &api.DNSQueryRecord{ID: "d2", Timestamp: now, QName: "reconnected.dns.example", QType: "A", RCode: "NOERROR"},
						})
						_, _ = io.WriteString(w, "id: 2\ndata: "+string(b)+"\n\n")
					case "keylog":
						b, _ := json.Marshal(api.KeylogStreamEvent{
							Seq: 2, Type: "keylog", Timestamp: now,
							Line: "CLIENT_RANDOM " + strings.Repeat("ee", 32) + " " + strings.Repeat("ff", 48),
						})
						_, _ = io.WriteString(w, "id: 2\nevent: keylog\ndata: "+string(b)+"\n\n")
					}
					if fl, ok := w.(http.Flusher); ok {
						fl.Flush()
					}
					go func() {
						time.Sleep(15 * time.Millisecond)
						cancel()
					}()
					<-r.Context().Done()
				}
			}))
			defer server.Close()

			var out bytes.Buffer
			cmd := NewObserveCommand()
			cmd.SetOut(&out)
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs(append(slices.Clone(tc.args), "--api", server.URL))
			if err := cmd.ExecuteContext(ctx); err != nil {
				t.Fatalf("%s reconnect test failed: %v", tc.name, err)
			}
			if attempts.Load() < 3 {
				t.Fatalf("%s expected >=3 attempts (initial + fail + recover), got %d", tc.name, attempts.Load())
			}
			if strings.Contains(out.String(), "history.example") {
				t.Fatal("repair snapshot printed pre-subscription history")
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("%s output missing %q:\n%s", tc.name, tc.want, out.String())
			}

			// Verify --reconnect=false exits on first clean EOF without retrying.
			attempts.Store(0)
			out.Reset()
			cmd = NewObserveCommand()
			cmd.SetOut(&out)
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs(append(slices.Clone(tc.args), "--api", server.URL, "--reconnect=false"))
			if err := cmd.Execute(); err != nil {
				t.Fatalf("%s --reconnect=false failed: %v", tc.name, err)
			}
			if attempts.Load() != 1 {
				t.Fatalf("%s --reconnect=false made %d attempts, want 1", tc.name, attempts.Load())
			}
		})
	}
}

func TestObserveCLIKeylogPullConcurrentAutoEnableLeasesAndAdminEdits(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	lineBefore := "CLIENT_RANDOM " + strings.Repeat("12", 32) + " " + strings.Repeat("34", 48)
	lineAfterA := "CLIENT_RANDOM " + strings.Repeat("56", 32) + " " + strings.Repeat("78", 48)

	// Simulate daemon-side lease composition: effective = baseAdminConfig ∪ activeLeases.
	var mu sync.Mutex
	baseEnabled := false
	baseLegs := []string{"mitm_downstream"}
	activeLeases := make(map[int][]string)
	nextLeaseID := 1
	var clientPuts atomic.Int32

	effectiveState := func() (bool, []string) {
		enabled := baseEnabled || len(activeLeases) > 0
		legs := slices.Clone(baseLegs)
		for _, leaseLegs := range activeLeases {
			for _, l := range leaseLegs {
				if !slices.Contains(legs, l) {
					legs = append(legs, l)
				}
			}
		}
		return enabled, legs
	}

	bReady := make(chan struct{}, 1)
	aExited := make(chan struct{})
	bGotAfterA := make(chan struct{}, 1)
	allClosed := make(chan struct{}, 4)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "PUT /api/moon/keylog":
			clientPuts.Add(1)
			w.WriteHeader(http.StatusOK)
		case "POST /api/moon/keylog/stream":
			var req api.KeylogStreamRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var leaseID int
			if req.AutoEnable {
				mu.Lock()
				leaseID = nextLeaseID
				nextLeaseID++
				activeLeases[leaseID] = slices.Clone(req.Legs)
				mu.Unlock()
				defer func() {
					mu.Lock()
					delete(activeLeases, leaseID)
					mu.Unlock()
					allClosed <- struct{}{}
				}()
			}

			w.Header().Set("Content-Type", "text/event-stream")
			fl, _ := w.(http.Flusher)

			// Emit initial line under active lease.
			b1, _ := json.Marshal(api.KeylogStreamEvent{
				Seq: 1, Epoch: "ep1", Type: "keylog", Timestamp: now, Leg: "mitm_upstream", Line: lineBefore,
			})
			_, _ = io.WriteString(w, "id: ep1:1\nevent: keylog\ndata: "+string(b1)+"\n\n")
			if fl != nil {
				fl.Flush()
			}

			if leaseID == 2 {
				select {
				case bReady <- struct{}{}:
				default:
				}
				// Wait until Client A has exited and released lease 1, then verify
				// effective capture is STILL enabled for Client B and emit another line.
				select {
				case <-aExited:
				case <-r.Context().Done():
					return
				}
				mu.Lock()
				effEnabled, effLegs := effectiveState()
				mu.Unlock()
				if !effEnabled || !slices.Contains(effLegs, "mitm_upstream") {
					t.Errorf("after A exited, B lost effective capture: enabled=%v legs=%v", effEnabled, effLegs)
					return
				}
				b2, _ := json.Marshal(api.KeylogStreamEvent{
					Seq: 2, Epoch: "ep1", Type: "keylog", Timestamp: now.Add(time.Second), Leg: "mitm_upstream", Line: lineAfterA,
				})
				_, _ = io.WriteString(w, "id: ep1:2\nevent: keylog\ndata: "+string(b2)+"\n\n")
				if fl != nil {
					fl.Flush()
				}
				select {
				case bGotAfterA <- struct{}{}:
				default:
				}
			}
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	// Start Client A with --auto-enable.
	ctxA, cancelA := context.WithCancel(t.Context())
	defer cancelA()
	var outA bytes.Buffer
	doneA := make(chan error, 1)
	go func() {
		cmdA := NewObserveCommand()
		cmdA.SetOut(&outA)
		cmdA.SetErr(&bytes.Buffer{})
		cmdA.SetArgs([]string{"keylog", "pull", "--api", server.URL, "--stdout", "--auto-enable", "--legs", "mitm_upstream", "--reconnect=false", "-q"})
		doneA <- cmdA.ExecuteContext(ctxA)
	}()

	// Wait until lease 1 is active, then start Client B on the same legs.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(activeLeases)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	ctxB, cancelB := context.WithCancel(t.Context())
	defer cancelB()
	var outB bytes.Buffer
	doneB := make(chan error, 1)
	go func() {
		cmdB := NewObserveCommand()
		cmdB.SetOut(&outB)
		cmdB.SetErr(&bytes.Buffer{})
		cmdB.SetArgs([]string{"keylog", "pull", "--api", server.URL, "--stdout", "--auto-enable", "--legs", "mitm_upstream", "--reconnect=false", "-q"})
		doneB <- cmdB.ExecuteContext(ctxB)
	}()

	select {
	case <-bReady:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Client B to attach")
	}

	// Simulate a concurrent admin edit while A and B are active: add proxy_outbound to base config.
	mu.Lock()
	baseLegs = append(baseLegs, "proxy_outbound")
	mu.Unlock()

	// Exit Client A -> release lease 1; Client B must keep receiving records!
	cancelA()
	if err := <-doneA; err != nil {
		t.Fatalf("Client A failed: %v", err)
	}
	<-allClosed
	close(aExited)

	select {
	case <-bGotAfterA:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Client B to receive post-A-exit record")
	}
	time.Sleep(15 * time.Millisecond)

	// Exit Client B -> final lease released; effective config restores to baseAdminConfig (including concurrent edit).
	cancelB()
	if err := <-doneB; err != nil {
		t.Fatalf("Client B failed: %v", err)
	}
	<-allClosed

	if !strings.Contains(outB.String(), lineAfterA) {
		t.Fatalf("Client B did not receive post-A-exit keylog line: %q", outB.String())
	}
	if clientPuts.Load() != 0 {
		t.Fatalf("expected 0 client-side PUT /api/moon/keylog calls, got %d", clientPuts.Load())
	}
	mu.Lock()
	finalEnabled, finalLegs := effectiveState()
	finalLeases := len(activeLeases)
	mu.Unlock()
	if finalLeases != 0 || finalEnabled {
		t.Fatalf("expected all leases released and capture restored to disabled: leases=%d enabled=%v", finalLeases, finalEnabled)
	}
	if !slices.Contains(finalLegs, "mitm_downstream") || !slices.Contains(finalLegs, "proxy_outbound") || slices.Contains(finalLegs, "mitm_upstream") {
		t.Fatalf("final legs = %v, want [mitm_downstream, proxy_outbound] preserving concurrent admin edit", finalLegs)
	}
}

func TestObserveCLICombos22(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

	t.Run("flows --no-initial skips history and keeps live", func(t *testing.T) {
		var queriedFlows atomic.Bool
		var gotStreamReq api.ObserveStreamRequest
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method + " " + r.URL.Path {
			case "POST /api/moon/flows/query":
				queriedFlows.Store(true)
				_ = json.MarshalWrite(w, api.FlowQueryResponse{
					Schema: api.ObserveSchemaVersion, ObservedAt: now,
					Flows: []api.FlowRecord{{ID: "old", Domain: "history.example", UpdatedAt: now.Add(-time.Minute)}},
				})
			case "POST /api/moon/stream":
				_ = json.UnmarshalRead(r.Body, &gotStreamReq)
				w.Header().Set("Content-Type", "text/event-stream")
				// Even if server sends a snapshot, pre-start records must not appear; live event must appear.
				snap, _ := json.Marshal(api.ObserveStreamEvent{
					Seq: 1, Type: "flow_snapshot", Timestamp: now.Add(-time.Second),
					Flows: []api.FlowRecord{{ID: "old", Domain: "history.example", UpdatedAt: now.Add(-time.Minute)}},
				})
				live, _ := json.Marshal(api.ObserveStreamEvent{
					Seq: 2, Type: "flow_open", Timestamp: time.Now().Add(time.Second),
					Flow: &api.FlowRecord{ID: "live-1", Domain: "live-only.example", Protocol: "tcp", Verdict: "proxy", UpdatedAt: time.Now().Add(time.Second)},
				})
				_, _ = io.WriteString(w, "id: 1\ndata: "+string(snap)+"\n\n")
				_, _ = io.WriteString(w, "id: 2\ndata: "+string(live)+"\n\n")
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer server.Close()

		var out bytes.Buffer
		cmd := NewObserveCommand()
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"flows", "-f", "--no-initial", "--reconnect=false", "--api", server.URL, "--color", "never"})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if queriedFlows.Load() {
			t.Fatal("--no-initial must not query initial flow history")
		}
		if gotStreamReq.Snapshot {
			t.Fatal("--no-initial must set stream request Snapshot=false")
		}
		if strings.Contains(out.String(), "history.example") {
			t.Fatalf("--no-initial leaked history flow:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "live-only.example") {
			t.Fatalf("--no-initial missed live flow:\n%s", out.String())
		}
	})

	t.Run("l7 --status 200,4xx builds union filter", func(t *testing.T) {
		var gotL7Req api.L7QueryRequest
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/moon/l7/query" {
				_ = json.UnmarshalRead(r.Body, &gotL7Req)
				_ = json.MarshalWrite(w, api.L7QueryResponse{Schema: api.ObserveSchemaVersion, ObservedAt: now})
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer server.Close()

		cmd := NewObserveCommand()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"l7", "--status", "200,4xx", "--api", server.URL, "--color", "never"})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		f := gotL7Req.Filter
		if f.StatusMin != 0 || f.StatusMax != 0 {
			t.Fatalf("expected StatusMin=0 StatusMax=0 for union status filter, got %d..%d", f.StatusMin, f.StatusMax)
		}
		if !slices.Contains(f.Statuses, 200) || !slices.Contains(f.Statuses, 400) || !slices.Contains(f.Statuses, 404) || !slices.Contains(f.Statuses, 499) || len(f.Statuses) != 101 {
			t.Fatalf("unexpected union Statuses (len=%d)", len(f.Statuses))
		}
	})

	t.Run("flow --body -o json includes fetched L7 bodies", func(t *testing.T) {
		var bodyUnavailable atomic.Bool
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method + " " + r.URL.Path {
			case "GET /api/moon/flows/42":
				_ = json.MarshalWrite(w, api.FlowDetailResponse{
					Schema: api.ObserveSchemaVersion, ObservedAt: now,
					Flow:        api.FlowRecord{ID: "42", FlowID: 42, Domain: "api.example.com"},
					L7Exchanges: []api.L7Exchange{{ID: "l7-1", FlowID: 42, Method: "POST", Status: 200}},
				})
			case "GET /api/moon/l7/l7-1/body":
				if bodyUnavailable.Load() {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.MarshalWrite(w, api.L7BodyResponse{
					Schema:   api.ObserveSchemaVersion,
					ID:       "l7-1",
					Response: &api.L7BodyPayload{Encoding: "utf8", Data: `{"hello":"moon"}`, RawBytes: 16, CapturedBytes: 16},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer server.Close()

		var out bytes.Buffer
		cmd := NewObserveCommand()
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"flow", "42", "--body", "-o", "json", "--api", server.URL})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		var decoded struct {
			Detail   *api.FlowDetailResponse        `json:"detail"`
			L7Bodies map[string]*api.L7BodyResponse `json:"l7_bodies"`
		}
		if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
			t.Fatalf("unmarshal flow --body -o json failed: %v\n%s", err, out.String())
		}
		if decoded.Detail == nil || decoded.L7Bodies["l7-1"] == nil || decoded.L7Bodies["l7-1"].Response == nil || decoded.L7Bodies["l7-1"].Response.Data != `{"hello":"moon"}` {
			t.Fatalf("missing L7 body in flow --body -o json output: %s", out.String())
		}
		for _, mode := range []string{"table", "json"} {
			bodyUnavailable.Store(mode == "json")
			cmd := NewObserveCommand()
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"flow", "42", "--body", "-o", mode, "--api", server.URL})
			if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "exchange l7-1") {
				t.Fatalf("%s missing exchange error: %v", mode, err)
			}
		}
	})

	t.Run("stats follow requests the selected top limit", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/moon/stream" {
				var req api.ObserveStreamRequest
				if err := json.UnmarshalRead(r.Body, &req); err != nil || req.TopK != 20 {
					t.Errorf("stream top_k = %d, want 20 (decode error %v)", req.TopK, err)
				}
				w.Header().Set("Content-Type", "text/event-stream")
				ev, _ := json.Marshal(api.ObserveStreamEvent{
					Seq: 1, Type: "stats", Timestamp: now,
					Stats: &api.ObserveStatsResponse{
						Schema: api.ObserveSchemaVersion, Window: "15m", ObservedAt: now,
						TopDomains: []api.ObserveTopEntry{
							{Key: "a.example", Label: "a.example", Flows: 10},
						},
					},
				})
				_, _ = io.WriteString(w, "id: 1\ndata: "+string(ev)+"\n\n")
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer server.Close()

		var out bytes.Buffer
		cmd := NewObserveCommand()
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"stats", "-f", "--top", "20", "--by", "domain", "--api", server.URL, "--color", "never"})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "a.example") {
			t.Fatalf("missing stats domain:\n%s", out.String())
		}
	})
}

func TestObserveCLIInterfaceZoningAndInboundMonitoring(t *testing.T) {
	now := time.Date(2026, 11, 27, 1, 0, 0, 0, time.UTC)
	var gotFlowReq api.FlowQueryRequest
	var gotStatsReq api.ObserveStatsRequest
	var gotTopoReq api.TopologyRequest

	inboundFlow := api.FlowRecord{
		ID: "flow-in-1", FlowID: 101, State: "active", Direction: "inbound",
		Datapath: "kernel", Verdict: "direct", Protocol: "tcp", IPVersion: 4,
		StartedAt: now, UpdatedAt: now, DurationMS: 250, Origin: "wan",
		SourceIP: "198.51.100.44", SourcePort: 54321,
		DestIP: "192.168.1.50", DestPort: 8443,
		IngressInterface: "pppoe-wan", IngressIfIndex: 9,
		BridgePort: "wlan0", BridgePortIfIndex: 5, BridgeVLAN: 20,
		EgressInterface: "br-lan", EgressIfIndex: 4,
		NATDestIP: "203.0.113.10", NATDestPort: 443,
		UploadBytes: 2048, DownloadBytes: 8192,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /api/moon/flows/query":
			_ = json.UnmarshalRead(r.Body, &gotFlowReq)
			_ = json.MarshalWrite(w, api.FlowQueryResponse{
				Schema: api.ObserveSchemaVersion, Generation: 11, ObservedAt: now,
				Total: 1, Active: 1, Flows: []api.FlowRecord{inboundFlow},
			})
		case "GET /api/moon/flows/flow-in-1":
			_ = json.MarshalWrite(w, api.FlowDetailResponse{
				Schema: api.ObserveSchemaVersion, Generation: 11, ObservedAt: now,
				Flow: inboundFlow,
				Network: &api.FlowNetworkContext{
					Direction: "inbound", Origin: "wan", IPVersion: 4,
					InInterface: "pppoe-wan", IfIndex: 9,
					BridgePort: "wlan0", BridgePortIfIndex: 5, BridgeVLAN: 20,
					EgressInterface: "br-lan", EgressIfIndex: 4,
					NATDestIP: "203.0.113.10", NATDestPort: 443,
				},
			})
		case "POST /api/moon/stats":
			_ = json.UnmarshalRead(r.Body, &gotStatsReq)
			_ = json.MarshalWrite(w, api.ObserveStatsResponse{
				Schema: api.ObserveSchemaVersion, Generation: 11, Window: "15m", ObservedAt: now,
				Summary: api.ObserveStatsSummary{
					ActiveConnections: 3, TotalFlows: 10, DirectFlows: 10,
					InboundFlows: 4, InboundActiveFlows: 2,
					InboundUploadBytes: 4096, InboundDownloadBytes: 16384,
					InboundUploadRateBPS: 1024, InboundDownloadRateBPS: 2048,
				},
				InboundProbes: &api.InboundProbeSummary{
					TCPSYNNoLocalListener: 42, UDPNoLocalListener: 7, BudgetDropped: 1,
					ByInterface: map[string]uint64{"pppoe-wan": 50},
				},
			})
		case "POST /api/moon/topology":
			_ = json.UnmarshalRead(r.Body, &gotTopoReq)
			_ = json.MarshalWrite(w, api.TopologyResponse{
				Schema: api.ObserveSchemaVersion, Generation: 11, Window: "1m", ObservedAt: now,
				Interfaces: []api.TopologyInterface{
					{IfIndex: 4, Name: "br-lan", Kind: "bridge", Role: "lan", BridgePorts: []uint32{5}, Up: true, ActiveFlows: 2, TotalFlows: 8},
					{IfIndex: 5, Name: "wlan0", Kind: "wifi", Role: "lan", MasterIfIndex: 4, MasterName: "br-lan", Up: true, ActiveFlows: 1, TotalFlows: 4, InboundFlows: 1},
					{IfIndex: 9, Name: "pppoe-wan", Kind: "ppp", Role: "wan", Up: true, ActiveFlows: 2, TotalFlows: 10, InboundFlows: 4},
				},
				Nodes: []api.TopologyNode{
					{ID: "wan:1", Column: "source", Kind: "inbound", Direction: "inbound", Interface: "pppoe-wan", BridgePort: "wlan0", BridgeVLAN: 20, EgressInterface: "br-lan", Label: "198.51.100.44", ActiveFlows: 1, TotalFlows: 1},
				},
				InboundProbes: &api.InboundProbeSummary{TCPSYNNoLocalListener: 42, UDPNoLocalListener: 7},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := NewObserveCommand()
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append(args, "--api", server.URL, "--color", "never"))
		if err := cmd.Execute(); err != nil {
			t.Fatalf("observe %v failed: %v", args, err)
		}
		return out.String()
	}

	// 1. CLI flow filters (--dir, --in-if, --bridge-port, --out-if with negation) + wide table rendering.
	wideOut := run("flows", "--wide", "--dir", "inbound,!outbound", "--in-if", "pppoe-wan", "--bridge-port", "wlan0", "--out-if", "br-lan,!wg0")
	f := gotFlowReq.Filter
	if !slices.Equal(f.Directions, []string{"inbound"}) || !slices.Equal(f.IngressInterfaces, []string{"pppoe-wan"}) ||
		!slices.Equal(f.BridgePorts, []string{"wlan0"}) || !slices.Equal(f.EgressInterfaces, []string{"br-lan"}) {
		t.Fatalf("unexpected positive interface/direction filters: %+v", f)
	}
	if f.Exclude == nil || !slices.Equal(f.Exclude.Directions, []string{"outbound"}) || !slices.Equal(f.Exclude.EgressInterfaces, []string{"wg0"}) {
		t.Fatalf("unexpected excluded interface/direction filters: %+v", f.Exclude)
	}
	for _, want := range []string{"DIR", "IFACE", "IN", "pppoe-wan/wlan0.20->br-lan", "in/direct"} {
		if !strings.Contains(wideOut, want) {
			t.Fatalf("wide flow table missing %q:\n%s", want, wideOut)
		}
	}

	// 2. Dict output & flow detail include Direction, Interfaces, Bridge Port + VLAN, and DNAT.
	dictOut := run("flows", "-o", "dict")
	for _, want := range []string{"DIRECTION:", "inbound", "INTERFACES:", "pppoe-wan/wlan0.20->br-lan", "DNAT:", "203.0.113.10:443 -> 192.168.1.50:8443"} {
		if !strings.Contains(dictOut, want) {
			t.Fatalf("dict output missing %q:\n%s", want, dictOut)
		}
	}
	detailOut := run("flow", "flow-in-1")
	for _, want := range []string{"Direction", "inbound", "Bridge Port", "wlan0 (ifindex 5) · vlan 20", "Egress Interface", "br-lan (ifindex 4)", "DNAT Original", "203.0.113.10:443"} {
		if !strings.Contains(detailOut, want) {
			t.Fatalf("flow detail output missing %q:\n%s", want, detailOut)
		}
	}

	// 3. Stats renders Inbound totals + InboundProbes summary and forwards filters.
	statsOut := run("stats", "--direction", "inbound", "--ingress-interface", "pppoe-wan")
	if !slices.Equal(gotStatsReq.Filter.Directions, []string{"inbound"}) || !slices.Equal(gotStatsReq.Filter.IngressInterfaces, []string{"pppoe-wan"}) {
		t.Fatalf("unexpected stats filters: %+v", gotStatsReq.Filter)
	}
	for _, want := range []string{"Inbound", "4 flows (2 active)", "Inbound probes", "tcp_syn_no_local_listener=42", "udp_no_local_listener=7", "budget_dropped=1", "pppoe-wan=50"} {
		if !strings.Contains(statsOut, want) {
			t.Fatalf("stats output missing %q:\n%s", want, statsOut)
		}
	}

	// 4. Topology renders Interfaces hierarchy + InboundProbes summary and forwards filters.
	topoOut := run("topology", "--bridge-port", "wlan0")
	if !slices.Equal(gotTopoReq.Filter.BridgePorts, []string{"wlan0"}) {
		t.Fatalf("unexpected topology filters: %+v", gotTopoReq.Filter)
	}
	for _, want := range []string{"Interfaces", "br-lan", "wlan0", "pppoe-wan", "Inbound probes: tcp_syn_no_local_listener=42 · udp_no_local_listener=7", "pppoe-wan/wlan0.20->br-lan"} {
		if !strings.Contains(topoOut, want) {
			t.Fatalf("topology output missing %q:\n%s", want, topoOut)
		}
	}
}
