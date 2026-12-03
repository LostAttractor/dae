// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/daeuniverse/dae/api"
	apiclient "github.com/daeuniverse/dae/api/client"
)

func TestParseKeyBytes(t *testing.T) {
	input := []byte("j\x1b[A\x1b[B\x1b[5~\x1b[6~\x1b[Z\r\x7f\x03\x1b")
	events := ParseKeyBytes(input)
	want := []Key{
		KeyRune, KeyUp, KeyDown, KeyPgUp, KeyPgDn, KeyBackTab, KeyEnter, KeyBackspace, KeyCtrlC, KeyEsc,
	}
	if len(events) != len(want) {
		t.Fatalf("got %d events (%+v), want %d", len(events), events, len(want))
	}
	for i, k := range want {
		if events[i].Key != k {
			t.Errorf("event[%d] = %v, want %v", i, events[i].Key, k)
		}
	}
	if events[0].Rune != 'j' {
		t.Errorf("event[0].Rune = %q, want 'j'", events[0].Rune)
	}
}

func TestReadKeysAcrossTerminalReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := io.Pipe()
		events := make(chan KeyEvent, 8)
		go ReadKeys(r, events)
		write := func(s string) {
			t.Helper()
			if _, err := io.WriteString(w, s); err != nil {
				t.Fatal(err)
			}
		}
		write("\x1b")
		time.Sleep(5 * time.Millisecond)
		write("[A")
		if got := <-events; got.Key != KeyUp {
			t.Fatalf("split arrow = %+v", got)
		}
		write("\x1b")
		if got := <-events; got.Key != KeyEsc {
			t.Fatalf("standalone Esc = %+v", got)
		}
		write("x\x1b")
		w.Close()
		if got := <-events; got.Rune != 'x' {
			t.Fatalf("key after Esc = %+v", got)
		}
		if got := <-events; got.Key != KeyEsc {
			t.Fatalf("Esc at EOF = %+v", got)
		}
		if got, ok := <-events; ok {
			t.Fatalf("unexpected trailing event %+v", got)
		}
	})
}

func TestScreenSanitizesAndDiffs(t *testing.T) {
	s := NewScreen(40, 4, true)
	s.PutTruncated(0, 0, 20, "evil\x1b[31m-host\x07.com", DefaultStyle().WithFG(ColorCyan))
	s.PutString(0, 1, 20, "中文测试abc", DefaultStyle())

	lines := s.PlainLines()
	if strings.Contains(lines[0], "\x1b") || strings.Contains(lines[0], "\x07") {
		t.Fatalf("escape sequence leaked into screen buffer: %q", lines[0])
	}
	if !strings.Contains(lines[0], "evil-host.com") {
		t.Fatalf("expected sanitized host in row 0, got %q", lines[0])
	}
	if !strings.Contains(lines[1], "中文测试abc") {
		t.Fatalf("expected CJK string in row 1, got %q", lines[1])
	}

	var first, second bytes.Buffer
	if err := s.Flush(&first); err != nil {
		t.Fatal(err)
	}
	if first.Len() == 0 {
		t.Fatal("expected initial Flush to write ANSI bytes")
	}
	// Second flush with no changes must emit zero bytes.
	if err := s.Flush(&second); err != nil {
		t.Fatal(err)
	}
	if second.Len() != 0 {
		t.Fatalf("expected no-op second Flush, got %d bytes", second.Len())
	}
}

func TestParseQuickFilter(t *testing.T) {
	f := ParseQuickFilter("verdict:proxy !out:direct d:github.com cc:us dport:443 asn:13335 active mitm !badword foo", api.FlowFilter{})
	if len(f.Verdicts) != 1 || f.Verdicts[0] != "proxy" {
		t.Fatalf("Verdicts = %v", f.Verdicts)
	}
	if len(f.Domains) != 1 || f.Domains[0] != "github.com" {
		t.Fatalf("Domains = %v", f.Domains)
	}
	if len(f.Countries) != 1 || f.Countries[0] != "US" {
		t.Fatalf("Countries = %v", f.Countries)
	}
	if len(f.DestPorts) != 1 || f.DestPorts[0] != 443 {
		t.Fatalf("DestPorts = %v", f.DestPorts)
	}
	if len(f.ASNs) != 1 || f.ASNs[0] != 13335 {
		t.Fatalf("ASNs = %v", f.ASNs)
	}
	if !f.ActiveOnly || !f.MITMOnly || f.Search != "foo" {
		t.Fatalf("ActiveOnly=%v MITMOnly=%v Search=%q", f.ActiveOnly, f.MITMOnly, f.Search)
	}
	if f.Exclude == nil || len(f.Exclude.Outbounds) != 1 || f.Exclude.Outbounds[0] != "direct" || f.Exclude.Search != "badword" {
		t.Fatalf("Exclude = %+v", f.Exclude)
	}
}

func TestParseL7AndStatusQuickFilter(t *testing.T) {
	f, err := ParseL7QuickFilter("host:api.example.com method:post status:4xx proto:h2 mutated graphql", api.L7Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Hosts) != 1 || f.Hosts[0] != "api.example.com" || len(f.Methods) != 1 || f.Methods[0] != "POST" {
		t.Fatalf("unexpected L7 filter: %+v", f)
	}
	if f.StatusMin != 400 || f.StatusMax != 499 || !f.MutatedOnly || f.Search != "graphql" {
		t.Fatalf("unexpected L7 status/search: %+v", f)
	}
}

func TestAppNavigationInspectorPauseAndRender(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	app := NewApp(Config{Endpoint: "https://router:9443", Color: true})
	app.SetStreamState(StreamLive)
	app.ApplyInspectStatus(&api.InspectStatus{Active: true, Config: api.InspectConfig{Enabled: true}})
	app.ApplyKeylogStatus(&api.KeylogStatus{Enabled: true, Legs: []string{"proxy_outbound"}})
	app.ApplyFlowQuery(&api.FlowQueryResponse{
		Generation: 7,
		Flows: []api.FlowRecord{
			{
				ID: "flow-1", FlowID: 1, State: "active", Datapath: "mitm", Verdict: "proxy",
				Protocol: "tcp", StartedAt: now, UpdatedAt: now, DurationMS: 320,
				SourceIP: "192.168.1.10", SourcePort: 51000, DestIP: "1.1.1.1", DestPort: 443,
				Domain: "api.github.com", Hostname: "laptop", ProcessName: "curl",
				Outbound: "proxy", NodeName: "jp-01", DestGeo: &api.GeoLocation{CountryCode: "JP"},
				UploadBytes: 1024, DownloadBytes: 8192, MITM: true, HasKeylog: true, L7Protocol: "h2",
			},
			{
				ID: "flow-2", FlowID: 2, State: "closed", Datapath: "kernel", Verdict: "direct",
				Protocol: "udp", StartedAt: now.Add(-time.Second), UpdatedAt: now.Add(-time.Second), DurationMS: 45,
				SourceIP: "192.168.1.11", SourcePort: 52000, DestIP: "8.8.8.8", DestPort: 53,
				Domain: "dns.google", Hostname: "phone", Outbound: "direct",
				UploadBytes: 120, DownloadBytes: 256,
			},
		},
	})
	app.ApplyStats(&api.ObserveStatsResponse{
		Window: "15m", Generation: 7,
		Summary: api.ObserveStatsSummary{
			ActiveConnections: 1, TotalFlows: 2, ProxyFlows: 1, DirectFlows: 1,
			UploadRateBPS: 2048, DownloadRateBPS: 16384, ActiveDevices: 2, Countries: 1,
		},
		Series: []api.ObserveSeriesPoint{
			{Timestamp: now.Add(-20 * time.Second), UploadBPS: 1000, DownloadBPS: 4000},
			{Timestamp: now.Add(-10 * time.Second), UploadBPS: 2048, DownloadBPS: 16384},
		},
		TopDomains: []api.ObserveTopEntry{{Key: "api.github.com", Label: "api.github.com", Flows: 1, DownloadBytes: 8192}},
	})

	// Open flow inspector via Enter.
	act := app.HandleKey(KeyEvent{Key: KeyEnter})
	if act.Kind != ActionLoadFlowDetail || act.Target != "flow-1" {
		t.Fatalf("Enter action = %+v, want LoadFlowDetail flow-1", act)
	}
	app.ApplyFlowDetail("flow-1", &api.FlowDetailResponse{
		Flow:   app.flows[0],
		Keylog: &api.FlowKeylogSummary{Available: true, HandshakeCount: 1, Legs: []string{"proxy_outbound"}},
	}, nil)

	// Render at desktop 120x32 and check key elements.
	screen := NewScreen(120, 32, true)
	app.Render(screen)
	rendered := strings.Join(screen.PlainLines(), "\n")
	for _, want := range []string{"MOON", "LIVE", "L7:ON", "KEYLOG:ON", "api.github.com:443 [JP]", "Flow flow-1", "Overview", "proxy_outbound"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered TUI missing %q:\n%s", want, rendered)
		}
	}

	// Pause queues live events and resumes cleanly.
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: ' '})
	if !app.paused || app.streamState != StreamPaused {
		t.Fatal("expected paused state after Space")
	}
	app.ApplyStreamEvent(api.ObserveStreamEvent{
		Type: "flow_open",
		Flow: &api.FlowRecord{
			ID: "flow-3", FlowID: 3, State: "active", Verdict: "block", Protocol: "tcp",
			Domain: "ads.example", DestPort: 443, UpdatedAt: now.Add(time.Second),
		},
	})
	if len(app.flows) != 2 || len(app.pausedEvents) != 1 {
		t.Fatalf("expected queued event while paused: flows=%d queued=%d", len(app.flows), len(app.pausedEvents))
	}
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: ' '})
	if app.paused || len(app.flows) != 3 {
		t.Fatalf("expected resumed with 3 flows, paused=%v flows=%d", app.paused, len(app.flows))
	}

	// Switch to Stats view (4) and render at narrow 80x24.
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: '4'})
	narrow := NewScreen(80, 24, false)
	app.Render(narrow)
	statsOut := strings.Join(narrow.PlainLines(), "\n")
	if !strings.Contains(statsOut, "Top Domains") || !strings.Contains(statsOut, "api.github.com") {
		t.Fatalf("stats view missing expected content:\n%s", statsOut)
	}

	// Open help overlay (?) and close with Esc.
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: '?'})
	app.Render(screen)
	if !strings.Contains(strings.Join(screen.PlainLines(), "\n"), "Keybindings") {
		t.Fatal("expected help overlay to render")
	}
	app.HandleKey(KeyEvent{Key: KeyEsc})
	if app.inputMode != InputNormal {
		t.Fatal("expected Esc to close help overlay")
	}

	// Verify flow_batch upserts + RemovedFlowIDs eviction + ActionInspectHost (H) + ActionExport (W).
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: '1'})
	app.ApplyStreamEvent(api.ObserveStreamEvent{
		Type: "flow_batch",
		Flows: []api.FlowRecord{{
			ID: "flow-4", FlowID: 4, State: "closed", Verdict: "proxy", Protocol: "tcp",
			Domain: "err.example.com", DestPort: 443, UpdatedAt: now.Add(2 * time.Second),
			DialMS: 14.5, TLSVersion: "TLS 1.3", Error: "dial refused",
		}},
		RemovedFlowIDs: []string{"flow-2"},
	})
	if _, exists := app.flowIndex["flow-2"]; exists {
		t.Fatal("expected flow-2 to be removed by flow_batch RemovedFlowIDs")
	}
	if _, exists := app.flowIndex["flow-4"]; !exists {
		t.Fatal("expected flow-4 to be upserted by flow_batch")
	}
	if act := app.HandleKey(KeyEvent{Key: KeyRune, Rune: 'H'}); act.Kind != ActionInspectHost || act.Target == "" {
		t.Fatalf("expected ActionInspectHost from 'H', got %+v", act)
	}
	if act := app.HandleKey(KeyEvent{Key: KeyRune, Rune: 'I'}); act.Kind != ActionToggleInspect {
		t.Fatalf("expected ActionToggleInspect from 'I', got %+v", act)
	}
	if act := app.HandleKey(KeyEvent{Key: KeyRune, Rune: 'K'}); act.Kind != ActionToggleKeylog {
		t.Fatalf("expected ActionToggleKeylog from 'K', got %+v", act)
	}
	if req := app.StreamRequest(); req.BatchMS != 150 {
		t.Fatalf("expected BatchMS=150 on TUI stream request, got %d", req.BatchMS)
	}
}

func TestTUIBufferSortBeforeTruncateAndActiveCompleteReconcile(t *testing.T) {
	base := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	app := NewApp(Config{SortBy: "updated_at", Order: "desc"})

	// Fill buffer to capacity (2000 flows) with older timestamps.
	initial := make([]api.FlowRecord, maxBufferedFlows)
	for i := range maxBufferedFlows {
		ts := base.Add(time.Duration(i) * time.Millisecond)
		initial[i] = api.FlowRecord{
			ID:        fmt.Sprintf("flow-%04d", i),
			FlowID:    uint64(i + 1),
			State:     "closed",
			UpdatedAt: ts,
		}
	}
	app.ApplyFlowQuery(&api.FlowQueryResponse{Flows: initial})
	if len(app.flows) != maxBufferedFlows {
		t.Fatalf("len(flows) = %d, want %d", len(app.flows), maxBufferedFlows)
	}

	// Ingest 2001st flow with the newest timestamp -> must be sorted first and kept at index 0.
	newestTS := base.Add(10 * time.Second)
	app.ApplyStreamEvent(api.ObserveStreamEvent{
		Type: "flow_open",
		Flow: &api.FlowRecord{ID: "flow-newest", FlowID: 99999, State: "active", UpdatedAt: newestTS},
	})
	if len(app.flows) != maxBufferedFlows {
		t.Fatalf("after 2001st flow len(flows) = %d, want %d", len(app.flows), maxBufferedFlows)
	}
	if app.flows[0].ID != "flow-newest" {
		t.Fatalf("top flow = %q, want flow-newest (sort before truncate failed)", app.flows[0].ID)
	}
	if _, stillHasOldest := app.flowIndex["flow-0000"]; stillHasOldest {
		t.Fatal("expected oldest flow-0000 to be evicted")
	}

	// Add a second active flow that arrived AFTER the snapshot timestamp.
	snapTime := newestTS.Add(time.Second)
	postSnapTS := snapTime.Add(time.Second)
	app.ApplyStreamEvent(api.ObserveStreamEvent{
		Type: "flow_open",
		Flow: &api.FlowRecord{ID: "flow-post-snap", FlowID: 100000, State: "active", UpdatedAt: postSnapTS},
	})

	// Complete empty snapshot at snapTime reconciles missed close of flow-newest,
	// while preserving flow-post-snap (UpdatedAt > snapTime) and closed flows.
	app.ApplyStreamEvent(api.ObserveStreamEvent{
		Type:           "flow_snapshot",
		Timestamp:      snapTime,
		ActiveComplete: true,
		Flows:          nil,
	})
	if _, exists := app.flowIndex["flow-newest"]; exists {
		t.Fatal("expected stale active flow-newest to be removed by ActiveComplete empty snapshot")
	}
	if _, exists := app.flowIndex["flow-post-snap"]; !exists {
		t.Fatal("expected newer active flow-post-snap (UpdatedAt > snapshot time) to be preserved")
	}
}

func TestTUIFilterGenerationRejectsStaleResponsesEventsAndStatus(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	app := NewApp(Config{})
	gen1 := app.FilterGen()
	gen2 := app.NextFilterGen()
	if gen2 <= gen1 {
		t.Fatalf("expected monotonically increasing filter gen: %d -> %d", gen1, gen2)
	}

	app.SetStreamStateForGen(gen2, StreamLive)
	app.ApplyFlowQuery(&api.FlowQueryResponse{
		Flows: []api.FlowRecord{{ID: "current", Domain: "current.example", UpdatedAt: now}},
	})

	// Stale gen1 REST query, SSE event, and StreamReconnecting notice must all be dropped.
	stale := asyncMsg{gen: gen1, ctx: t.Context(), apply: refreshResult(&api.FlowQueryResponse{
		Flows: []api.FlowRecord{{ID: "stale", Domain: "stale.example", UpdatedAt: now}},
	}, nil, (*App).ApplyFlowQuery)}
	if stale.current(app) {
		t.Fatal("expected stale gen1 flow query to be rejected")
	}
	if app.ApplyStreamEventForGen(gen1, api.ObserveStreamEvent{
		Type: "flow_open",
		Flow: &api.FlowRecord{ID: "stale-sse", Domain: "stale-sse.example", UpdatedAt: now},
	}) {
		t.Fatal("expected stale gen1 SSE event to be rejected")
	}
	if app.SetStreamStateForGen(gen1, StreamReconnecting) {
		t.Fatal("expected stale gen1 status notice to be rejected")
	}

	if app.streamState != StreamLive {
		t.Fatalf("streamState = %v, want StreamLive", app.streamState)
	}
	if len(app.flows) != 1 || app.flows[0].ID != "current" {
		t.Fatalf("stale gen1 corrupted current view flows: %+v", app.flows)
	}
}

type rejectedStreamBackend struct {
	ClientBackend
	attempts int
}

func (b *rejectedStreamBackend) StreamObserve(context.Context, api.ObserveStreamRequest, string) (EventStream, error) {
	b.attempts++
	if b.attempts == 1 {
		return nil, &apiclient.Error{StatusCode: 503}
	}
	return nil, &apiclient.Error{StatusCode: 400, Message: "unknown flow filter"}
}

func TestTUIReportsRejectedRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	backend := new(rejectedStreamBackend)
	states := make(chan stateMsg, 8)
	runStreamLoop(ctx, 7, backend, api.ObserveStreamRequest{}, nil, states)
	if len(states) != 2 || backend.attempts != 2 {
		t.Fatalf("got %d states and %d attempts", len(states), backend.attempts)
	}
	reconnect, failed := <-states, <-states
	if reconnect.st != StreamReconnecting || failed.gen != 7 || failed.st != StreamFailed || failed.err == nil || !strings.Contains(failed.err.Error(), "unknown flow filter") {
		t.Fatalf("unexpected stream states: %+v, %+v", reconnect, failed)
	}
	app := NewApp(Config{})
	refreshResult(nil, &apiclient.Error{StatusCode: 400, Message: "invalid sort"}, (*App).ApplyFlowQuery)(app)
	screen := NewScreen(80, 24, false)
	app.Render(screen)
	if !strings.Contains(screen.PlainLines()[23], "invalid sort") {
		t.Fatalf("missing REST error in footer: %q", screen.PlainLines()[23])
	}
	app.NextFilterGen()
	if app.requestError != "" {
		t.Fatal("new generation retained previous error")
	}
}

func TestTUIExportsBufferedClosedFlows(t *testing.T) {
	for _, format := range []string{"jsonl", "csv"} {
		t.Run(format, func(t *testing.T) {
			app := NewApp(Config{})
			now := time.Now()
			for i, id := range []string{"older", "newer"} {
				app.ApplyStreamEvent(api.ObserveStreamEvent{Type: "flow_close", Flow: &api.FlowRecord{ID: id, State: "closed", UpdatedAt: now.Add(time.Duration(i) * time.Second)}})
			}
			path := filepath.Join(t.TempDir(), "flows."+format)
			app.HandleKey(KeyEvent{Key: KeyRune, Rune: 'W'})
			app.inputBuf = []rune(path)
			act := app.HandleKey(KeyEvent{Key: KeyEnter})
			app.flows[0].ID = "changed"
			app.NextFilterGen()
			if err := ExecuteExport(t.Context(), act.Export, nil); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			if format == "csv" {
				rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
				if err != nil || len(rows) == 0 || rows[0][0] != "id" {
					t.Fatalf("CSV header: %v (%v)", rows, err)
				}
				for _, row := range rows[1:] {
					ids = append(ids, row[0])
				}
			} else {
				for line := range bytes.Lines(data) {
					var flow api.FlowRecord
					if err := json.Unmarshal(line, &flow); err != nil {
						t.Fatal(err)
					}
					ids = append(ids, flow.ID)
				}
			}
			if !slices.Equal(ids, []string{"newer", "older"}) {
				t.Fatalf("exported IDs %v", ids)
			}
		})
	}
}

func TestTUIRejectsInvalidL7FilterInPrompt(t *testing.T) {
	// Spare capacity also exercises isolation between successive prompt edits.
	app := NewApp(Config{InitialView: ViewL7, L7Filter: api.L7Filter{Hosts: make([]string, 0, 4)}})
	enter := func(value string) Action {
		app.inputBuf = []rune(value)
		app.inputCursor = len(app.inputBuf)
		return app.HandleKey(KeyEvent{Key: KeyEnter})
	}
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: '/'})
	if a := enter("status:200 host:old"); a.Kind != ActionResubscribe {
		t.Fatal(a)
	}
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: '/'})
	for _, raw := range []string{"host:new status:4xx,boo", "status:", "status:,"} {
		if a := enter(raw); a.Kind != ActionNone || app.inputMode != InputQuickFilter {
			t.Fatalf("invalid %q applied: %+v, mode %v", raw, a, app.inputMode)
		}
		screen := NewScreen(100, 16, false)
		app.Render(screen)
		if !strings.Contains(screen.PlainLines()[14], "invalid --status") || string(app.inputBuf) != raw {
			t.Fatalf("validation message or edit buffer missing: %q, %q", screen.PlainLines()[14], app.inputBuf)
		}
		f := app.StreamRequest().L7Filter
		if !slices.Equal(f.Statuses, []int{200}) || !slices.Equal(f.Hosts, []string{"old"}) || app.activeQuickFilter() != "status:200 host:old" {
			t.Fatalf("failed edit changed the active filter: %+v", f)
		}
	}
	if a := enter("status:4xx"); a.Kind != ActionResubscribe || app.EffectiveL7Filter().StatusMin != 400 {
		t.Fatalf("corrected input: %+v, %+v", a, app.EffectiveL7Filter())
	}
}

func TestTUIRESTPageCannotUndoCompleteActiveSnapshot(t *testing.T) {
	app := NewApp(Config{})
	now := time.Now()
	rows := make([]api.FlowRecord, 300)
	for i := range rows {
		rows[i] = api.FlowRecord{ID: fmt.Sprint(i), State: "active", UpdatedAt: now.Add(-time.Minute)}
	}
	page := &api.FlowQueryResponse{ObservedAt: now.Add(-time.Second), NextCursor: "next", Flows: rows[:200]}
	app.ApplyStreamEvent(api.ObserveStreamEvent{Type: "flow_snapshot", Timestamp: now, Flows: rows, ActiveComplete: true})
	for _, observedAt := range []time.Time{now.Add(-time.Second), now.Add(time.Second)} {
		page.ObservedAt = observedAt
		app.ApplyFlowQuery(page)
		if n := len(app.snapshotExport("flows.jsonl").Flows); n != len(rows) {
			t.Fatalf("REST page reduced %d active flows to %d", len(rows), n)
		}
	}
	app.ApplyStreamEvent(api.ObserveStreamEvent{Type: "flow_snapshot", Timestamp: now.Add(2 * time.Second), ActiveComplete: true})
	app.ApplyFlowQuery(page)
	if n := len(app.snapshotExport("flows.jsonl").Flows); n != 0 {
		t.Fatalf("REST page restored %d inactive flows", n)
	}
}

func TestTUIHistoryWindowAppliesToSnapshotsLiveAndDelayedPages(t *testing.T) {
	now := time.Now()
	for _, fixed := range []bool{false, true} {
		cfg := Config{Window: "1m"}
		if fixed {
			cfg.L7Filter.Since = now.Add(-time.Hour)
			cfg.DNSFilter.Until = now
		}
		app := NewApp(cfg)
		dns := api.DNSQueryRecord{ID: "dns", Timestamp: now}
		l7 := api.L7Exchange{ID: "l7", StartedAt: now}
		live := func() {
			app.ApplyStreamEvent(api.ObserveStreamEvent{Type: "dns", Timestamp: now, DNS: &dns})
			app.ApplyStreamEvent(api.ObserveStreamEvent{Type: "l7", Timestamp: now, L7: &l7})
		}
		assertRows := func(want int) {
			t.Helper()
			app.view = ViewDNS
			dnsCount := len(app.snapshotExport("dns.jsonl").DNS)
			app.view = ViewL7
			l7Count := len(app.snapshotExport("l7.har").L7Req.ExchangeIDs)
			if dnsCount != want || l7Count != want {
				t.Fatalf("fixed=%v: exported DNS=%d L7=%d, want %d each", fixed, dnsCount, l7Count, want)
			}
		}
		live()
		app.ApplyStreamEvent(api.ObserveStreamEvent{Type: "flow_snapshot", Timestamp: now.Add(time.Minute)})
		assertRows(1)
		app.ApplyStats(&api.ObserveStatsResponse{ObservedAt: now.Add(2 * time.Minute)})
		want := 0
		if fixed {
			want = 1
		}
		assertRows(want)
		app.ApplyDNSQuery(&api.DNSQueryResponse{ObservedAt: now, Queries: []api.DNSQueryRecord{dns}})
		app.ApplyL7Query(&api.L7QueryResponse{ObservedAt: now, Exchanges: []api.L7Exchange{l7}})
		live()
		assertRows(want)
	}
}

func TestTUIFlowWindowExpiresClosedRowsBeforeExport(t *testing.T) {
	now := time.Now()
	rows := []api.FlowRecord{
		{ID: "expired", State: "closed", UpdatedAt: now.Add(-61 * time.Second)},
		{ID: "boundary", State: "closed", StartedAt: now.Add(-time.Minute)},
		{ID: "active", State: "active", UpdatedAt: now.Add(-time.Hour)},
	}
	cases := []struct {
		window      string
		filter      api.FlowFilter
		keepExpired bool
	}{
		{window: "1m"},
		{window: "all", keepExpired: true},
		{window: "1m", filter: api.FlowFilter{Since: now.Add(-time.Hour)}, keepExpired: true},
	}
	for _, tc := range cases {
		app := NewApp(Config{Window: tc.window, FlowFilter: tc.filter})
		query := &api.FlowQueryResponse{ObservedAt: now.Add(-time.Second), Flows: rows}
		app.ApplyFlowQuery(query)
		app.ApplyStreamEvent(api.ObserveStreamEvent{Type: "flow_snapshot", Timestamp: now, ActiveComplete: true, Flows: rows[2:]})
		if _, ok := app.flowIndex["expired"]; ok != tc.keepExpired {
			t.Fatalf("window %s since %s, expired row present: %v", tc.window, tc.filter.Since, ok)
		}
		app.ApplyFlowQuery(query) // A delayed REST reply must not restore expired rows.
		export := app.snapshotExport("flows.jsonl").Flows
		if !slices.ContainsFunc(export, func(f api.FlowRecord) bool { return f.ID == "active" }) ||
			!slices.ContainsFunc(export, func(f api.FlowRecord) bool { return f.ID == "boundary" }) ||
			slices.ContainsFunc(export, func(f api.FlowRecord) bool { return f.ID == "expired" }) != tc.keepExpired {
			t.Fatalf("window %s since %s exported %+v", tc.window, tc.filter.Since, export)
		}
	}
}

func TestTUIL7ExportSnapshotsVisibleIDs(t *testing.T) {
	app := NewApp(Config{InitialView: ViewL7})
	empty := app.snapshotExport("empty.har")
	body, err := json.Marshal(empty.L7Req)
	if err != nil || !bytes.Contains(body, []byte(`"exchange_ids":[]`)) {
		t.Fatalf("empty selection on wire: %s (%v)", body, err)
	}

	app.l7.put(api.L7Exchange{ID: "older"}, time.Time{})
	app.l7.put(api.L7Exchange{ID: "newer"}, time.Time{})
	snap := app.snapshotExport("paused.jsonl")
	app.l7.put(api.L7Exchange{ID: "after-confirmation"}, time.Time{})
	if !slices.Equal(snap.L7Req.ExchangeIDs, []string{"newer", "older"}) || snap.L7Req.Format != "jsonl" || snap.L7Req.IncludeBodies {
		t.Fatalf("unexpected export request: %+v", snap.L7Req)
	}
	for _, toggle := range []bool{true, false} {
		app.HandleKey(KeyEvent{Key: KeyRune, Rune: 'W'})
		if toggle {
			app.HandleKey(KeyEvent{Key: KeyTab})
		}
		snap := app.HandleKey(KeyEvent{Key: KeyEnter}).Export
		if snap == nil || snap.L7Req.IncludeBodies != toggle {
			t.Fatalf("toggle=%v: export %+v", toggle, snap)
		}
	}

}

func TestTUIExportSnapshotAndAtomicWrite(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	// 1. Failed export preserves pre-existing destination file contents intact.
	existing := filepath.Join(dir, "existing.jsonl")
	if err := os.WriteFile(existing, []byte("precious-existing-data\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := NewApp(Config{InitialView: ViewFlows})
	app.flows = []api.FlowRecord{{ID: "written"}, {StartedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}}
	snap := app.snapshotExport(existing)
	err := ExecuteExport(t.Context(), snap, nil)
	if err == nil {
		t.Fatal("expected export error")
	}
	got, err := os.ReadFile(existing)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "precious-existing-data\n" {
		t.Fatalf("failed export clobbered existing file: %q", string(got))
	}

	// 2. Confirming export on DNS tab and immediately switching to Flows tab
	// still exports the snapshotted DNS data atomically with 0600 perms.
	dnsApp := NewApp(Config{InitialView: ViewDNS})
	dnsApp.ApplyDNSQuery(&api.DNSQueryResponse{
		Queries: []api.DNSQueryRecord{{ID: "dns-1", Timestamp: now, QName: "snap.example.com", QType: "A", RCode: "NOERROR"}},
	})
	dnsOut := filepath.Join(dir, "dns-export.jsonl")
	dnsApp.HandleKey(KeyEvent{Key: KeyRune, Rune: 'W'})
	dnsApp.inputBuf = []rune(dnsOut)
	dnsApp.inputCursor = len(dnsApp.inputBuf)
	act := dnsApp.HandleKey(KeyEvent{Key: KeyEnter})
	if act.Kind != ActionExport || act.Export == nil {
		t.Fatalf("expected ActionExport with snapshot, got %+v", act)
	}
	// Immediately switch tab and clear local DNS before executing export!
	dnsApp.HandleKey(KeyEvent{Key: KeyRune, Rune: '1'})
	dnsApp.dns.reset(nil)

	if err := ExecuteExport(t.Context(), act.Export, nil); err != nil {
		t.Fatalf("ExecuteExport failed: %v", err)
	}
	info, err := os.Stat(dnsOut)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("exported file perms = %04o, want 0600", info.Mode().Perm())
	}
	exported, err := os.ReadFile(dnsOut)
	if err != nil || !strings.Contains(string(exported), "snap.example.com") {
		t.Fatalf("exported DNS content unexpected: %q err=%v", string(exported), err)
	}
}

func TestTUIReconnectMergesRetainedHistoryIntoLocalRows(t *testing.T) {
	a := NewApp(Config{})
	now := time.Now()
	a.ApplyStreamEvent(api.ObserveStreamEvent{Type: "dns", DNS: &api.DNSQueryRecord{ID: "local", Timestamp: now}})
	a.ApplyStreamEvent(api.ObserveStreamEvent{Type: "l7", L7: &api.L7Exchange{ID: "local", StartedAt: now}})
	reconnected := now.Add(time.Minute)
	a.ApplyDNSQuery(&api.DNSQueryResponse{ObservedAt: reconnected, Queries: []api.DNSQueryRecord{{ID: "gap", Timestamp: reconnected}}})
	a.ApplyL7Query(&api.L7QueryResponse{ObservedAt: reconnected, Exchanges: []api.L7Exchange{{ID: "gap", StartedAt: reconnected}}})

	// A later empty retained page (for example, after retention is disabled) keeps both rows.
	a.ApplyDNSQuery(&api.DNSQueryResponse{ObservedAt: reconnected.Add(time.Second)})
	a.ApplyL7Query(&api.L7QueryResponse{ObservedAt: reconnected.Add(time.Second)})
	if len(a.dns.rows) != 2 || a.dns.at(0).ID != "gap" || a.dns.at(1).ID != "local" {
		t.Fatalf("DNS history after reconnect: %+v", a.dns.rows)
	}
	if len(a.l7.rows) != 2 || a.l7.at(0).ID != "gap" || a.l7.at(1).ID != "local" {
		t.Fatalf("L7 history after reconnect: %+v", a.l7.rows)
	}
}

func TestTUILateSnapshotPreservesLiveEvents(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Second)

	app := NewApp(Config{})
	gen := app.FilterGen()

	// 1. DNS: live DNS event arrives first at t1, then older empty same-gen REST snapshot (ObservedAt=t0) arrives.
	app.ApplyStreamEventForGen(gen, api.ObserveStreamEvent{
		Type:      "dns",
		Timestamp: t1,
		DNS:       &api.DNSQueryRecord{ID: "dns-live", Timestamp: t1, QName: "live.example.com", QType: "A", RCode: "NOERROR"},
	})
	app.ApplyDNSQuery(&api.DNSQueryResponse{
		ObservedAt: t0,
		Queries:    nil,
	})
	if len(app.dns.rows) != 1 || app.dns.at(0).ID != "dns-live" {
		t.Fatalf("older empty DNS snapshot wiped live DNS record: %+v", app.dns)
	}

	// 2. L7: live L7 exchange arrives first at t1, then older empty same-gen REST snapshot arrives.
	app.ApplyStreamEventForGen(gen, api.ObserveStreamEvent{
		Type:      "l7",
		Timestamp: t1,
		L7:        &api.L7Exchange{ID: "l7-live", StartedAt: t1, Method: "GET", Host: "api.example.com", Path: "/live", Status: 200},
	})
	app.ApplyL7Query(&api.L7QueryResponse{
		ObservedAt: t0,
		Exchanges:  nil,
	})
	if len(app.l7.rows) != 1 || app.l7.at(0).ID != "l7-live" {
		t.Fatalf("older empty L7 snapshot wiped live L7 exchange: %+v", app.l7)
	}

	// 3. Flow: live open, live close, and live remove all survive an older REST snapshot at t0.
	app.ApplyStreamEventForGen(gen, api.ObserveStreamEvent{
		Type:      "flow_open",
		Timestamp: t1,
		Flow:      &api.FlowRecord{ID: "flow-live", FlowID: 1, State: "active", Domain: "new.example.com", UpdatedAt: t1},
	})
	app.ApplyStreamEventForGen(gen, api.ObserveStreamEvent{
		Type:      "flow_close",
		Timestamp: t1,
		Flow:      &api.FlowRecord{ID: "flow-closing", FlowID: 2, State: "closed", Domain: "closing.example.com", UpdatedAt: t1},
	})
	app.ApplyStreamEventForGen(gen, api.ObserveStreamEvent{
		Type:      "flow_remove",
		Timestamp: t1,
		FlowID:    "flow-deleted",
	})
	app.ApplyFlowQuery(&api.FlowQueryResponse{
		ObservedAt: t0,
		Flows: []api.FlowRecord{
			{ID: "flow-hist", FlowID: 10, State: "active", Domain: "hist.example.com", UpdatedAt: t0},
			{ID: "flow-closing", FlowID: 2, State: "active", Domain: "closing.example.com", UpdatedAt: t0},
			{ID: "flow-deleted", FlowID: 3, State: "closed", Domain: "deleted.example.com", UpdatedAt: t0},
		},
	})
	if _, ok := app.flowIndex["flow-live"]; !ok {
		t.Fatal("older flow snapshot wiped live flow-live")
	}
	if _, ok := app.flowIndex["flow-hist"]; !ok {
		t.Fatal("expected historical flow-hist from REST snapshot to be merged")
	}
	if idx, ok := app.flowIndex["flow-closing"]; !ok || app.flows[idx].State != "closed" {
		t.Fatalf("older flow snapshot regressed closed flow-closing back to active: %+v", app.flows)
	}
	if _, ok := app.flowIndex["flow-deleted"]; ok {
		t.Fatal("older flow snapshot resurrected live-removed flow-deleted")
	}
}

func TestTUIKeepsSelectedFlowWhenPrecedingRowDisappears(t *testing.T) {
	now := time.Now()
	rows := []api.FlowRecord{
		{ID: "A", State: "active", UpdatedAt: now},
		{ID: "B", State: "active", UpdatedAt: now.Add(-time.Second)},
		{ID: "C", State: "active", UpdatedAt: now.Add(-2 * time.Second)},
	}
	for _, update := range []string{"flow_remove", "flow_batch", "flow_snapshot", "rest"} {
		t.Run(update, func(t *testing.T) {
			a := NewApp(Config{})
			a.ApplyFlowQuery(&api.FlowQueryResponse{ObservedAt: now, Flows: rows})
			a.HandleKey(KeyEvent{Key: KeyDown})
			next := now.Add(time.Second)
			if update == "rest" {
				a.ApplyFlowQuery(&api.FlowQueryResponse{ObservedAt: next, Flows: rows[1:]})
			} else {
				a.ApplyStreamEvent(api.ObserveStreamEvent{
					Type: update, Timestamp: next, FlowID: "A", RemovedFlowIDs: []string{"A"},
					ActiveComplete: true, Flows: rows[1:],
				})
			}
			selected, ok := a.selectedFlow()
			if !ok || selected.ID != "B" || len(a.flows) != 2 {
				t.Fatalf("selected %q among %d rows after %s", selected.ID, len(a.flows), update)
			}
		})
	}
}

func TestTUIPauseOverflowTriggersResyncAndClearsStaleActiveFlow(t *testing.T) {
	base := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	app := NewApp(Config{})
	gen1 := app.FilterGen()
	app.SetStreamStateForGen(gen1, StreamLive)
	app.ApplyFlowQuery(&api.FlowQueryResponse{
		ObservedAt: base,
		Flows: []api.FlowRecord{
			{ID: "flow-1", FlowID: 1, State: "active", Domain: "active.example.com", UpdatedAt: base},
		},
	})

	// Pause live updates.
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: ' '})
	if !app.paused {
		t.Fatal("expected paused state")
	}

	// Fill pause queue to its 2,000-event cap.
	for i := range maxPausedEvents {
		app.ApplyStreamEventForGen(gen1, api.ObserveStreamEvent{
			Type:      "flow_update",
			Timestamp: base.Add(time.Duration(i+1) * time.Millisecond),
			Flow:      &api.FlowRecord{ID: "flow-noise", FlowID: 2, State: "active", UpdatedAt: base.Add(time.Duration(i+1) * time.Millisecond)},
		})
	}
	// 2,001st event closes flow-1 -> overflows the pause buffer.
	closeTS := base.Add(10 * time.Second)
	app.ApplyStreamEventForGen(gen1, api.ObserveStreamEvent{
		Type:      "flow_close",
		Timestamp: closeTS,
		Flow:      &api.FlowRecord{ID: "flow-1", FlowID: 1, State: "closed", Domain: "active.example.com", UpdatedAt: closeTS},
	})
	if app.pausedDropped != 1 {
		t.Fatalf("pausedDropped = %d, want 1", app.pausedDropped)
	}
	scr := NewScreen(100, 20, false)
	app.Render(scr)
	if !strings.Contains(scr.PlainLines()[0], "!1") {
		t.Fatalf("header did not display pause overflow indicator: %q", scr.PlainLines()[0])
	}

	// Resume must request ActionRefreshAll and notify the user of the unrecoverable history gap.
	act := app.HandleKey(KeyEvent{Key: KeyRune, Rune: ' '})
	if act.Kind != ActionRefreshAll {
		t.Fatalf("resume after pause overflow returned action %v, want ActionRefreshAll", act.Kind)
	}
	if !app.toastWarn || !strings.Contains(strings.ToLower(app.toast), "overflow") {
		t.Fatalf("expected warning toast about pause overflow/history gap, got warn=%v toast=%q", app.toastWarn, app.toast)
	}

	// Simulate Run() executing ActionRefreshAll -> reloadGeneration() with fresh daemon state where flow-1 is closed.
	app.NextFilterGen()
	app.ApplyFlowQuery(&api.FlowQueryResponse{
		ObservedAt: closeTS.Add(time.Second),
		Flows: []api.FlowRecord{
			{ID: "flow-1", FlowID: 1, State: "closed", Domain: "active.example.com", UpdatedAt: closeTS},
		},
	})
	if idx, ok := app.flowIndex["flow-1"]; ok && app.flows[idx].State == "active" {
		t.Fatalf("flow-1 must not remain displayed as active after overflow resync: %+v", app.flows[idx])
	}
}

func TestTUITabFilterAndSubscriptionConsistency(t *testing.T) {
	app := NewApp(Config{InitialView: ViewFlows})

	// Enter domain:example.com in Flows tab.
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: '/'})
	for _, r := range "domain:example.com" {
		app.HandleKey(KeyEvent{Key: KeyRune, Rune: r})
	}
	act := app.HandleKey(KeyEvent{Key: KeyEnter})
	if act.Kind != ActionResubscribe {
		t.Fatalf("expected ActionResubscribe after filter confirm, got %+v", act)
	}

	reqFlows := app.StreamRequest()
	if len(reqFlows.Filter.Domains) != 1 || reqFlows.Filter.Domains[0] != "example.com" {
		t.Fatalf("Flows StreamRequest Filter.Domains = %v, want [example.com]", reqFlows.Filter.Domains)
	}
	if reqFlows.DNSFilter == nil || reqFlows.DNSFilter.QName != "" {
		t.Fatalf("DNS StreamRequest filter should remain unfiltered, got %+v", reqFlows.DNSFilter)
	}

	scr := NewScreen(120, 24, false)
	app.Render(scr)
	flowsTabBar := scr.PlainLines()[1]
	if !strings.Contains(flowsTabBar, "/domain:example.com") {
		t.Fatalf("Flows tab bar missing active filter badge: %q", flowsTabBar)
	}

	// Switch to DNS tab ('3'): top filter bar must match the actual unfiltered DNS subscription/data.
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: '3'})
	app.Render(scr)
	dnsTabBar := scr.PlainLines()[1]
	if strings.Contains(dnsTabBar, "domain:example.com") {
		t.Fatalf("DNS tab bar leaked Flows filter badge despite unfiltered DNS subscription: %q", dnsTabBar)
	}
	reqOnDNS := app.StreamRequest()
	if len(reqOnDNS.Filter.Domains) != 1 || reqOnDNS.Filter.Domains[0] != "example.com" {
		t.Fatalf("switching to DNS mutated Flows subscription filter: %+v", reqOnDNS.Filter.Domains)
	}
	if reqOnDNS.DNSFilter == nil || reqOnDNS.DNSFilter.QName != "" || app.EffectiveDNSFilter().QName != "" {
		t.Fatalf("DNS filter mismatch after tab switch: stream=%+v effective=%+v", reqOnDNS.DNSFilter, app.EffectiveDNSFilter())
	}

	// Entering a DNS-specific filter on DNS tab updates DNS query/subscription and DNS tab bar only.
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: '/'})
	for _, r := range "domain:dns.example.org" {
		app.HandleKey(KeyEvent{Key: KeyRune, Rune: r})
	}
	if act := app.HandleKey(KeyEvent{Key: KeyEnter}); act.Kind != ActionResubscribe {
		t.Fatalf("expected ActionResubscribe for DNS filter, got %+v", act)
	}
	if got := app.EffectiveDNSFilter().QName; got != "dns.example.org" {
		t.Fatalf("EffectiveDNSFilter().QName = %q, want dns.example.org", got)
	}
	if got := app.StreamRequest().DNSFilter.QName; got != "dns.example.org" {
		t.Fatalf("StreamRequest().DNSFilter.QName = %q, want dns.example.org", got)
	}
	app.Render(scr)
	if !strings.Contains(scr.PlainLines()[1], "/domain:dns.example.org") || strings.Contains(scr.PlainLines()[1], "domain:example.com") {
		t.Fatalf("DNS tab bar did not match DNS filter: %q", scr.PlainLines()[1])
	}

	// Switching back to Flows restores Flows filter display and keeps both subscriptions intact.
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: '1'})
	app.Render(scr)
	if !strings.Contains(scr.PlainLines()[1], "/domain:example.com") || strings.Contains(scr.PlainLines()[1], "dns.example.org") {
		t.Fatalf("Flows tab bar did not match Flows filter after switching back: %q", scr.PlainLines()[1])
	}
}

func TestTUIInterfaceZoningAndInboundDisplayAndFilters(t *testing.T) {
	now := time.Date(2026, 11, 27, 1, 0, 0, 0, time.UTC)

	// 1. Quick filter tokens (including snake_case, aliases, bare inbound, and exclusions).
	f := ParseQuickFilter("direction:inbound !direction:outbound ingress_interface:pppoe-wan in:eth0 bridge_port:wlan0 !bridge_port:eth2 egress_interface:br-lan !egress:wg0", api.FlowFilter{})
	if len(f.Directions) != 1 || f.Directions[0] != "inbound" ||
		len(f.IngressInterfaces) != 2 || f.IngressInterfaces[0] != "pppoe-wan" || f.IngressInterfaces[1] != "eth0" ||
		len(f.BridgePorts) != 1 || f.BridgePorts[0] != "wlan0" ||
		len(f.EgressInterfaces) != 1 || f.EgressInterfaces[0] != "br-lan" {
		t.Fatalf("unexpected interface/direction quick filter: %+v", f)
	}
	if f.Exclude == nil || len(f.Exclude.Directions) != 1 || f.Exclude.Directions[0] != "outbound" ||
		len(f.Exclude.BridgePorts) != 1 || f.Exclude.BridgePorts[0] != "eth2" ||
		len(f.Exclude.EgressInterfaces) != 1 || f.Exclude.EgressInterfaces[0] != "wg0" {
		t.Fatalf("unexpected interface/direction quick filter Exclude: %+v", f.Exclude)
	}

	// The inbound toggle overrides the configured direction until switched off.
	app := NewApp(Config{InitialView: ViewFlows, FlowFilter: api.FlowFilter{Directions: []string{"outbound"}}})
	if act := app.HandleKey(KeyEvent{Key: KeyRune, Rune: 'i'}); act.Kind != ActionResubscribe {
		t.Fatalf("'i' toggle returned %+v, want ActionResubscribe", act)
	}
	if eff := app.EffectiveFlowFilter(); len(eff.Directions) != 1 || eff.Directions[0] != "inbound" {
		t.Fatalf("EffectiveFlowFilter after 'i' = %+v, want Directions=[inbound]", eff.Directions)
	}

	app.HandleKey(KeyEvent{Key: KeyRune, Rune: 'i'})
	if eff := app.EffectiveFlowFilter(); len(eff.Directions) != 1 || eff.Directions[0] != "outbound" {
		t.Fatalf("directions after disabling inbound toggle = %v", eff.Directions)
	}
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: 'i'})

	// 3. Render wide Flows table, Flow inspector (Overview + Network), header PROBES badge, and Stats view.
	flow := api.FlowRecord{
		ID: "flow-in", FlowID: 77, State: "active", Direction: "inbound",
		Datapath: "kernel", Verdict: "direct", Protocol: "tcp",
		StartedAt: now, UpdatedAt: now, DurationMS: 120,
		SourceIP: "198.51.100.9", SourcePort: 40000,
		DestIP: "192.168.1.20", DestPort: 8443,
		IngressInterface: "pppoe-wan", BridgePort: "wlan0", BridgeVLAN: 10, EgressInterface: "br-lan",
		NATDestIP: "203.0.113.5", NATDestPort: 443,
		UploadBytes: 512, DownloadBytes: 4096,
	}
	app.ApplyFlowQuery(&api.FlowQueryResponse{ObservedAt: now, Flows: []api.FlowRecord{flow}})
	app.ApplyStats(&api.ObserveStatsResponse{
		Window: "15m", ObservedAt: now,
		Summary: api.ObserveStatsSummary{
			ActiveConnections: 2, TotalFlows: 5, DirectFlows: 5,
			InboundFlows: 2, InboundActiveFlows: 1, InboundUploadRateBPS: 1024, InboundDownloadRateBPS: 2048,
		},
		InboundProbes: &api.InboundProbeSummary{TCPSYNNoLocalListener: 19, UDPNoLocalListener: 4, BudgetDropped: 2},
	})
	app.HandleKey(KeyEvent{Key: KeyEnter})
	app.ApplyFlowDetail("flow-in", &api.FlowDetailResponse{
		Flow: flow,
		Network: &api.FlowNetworkContext{
			Direction: "inbound", Origin: "wan", IPVersion: 4,
			InInterface: "pppoe-wan", IfIndex: 9,
			BridgePort: "wlan0", BridgePortIfIndex: 5, BridgeVLAN: 10,
			EgressInterface: "br-lan", EgressIfIndex: 4,
			NATDestIP: "203.0.113.5", NATDestPort: 443,
		},
	}, nil)

	scr := NewScreen(130, 32, false)
	app.Render(scr)
	out := strings.Join(scr.PlainLines(), "\n")
	for _, want := range []string{"PROBES:25", "INBOUND", "IFACE", "IN/direct", "pppoe-wan/wlan0.", "203.0.113.5:443 → 192.168.1.20:8443"} {
		if !strings.Contains(out, want) {
			t.Fatalf("TUI Flows+Overview render missing %q:\n%s", want, out)
		}
	}

	// Switch inspector to Network & Rule tab (']') and verify bridge port, VLAN, egress, DNAT.
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: ']'})
	app.Render(scr)
	netOut := strings.Join(scr.PlainLines(), "\n")
	for _, want := range []string{"Direction:", "inbound", "Bridge Port:", "wlan0 (ifindex 5) · vlan 10", "Egress Interface:", "br-lan (ifindex 4)", "DNAT Original:", "203.0.113.5:443"} {
		if !strings.Contains(netOut, want) {
			t.Fatalf("TUI Network inspector tab missing %q:\n%s", want, netOut)
		}
	}

	// Switch to Stats view ('4') and verify inbound summary + probes line.
	app.HandleKey(KeyEvent{Key: KeyRune, Rune: '4'})
	app.Render(scr)
	statsOut := strings.Join(scr.PlainLines(), "\n")
	for _, want := range []string{"Inbound: 2 flows (1 active)", "No local socket: syn=19 udp=4 budget drop=2"} {
		if !strings.Contains(statsOut, want) {
			t.Fatalf("TUI Stats view missing %q:\n%s", want, statsOut)
		}
	}
}

func TestInspectorActionsFollowVisibleRow(t *testing.T) {
	app := NewApp(Config{})
	key := func(r rune) Action { return app.HandleKey(KeyEvent{Key: KeyRune, Rune: r}) }
	esc := func() { app.HandleKey(KeyEvent{Key: KeyEsc}) }
	app.ApplyFlowQuery(&api.FlowQueryResponse{Flows: []api.FlowRecord{{ID: "flow", Domain: "flow.example"}}})
	app.l7.put(api.L7Exchange{ID: "older"}, time.Time{})
	app.l7.put(api.L7Exchange{ID: "newer"}, time.Time{})

	if got := key('b'); got.Kind != ActionNone {
		t.Fatalf("body action outside L7: %+v", got)
	}
	flow := key('e')
	if flow.Kind != ActionLoadFlowExplain || flow.Target != "flow" {
		t.Fatalf("explain selected flow: %+v", flow)
	}
	app.ApplyFlowDetail("flow", &api.FlowDetailResponse{Flow: app.flows[0]}, nil)
	app.ApplyStreamEvent(api.ObserveStreamEvent{Type: "flow_open", Flow: &api.FlowRecord{
		ID: "latest", Domain: "other.example", UpdatedAt: time.Now(),
	}})
	if got := key('H'); got.Target != "flow.example" {
		t.Fatalf("live traffic changed the inspector's host: %+v", got)
	}
	if got := key('2'); got.Kind != ActionLoadL7Detail || got.Target != "newer" {
		t.Fatalf("switch with open inspector: %+v", got)
	}
	app.ApplyFlowExplain("flow", &api.FlowExplainResponse{}, nil)
	if app.inspExplain != nil || app.inspFlow != nil {
		t.Fatal("L7 view retained the hidden flow")
	}
	for _, r := range []rune{'e', 'H'} {
		if got := key(r); got.Kind != ActionNone {
			t.Fatalf("L7 acted on hidden flow with %c: %+v", r, got)
		}
	}
	app.ApplyL7Detail("newer", &api.L7ExchangeDetail{Exchange: api.L7Exchange{ID: "newer"}}, nil)
	esc()
	key('j')
	if got := key('b'); got.Kind != ActionLoadL7Body || got.Target != "older" || app.inspL7 != nil || app.inspL7ID != "older" {
		t.Fatalf("body shortcut after selecting another row: %+v, inspector %q", got, app.inspL7ID)
	}
	app.ApplyL7Body("newer", &api.L7BodyResponse{ID: "newer"}, nil)
	if app.inspBody != nil {
		t.Fatal("late body from previous selection reached the inspector")
	}
	for _, tab := range []rune{'3', '4'} {
		key(tab)
		for _, r := range []rune{'e', 'H', 'b'} {
			if got := key(r); got.Kind != ActionNone {
				t.Fatalf("tab %c acted on hidden row with %c: %+v", tab, r, got)
			}
		}
	}
}

func TestExportOffersOnlySupportedFormats(t *testing.T) {
	for _, view := range []ViewMode{ViewDNS, ViewStats} {
		app := NewApp(Config{InitialView: view})
		app.HandleKey(KeyEvent{Key: KeyRune, Rune: 'W'})
		if app.promptLabel != "Export (.jsonl)" {
			t.Fatalf("%s prompt: %s", view.Name(), app.promptLabel)
		}
		csvPath := filepath.Join(t.TempDir(), "records.CSV")
		if err := ExecuteExport(t.Context(), app.snapshotExport(csvPath), nil); err == nil {
			t.Fatalf("%s export accepted CSV", view.Name())
		}
		if _, err := os.Stat(csvPath); !os.IsNotExist(err) {
			t.Fatalf("unsupported export created a file: %v", err)
		}
	}
}
