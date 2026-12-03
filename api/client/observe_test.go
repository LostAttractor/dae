// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/internal/testutil"
)

func TestObserveRESTEndpoints(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	var seen []string

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			t.Errorf("%s %s carried forbidden query string %q", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		if r.Header.Get("Authorization") != "Bearer admin-secret" {
			t.Errorf("%s %s missing Bearer token", r.Method, r.URL.Path)
		}
		if r.Method != http.MethodGet && r.Header.Get("X-Dae-API") != "1" {
			t.Errorf("%s %s missing X-Dae-API: 1", r.Method, r.URL.Path)
		}
		seen = append(seen, r.Method+" "+r.URL.Path)

		switch r.Method + " " + r.URL.Path {
		case "GET /api/moon/capabilities":
			_ = json.MarshalWrite(w, api.ObserveCapabilities{
				Schema:                    api.ObserveSchemaVersion,
				Generation:                3,
				GeoIP:                     api.ObserveGeoIPCapability{Available: true, Source: "mmdb", HasCity: true, HasCoords: true, HasASN: true},
				KernelFlowEventsSupported: true,
				FlowHistorySize:           4096,
				Windows:                   []string{"1m", "15m", "1h", "24h"},
			})
		case "PUT /api/moon/settings":
			var req api.ObserveSettingsRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil || req.KernelFlowEvents == nil || !*req.KernelFlowEvents {
				t.Errorf("unexpected settings body: %+v %v", req, err)
			}
			_ = json.MarshalWrite(w, api.ObserveCapabilities{
				Schema:                  api.ObserveSchemaVersion,
				KernelFlowEventsEnabled: true,
				GeoIP:                   api.ObserveGeoIPCapability{Source: "none"},
				Windows:                 []string{"1m", "15m", "1h", "24h"},
			})
		case "POST /api/moon/flows/query":
			var req api.FlowQueryRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil || req.Limit != 25 || req.Filter.Expr != "verdict(proxy)" {
				t.Errorf("unexpected flow query: %+v %v", req, err)
			}
			_ = json.MarshalWrite(w, api.FlowQueryResponse{
				Schema:     api.ObserveSchemaVersion,
				Generation: 3,
				ObservedAt: now,
				Total:      1,
				Active:     1,
				Flows: []api.FlowRecord{{
					ID: "flow-1", FlowID: 1, State: "active", Datapath: "userspace", Verdict: "proxy",
					Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now,
					SourceIP: "192.0.2.10", SourcePort: 50000, DestIP: "198.51.100.1", DestPort: 443,
				}},
			})
		case "GET /api/moon/flows/flow-1":
			_ = json.MarshalWrite(w, api.FlowDetailResponse{
				Schema: api.ObserveSchemaVersion, Generation: 3, ObservedAt: now,
				Flow: api.FlowRecord{
					ID: "flow-1", FlowID: 1, State: "active", Datapath: "mitm", Verdict: "mitm",
					Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now,
					SourceIP: "192.0.2.10", SourcePort: 50000, DestIP: "198.51.100.1", DestPort: 443,
				},
			})
		case "POST /api/moon/flows/flow-1/explain":
			var req api.FlowExplainRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil || req.Detail != "predicates" {
				t.Errorf("unexpected explain flow req: %+v %v", req, err)
			}
			_ = json.MarshalWrite(w, api.FlowExplainResponse{
				Schema: api.ObserveSchemaVersion, FlowID: "flow-1", OriginalGeneration: 2, CurrentGeneration: 3, Drifted: true,
				Flow: api.FlowRecord{
					ID: "flow-1", FlowID: 1, State: "closed", Datapath: "userspace", Verdict: "proxy",
					Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now,
					SourceIP: "192.0.2.10", SourcePort: 50000, DestIP: "198.51.100.1", DestPort: 443,
				},
			})
		case "POST /api/moon/stats":
			var req api.ObserveStatsRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil || req.Window != "1h" {
				t.Errorf("unexpected stats req: %+v %v", req, err)
			}
			_ = json.MarshalWrite(w, api.ObserveStatsResponse{
				Schema: api.ObserveSchemaVersion, Generation: 3, Window: "1h", StepSeconds: 60, ObservedAt: now,
				Summary: api.ObserveStatsSummary{ActiveConnections: 5, TotalFlows: 100},
			})
		case "POST /api/moon/topology":
			_ = json.MarshalWrite(w, api.TopologyResponse{
				Schema: api.ObserveSchemaVersion, Generation: 3, Window: "1m", ObservedAt: now,
				Nodes: []api.TopologyNode{{ID: "src:1", Column: "source", Kind: "device", Label: "laptop"}},
				Edges: []api.TopologyEdge{{ID: "e1", Source: "src:1", Target: "out:proxy"}},
			})
		case "POST /api/moon/l7/query":
			_ = json.MarshalWrite(w, api.L7QueryResponse{
				Schema: api.ObserveSchemaVersion, ObservedAt: now, Total: 1,
				Exchanges: []api.L7Exchange{{
					ID: "l7-1", FlowID: 1, StartedAt: now, Scheme: "https", Protocol: "HTTP/2.0",
					Kind: "http", Method: "GET", URL: "https://example.com/", Host: "example.com", Path: "/", Status: 200, Outcome: "ok",
				}},
			})
		case "GET /api/moon/l7/l7-1":
			_ = json.MarshalWrite(w, api.L7ExchangeDetail{
				Schema: api.ObserveSchemaVersion,
				Exchange: api.L7Exchange{
					ID: "l7-1", FlowID: 1, StartedAt: now, Scheme: "https", Protocol: "HTTP/2.0",
					Kind: "http", Method: "GET", URL: "https://example.com/", Host: "example.com", Path: "/", Status: 200, Outcome: "ok",
				},
				RequestHeaders:  []api.L7Header{{Name: "Authorization", Value: "[REDACTED]", Redacted: true, Length: 24}},
				ResponseHeaders: []api.L7Header{{Name: "Content-Type", Value: "application/json"}},
			})
		case "GET /api/moon/l7/l7-1/body":
			_ = json.MarshalWrite(w, api.L7BodyResponse{
				Schema:   api.ObserveSchemaVersion,
				ID:       "l7-1",
				Response: &api.L7BodyPayload{Encoding: "utf8", Data: `{"ok":true}`, RawBytes: 11, CapturedBytes: 11},
			})
		case "POST /api/moon/dns/query":
			var req api.DNSQueryRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil || req.Filter.QName != "example.com" {
				t.Errorf("unexpected dns query req: %+v %v", req, err)
			}
			_ = json.MarshalWrite(w, api.DNSQueryResponse{
				Schema: api.ObserveSchemaVersion, ObservedAt: now, Total: 1,
				Queries: []api.DNSQueryRecord{{
					ID: "dns-1", Timestamp: now, Protocol: "udp", QName: "example.com", QType: "A", RCode: "NOERROR",
					AnswerIPs: []string{"198.51.100.1"}, Upstream: "udp://1.1.1.1:53",
				}},
			})
		case "GET /api/moon/inspect", "PUT /api/moon/inspect":
			_ = json.MarshalWrite(w, api.InspectStatus{
				Schema: api.ObserveSchemaVersion, MITMEnabled: true, Active: r.Method == http.MethodPut,
				Config: api.InspectConfig{Enabled: r.Method == http.MethodPut, Hosts: []string{"*.example.com"}},
			})
		case "GET /api/moon/keylog", "PUT /api/moon/keylog", "DELETE /api/moon/keylog":
			_ = json.MarshalWrite(w, api.KeylogStatus{
				Schema: api.ObserveSchemaVersion, Enabled: r.Method == http.MethodPut,
				Legs: []string{"mitm_downstream", "proxy_outbound"}, RingCapacity: 4096,
			})
		case "POST /api/moon/keylog/export":
			var req api.KeylogExportRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil || req.FlowID != 42 {
				t.Errorf("unexpected keylog export req: %+v %v", req, err)
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = io.WriteString(w, "# dae keylog export\nCLIENT_RANDOM aabb ccdd\n")
		case "DELETE /api/moon/flows":
			_ = json.MarshalWrite(w, api.FlowClearResponse{Schema: api.ObserveSchemaVersion, ClearedFlows: 12, ClearedDNS: 4})
		case "DELETE /api/moon/l7":
			_ = json.MarshalWrite(w, api.InspectStatus{Schema: api.ObserveSchemaVersion, MITMEnabled: true})
		case "POST /api/moon/flows/export":
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = io.WriteString(w, "{\"id\":\"flow-1\"}\n")
		case "POST /api/moon/l7/export":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"log":{"version":"1.2","entries":[]}}`)
		default:
			t.Errorf("unhandled request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	c, err := New(Options{Endpoint: server.URL, RootCAs: testutil.TLSRoots(server), APIKey: "admin-secret"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := t.Context()

	if caps, err := c.ObserveCapabilities(ctx); err != nil || !caps.GeoIP.Available {
		t.Fatalf("ObserveCapabilities: %+v %v", caps, err)
	}
	on := true
	if caps, err := c.UpdateObserveSettings(ctx, api.ObserveSettingsRequest{KernelFlowEvents: &on}); err != nil || !caps.KernelFlowEventsEnabled {
		t.Fatalf("UpdateObserveSettings: %+v %v", caps, err)
	}
	if flows, err := c.QueryFlows(ctx, api.FlowQueryRequest{Filter: api.FlowFilter{Expr: "verdict(proxy)"}, Limit: 25}); err != nil || len(flows.Flows) != 1 {
		t.Fatalf("QueryFlows: %+v %v", flows, err)
	}
	if detail, err := c.Flow(ctx, "flow-1"); err != nil || detail.Flow.ID != "flow-1" {
		t.Fatalf("Flow: %+v %v", detail, err)
	}
	if explained, err := c.ExplainFlow(ctx, "flow-1", &api.FlowExplainRequest{Detail: "predicates"}); err != nil || !explained.Drifted {
		t.Fatalf("ExplainFlow: %+v %v", explained, err)
	}
	if stats, err := c.ObserveStats(ctx, api.ObserveStatsRequest{Window: "1h"}); err != nil || stats.Summary.TotalFlows != 100 {
		t.Fatalf("ObserveStats: %+v %v", stats, err)
	}
	if topo, err := c.ObserveTopology(ctx, api.TopologyRequest{Window: "1m"}); err != nil || len(topo.Nodes) != 1 || len(topo.Edges) != 1 {
		t.Fatalf("ObserveTopology: %+v %v", topo, err)
	}
	if l7s, err := c.QueryL7(ctx, api.L7QueryRequest{Limit: 10}); err != nil || len(l7s.Exchanges) != 1 {
		t.Fatalf("QueryL7: %+v %v", l7s, err)
	}
	if detail, err := c.L7Exchange(ctx, "l7-1"); err != nil || len(detail.RequestHeaders) != 1 || !detail.RequestHeaders[0].Redacted {
		t.Fatalf("L7Exchange: %+v %v", detail, err)
	}
	if body, err := c.L7Body(ctx, "l7-1"); err != nil || body.Response == nil || body.Response.Data != `{"ok":true}` {
		t.Fatalf("L7Body: %+v %v", body, err)
	}
	if dnsResp, err := c.QueryDNS(ctx, api.DNSQueryRequest{Filter: api.DNSFilter{QName: "example.com"}, Limit: 10}); err != nil || len(dnsResp.Queries) != 1 || dnsResp.Queries[0].ID != "dns-1" {
		t.Fatalf("QueryDNS: %+v %v", dnsResp, err)
	}
	if ins, err := c.InspectStatus(ctx); err != nil || ins.Active {
		t.Fatalf("InspectStatus: %+v %v", ins, err)
	}
	if ins, err := c.UpdateInspect(ctx, api.InspectUpdateRequest{Enabled: new(true), Hosts: []string{"*.example.com"}}); err != nil || !ins.Active {
		t.Fatalf("UpdateInspect: %+v %v", ins, err)
	}
	if kl, err := c.KeylogStatus(ctx); err != nil || kl.Enabled {
		t.Fatalf("KeylogStatus: %+v %v", kl, err)
	}
	if kl, err := c.UpdateKeylog(ctx, api.KeylogUpdateRequest{Enabled: &on}); err != nil || !kl.Enabled {
		t.Fatalf("UpdateKeylog: %+v %v", kl, err)
	}
	if kl, err := c.ClearKeylog(ctx); err != nil || kl.RingCapacity != 4096 {
		t.Fatalf("ClearKeylog: %+v %v", kl, err)
	}
	var exported bytes.Buffer
	if err := c.ExportKeylog(ctx, &api.KeylogExportRequest{FlowID: 42}, &exported); err != nil {
		t.Fatalf("ExportKeylog: %v", err)
	}
	if !strings.Contains(exported.String(), "CLIENT_RANDOM aabb ccdd") {
		t.Fatalf("exported keylog = %q", exported.String())
	}
	if cleared, err := c.ClearFlows(ctx); err != nil || cleared.ClearedFlows != 12 || cleared.ClearedDNS != 4 {
		t.Fatalf("ClearFlows: %+v %v", cleared, err)
	}
	if ins, err := c.ClearL7(ctx); err != nil || !ins.MITMEnabled {
		t.Fatalf("ClearL7: %+v %v", ins, err)
	}
	var flowsOut bytes.Buffer
	if err := c.ExportFlows(ctx, &api.FlowExportRequest{Format: "jsonl"}, &flowsOut); err != nil || !strings.Contains(flowsOut.String(), `"flow-1"`) {
		t.Fatalf("ExportFlows: %q %v", flowsOut.String(), err)
	}
	var l7Out bytes.Buffer
	if err := c.ExportL7(ctx, &api.L7ExportRequest{Format: "har"}, &l7Out); err != nil || !strings.Contains(l7Out.String(), `"1.2"`) {
		t.Fatalf("ExportL7: %q %v", l7Out.String(), err)
	}
	if len(seen) != 21 {
		t.Fatalf("expected 21 API calls, got %d: %v", len(seen), seen)
	}
}

func TestExportDownloadStreamsBeyond32MiB(t *testing.T) {
	const chunkCount = 33 // 33 MiB + tail sentinel > 32 MiB maxResponseSize
	chunk := bytes.Repeat([]byte("a"), 1<<20)
	tail := []byte("TAIL-SENTINEL-EOF\n")
	wantSize := int64(chunkCount)*int64(len(chunk)) + int64(len(tail))

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/moon/flows/export" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		for range chunkCount {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
		_, _ = w.Write(tail)
	}))
	defer server.Close()

	c, err := New(Options{Endpoint: server.URL, RootCAs: testutil.TLSRoots(server), APIKey: "admin-key"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var total int64
	ringTail := make([]byte, 0, len(tail))
	counter := writerFunc(func(p []byte) (int, error) {
		total += int64(len(p))
		if len(p) >= len(tail) {
			ringTail = append(ringTail[:0], p[len(p)-len(tail):]...)
		} else {
			combined := append(ringTail, p...)
			if len(combined) > len(tail) {
				combined = combined[len(combined)-len(tail):]
			}
			ringTail = append(ringTail[:0], combined...)
		}
		return len(p), nil
	})

	if err := c.ExportFlows(t.Context(), &api.FlowExportRequest{Format: "jsonl"}, counter); err != nil {
		t.Fatalf("ExportFlows >32MiB failed: %v", err)
	}
	if total != wantSize {
		t.Fatalf("received %d bytes, want %d (truncated?)", total, wantSize)
	}
	if !bytes.Equal(ringTail, tail) {
		t.Fatalf("tail = %q, want %q", ringTail, tail)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestStreamKeylog(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/moon/keylog/stream" || r.URL.RawQuery != "" {
			t.Errorf("unexpected keylog stream request: %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		if r.Header.Get("Last-Event-ID") != "5" || r.Header.Get("Accept") != "text/event-stream" || r.Header.Get("X-Dae-API") != "1" {
			t.Errorf("unexpected headers: %v", r.Header)
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "id: 6\nevent: keylog\ndata: {\"seq\":6,\"type\":\"keylog\",\"timestamp\":\"2026-11-26T00:00:00Z\",\"leg\":\"mitm_downstream\",\"flow_id\":\"42\",\"host\":\"example.com\",\"client_random\":\"0011\",\"line\":\"CLIENT_RANDOM 0011 aabb\"}\n\n")
	}))
	defer server.Close()

	c, err := New(Options{Endpoint: server.URL, RootCAs: testutil.TLSRoots(server), APIKey: "admin-key"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	stream, err := c.StreamKeylogWithLastID(t.Context(), api.KeylogStreamRequest{Hosts: []string{"example.com"}}, "5")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	ev, err := stream.Next()
	if err != nil {
		t.Fatal(err)
	}
	if ev.Seq != 6 || ev.Type != "keylog" || ev.FlowID != 42 || ev.Leg != "mitm_downstream" || ev.Line != "CLIENT_RANDOM 0011 aabb" || stream.LastEventID() != "6" {
		t.Fatalf("unexpected keylog event: %+v lastID=%q", ev, stream.LastEventID())
	}
	if _, err := stream.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF, got %v", err)
	}
}

func TestSSECursorAdvancesOnlyAfterCompleteDelivery(t *testing.T) {
	t.Run("keylog stream keeps last delivered id on incomplete frame and reconnect receives missed event", func(t *testing.T) {
		var attempts int
		var reconnectLastID string

		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts++
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			if attempts == 1 {
				// The JSON in frame 18 is valid, but the terminating blank line never arrives.
				_, _ = io.WriteString(w, "id: ep1:17\nevent: keylog\ndata: {\"seq\":17,\"epoch\":\"ep1\",\"type\":\"keylog\",\"timestamp\":\"2026-11-26T00:00:00Z\",\"line\":\"CLIENT_RANDOM 17 aa\"}\n\n")
				_, _ = io.WriteString(w, "id: ep1:18\ndata: {\"seq\":18}\n")
				return
			}
			reconnectLastID = r.Header.Get("Last-Event-ID")
			if reconnectLastID == "ep1:17" {
				_, _ = io.WriteString(w, "id: ep1:18\nevent: keylog\ndata: {\"seq\":18,\"epoch\":\"ep1\",\"type\":\"keylog\",\"timestamp\":\"2026-11-26T00:00:01Z\",\"line\":\"CLIENT_RANDOM 18 bb\"}\n\n")
			}
		}))
		defer server.Close()

		c, err := New(Options{Endpoint: server.URL, RootCAs: testutil.TLSRoots(server), APIKey: "admin-key"})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		s1, err := c.StreamKeylogWithLastID(t.Context(), api.KeylogStreamRequest{}, "")
		if err != nil {
			t.Fatal(err)
		}
		ev17, err := s1.Next()
		if err != nil || ev17.Seq != 17 || s1.LastEventID() != "ep1:17" {
			t.Fatalf("ev17 = %+v err=%v lastID=%q", ev17, err, s1.LastEventID())
		}
		if _, err := s1.Next(); !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF after unterminated frame, got %v", err)
		}
		if got := s1.LastEventID(); got != "ep1:17" {
			t.Fatalf("LastEventID advanced prematurely to %q after incomplete frame, want ep1:17", got)
		}
		_ = s1.Close()

		// Reconnect using s1.LastEventID() -> must receive event 18!
		s2, err := c.StreamKeylogWithLastID(t.Context(), api.KeylogStreamRequest{}, s1.LastEventID())
		if err != nil {
			t.Fatal(err)
		}
		defer s2.Close()
		ev18, err := s2.Next()
		if err != nil || ev18.Seq != 18 || s2.LastEventID() != "ep1:18" {
			t.Fatalf("reconnect ev18 = %+v err=%v lastID=%q (sent Last-Event-ID=%q)", ev18, err, s2.LastEventID(), reconnectLastID)
		}
	})

	t.Run("observe stream keeps last delivered id on truncated JSON or id-only frame", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "id: 17\nevent: reload\ndata: {\"seq\":17,\"type\":\"reload\",\"timestamp\":\"2026-11-26T00:00:00Z\",\"generation\":1}\n\n")
			_, _ = io.WriteString(w, "id: 18\nevent: reload\ndata: {\"seq\":18,\"truncated\n\n")
		}))
		defer server.Close()

		c, err := New(Options{Endpoint: server.URL, RootCAs: testutil.TLSRoots(server), APIKey: "admin-key"})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		stream, err := c.StreamObserveWithLastID(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}}, "")
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()

		ev17, err := stream.Next()
		if err != nil || ev17.Seq != 17 || stream.LastEventID() != "17" {
			t.Fatalf("ev17 = %+v err=%v lastID=%q", ev17, err, stream.LastEventID())
		}
		if _, err := stream.Next(); err == nil {
			t.Fatal("expected decode error on truncated JSON frame")
		}
		if got := stream.LastEventID(); got != "17" {
			t.Fatalf("LastEventID advanced to %q on decode failure, want 17", got)
		}
	})
}

func TestStreamObserveOverHTTPSAndUnix(t *testing.T) {
	largeDomain := strings.Repeat("a", 80<<10) + ".example.com" // >64 KiB to verify no bufio.Scanner 64 KiB cap
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/moon/stream" || r.URL.RawQuery != "" {
			t.Errorf("unexpected stream request: %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		if r.Header.Get("Accept") != "text/event-stream" || r.Header.Get("X-Dae-API") != "1" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("missing SSE headers: %v", r.Header)
		}
		var req api.ObserveStreamRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			t.Errorf("decode stream request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !req.Snapshot || len(req.Channels) != 1 || req.Channels[0] != "flows" {
			t.Errorf("unexpected stream body: %+v", req)
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)

		// BOM + comment + CRLF multi-line JSON data + large event + reload event.
		_, _ = io.WriteString(w, "\xef\xbb\xbf: keepalive\r\n")
		_, _ = io.WriteString(w, "id: evt-1\r\n")
		_, _ = io.WriteString(w, "event: flow_open\r\n")
		_, _ = io.WriteString(w, "data: {\"seq\":1,\"timestamp\":\"2026-11-21T12:00:00Z\",\r\n")
		_, _ = io.WriteString(w, "data: \"flow\":{\"id\":\"flow-big\",\"flow_id\":\"9223372036854775809\",\"state\":\"active\",\"datapath\":\"kernel\",\"verdict\":\"direct\",\"protocol\":\"tcp\",\"ip_version\":4,\"started_at\":\"2026-11-21T12:00:00Z\",\"updated_at\":\"2026-11-21T12:00:00Z\",\"duration_ms\":0,\"source_ip\":\"192.0.2.2\",\"source_port\":1234,\"dest_ip\":\"198.51.100.2\",\"dest_port\":443,\"domain\":\""+largeDomain+"\",\"upload_bytes\":0,\"download_bytes\":0}}\r\n\r\n")
		if flusher != nil {
			flusher.Flush()
		}
		_, _ = io.WriteString(w, "id: evt-2\n")
		_, _ = io.WriteString(w, "data: {\"seq\":2,\"type\":\"reload\",\"timestamp\":\"2026-11-21T12:00:01Z\",\"generation\":9}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
	})

	t.Run("HTTPS", func(t *testing.T) {
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		c, err := New(Options{Endpoint: server.URL, RootCAs: testutil.TLSRoots(server), APIKey: "admin-key", Timeout: 100 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		verifyStream(t, c, largeDomain)
	})

	t.Run("Unix", func(t *testing.T) {
		sockPath := filepath.Join(t.TempDir(), "observe.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: handler}
		go srv.Serve(ln)
		defer srv.Close()

		c, err := New(Options{Endpoint: "unix://" + sockPath})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		verifyStream(t, c, largeDomain)
	})
}

func verifyStream(t *testing.T, c *Client, largeDomain string) {
	t.Helper()
	stream, err := c.StreamObserveWithLastID(t.Context(), api.ObserveStreamRequest{
		Channels: []string{"flows"},
		Snapshot: true,
	}, "evt-0")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	ev1, err := stream.Next()
	if err != nil {
		t.Fatalf("first event: %v", err)
	}
	if ev1.Seq != 1 || ev1.Type != "flow_open" || ev1.Flow == nil || ev1.Flow.FlowID != 9223372036854775809 || ev1.Flow.Domain != largeDomain || stream.LastEventID() != "evt-1" {
		t.Fatalf("unexpected first event: %+v lastID=%q", ev1, stream.LastEventID())
	}

	ev2, err := stream.Next()
	if err != nil {
		t.Fatalf("second event: %v", err)
	}
	if ev2.Seq != 2 || ev2.Type != "reload" || ev2.Generation != 9 || stream.LastEventID() != "evt-2" {
		t.Fatalf("unexpected second event: %+v lastID=%q", ev2, stream.LastEventID())
	}

	if _, err := stream.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF at stream end, got %v", err)
	}
}

func TestStreamObserveRejectsErrorsAndWrongContentType(t *testing.T) {
	t.Run("403 forbidden", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"admin required"}`)
		}))
		defer server.Close()
		c, err := New(Options{Endpoint: server.URL, RootCAs: testutil.TLSRoots(server)})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, err = c.StreamObserve(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}})
		if apiErr, ok := errors.AsType[*Error](err); !ok || apiErr.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 *Error, got %v", err)
		}
	})

	t.Run("wrong media type", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{}`)
		}))
		defer server.Close()
		c, err := New(Options{Endpoint: server.URL, RootCAs: testutil.TLSRoots(server)})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.StreamObserve(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}}); err == nil || !strings.Contains(err.Error(), "media type") {
			t.Fatalf("expected media type error, got %v", err)
		}
	})
}

func TestTrafficSeriesClientMethods(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	var seen []string
	var badSchema bool

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			t.Errorf("%s %s carried forbidden query %q", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		if r.Header.Get("X-Dae-API") != "1" {
			t.Errorf("%s %s missing X-Dae-API: 1", r.Method, r.URL.Path)
		}
		var req api.TrafficSeriesRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			t.Errorf("decode %s body: %v", r.URL.Path, err)
		}
		seen = append(seen, r.Method+" "+r.URL.Path+" "+req.Window)
		schema := api.TrafficSeriesSchemaVersion
		if badSchema {
			schema = 99
		}
		step := 10
		if req.Window == "1h" {
			step = 60
		}
		_ = json.MarshalWrite(w, api.TrafficSeriesResponse{
			Schema:            schema,
			Window:            req.Window,
			StepSeconds:       step,
			ObservedAt:        now,
			UploadBytes:       1000,
			DownloadBytes:     2000,
			UploadRateBPS:     100,
			DownloadRateBPS:   200,
			PeakUploadBPS:     150,
			PeakDownloadBPS:   300,
			ActiveConnections: 2,
			TotalConnections:  10,
			Series: []api.TrafficSeriesPoint{{
				Timestamp:   now,
				UploadBPS:   100,
				DownloadBPS: 200,
			}},
		})
	}))
	defer server.Close()

	c, err := New(Options{Endpoint: server.URL, APIKey: "user-secret", RootCAs: testutil.TLSRoots(server)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	globalResp, err := c.TrafficSeries(t.Context(), "15m")
	if err != nil {
		t.Fatalf("TrafficSeries failed: %v", err)
	}
	if globalResp.Window != "15m" || globalResp.StepSeconds != 10 || len(globalResp.Series) != 1 || globalResp.DownloadRateBPS != 200 {
		t.Fatalf("unexpected TrafficSeries response: %+v", globalResp)
	}

	devResp, err := c.DeviceTrafficSeries(t.Context(), "1h")
	if err != nil {
		t.Fatalf("DeviceTrafficSeries failed: %v", err)
	}
	if devResp.Window != "1h" || devResp.StepSeconds != 60 || devResp.PeakDownloadBPS != 300 {
		t.Fatalf("unexpected DeviceTrafficSeries response: %+v", devResp)
	}

	badSchema = true
	if _, err := c.TrafficSeries(t.Context(), "1m"); err == nil || !strings.Contains(err.Error(), "unsupported traffic series schema") {
		t.Fatalf("expected schema error for TrafficSeries, got %v", err)
	}
	if _, err := c.DeviceTrafficSeries(t.Context(), "1m"); err == nil || !strings.Contains(err.Error(), "unsupported traffic series schema") {
		t.Fatalf("expected schema error for DeviceTrafficSeries, got %v", err)
	}

	wantPrefix := []string{
		"POST /api/traffic/series 15m",
		"POST /api/device/traffic/series 1h",
	}
	for i, w := range wantPrefix {
		if seen[i] != w {
			t.Fatalf("seen[%d] = %q, want %q", i, seen[i], w)
		}
	}
}
