// SPDX-License-Identifier: AGPL-3.0-only

package apiserver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
)

type stubObserveStore struct {
	mu                sync.Mutex
	subscribeFn       func(ctx context.Context, req api.ObserveStreamRequest, lastEventID string) (<-chan api.ObserveStreamEvent, error)
	subscribeKeylogFn func(ctx context.Context, req api.KeylogStreamRequest, lastEventID string) (<-chan api.KeylogStreamRecord, error)
	flowErr           error
	settingsOn        bool
	inspectCfg        api.InspectConfig
	keylogOn          bool
	keylogLegs        []string
	keylogExport      []byte
	lastExport        api.KeylogExportRequest
	lastFlowExport    api.FlowExportRequest
	lastL7Export      api.L7ExportRequest
	lastExplain       api.FlowExplainRequest
}

func (s *stubObserveStore) Capabilities(context.Context) (api.ObserveCapabilities, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return api.ObserveCapabilities{
		Schema:                    api.ObserveSchemaVersion,
		Generation:                7,
		GeoIP:                     api.ObserveGeoIPCapability{Available: true, Source: "mmdb", HasCity: true, HasCoords: true, HasASN: true},
		KernelFlowEventsSupported: true,
		KernelFlowEventsEnabled:   s.settingsOn,
		FlowHistorySize:           4096,
		MITMEnabled:               true,
		InspectEnabled:            s.inspectCfg.Enabled,
		KeylogEnabled:             s.keylogOn,
		Windows:                   []string{"1m", "15m", "1h", "24h"},
	}, nil
}

func (s *stubObserveStore) UpdateSettings(_ context.Context, req api.ObserveSettingsRequest) (api.ObserveCapabilities, error) {
	s.mu.Lock()
	if req.KernelFlowEvents != nil {
		s.settingsOn = *req.KernelFlowEvents
	}
	s.mu.Unlock()
	return s.Capabilities(context.Background())
}

func (s *stubObserveStore) Subscribe(ctx context.Context, req api.ObserveStreamRequest, lastEventID string) (<-chan api.ObserveStreamEvent, error) {
	if s.subscribeFn != nil {
		return s.subscribeFn(ctx, req, lastEventID)
	}
	ch := make(chan api.ObserveStreamEvent)
	close(ch)
	return ch, nil
}

func (s *stubObserveStore) SubscribeKeylog(ctx context.Context, req api.KeylogStreamRequest, lastEventID string) (<-chan api.KeylogStreamRecord, error) {
	if s.subscribeKeylogFn != nil {
		return s.subscribeKeylogFn(ctx, req, lastEventID)
	}
	ch := make(chan api.KeylogStreamRecord)
	close(ch)
	return ch, nil
}

func (s *stubObserveStore) ClearFlows(context.Context) (api.FlowClearResponse, error) {
	return api.FlowClearResponse{Schema: api.ObserveSchemaVersion, ClearedFlows: 3, ClearedDNS: 2}, nil
}

func (s *stubObserveStore) ExportFlows(_ context.Context, req api.FlowExportRequest) ([]byte, string, string, error) {
	s.mu.Lock()
	s.lastFlowExport = req
	s.mu.Unlock()
	if strings.EqualFold(req.Format, "csv") {
		return []byte("id,flow_id\nflow-1,1\n"), "text/csv; charset=utf-8", "dae-flows.csv", nil
	}
	return []byte("{\"id\":\"flow-1\"}\n"), "application/x-ndjson; charset=utf-8", "dae-flows.jsonl", nil
}

func (s *stubObserveStore) ClearL7(context.Context) (api.InspectStatus, error) {
	return s.InspectStatus(context.Background())
}

func (s *stubObserveStore) ExportL7(_ context.Context, req api.L7ExportRequest) ([]byte, string, string, error) {
	s.mu.Lock()
	s.lastL7Export = req
	s.mu.Unlock()
	if strings.EqualFold(req.Format, "jsonl") {
		return []byte("{\"id\":\"l7-1\"}\n"), "application/x-ndjson; charset=utf-8", "dae-l7.jsonl", nil
	}
	return []byte(`{"log":{"version":"1.2","entries":[]}}`), "application/json; charset=utf-8", "dae-capture.har", nil
}

func (s *stubObserveStore) QueryFlows(context.Context, api.FlowQueryRequest) (api.FlowQueryResponse, error) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	return api.FlowQueryResponse{
		Schema:     api.ObserveSchemaVersion,
		Generation: 7,
		ObservedAt: now,
		Total:      1,
		Active:     1,
		Flows: []api.FlowRecord{{
			ID: "flow-1", FlowID: 1, State: "active", Datapath: "kernel", Verdict: "direct",
			Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now,
			SourceIP: "192.0.2.10", SourcePort: 50000, DestIP: "198.51.100.1", DestPort: 443,
		}},
	}, nil
}

func (s *stubObserveStore) Flow(_ context.Context, id string) (api.FlowDetailResponse, error) {
	if s.flowErr != nil {
		return api.FlowDetailResponse{}, s.flowErr
	}
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	return api.FlowDetailResponse{
		Schema: api.ObserveSchemaVersion, Generation: 7, ObservedAt: now,
		Flow: api.FlowRecord{
			ID: id, FlowID: 1, State: "active", Datapath: "userspace", Verdict: "proxy",
			Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now,
			SourceIP: "192.0.2.10", SourcePort: 50000, DestIP: "198.51.100.1", DestPort: 443,
		},
	}, nil
}

func (s *stubObserveStore) ExplainFlow(_ context.Context, id string, req api.FlowExplainRequest) (api.FlowExplainResponse, error) {
	s.mu.Lock()
	s.lastExplain = req
	s.mu.Unlock()
	if s.flowErr != nil {
		return api.FlowExplainResponse{}, s.flowErr
	}
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	return api.FlowExplainResponse{
		Schema: api.ObserveSchemaVersion, FlowID: id, OriginalGeneration: 6, CurrentGeneration: 7, Drifted: true,
		Flow: api.FlowRecord{
			ID: id, FlowID: 1, State: "closed", Datapath: "userspace", Verdict: "proxy",
			Protocol: "tcp", IPVersion: 4, StartedAt: now, UpdatedAt: now,
			SourceIP: "192.0.2.10", SourcePort: 50000, DestIP: "198.51.100.1", DestPort: 443,
		},
	}, nil
}

func (s *stubObserveStore) Stats(_ context.Context, req api.ObserveStatsRequest) (api.ObserveStatsResponse, error) {
	window := req.Window
	if window == "" {
		window = "15m"
	}
	return api.ObserveStatsResponse{
		Schema: api.ObserveSchemaVersion, Generation: 7, Window: window, StepSeconds: 10,
		ObservedAt: time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC),
		Summary:    api.ObserveStatsSummary{ActiveConnections: 3, TotalFlows: 42},
	}, nil
}

func (s *stubObserveStore) Topology(_ context.Context, req api.TopologyRequest) (api.TopologyResponse, error) {
	window := req.Window
	if window == "" {
		window = "1m"
	}
	return api.TopologyResponse{
		Schema: api.ObserveSchemaVersion, Generation: 7, Window: window,
		ObservedAt: time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC),
		Nodes:      []api.TopologyNode{{ID: "src:1", Column: "source", Kind: "device", Label: "laptop"}},
		Edges:      []api.TopologyEdge{{ID: "e:1", Source: "src:1", Target: "out:proxy"}},
	}, nil
}

func (s *stubObserveStore) QueryL7(context.Context, api.L7QueryRequest) (api.L7QueryResponse, error) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	return api.L7QueryResponse{
		Schema: api.ObserveSchemaVersion, ObservedAt: now, Total: 1,
		Exchanges: []api.L7Exchange{{
			ID: "l7-1", FlowID: 1, StartedAt: now, Scheme: "https", Protocol: "HTTP/2.0",
			Kind: "http", Method: "GET", URL: "https://example.com/", Host: "example.com", Path: "/", Status: 200, Outcome: "ok",
		}},
	}, nil
}

func (s *stubObserveStore) L7Exchange(_ context.Context, id string) (api.L7ExchangeDetail, error) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	return api.L7ExchangeDetail{
		Schema: api.ObserveSchemaVersion,
		Exchange: api.L7Exchange{
			ID: id, FlowID: 1, StartedAt: now, Scheme: "https", Protocol: "HTTP/2.0",
			Kind: "http", Method: "GET", URL: "https://example.com/", Host: "example.com", Path: "/", Status: 200, Outcome: "ok",
		},
		RequestHeaders:  []api.L7Header{{Name: "Authorization", Value: "[REDACTED]", Redacted: true}},
		ResponseHeaders: []api.L7Header{{Name: "Content-Type", Value: "application/json"}},
	}, nil
}

func (s *stubObserveStore) L7Body(_ context.Context, id string) (api.L7BodyResponse, error) {
	return api.L7BodyResponse{
		Schema:   api.ObserveSchemaVersion,
		ID:       id,
		Response: &api.L7BodyPayload{Encoding: "utf8", Data: `{"ok":true}`, RawBytes: 11, CapturedBytes: 11},
	}, nil
}

func (s *stubObserveStore) QueryDNS(_ context.Context, req api.DNSQueryRequest) (api.DNSQueryResponse, error) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	return api.DNSQueryResponse{
		Schema:     api.ObserveSchemaVersion,
		ObservedAt: now,
		Total:      1,
		Queries: []api.DNSQueryRecord{{
			ID:        "dns-1",
			Timestamp: now,
			Protocol:  "udp",
			QName:     "example.com",
			QType:     "A",
			RCode:     "NOERROR",
			AnswerIPs: []string{"93.184.216.34"},
			Upstream:  "udp://1.1.1.1:53",
		}},
	}, nil
}

func (s *stubObserveStore) InspectStatus(context.Context) (api.InspectStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return api.InspectStatus{
		Schema: api.ObserveSchemaVersion, MITMEnabled: true, Active: s.inspectCfg.Enabled, Config: s.inspectCfg,
	}, nil
}

func (s *stubObserveStore) UpdateInspect(_ context.Context, cfg api.InspectUpdateRequest) (api.InspectStatus, error) {
	s.mu.Lock()
	s.inspectCfg = cfg.Apply(s.inspectCfg)
	s.mu.Unlock()
	return s.InspectStatus(context.Background())
}

func (s *stubObserveStore) KeylogStatus(context.Context) (api.KeylogStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return api.KeylogStatus{
		Schema: api.ObserveSchemaVersion, Enabled: s.keylogOn, Legs: s.keylogLegs, RingCapacity: 4096,
	}, nil
}

func (s *stubObserveStore) UpdateKeylog(_ context.Context, req api.KeylogUpdateRequest) (api.KeylogStatus, error) {
	s.mu.Lock()
	if req.Enabled != nil {
		s.keylogOn = *req.Enabled
	}
	if len(req.Legs) > 0 {
		s.keylogLegs = req.Legs
	}
	s.mu.Unlock()
	return s.KeylogStatus(context.Background())
}

func (s *stubObserveStore) ClearKeylog(context.Context) (api.KeylogStatus, error) {
	return s.KeylogStatus(context.Background())
}

func (s *stubObserveStore) ExportKeylog(_ context.Context, req api.KeylogExportRequest) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastExport = req
	if s.keylogExport != nil {
		return bytes.Clone(s.keylogExport), nil
	}
	return []byte("# dae keylog export\nCLIENT_RANDOM aabb ccdd\n"), nil
}

func observeHTTPSRequest(method, path, body, token string) *http.Request {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "https://127.0.0.1:9443"+path, reader)
	req.Host = "127.0.0.1:9443"
	req.RemoteAddr = "127.0.0.1:50000"
	req.TLS = &tls.ConnectionState{}
	ctx := context.WithValue(req.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9443})
	req = req.WithContext(ctx)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("X-Dae-API", "1")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

func TestObserveEndpointsStrictlyAdminOnlyAndCSRFProtected(t *testing.T) {
	store := &stubObserveStore{keylogLegs: []string{"proxy_outbound"}}
	handler := NewHandler(Options{
		MoonEnabled:       true,
		Observe:           store,
		UserKey:           "user-secret",
		AdminKey:          "admin-secret",
		AllowLANAnonymous: true,
	})

	endpoints := []struct {
		method, path, body string
	}{
		{"GET", "/api/moon/capabilities", ""},
		{"PUT", "/api/moon/settings", `{"kernel_flow_events":true}`},
		{"POST", "/api/moon/stream", `{"channels":["flows"]}`},
		{"POST", "/api/moon/keylog/stream", `{}`},
		{"POST", "/api/moon/flows/query", `{}`},
		{"DELETE", "/api/moon/flows", ""},
		{"POST", "/api/moon/flows/export", `{"format":"jsonl"}`},
		{"GET", "/api/moon/flows/flow-1", ""},
		{"POST", "/api/moon/flows/flow-1/explain", `{}`},
		{"POST", "/api/moon/stats", `{"window":"15m"}`},
		{"POST", "/api/moon/topology", `{"window":"1m"}`},
		{"POST", "/api/moon/l7/query", `{}`},
		{"DELETE", "/api/moon/l7", ""},
		{"POST", "/api/moon/l7/export", `{"format":"har"}`},
		{"GET", "/api/moon/l7/l7-1", ""},
		{"GET", "/api/moon/l7/l7-1/body", ""},
		{"GET", "/api/moon/inspect", ""},
		{"PUT", "/api/moon/inspect", `{"enabled":true,"capture_body":false}`},
		{"GET", "/api/moon/keylog", ""},
		{"PUT", "/api/moon/keylog", `{"enabled":true}`},
		{"DELETE", "/api/moon/keylog", ""},
		{"POST", "/api/moon/keylog/export", `{}`},
	}

	for _, ep := range endpoints {
		t.Run(ep.method+" "+ep.path, func(t *testing.T) {
			// Anonymous HTTPS must fail with 401 even when AllowLANAnonymous is true.
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, observeHTTPSRequest(ep.method, ep.path, ep.body, ""))
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("anonymous %s %s = %d, want 401 (%s)", ep.method, ep.path, rec.Code, rec.Body.String())
			}

			// User key must fail with 403.
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, observeHTTPSRequest(ep.method, ep.path, ep.body, "user-secret"))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("user_key %s %s = %d, want 403 (%s)", ep.method, ep.path, rec.Code, rec.Body.String())
			}

			// Cross-site Origin must fail with 403.
			req := observeHTTPSRequest(ep.method, ep.path, ep.body, "admin-secret")
			req.Header.Set("Origin", "https://evil.example")
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("cross-origin %s %s = %d, want 403", ep.method, ep.path, rec.Code)
			}

			// Sec-Fetch-Site: cross-site must fail with 403.
			req = observeHTTPSRequest(ep.method, ep.path, ep.body, "admin-secret")
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("cross-site %s %s = %d, want 403", ep.method, ep.path, rec.Code)
			}

			// Missing X-Dae-API: 1 on non-GET must fail with 403.
			if ep.method != http.MethodGet {
				req = observeHTTPSRequest(ep.method, ep.path, ep.body, "admin-secret")
				req.Header.Del("X-Dae-API")
				rec = httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("missing X-Dae-API %s %s = %d, want 403", ep.method, ep.path, rec.Code)
				}
			}

			// Query string must fail with 400.
			req = observeHTTPSRequest(ep.method, ep.path+"?q=1", ep.body, "admin-secret")
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("query string %s %s = %d, want 400", ep.method, ep.path, rec.Code)
			}

			// Admin key over HTTPS succeeds with 200.
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, observeHTTPSRequest(ep.method, ep.path, ep.body, "admin-secret"))
			if rec.Code != http.StatusOK {
				t.Fatalf("admin %s %s = %d, want 200 (%s)", ep.method, ep.path, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestObserveKeylogExportHeadersAndOptionalBodiesAndErrorMapping(t *testing.T) {
	store := &stubObserveStore{keylogExport: []byte("# dae keylog export\nCLIENT_RANDOM 1122 3344\n")}
	handler := NewHandler(Options{MoonEnabled: true, Observe: store, AdminKey: "admin-secret"})

	// Optional empty body on POST /api/moon/keylog/export
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, observeHTTPSRequest(http.MethodPost, "/api/moon/keylog/export", "", "admin-secret"))
	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d (%s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q", cc)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="dae-sslkeylog.txt"` {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	if !strings.Contains(rec.Body.String(), "CLIENT_RANDOM 1122 3344") {
		t.Fatalf("export body = %q", rec.Body.String())
	}
	if want := fmt.Sprint(rec.Body.Len()); rec.Header().Get("Content-Length") != want {
		t.Fatalf("export length = %q, want %s", rec.Header().Get("Content-Length"), want)
	}

	// Optional empty body on POST /api/moon/flows/{id}/explain
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, observeHTTPSRequest(http.MethodPost, "/api/moon/flows/flow-9/explain", "", "admin-secret"))
	if rec.Code != http.StatusOK {
		t.Fatalf("explain empty body = %d (%s)", rec.Code, rec.Body.String())
	}

	// Error status mapping
	for _, tc := range []struct {
		err  error
		want int
	}{
		{fmt.Errorf("missing: %w", ErrObserveNotFound), http.StatusNotFound},
		{fmt.Errorf("bad expr: %w", ErrObserveInvalid), http.StatusBadRequest},
		{fmt.Errorf("busy: %w", ErrObserveConflict), http.StatusConflict},
		{fmt.Errorf("down: %w", ErrObserveUnavailable), http.StatusServiceUnavailable},
		{errors.New("private filesystem diagnostic"), http.StatusInternalServerError},
	} {
		store.flowErr = tc.err
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, observeHTTPSRequest(http.MethodGet, "/api/moon/flows/missing", "", "admin-secret"))
		if rec.Code != tc.want {
			t.Fatalf("err=%v status=%d want=%d", tc.err, rec.Code, tc.want)
		}
		if tc.want == http.StatusInternalServerError && strings.Contains(rec.Body.String(), tc.err.Error()) {
			t.Fatalf("internal diagnostic in HTTP response: %s", rec.Body.String())
		}
	}

}

func TestObserveStreamDoesNotBlockReloadAndSendsKeepaliveAndCancels(t *testing.T) {
	subscribed := make(chan struct{})
	canceled := make(chan struct{})
	events := make(chan api.ObserveStreamEvent, 4)

	store := &stubObserveStore{
		subscribeFn: func(ctx context.Context, req api.ObserveStreamRequest, lastEventID string) (<-chan api.ObserveStreamEvent, error) {
			if lastEventID != "41" || len(req.Channels) != 1 || req.Channels[0] != "flows" {
				t.Errorf("unexpected subscribe args: req=%+v lastID=%q", req, lastEventID)
			}
			close(subscribed)
			out := make(chan api.ObserveStreamEvent, 4)
			go func() {
				defer close(out)
				defer close(canceled)
				for {
					select {
					case <-ctx.Done():
						return
					case ev, ok := <-events:
						if !ok {
							return
						}
						select {
						case out <- ev:
						case <-ctx.Done():
							return
						}
					}
				}
			}()
			return out, nil
		},
	}

	sockPath := filepath.Join(t.TempDir(), "observe-reload.sock")
	server, err := Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	handler := NewHandler(Options{MoonEnabled: true, Observe: store})
	handler.observeKeepalive = 40 * time.Millisecond
	server.SetHandler(handler)

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		},
	}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport}

	streamCtx, cancelStream := context.WithCancel(t.Context())
	defer cancelStream()
	req, err := http.NewRequestWithContext(streamCtx, http.MethodPost, "http://localhost/api/moon/stream", strings.NewReader(`{"channels":["flows"]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("X-Dae-API", "1")
	req.Header.Set("Last-Event-ID", "41")
	requestStart := time.Now()

	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("stream status = %d: %s", resp.StatusCode, body)
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") ||
		resp.Header.Get("Cache-Control") != "no-store" ||
		resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("unexpected SSE headers: %v", resp.Header)
	}
	startedAt, err := time.Parse(time.RFC3339Nano, resp.Header.Get(api.ObserveStreamStartHeader))
	if err != nil || startedAt.Before(requestStart) || startedAt.After(time.Now()) {
		t.Fatalf("invalid subscription start %v: %v", startedAt, err)
	}

	select {
	case <-subscribed:
	case <-time.After(time.Second):
		t.Fatal("Subscribe was not called")
	}

	// Verify reload (Pause + SetHandler) completes IMMEDIATELY while the SSE stream is open!
	pauseCtx, pauseCancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer pauseCancel()
	resume, err := server.Pause(pauseCtx)
	if err != nil {
		t.Fatalf("Server.Pause blocked by open SSE stream: %v", err)
	}
	resume()

	swapped := make(chan struct{})
	go func() {
		server.SetHandler(NewHandler(Options{MoonEnabled: true, Observe: store}))
		close(swapped)
	}()
	select {
	case <-swapped:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Server.SetHandler blocked by open SSE stream")
	}

	// Send an event AFTER reload and verify the already-open stream still receives it + keepalive!
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	events <- api.ObserveStreamEvent{Seq: 42, Type: "reload", Timestamp: now, Generation: 8}

	reader := bufio.NewReader(resp.Body)
	var sawKeepalive, sawEvent bool
	deadline := time.Now().Add(2 * time.Second)
	for !(sawKeepalive && sawEvent) && time.Now().Before(deadline) {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE stream: %v", err)
		}
		if payload, ok := strings.CutPrefix(line, "data: "); ok {
			var got api.ObserveStreamEvent
			if err := json.Unmarshal([]byte(strings.TrimSpace(payload)), &got); err != nil {
				t.Fatalf("decode SSE data: %v (%q)", err, payload)
			}
			if got.Type == "heartbeat" && got.Seq == 0 && !got.Timestamp.IsZero() {
				sawKeepalive = true
			}
			if got.Seq == 42 && got.Type == "reload" && got.Generation == 8 {
				sawEvent = true
			}
		}
	}
	if !sawEvent || !sawKeepalive {
		t.Fatalf("sawEvent=%v sawKeepalive=%v", sawEvent, sawKeepalive)
	}

	// Canceling client stream must cancel Subscribe's ctx promptly.
	cancelStream()
	_ = resp.Body.Close()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("Subscribe context was not canceled on stream close")
	}
}

func TestObserveStreamConcurrencyCap(t *testing.T) {
	started := make(chan struct{}, MaxConcurrentObserveStreams)
	release := make(chan struct{})
	defer close(release)

	store := &stubObserveStore{
		subscribeFn: func(ctx context.Context, _ api.ObserveStreamRequest, _ string) (<-chan api.ObserveStreamEvent, error) {
			started <- struct{}{}
			ch := make(chan api.ObserveStreamEvent)
			go func() {
				defer close(ch)
				select {
				case <-release:
				case <-ctx.Done():
				}
			}()
			return ch, nil
		},
	}

	sockPath := filepath.Join(t.TempDir(), "observe-cap.sock")
	server, err := Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.SetHandler(NewHandler(Options{MoonEnabled: true, Observe: store}))

	transport := &http.Transport{
		MaxIdleConnsPerHost: 64,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		},
	}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport}

	openStream := func() (*http.Response, error) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://localhost/api/moon/stream", bytes.NewReader([]byte(`{"channels":["flows"]}`)))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Dae-API", "1")
		return httpClient.Do(req)
	}

	var opened []*http.Response
	defer func() {
		for _, r := range opened {
			_ = r.Body.Close()
		}
	}()

	for i := range MaxConcurrentObserveStreams {
		resp, err := openStream()
		if err != nil {
			t.Fatalf("stream %d failed: %v", i, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("stream %d status = %d, want 200", i, resp.StatusCode)
		}
		opened = append(opened, resp)
		<-started
	}

	// 33rd stream must fail with 503.
	excess, err := openStream()
	if err != nil {
		t.Fatal(err)
	}
	defer excess.Body.Close()
	if excess.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("33rd stream status = %d, want 503", excess.StatusCode)
	}
}

func TestObserveStreamSlowBodyDoesNotBlockPauseAndCORSAllowsLastEventID(t *testing.T) {
	// 1. CORS preflight must permit Last-Event-ID for SSE reconnects.
	handler := NewHandler(Options{
		MoonEnabled: true,
		Observe:     &stubObserveStore{},
		AdminKey:    "admin-secret",
		WebOrigins:  []string{"https://panel.example.com"},
	})
	pre := observeHTTPSRequest(http.MethodOptions, "/api/moon/stream", "", "")
	pre.Header.Del("X-Dae-API")
	pre.Header.Set("Origin", "https://panel.example.com")
	pre.Header.Set("Access-Control-Request-Method", http.MethodPost)
	pre.Header.Set("Access-Control-Request-Headers", "Authorization, Content-Type, Last-Event-ID, X-Dae-API")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, pre)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("CORS preflight with Last-Event-ID = %d, want 204 (%s)", rec.Code, rec.Body.String())
	}
	if allow := rec.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(allow, "Last-Event-ID") {
		t.Fatalf("Access-Control-Allow-Headers = %q, missing Last-Event-ID", allow)
	}

	// 2. A slow/stalled POST body on /api/moon/stream must NOT block Server.Pause()
	// because body decoding runs after PrepareStream releases Server.mu / planeRequests.
	sockPath := filepath.Join(t.TempDir(), "observe-slow-body.sock")
	server, err := Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.SetHandler(NewHandler(Options{MoonEnabled: true, Observe: &stubObserveStore{}}))

	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Send headers claiming a 100-byte body, but write only 1 byte and stall.
	_, err = io.WriteString(conn, "POST /api/moon/stream HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-Dae-API: 1\r\nContent-Length: 100\r\n\r\n{")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)

	pauseCtx, pauseCancel := context.WithTimeout(t.Context(), time.Second)
	defer pauseCancel()
	resume, err := server.Pause(pauseCtx)
	if err != nil {
		t.Fatalf("Server.Pause() blocked on slow POST /api/moon/stream request body: %v", err)
	}
	resume()
}

// Each completed write consumes its deadline, so the next chunk requires a fresh one.
type exportDeadlineWriter struct {
	*httptest.ResponseRecorder
	armed  bool
	writes int
}

func (w *exportDeadlineWriter) SetWriteDeadline(deadline time.Time) error {
	w.armed = !deadline.IsZero()
	return nil
}

func (w *exportDeadlineWriter) Write(p []byte) (int, error) {
	if !w.armed {
		return 0, context.DeadlineExceeded
	}
	w.armed = false
	w.writes++
	return w.ResponseRecorder.Write(p)
}

func TestObserveProgressingExportRenewsDeadlineOutsidePlaneLock(t *testing.T) {
	data := bytes.Repeat([]byte("record\n"), 32<<10)
	store := &stubObserveStore{keylogExport: data}
	handler := NewHandler(Options{MoonEnabled: true, Observe: store, AdminKey: "admin-secret"})
	srv := new(Server)
	srv.SetHandler(handler)
	req := observeHTTPSRequest(http.MethodPost, "/api/moon/keylog/export", "", "admin-secret")
	w := &exportDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	released := false
	srv.mu.RLock()
	if !srv.serveStreamLocked(func() { srv.mu.RUnlock(); released = true }, handler, w, req) {
		srv.mu.RUnlock()
		t.Fatal("export was not dispatched outside the plane lock")
	}
	if !released || w.writes < 2 || !bytes.Equal(w.Body.Bytes(), data) {
		t.Fatalf("released=%t writes=%d received=%d want=%d", released, w.writes, w.Body.Len(), len(data))
	}
}

type blockingWriteDeadlineWriter struct {
	header   http.Header
	deadline time.Time
	mu       sync.Mutex
}

func (w *blockingWriteDeadlineWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *blockingWriteDeadlineWriter) WriteHeader(int) {}

func (w *blockingWriteDeadlineWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.deadline = t
	w.mu.Unlock()
	return nil
}

func (w *blockingWriteDeadlineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	d := w.deadline
	w.mu.Unlock()
	if !d.IsZero() {
		if wait := time.Until(d); wait > 0 {
			time.Sleep(wait)
		}
		return 0, context.DeadlineExceeded
	}
	return len(p), nil
}

func (w *blockingWriteDeadlineWriter) Flush() {}

func TestObserveStreamStalledClientHitsWriteDeadline(t *testing.T) {
	prevTimeout := observeWriteTimeout
	observeWriteTimeout = 30 * time.Millisecond
	t.Cleanup(func() { observeWriteTimeout = prevTimeout })

	canceled := make(chan struct{})
	store := &stubObserveStore{
		subscribeFn: func(ctx context.Context, _ api.ObserveStreamRequest, _ string) (<-chan api.ObserveStreamEvent, error) {
			ch := make(chan api.ObserveStreamEvent, 1)
			ch <- api.ObserveStreamEvent{Seq: 1, Type: "reload", Generation: 1}
			go func() {
				<-ctx.Done()
				close(canceled)
			}()
			return ch, nil
		},
	}
	h := NewHandler(Options{MoonEnabled: true, Observe: store, AdminKey: "admin-secret"})
	req := observeHTTPSRequest(http.MethodPost, "/api/moon/stream", `{"channels":["flows"]}`, "admin-secret")
	bw := &blockingWriteDeadlineWriter{}

	done := make(chan struct{})
	go func() {
		h.ServeHTTP(bw, req)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stalled SSE client did not exit after observeWriteTimeout")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("Subscribe context was not canceled after write deadline error")
	}
	if slots := h.observeStreams.Load(); slots != 0 {
		t.Fatalf("observeStreams = %d after stalled client exit, want 0", slots)
	}
}

func TestObserveDNSQueryEndpoint(t *testing.T) {
	store := &stubObserveStore{}
	h := NewHandler(Options{MoonEnabled: true, Observe: store, AdminKey: "admin-secret", UserKey: "user-secret"})

	// Rejects non-admin user key.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, observeHTTPSRequest(http.MethodPost, "/api/moon/dns/query", `{"limit":10}`, "user-secret"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user key status = %d, want 403", rec.Code)
	}

	// Rejects URL query parameters.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, observeHTTPSRequest(http.MethodPost, "/api/moon/dns/query?qname=example.com", `{}`, "admin-secret"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("query param status = %d, want 400", rec.Code)
	}

	// Rejects unknown JSON members.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, observeHTTPSRequest(http.MethodPost, "/api/moon/dns/query", `{"unknown_field":1}`, "admin-secret"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d, want 400", rec.Code)
	}

	// Succeeds for admin with valid JSON body.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, observeHTTPSRequest(http.MethodPost, "/api/moon/dns/query", `{"filter":{"qname":"example.com"},"limit":10}`, "admin-secret"))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp api.DNSQueryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Schema != api.ObserveSchemaVersion || len(resp.Queries) != 1 || resp.Queries[0].QName != "example.com" {
		t.Fatalf("unexpected DNSQueryResponse: %+v", resp)
	}
}

func TestObserveRemoteStreamAuthorizationLifetime(t *testing.T) {
	started := make(chan context.Context, 1)
	store := &stubObserveStore{subscribeFn: func(ctx context.Context, _ api.ObserveStreamRequest, _ string) (<-chan api.ObserveStreamEvent, error) {
		started <- ctx
		return make(chan api.ObserveStreamEvent), nil
	}}
	opts := Options{AdminKey: "first", MoonEnabled: true, Observe: store}
	srv := new(Server)
	publish := func() { srv.SetHandler(NewHandler(opts).WithWeb(http.NotFoundHandler())) }
	publish()
	req := observeHTTPSRequest("POST", "/api/moon/stream", "{}", opts.AdminKey)
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.mu.RLock()
		srv.serveStreamLocked(srv.mu.RUnlock, srv.handler, httptest.NewRecorder(), req)
	}()
	var ctx context.Context
	select {
	case ctx = <-started:
	case <-time.After(time.Second):
		t.Fatal("stream failed to start")
	}
	publish()
	if ctx.Err() != nil {
		t.Fatal("routing reload revoked stream")
	}
	opts.AdminKey = "second"
	publish()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("key rotation left stream open")
	}
}

func TestObserveCookieStreamHasSessionDeadline(t *testing.T) {
	expires := time.Now().Add(time.Minute).Truncate(time.Second)
	opts := Options{AdminKey: "local-test", MoonEnabled: true}
	req := observeHTTPSRequest("POST", "/api/moon/stream", "{}", "")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	payload := fmt.Sprintf("dae1.admin.%d.nonce", expires.Unix())
	sig := base64.RawURLEncoding.EncodeToString(sessionSignature(payload, req.Host, opts.AdminKey))
	req.AddCookie(sessionCookie(payload+"."+sig, expires))
	opts.Observe = &stubObserveStore{subscribeFn: func(ctx context.Context, _ api.ObserveStreamRequest, _ string) (<-chan api.ObserveStreamEvent, error) {
		if d, ok := ctx.Deadline(); !ok || !d.Equal(expires) {
			t.Fatalf("session deadline=%v, want %v", d, expires)
		}
		ch := make(chan api.ObserveStreamEvent)
		close(ch)
		return ch, nil
	}}
	w := httptest.NewRecorder()
	NewHandler(opts).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("stream status %d: %s", w.Code, w.Body.String())
	}
}

type keylogFrameProbe struct {
	*httptest.ResponseRecorder
	line     []byte
	written  []byte
	writeErr error
}

func (p *keylogFrameProbe) Write(data []byte) (int, error) {
	if bytes.Contains(data, p.line) {
		p.written = data // Observe the backing bytes after the handler releases them.
		if p.writeErr != nil {
			return 0, p.writeErr
		}
	}
	return p.ResponseRecorder.Write(data)
}

func TestKeylogStreamClearsDeliveredLineAndFrame(t *testing.T) {
	for _, accept := range []string{"text/event-stream", "text/plain"} {
		for _, writeErr := range []error{nil, io.ErrClosedPipe} {
			t.Run(fmt.Sprintf("%s/error=%v", accept, writeErr), func(t *testing.T) {
				line := []byte("CLIENT_RANDOM 1111 2222")
				ch := make(chan api.KeylogStreamRecord, 1)
				ch <- api.KeylogStreamRecord{Type: "keylog", Line: line}
				close(ch)
				store := &stubObserveStore{subscribeKeylogFn: func(context.Context, api.KeylogStreamRequest, string) (<-chan api.KeylogStreamRecord, error) {
					return ch, nil
				}}
				w := &keylogFrameProbe{ResponseRecorder: httptest.NewRecorder(), line: bytes.Clone(line), writeErr: writeErr}
				r := httptest.NewRequest(http.MethodPost, moonKeylogStreamPath, nil)
				r.Header.Set("Accept", accept)
				NewHandler(Options{}).runKeylogStream(w, r, store, api.KeylogStreamRequest{}, "")
				if len(w.written) == 0 || bytes.Contains(w.written, w.line) || !bytes.Equal(line, make([]byte, len(line))) {
					t.Fatal("stream did not write and erase the secret")
				}
				if writeErr == nil && !bytes.Contains(w.Body.Bytes(), w.line) {
					t.Fatal("wire payload lost the secret before delivery")
				}
			})
		}
	}
}

func TestObserveKeylogStreamSSEPlainReloadCapAndRevocation(t *testing.T) {
	// 1. SSE mode over Server: Last-Event-ID, live events, keepalive, non-blocking Pause/SetHandler.
	events := make(chan api.KeylogStreamRecord, 4)
	subscribed := make(chan struct{})
	canceled := make(chan struct{})
	store := &stubObserveStore{
		subscribeKeylogFn: func(ctx context.Context, req api.KeylogStreamRequest, lastEventID string) (<-chan api.KeylogStreamRecord, error) {
			if lastEventID != "10" || len(req.Legs) != 1 || req.Legs[0] != "proxy_outbound" {
				t.Errorf("unexpected keylog subscribe args: req=%+v lastID=%q", req, lastEventID)
			}
			close(subscribed)
			out := make(chan api.KeylogStreamRecord, 4)
			go func() {
				defer close(out)
				defer close(canceled)
				for {
					select {
					case <-ctx.Done():
						return
					case ev, ok := <-events:
						if !ok {
							return
						}
						select {
						case out <- ev:
						case <-ctx.Done():
							return
						}
					}
				}
			}()
			return out, nil
		},
	}

	sockPath := filepath.Join(t.TempDir(), "keylog-stream.sock")
	server, err := Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	handler := NewHandler(Options{MoonEnabled: true, Observe: store})
	handler.observeKeepalive = 40 * time.Millisecond
	server.SetHandler(handler)

	transport := &http.Transport{
		MaxIdleConnsPerHost: 32,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		},
	}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport}

	streamCtx, cancelStream := context.WithCancel(t.Context())
	defer cancelStream()
	req, err := http.NewRequestWithContext(streamCtx, http.MethodPost, "http://localhost/api/moon/keylog/stream", strings.NewReader(`{"legs":["proxy_outbound"]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("X-Dae-API", "1")
	req.Header.Set("Last-Event-ID", "10")

	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") ||
		resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("unexpected SSE keylog response: %d %v", resp.StatusCode, resp.Header)
	}
	select {
	case <-subscribed:
	case <-time.After(time.Second):
		t.Fatal("SubscribeKeylog was not called")
	}

	// Reload/Pause must not block while keylog stream is open.
	pauseCtx, pauseCancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer pauseCancel()
	resume, err := server.Pause(pauseCtx)
	if err != nil {
		t.Fatalf("Server.Pause blocked by open keylog stream: %v", err)
	}
	resume()

	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	events <- api.KeylogStreamRecord{
		Seq:       0,
		Epoch:     "epoch-a",
		Type:      "dropped",
		Timestamp: now,
		Dropped:   1,
		Reason:    "epoch_mismatch",
	}
	events <- api.KeylogStreamRecord{
		Seq:          11,
		Epoch:        "epoch-a",
		Type:         "keylog",
		Timestamp:    now,
		Leg:          "proxy_outbound",
		Host:         "example.com",
		ClientRandom: "01020304",
		Line:         []byte("CLIENT_RANDOM 01020304 aabbccdd"),
	}

	reader := bufio.NewReader(resp.Body)
	var sawKeepalive, sawKeylog, sawEpochID, sawDropped bool
	var lastSSEID string
	deadline := time.Now().Add(2 * time.Second)
	for !(sawKeepalive && sawKeylog && sawDropped) && time.Now().Before(deadline) {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read keylog SSE: %v", err)
		}
		if strings.HasPrefix(line, ": keepalive") {
			sawKeepalive = true
		}
		if idVal, ok := strings.CutPrefix(line, "id: "); ok {
			lastSSEID = strings.TrimSpace(idVal)
		}
		if payload, ok := strings.CutPrefix(line, "data: "); ok {
			var got api.KeylogStreamEvent
			if err := json.Unmarshal([]byte(strings.TrimSpace(payload)), &got); err != nil {
				t.Fatalf("decode keylog SSE: %v (%q)", err, payload)
			}
			if got.Type == "dropped" && got.Reason == "epoch_mismatch" {
				if lastSSEID != "" {
					t.Fatalf("dropped control frame must not emit id:, got %q", lastSSEID)
				}
				sawDropped = true
			}
			if got.Seq == 11 && got.Type == "keylog" && got.Line == "CLIENT_RANDOM 01020304 aabbccdd" {
				sawKeylog = true
				if lastSSEID == "epoch-a:11" {
					sawEpochID = true
				}
			}
			lastSSEID = ""
		}
	}
	if !sawKeylog || !sawKeepalive || !sawEpochID || !sawDropped {
		t.Fatalf("sawKeylog=%v sawKeepalive=%v sawEpochID=%v sawDropped=%v", sawKeylog, sawKeepalive, sawEpochID, sawDropped)
	}
	cancelStream()
	_ = resp.Body.Close()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("SubscribeKeylog context was not canceled on close")
	}

	// 2. text/plain mode (with empty body): raw NSS lines + comments.
	plainStore := &stubObserveStore{
		subscribeKeylogFn: func(ctx context.Context, _ api.KeylogStreamRequest, _ string) (<-chan api.KeylogStreamRecord, error) {
			ch := make(chan api.KeylogStreamRecord, 4)
			ch <- api.KeylogStreamRecord{Seq: 1, Epoch: "epoch-p", Type: "keylog", Line: []byte("CLIENT_RANDOM 1111 2222")}
			ch <- api.KeylogStreamRecord{Seq: 0, Epoch: "epoch-p", Type: "dropped", Dropped: 3, Reason: "epoch_mismatch"}
			ch <- api.KeylogStreamRecord{Seq: 0, Epoch: "epoch-p", Type: "keylog_status", KeylogStatus: &api.KeylogStatus{Enabled: true, Legs: []string{"proxy_outbound"}}}
			close(ch)
			return ch, nil
		},
	}
	h := NewHandler(Options{MoonEnabled: true, Observe: plainStore, AdminKey: "admin-secret"})
	plainReq := observeHTTPSRequest(http.MethodPost, "/api/moon/keylog/stream", "", "admin-secret")
	plainReq.Header.Set("Accept", "text/plain")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, plainReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("plain keylog stream status = %d (%s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("plain Content-Type = %q", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"# dae keylog stream\n",
		"CLIENT_RANDOM 1111 2222\n",
		"# dropped 3 (epoch_mismatch)\n",
		"# status enabled=true legs=proxy_outbound\n",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("plain keylog stream missing %q in:\n%s", want, body)
		}
	}

	// 3. Dedicated concurrency cap (MaxConcurrentKeylogStreams).
	started := make(chan struct{}, MaxConcurrentKeylogStreams)
	release := make(chan struct{})
	defer close(release)
	capStore := &stubObserveStore{
		subscribeKeylogFn: func(ctx context.Context, _ api.KeylogStreamRequest, _ string) (<-chan api.KeylogStreamRecord, error) {
			started <- struct{}{}
			ch := make(chan api.KeylogStreamRecord)
			go func() {
				defer close(ch)
				select {
				case <-release:
				case <-ctx.Done():
				}
			}()
			return ch, nil
		},
	}
	server.SetHandler(NewHandler(Options{MoonEnabled: true, Observe: capStore}))
	var opened []*http.Response
	defer func() {
		for _, r := range opened {
			_ = r.Body.Close()
		}
	}()
	openKeylog := func() (*http.Response, error) {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://localhost/api/moon/keylog/stream", nil)
		if err != nil {
			return nil, err
		}
		r.Header.Set("X-Dae-API", "1")
		return httpClient.Do(r)
	}
	for i := range MaxConcurrentKeylogStreams {
		r, err := openKeylog()
		if err != nil {
			t.Fatalf("keylog stream %d failed: %v", i, err)
		}
		if r.StatusCode != http.StatusOK {
			t.Fatalf("keylog stream %d status = %d, want 200", i, r.StatusCode)
		}
		opened = append(opened, r)
		<-started
	}
	excess, err := openKeylog()
	if err != nil {
		t.Fatal(err)
	}
	defer excess.Body.Close()
	if excess.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("excess keylog stream status = %d, want 503", excess.StatusCode)
	}

	// 4. Remote admin key rotation revokes open keylog streams.
	revStarted := make(chan context.Context, 1)
	revStore := &stubObserveStore{
		subscribeKeylogFn: func(ctx context.Context, _ api.KeylogStreamRequest, _ string) (<-chan api.KeylogStreamRecord, error) {
			revStarted <- ctx
			return make(chan api.KeylogStreamRecord), nil
		},
	}
	opts := Options{AdminKey: "key-a", MoonEnabled: true, Observe: revStore}
	revSrv := new(Server)
	revSrv.SetHandler(NewHandler(opts))
	revDone := make(chan struct{})
	go func() {
		defer close(revDone)
		revSrv.mu.RLock()
		revSrv.serveStreamLocked(revSrv.mu.RUnlock, revSrv.handler, httptest.NewRecorder(), observeHTTPSRequest(http.MethodPost, "/api/moon/keylog/stream", "", opts.AdminKey))
	}()
	select {
	case <-revStarted:
	case <-time.After(time.Second):
		t.Fatal("keylog revocation stream failed to start")
	}
	opts.AdminKey = "key-b"
	revSrv.SetHandler(NewHandler(opts))
	select {
	case <-revDone:
	case <-time.After(time.Second):
		t.Fatal("admin key rotation left keylog stream open")
	}
}

func TestObserveClearExportAndIncrementalInspect(t *testing.T) {
	store := &stubObserveStore{}
	h := NewHandler(Options{MoonEnabled: true, Observe: store, AdminKey: "admin-secret"})

	// DELETE /api/moon/flows
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, observeHTTPSRequest(http.MethodDelete, "/api/moon/flows", "", "admin-secret"))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/moon/flows = %d (%s)", rec.Code, rec.Body.String())
	}
	var clearResp api.FlowClearResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &clearResp); err != nil {
		t.Fatal(err)
	}
	if clearResp.ClearedFlows != 3 || clearResp.ClearedDNS != 2 {
		t.Fatalf("unexpected FlowClearResponse: %+v", clearResp)
	}

	// DELETE /api/moon/l7
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, observeHTTPSRequest(http.MethodDelete, "/api/moon/l7", "", "admin-secret"))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/moon/l7 = %d (%s)", rec.Code, rec.Body.String())
	}

	// POST /api/moon/flows/export (empty body -> jsonl; csv body -> csv)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, observeHTTPSRequest(http.MethodPost, "/api/moon/flows/export", "", "admin-secret"))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-ndjson; charset=utf-8" ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="dae-flows.jsonl"` {
		t.Fatalf("default flow export = %d %v", rec.Code, rec.Header())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, observeHTTPSRequest(http.MethodPost, "/api/moon/flows/export", `{"format":"csv"}`, "admin-secret"))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/csv; charset=utf-8" ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="dae-flows.csv"` {
		t.Fatalf("csv flow export = %d %v", rec.Code, rec.Header())
	}

	// POST /api/moon/l7/export (empty body -> HAR; jsonl body -> NDJSON)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, observeHTTPSRequest(http.MethodPost, "/api/moon/l7/export", "", "admin-secret"))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json; charset=utf-8" ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="dae-capture.har"` {
		t.Fatalf("default l7 export = %d %v", rec.Code, rec.Header())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, observeHTTPSRequest(http.MethodPost, "/api/moon/l7/export", `{"format":"jsonl","include_bodies":true}`, "admin-secret"))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-ndjson; charset=utf-8" ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="dae-l7.jsonl"` {
		t.Fatalf("jsonl l7 export = %d %v", rec.Code, rec.Header())
	}

	// Incremental PUT /api/moon/inspect without enabled field.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, observeHTTPSRequest(http.MethodPut, "/api/moon/inspect", `{"add_hosts":["api.example.com"]}`, "admin-secret"))
	if rec.Code != http.StatusOK {
		t.Fatalf("incremental inspect add_hosts = %d (%s)", rec.Code, rec.Body.String())
	}
	var inspectStatus api.InspectStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &inspectStatus); err != nil {
		t.Fatal(err)
	}
	if len(inspectStatus.Config.Hosts) != 1 || inspectStatus.Config.Hosts[0] != "api.example.com" {
		t.Fatalf("unexpected inspect hosts after add: %+v", inspectStatus.Config.Hosts)
	}
}

func TestObserveStreamSurvivesInvalidUTF8AndBadFrameAndHighRate(t *testing.T) {
	const burstCount = 400
	events := make(chan api.ObserveStreamEvent, burstCount+8)
	store := &stubObserveStore{
		subscribeFn: func(ctx context.Context, _ api.ObserveStreamRequest, _ string) (<-chan api.ObserveStreamEvent, error) {
			out := make(chan api.ObserveStreamEvent, 64)
			go func() {
				defer close(out)
				for {
					select {
					case <-ctx.Done():
						return
					case ev, ok := <-events:
						if !ok {
							return
						}
						select {
						case out <- ev:
						case <-ctx.Done():
							return
						}
					}
				}
			}()
			return out, nil
		},
	}

	sockPath := filepath.Join(t.TempDir(), "observe-utf8-highrate.sock")
	server, err := Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.SetHandler(NewHandler(Options{MoonEnabled: true, Observe: store}))

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		},
	}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport}

	streamCtx, cancelStream := context.WithCancel(t.Context())
	defer cancelStream()
	req, err := http.NewRequestWithContext(streamCtx, http.MethodPost, "http://localhost/api/moon/stream", strings.NewReader(`{"channels":["flows"],"batch_ms":50}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("X-Dae-API", "1")

	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	now := time.Now().UTC()
	// 1. Frame with invalid UTF-8 bytes in wire fields (previously caused json/v2 Marshal error and dropped the stream!).
	events <- api.ObserveStreamEvent{
		Seq:       1,
		Type:      "flow_open",
		Timestamp: now,
		Flow: &api.FlowRecord{
			ID:          "1",
			FlowID:      1,
			Domain:      "peer-\xff\xfe.example",
			ProcessName: "bt\x80",
			Error:       "bad\xc3\x28utf8",
		},
	}
	// 2. Unencodable NaN float frame must be skipped without closing the stream.
	events <- api.ObserveStreamEvent{
		Seq:       2,
		Type:      "flow_update",
		Timestamp: now,
		Flow:      &api.FlowRecord{ID: "2", FlowID: 2, DialMS: math.NaN()},
	}
	// 3. Sustained high-rate burst of valid flow_batch frames.
	for i := range burstCount {
		events <- api.ObserveStreamEvent{
			Seq:       uint64(3 + i),
			Type:      "flow_batch",
			Timestamp: now,
			Flows: []api.FlowRecord{{
				ID:     fmt.Sprintf("%d", 100+i),
				FlowID: uint64(100 + i),
				Domain: "steady.example.com",
			}},
		}
	}

	reader := bufio.NewReader(resp.Body)
	var sawSanitizedUTF8 bool
	var batchCount int
	wantLastSeq := uint64(2 + burstCount)
	deadline := time.Now().Add(5 * time.Second)
	for batchCount < burstCount && time.Now().Before(deadline) {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("SSE stream ended prematurely after %d/%d batches: %v", batchCount, burstCount, err)
		}
		payload, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var ev api.ObserveStreamEvent
		if err := json.Unmarshal([]byte(strings.TrimSpace(payload)), &ev); err != nil {
			t.Fatalf("decode SSE frame: %v (%q)", err, payload)
		}
		if ev.Seq == 1 && ev.Flow != nil && strings.Contains(ev.Flow.Domain, "\uFFFD") {
			sawSanitizedUTF8 = true
		}
		if ev.Seq == 2 {
			t.Fatalf("unexpectedly received NaN frame seq=2")
		}
		if ev.Type == "flow_batch" {
			batchCount++
		}
		if ev.Seq == wantLastSeq {
			break
		}
	}
	if !sawSanitizedUTF8 {
		t.Fatal("did not receive sanitized invalid-UTF8 frame seq=1")
	}
	if batchCount != burstCount {
		t.Fatalf("received %d/%d flow_batch frames before stream ended", batchCount, burstCount)
	}
}
