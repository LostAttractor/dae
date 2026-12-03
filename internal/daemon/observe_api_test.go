// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/api/client"
	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/internal/apiserver"
	"github.com/daeuniverse/dae/internal/testutil"
)

func newMoonTestRuntime(t *testing.T) *control.Runtime {
	t.Helper()
	rt := control.NewRuntime()
	t.Cleanup(func() { _ = rt.Close() })
	cfg := config.DefaultObservability()
	cfg.FlowHistorySize = 4 // These REST requests inspect a flow after its stream has closed.
	cfg.GeoIP.AutoDiscover = false
	prepared, err := rt.PrepareMoon(config.Observability{}, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	prepared.Commit()
	return rt
}

func TestDaemonObserveEndToEndRoundTripAndReloadSurvival(t *testing.T) {
	rt := newMoonTestRuntime(t)
	hub := rt.ObserveHub()
	hub.SetControlPlaneHooks(&control.ObserveControlPlaneHooks{
		Generation:  1,
		MITMEnabled: true,
		Explain: func(_ context.Context, req api.ExplainRequest) (api.ExplainResponse, error) {
			return api.ExplainResponse{
				Schema:     api.DiagnosticsSchemaVersion,
				Generation: 1,
				Current: api.ExplainResult{
					Decision: api.ExplainDecision{Complete: true, Verdict: "userspace", Outbound: "proxy"},
				},
			}, nil
		},
		InspectStatus: func(context.Context) (api.InspectStatus, error) {
			return api.InspectStatus{MITMEnabled: true, Active: true, Config: api.InspectConfig{Enabled: true}}, nil
		},
		UpdateInspect: func(_ context.Context, cfg api.InspectUpdateRequest) (api.InspectStatus, error) {
			return api.InspectStatus{MITMEnabled: true, Active: *cfg.Enabled, Config: cfg.Apply(api.InspectConfig{})}, nil
		},
	})

	const adminKey = "moon-admin-secret"
	const userKey = "moon-user-secret"

	handler := apiserver.NewHandler(apiserver.Options{
		MoonEnabled: true,
		AdminKey:    adminKey,
		UserKey:     userKey,
		Observe:     hub,
	})
	srv := httptest.NewTLSServer(handler)
	defer srv.Close()

	adminClient, err := client.New(client.Options{Endpoint: srv.URL, RootCAs: testutil.TLSRoots(srv), APIKey: adminKey})
	if err != nil {
		t.Fatal(err)
	}
	userClient, err := client.New(client.Options{Endpoint: srv.URL, RootCAs: testutil.TLSRoots(srv), APIKey: userKey})
	if err != nil {
		t.Fatal(err)
	}

	// Non-admin caller must be denied (403) on /api/moon/capabilities.
	if _, err := userClient.ObserveCapabilities(t.Context()); err == nil {
		t.Fatal("expected User key to be rejected on Admin-only /api/moon/capabilities")
	}

	// Admin SSE stream over POST /api/moon/stream receives live flows and reload event.
	streamCtx, cancelStream := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelStream()
	stream, err := adminClient.StreamObserve(streamCtx, api.ObserveStreamRequest{
		Channels: []string{"flows", "l7"},
		Snapshot: true,
	})
	if err != nil {
		t.Fatalf("StreamObserve failed: %v", err)
	}
	defer stream.Close()

	eventsCh := make(chan api.ObserveStreamEvent, 32)
	errCh := make(chan error, 1)
	go func() {
		defer close(eventsCh)
		for {
			ev, nextErr := stream.Next()
			if nextErr != nil {
				errCh <- nextErr
				return
			}
			eventsCh <- ev
		}
	}()

	// Open flow, attach keylog line, record L7 exchange, and emit reload generation 2.
	enabled := true
	if _, err := adminClient.UpdateKeylog(t.Context(), api.KeylogUpdateRequest{Enabled: &enabled}); err != nil {
		t.Fatalf("UpdateKeylog failed: %v", err)
	}

	fid := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "proxy", SourceIP: "192.168.1.42", SourcePort: 54321,
		DestIP: "1.1.1.1", DestPort: 443, Domain: "one.one.one.one", Outbound: "proxy",
		Rule: &api.FlowRuleAttribution{Generation: 1, Policy: "default", RuleID: "r1", Expression: "domain(one.one.one.one) -> proxy"},
	})
	cr := strings.Repeat("12", 32)
	sec := strings.Repeat("34", 32)
	_, _ = rt.KeyLog().ConnWriter(keylog.LegProxyOutbound, keylog.ConnMeta{FlowID: fid, Host: "one.one.one.one"}).Write(
		[]byte("SERVER_HANDSHAKE_TRAFFIC_SECRET " + cr + " " + sec + "\n"),
	)
	hub.RecordL7Exchange(control.ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{ID: "ex-daemon-1", FlowID: fid, Kind: "http", Method: "GET", Host: "one.one.one.one", Status: 200},
		},
	})
	hub.EmitReload(2)

	seenFlow, seenL7, seenReload := false, false, false
	deadline := time.After(3 * time.Second)
	for !(seenFlow && seenL7 && seenReload) {
		select {
		case ev, ok := <-eventsCh:
			if !ok {
				t.Fatalf("SSE stream ended prematurely; err=%v", <-errCh)
			}
			switch ev.Type {
			case "flow_open":
				seenFlow = true
			case "l7":
				seenL7 = true
			case "reload":
				if ev.Generation == 2 {
					seenReload = true
				}
			}
		case err := <-errCh:
			if err != nil {
				t.Fatalf("SSE error: %v", err)
			}
		case <-deadline:
			t.Fatalf("timed out waiting for SSE frames (flow=%v l7=%v reload=%v)", seenFlow, seenL7, seenReload)
		}
	}
	cancelStream()
	_ = stream.Close()

	// ExplainFlow round-trip via Admin REST client.
	exp, err := adminClient.ExplainFlow(t.Context(), "1", &api.FlowExplainRequest{})
	if err != nil || exp.Explain == nil || exp.Explain.Current.Decision.Outbound != "proxy" {
		t.Fatalf("ExplainFlow = %+v, err=%v", exp, err)
	}

	// Keylog export round-trip returns the captured NSS keylog line.
	var exported bytes.Buffer
	if err := adminClient.ExportKeylog(t.Context(), &api.KeylogExportRequest{FlowID: fid}, &exported); err != nil || !bytes.Contains(exported.Bytes(), []byte(cr)) {
		t.Fatalf("ExportKeylog = %q, err=%v", exported.String(), err)
	}

	// Error sentinel mapping: missing flow -> 404 Not Found with clean single prefix.
	_, err = adminClient.Flow(t.Context(), "999999")
	var apiErr *client.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("missing flow err = %v, want 404 client.Error", err)
	}
	if strings.Contains(apiErr.Message, "file does not exist") {
		t.Fatalf("404 message leaked os.ErrNotExist text: %q", apiErr.Message)
	}
}

func TestObserveErrorMappingNoDoubleWrap(t *testing.T) {
	hub := newMoonTestRuntime(t).ObserveHub()
	// Leave hooks nil (reproducing detached/unattached control plane state) and record a flow.
	fid := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "proxy", SourceIP: "192.168.1.10", DestIP: "1.1.1.1", DestPort: 443,
	})

	const adminKey = "err-map-admin"
	handler := apiserver.NewHandler(apiserver.Options{
		MoonEnabled: true,
		AdminKey:    adminKey,
		Observe:     hub,
	})
	srv := httptest.NewTLSServer(handler)
	defer srv.Close()

	adminClient, err := client.New(client.Options{Endpoint: srv.URL, RootCAs: testutil.TLSRoots(srv), APIKey: adminKey})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 503 Unavailable must NOT double-wrap "observability subsystem unavailable".
	_, err = adminClient.ExplainFlow(t.Context(), "1", &api.FlowExplainRequest{})
	var apiErr *client.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("ExplainFlow(%d) with nil hooks = %v, want 503", fid, err)
	}
	if got := strings.Count(apiErr.Message, apiserver.ErrObserveUnavailable.Error()); got != 1 {
		t.Fatalf("503 error message double-wrapped (%d times): %q", got, apiErr.Message)
	}
	if !strings.Contains(apiErr.Message, "explain engine unavailable") {
		t.Fatalf("503 error missing detail: %q", apiErr.Message)
	}

	// 2. 400 Invalid must NOT double-wrap "invalid observability request".
	_, err = adminClient.QueryFlows(t.Context(), api.FlowQueryRequest{
		Filter: api.FlowFilter{Expr: "invalid_predicate((("},
	})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("QueryFlows invalid expr = %v, want 400", err)
	}
	if got := strings.Count(apiErr.Message, apiserver.ErrObserveInvalid.Error()); got != 1 {
		t.Fatalf("400 error message double-wrapped (%d times): %q", got, apiErr.Message)
	}

	// 3. 409 Conflict must NOT double-wrap "observability state conflict".
	hub.SetControlPlaneHooks(&control.ObserveControlPlaneHooks{
		Generation:  1,
		MITMEnabled: false,
		UpdateInspect: func(context.Context, api.InspectUpdateRequest) (api.InspectStatus, error) {
			return api.InspectStatus{}, nil
		},
	})
	_, err = adminClient.UpdateInspect(t.Context(), api.InspectUpdateRequest{Enabled: new(true)})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("UpdateInspect(enabled=true) with MITM disabled = %v, want 409", err)
	}
	if got := strings.Count(apiErr.Message, apiserver.ErrObserveConflict.Error()); got != 1 {
		t.Fatalf("409 error message double-wrapped (%d times): %q", got, apiErr.Message)
	}
}
