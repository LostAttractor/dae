// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/component/pluginhost"
	"github.com/daeuniverse/dae/internal/testutil/https"
	"github.com/daeuniverse/dae/pkg/membuffer"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

var testInspectedScope = plugin.Scope{{Host: "*"}}

var testInspection = InspectConfig{Enabled: true, Scope: testInspectedScope, RedactHeaders: true}

func TestIdenticalInspectUpdatePreservesRunningCapture(t *testing.T) {
	host := new(Host)
	host.SetInspect(testInspection)
	previous := host.inspect.Load()
	host.SetInspect(testInspection)
	if host.inspect.Load() != previous {
		t.Fatal("identical settings replaced the running inspection policy")
	}
	next := testInspection
	next.CaptureBody = true
	host.SetInspect(next)
	if host.inspect.Load() == previous {
		t.Fatal("changed capture settings were ignored")
	}
}

func TestInspectionUsesAdmittedRequestAuthority(t *testing.T) {
	obs := newTestFlowObserver(true)
	host := testHost(t, Options{Observer: obs})
	cfg := InspectConfig{
		Enabled: true, RedactHeaders: true,
		Scope: plugin.Scope{{Host: "inspected.example", Ports: []uint16{443}}},
	}
	flow := plugin.Flow{Host: "original.example", Port: 443}
	handler := host.handlerForFlow("https", flow, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/disable" {
			host.SetInspect(DefaultInspectConfig())
		}
		return response("ok"), nil
	}), http.DefaultClient)
	send := func(target string, wantStatus int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != wantStatus {
			t.Fatalf("%s status = %d, want %d", target, w.Code, wantStatus)
		}
	}
	host.SetInspect(cfg)
	send("https://original.example/", http.StatusOK)
	send("https://inspected.example:8443/", http.StatusMisdirectedRequest)
	send("https://inspected.example/", http.StatusOK)
	send("https://inspected.example/disable", http.StatusOK)
	cfg.Enabled = false
	host.SetInspect(cfg)
	send("https://inspected.example/", http.StatusOK)
	if len(obs.events) != 1 || obs.events[0].Host != "inspected.example" {
		t.Fatalf("observed requests = %+v, want the scoped request only", obs.events)
	}
}

func TestLiveMetadataUsesPluginScopeWithoutInspection(t *testing.T) {
	obs := newTestFlowObserver(false)
	obs.metadata.Store(new(time.Now()))
	pluginPlan := plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: testScope("allowed.example")}}}
	p := &testPlugin{plan: pluginPlan, wrap: func(_ plugin.Flow, next plugin.Handler) plugin.Handler { return next }}
	authority, _ := http3TestAuthority(t)
	host := testHost(t, Options{Authority: authority, Observer: obs}, Instance{ID: "scoped", Plugin: p})
	flow := plugin.Flow{Host: "allowed.example", Port: 443}
	handler := host.handlerForFlow("https", flow, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		_, _ = io.Copy(io.Discard, r.Body)
		resp := response("reply")
		resp.Header.Set("Set-Cookie", "sensitive-response")
		return resp, nil
	}), http.DefaultClient)
	send := func(target string) {
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader("payload"))
		r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
		r.Header.Set("Authorization", "sensitive-request")
		handler.ServeHTTP(httptest.NewRecorder(), r)
	}
	send("https://other.example/ignored")
	send("https://allowed.example:8443/rejected")
	send("https://allowed.example/path?secret=value")
	entered, resume := make(chan struct{}), make(chan struct{})
	handler = host.handlerForFlow("https", flow, roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		close(entered)
		<-resume
		return response("ok"), nil
	}), http.DefaultClient)
	done := make(chan struct{})
	go func() {
		defer close(done)
		send("https://allowed.example/previous-session")
	}()
	<-entered
	obs.metadata.Store(nil)
	obs.metadata.Store(new(time.Now()))
	close(resume)
	<-done
	obs.metadata.Store(nil)
	handler = host.handlerForFlow("https", flow, roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return response("ok"), nil
	}), http.DefaultClient)
	send("https://allowed.example/idle")
	if len(obs.events) != 1 {
		t.Fatalf("got %d observations, want only the authorized request during subscription", len(obs.events))
	}
	ev := obs.events[0]
	if ev.MetadataSession == nil || ev.Host != "allowed.example" || ev.Method != "POST" || ev.Path != "/path" || ev.Status != 200 || ev.RequestBytes != 7 || ev.ResponseBytes != 5 {
		t.Fatalf("wrong metadata: %+v", ev)
	}
	if ev.URL != "" || ev.TLSClientRandom != "" || len(ev.RequestHeaders)+len(ev.ResponseHeaders)+len(ev.PluginSteps) != 0 ||
		ev.RequestBody != nil || ev.ResponseBody != nil || host.Inspect().Enabled {
		t.Fatal("metadata subscription captured inspection-only data")
	}
}

type testFlowObserver struct {
	active   atomic.Bool
	metadata atomic.Pointer[time.Time]
	mu       sync.Mutex
	events   []*HTTPExchangeEvent
	ch       chan *HTTPExchangeEvent
}

func newTestFlowObserver(active bool) *testFlowObserver {
	o := &testFlowObserver{ch: make(chan *HTTPExchangeEvent, 32)}
	o.active.Store(active)
	return o
}

func (o *testFlowObserver) Active() bool { return o.active.Load() }

func (o *testFlowObserver) MetadataSession() *time.Time { return o.metadata.Load() }

func (o *testFlowObserver) ObserveHTTP(ev *HTTPExchangeEvent) {
	ev = new(*ev)
	for _, b := range []**CapturedBody{&ev.RequestBody, &ev.ResponseBody} {
		if *b != nil {
			cp := **b
			cp.Data = bytes.Clone(cp.Data)
			cp.view = nil
			*b = &cp
		}
	}
	o.mu.Lock()
	o.events = append(o.events, ev)
	o.mu.Unlock()
	select {
	case o.ch <- ev:
	default:
	}
}

func (o *testFlowObserver) next(t *testing.T) *HTTPExchangeEvent {
	t.Helper()
	select {
	case ev := <-o.ch:
		return ev
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for HTTPExchangeEvent")
		return nil
	}
}

func TestZeroPluginInspectHostAndMatchPrecedence(t *testing.T) {
	authority, _ := http3TestAuthority(t)

	emptyCfg, err := pluginhost.Configure(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := emptyCfg.LoadResources(t.Context(), plugin.ResourceServices{})
	if err != nil {
		t.Fatal(err)
	}

	// Disabled MITM + zero plugins still yields nil host.
	nilHost, err := Build(t.Context(), prepared, Options{DisableHTTP: true}, plugin.RuntimeServices{}, nil)
	if err != nil || nilHost != nil {
		t.Fatalf("expected nil host when MITM disabled and 0 plugins, got host=%v err=%v", nilHost, err)
	}

	// Enabled MITM (Authority != nil, !DisableHTTP) + zero plugins builds a live Host.
	host, err := Build(t.Context(), prepared, Options{Authority: authority}, plugin.RuntimeServices{}, nil)
	if err != nil || host == nil {
		t.Fatalf("expected zero-plugin MITM host, got host=%v err=%v", host, err)
	}
	defer host.Close()

	if got := host.Match("example.com", 443); got != HTTPBypass {
		t.Fatalf("disabled inspect matched %v, want HTTPBypass", got)
	}

	// Enable runtime inspect scope without rebuilding Host (first matching rule wins).
	host.SetInspect(InspectConfig{
		Enabled: true,
		Scope: plugin.Scope{
			{Host: "secret.example.com", Ports: []uint16{80, 443}, Exclude: true},
			{Host: "*.example.com", Ports: []uint16{80, 443}},
		},
		CaptureBody:   true,
		MaxBodyBytes:  10 << 20, // clamps to MaxInspectMaxBodyBytes (4 MiB)
		RedactHeaders: true,
	})
	if cur := host.Inspect(); cur.MaxBodyBytes != MaxInspectMaxBodyBytes {
		t.Fatalf("MaxBodyBytes = %d, want clamped %d", cur.MaxBodyBytes, MaxInspectMaxBodyBytes)
	}
	if got := host.Match("api.example.com", 443); got != HTTPInspect {
		t.Fatalf("inspect host match = %v, want HTTPInspect", got)
	}
	if got := host.Match("secret.example.com", 443); got != HTTPBypass {
		t.Fatalf("excluded inspect host match = %v, want HTTPBypass", got)
	}
	if got := host.Match("api.example.com", 8443); got != HTTPBypass {
		t.Fatalf("non-matching port = %v, want HTTPBypass", got)
	}

	// An HTTPRequest plugin scope still takes precedence over Inspect (HTTPInspect).
	reqHost, err := New(Options{Authority: authority}, Instance{
		ID:     "rewrite",
		Type:   "test",
		Plugin: &testPlugin{},
		Plan: plugin.Plan{
			HTTP: []plugin.HTTPScope{{Scope: testScope("api.example.com"), PreserveRoute: false}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reqHost.Close()
	reqHost.SetInspect(InspectConfig{
		Enabled: true,
		Scope:   plugin.Scope{{Host: "*.example.com", Ports: []uint16{443}}},
	})
	if got := reqHost.Match("api.example.com", 443); got != HTTPRequest {
		t.Fatalf("plugin HTTPRequest precedence = %v, want HTTPRequest", got)
	}
	if got := reqHost.Match("other.example.com", 443); got != HTTPInspect {
		t.Fatalf("fallback inspect match = %v, want HTTPInspect", got)
	}
}

func http3TestClientWithIngress(t testing.TB, host *Host, roots *x509.CertPool, name string, upstream net.Addr, ingress IngressMeta) *http.Client {
	t.Helper()
	intercepted := http3TestPacketConn(t)
	transport, source := https.NewHTTP3Transport(t, roots, intercepted.LocalAddr())
	flow := plugin.Flow{
		Host:        name,
		Port:        443,
		Source:      source,
		Destination: netip.MustParseAddrPort(intercepted.LocalAddr().String()),
	}
	go func() {
		_ = host.ServePacketConnContext(WithIngressMeta(context.Background(), ingress), intercepted, flow,
			testUpstream(func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("unexpected TCP dial")
			}),
			testPacketUpstream(func(ctx context.Context, _ string) (net.PacketConn, net.Addr, error) {
				RecordUpstreamDial(ctx, UpstreamMeta{Outbound: "direct-h3", Direct: true})
				conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
				return conn, upstream, err
			}))
	}()
	return &http.Client{Transport: transport, Timeout: 3 * time.Second}
}

func TestMITMKeyLogDownstreamAndUpstreamTCPAndH3(t *testing.T) {
	authority, roots := http3TestAuthority(t)
	mgr, err := keylog.NewManager(keylog.Config{RingCapacity: keylog.DefaultRingCapacity,
		Enabled: true,
		Legs:    keylog.LegMITMDownstream | keylog.LegMITMUpstream,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	obs := newTestFlowObserver(true)
	logger := log.New()
	logger.SetLevel(log.InfoLevel)
	logger.SetOutput(io.Discard)
	logHook := logtest.NewLocal(logger)

	host := testHost(t, Options{
		Authority:         authority,
		UpstreamTLSConfig: &tls.Config{RootCAs: roots},
		Logger:            log.NewEntry(logger),
		KeyLog:            mgr,
		Observer:          obs,
		Inspect:           &testInspection,
	})

	// 1. TCP HTTPS (HTTP/2) with IngressMeta + UpstreamMeta correlation
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream", "ok")
		_, _ = io.WriteString(w, "hello-h2")
	}))
	upstream.EnableHTTP2 = true
	upstream.TLS = authority.TLSConfig("example.com")
	upstream.TLS.NextProtos = []string{"h2", "http/1.1"}
	upstream.StartTLS()
	defer upstream.Close()

	ingress := IngressMeta{
		FlowID:       777,
		RuleID:       12,
		Generation:   3,
		Pid:          4321,
		Pname:        "curl",
		Ifindex:      5,
		Physinif:     6,
		Dscp:         10,
		DeviceMAC:    [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
		SourceOrigin: plugin.SourceLAN,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		ctx := WithIngressMeta(context.Background(), ingress)
		plan := testUpstream(func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			RecordUpstreamDial(dialCtx, UpstreamMeta{
				Outbound:         "proxy-us",
				Dialer:           "us-node-1",
				DialTarget:       upstream.Listener.Addr().String(),
				Mark:             0x42,
				Direct:           false,
				OriginalOutbound: "proxy-us",
				Policy:           "default",
			})
			return (&net.Dialer{}).DialContext(dialCtx, network, upstream.Listener.Addr().String())
		})
		_ = host.ServeConnContext(ctx, conn, plugin.Flow{Host: "example.com", Port: 443}, plan)
	}()

	client := &http.Client{
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: "example.com"},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
			},
		},
	}
	defer client.CloseIdleConnections()

	resp, err := client.Get("https://example.com/hello")
	if err != nil {
		t.Fatalf("H2 GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "hello-h2" {
		t.Fatalf("body = %q", string(body))
	}

	ev := obs.next(t)
	if ev.FlowID != 777 || ev.Client.PID != 4321 || ev.Client.ProcessName != "curl" || ev.Client.MAC != ingress.DeviceMAC {
		t.Fatalf("lost IngressMeta correlation: %+v", ev)
	}
	if ev.Upstream == nil || ev.Upstream.Outbound != "proxy-us" || ev.Upstream.Dialer != "us-node-1" || ev.Upstream.Mark != 0x42 {
		t.Fatalf("lost UpstreamMeta correlation: %+v", ev.Upstream)
	}
	if len(ev.TLSClientRandom) != 64 {
		t.Fatalf("expected 64-hex TLSClientRandom, got %q", ev.TLSClientRandom)
	}
	if !mgr.HasFlow(777) {
		t.Fatal("keylog manager missing flow 777")
	}
	downExport := string(mgr.Export(keylog.ExportFilter{FlowID: 777, Leg: keylog.LegMITMDownstream}))
	upExport := string(mgr.Export(keylog.ExportFilter{FlowID: 777, Leg: keylog.LegMITMUpstream}))
	if !strings.Contains(downExport, "CLIENT_TRAFFIC_SECRET_0 ") {
		t.Fatalf("missing MITM downstream keylog:\n%s", downExport)
	}
	if !strings.Contains(downExport, "CLIENT_TRAFFIC_SECRET_0 "+ev.TLSClientRandom+" ") {
		t.Fatalf("ev.TLSClientRandom=%q did not match downstream keylog:\n%s", ev.TLSClientRandom, downExport)
	}
	if !strings.Contains(upExport, "CLIENT_TRAFFIC_SECRET_0 ") {
		t.Fatalf("missing MITM upstream keylog:\n%s", upExport)
	}
	if len(logHook.AllEntries()) != 0 {
		t.Fatalf("observer at InfoLevel emitted unexpected log entries: %v", logHook.AllEntries())
	}

	// 2. HTTP/3 downstream + upstream keylog with ServePacketConnContext
	h3Upstream := http3TestUpstream(t, authority.TLSConfig("example.com"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-h3")
	}))
	h3Ingress := IngressMeta{FlowID: 888, Pname: "h3-client"}
	h3Client := http3TestClientWithIngress(t, host, roots, "example.com", h3Upstream, h3Ingress)
	h3Resp, err := h3Client.Get("https://example.com/h3-check")
	if err != nil {
		t.Fatalf("H3 GET failed: %v", err)
	}
	h3Body, _ := io.ReadAll(h3Resp.Body)
	_ = h3Resp.Body.Close()
	if string(h3Body) != "hello-h3" {
		t.Fatalf("h3 body = %q", string(h3Body))
	}
	h3Ev := obs.next(t)
	if h3Ev.FlowID != 888 || h3Ev.Protocol != "HTTP/3.0" {
		t.Fatalf("unexpected H3 event: flow=%d proto=%s", h3Ev.FlowID, h3Ev.Protocol)
	}
	if h3Ev.Upstream == nil || h3Ev.Upstream.Outbound != "direct-h3" || !h3Ev.Upstream.Direct {
		t.Fatalf("lost H3 UpstreamMeta: %+v", h3Ev.Upstream)
	}
	if !strings.Contains(string(mgr.Export(keylog.ExportFilter{FlowID: 888, Leg: keylog.LegMITMDownstream})), "CLIENT_TRAFFIC_SECRET_0 ") {
		t.Fatal("missing H3 downstream keylog")
	}
	if !strings.Contains(string(mgr.Export(keylog.ExportFilter{FlowID: 888, Leg: keylog.LegMITMUpstream})), "CLIENT_TRAFFIC_SECRET_0 ") {
		t.Fatal("missing H3 upstream keylog")
	}

	// 3. Disabled keylog leaves KeyLogWriter nil on TLS configs.
	disabledMgr := keylog.New()
	defer disabledMgr.Close()
	disabledHost := testHost(t, Options{Authority: authority, KeyLog: disabledMgr})
	if cfg := disabledHost.interceptionTLSConfigForMeta(plugin.Flow{Host: "example.com"}, keylog.ConnMeta{ConnID: "1"}); cfg.KeyLogWriter != nil {
		t.Fatal("disabled KeyLog must leave downstream KeyLogWriter nil")
	}
	if tr := disabledHost.httpTransport(nil, false); tr.TLSClientConfig != nil {
		t.Fatal("disabled KeyLog must leave upstream TLSClientConfig nil when UpstreamTLSConfig is nil")
	}
}

func TestPluginMutationTrace(t *testing.T) {
	authority, _ := http3TestAuthority(t)
	obs := newTestFlowObserver(true)
	budget := NewBodyMemoryBudget()

	rewriter := &testPlugin{
		plan: plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: testScope("example.com")}}},
		wrap: func(_ plugin.Flow, next plugin.Handler) plugin.Handler {
			return func(e *plugin.Exchange) (*plugin.Response, error) {
				if e.Request.Head.URL.Path == "/local" {
					resp := response("blocked-locally")
					resp.StatusCode = http.StatusForbidden
					return e.NewResponse(resp), nil
				}
				if e.Request.Head.URL.Path == "/abort" {
					return nil, plugin.ErrAbort
				}
				e.Request.Head.URL.Path = "/rewritten"
				e.Request.Head.Header.Set("X-Added", "yes")
				e.Request.Head.Header.Set("X-Mod", "after")
				e.Request.Head.Header.Del("X-Rem")
				resp, err := next(e)
				if err != nil {
					return nil, err
				}
				resp.Head.Header.Set("X-Resp-Added", "1")
				view, err := membuffer.Copy([]byte("replaced-body-payload"), budget)
				if err != nil {
					return nil, err
				}
				defer view.Close()
				if err := resp.Body().Replace(view); err != nil {
					return nil, err
				}
				return resp, nil
			}
		},
	}
	passthrough := &testPlugin{
		plan: plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: testScope("example.com"), PreserveRoute: true}}},
		wrap: func(_ plugin.Flow, next plugin.Handler) plugin.Handler {
			return func(e *plugin.Exchange) (*plugin.Response, error) {
				return next(e)
			}
		},
	}

	host := testHost(t, Options{Authority: authority, BodyMemory: budget, Observer: obs, Inspect: &testInspection},
		Instance{ID: "p-rewrite", Type: "surge", Plugin: rewriter, Plan: rewriter.plan},
		Instance{ID: "p-pass", Type: "observer", Plugin: passthrough, Plan: passthrough.plan},
	)
	handler := host.handlerForFlow("http", plugin.Flow{Host: "example.com", Port: 80}, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/rewritten" {
			t.Errorf("upstream got path %q, want /rewritten", r.URL.Path)
		}
		return response("orig"), nil
	}), http.DefaultClient)

	// 1. Rewrite + pass chain
	req := httptest.NewRequest(http.MethodGet, "http://example.com/start?token=secret123", nil)
	req.Header.Set("X-Mod", "before")
	req.Header.Set("X-Rem", "bye")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Body.String() != "replaced-body-payload" {
		t.Fatalf("response body = %q", rec.Body.String())
	}

	ev := obs.next(t)
	if !ev.PluginMutated || ev.LocalResponse || len(ev.PluginSteps) != 2 {
		t.Fatalf("unexpected plugin steps: mutated=%v local=%v steps=%+v", ev.PluginMutated, ev.LocalResponse, ev.PluginSteps)
	}
	s0, s1 := ev.PluginSteps[0], ev.PluginSteps[1]
	if s0.InstanceID != "p-rewrite" || s0.Action != "rewrite" || s0.BodyAction != "replaced" {
		t.Fatalf("unexpected step 0: %+v", s0)
	}
	if !strings.Contains(s0.RewrittenURL, "/rewritten") || strings.Contains(s0.RewrittenURL, "secret123") {
		t.Fatalf("RewrittenURL not recorded/redacted: %q", s0.RewrittenURL)
	}
	wantChanges := map[string]bool{
		"request:add:X-Added":       false,
		"request:modify:X-Mod":      false,
		"request:remove:X-Rem":      false,
		"response:add:X-Resp-Added": false,
	}
	for _, ch := range s0.HeaderChanges {
		key := ch.Side + ":" + ch.Action + ":" + ch.Name
		if _, ok := wantChanges[key]; ok {
			wantChanges[key] = true
		}
	}
	for k, seen := range wantChanges {
		if !seen {
			t.Fatalf("missing header diff %q in %+v", k, s0.HeaderChanges)
		}
	}
	if s1.InstanceID != "p-pass" || s1.Action != "pass" {
		t.Fatalf("unexpected step 1: %+v", s1)
	}

	// 2. Local response short-circuit
	recLocal := httptest.NewRecorder()
	handler.ServeHTTP(recLocal, httptest.NewRequest(http.MethodGet, "http://example.com/local", nil))
	evLocal := obs.next(t)
	if !evLocal.LocalResponse || evLocal.Outcome != "local_response" || len(evLocal.PluginSteps) != 1 || evLocal.PluginSteps[0].Action != "local_response" || evLocal.PluginSteps[0].LocalStatus != http.StatusForbidden {
		t.Fatalf("unexpected local response trace: %+v", evLocal)
	}

	// 3. Abort plugin
	func() {
		defer func() { _ = recover() }()
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://example.com/abort", nil))
	}()
	evAbort := obs.next(t)
	if evAbort.Outcome != "aborted" || len(evAbort.PluginSteps) != 1 || evAbort.PluginSteps[0].Action != "abort" {
		t.Fatalf("unexpected abort trace: %+v", evAbort)
	}
}

func TestHeaderAndQueryRedaction(t *testing.T) {
	obs := newTestFlowObserver(true)
	host := testHost(t, Options{Observer: obs, Inspect: &testInspection})
	handler := host.handlerForFlow("http", plugin.Flow{Host: "example.com", Port: 80}, roundTripFunc(func(*http.Request) (*http.Response, error) {
		resp := response("ok")
		resp.Header.Set("Set-Cookie", "sid=super-secret-cookie")
		resp.Header.Set("Location", "/callback?code=private&page=2")
		resp.Header.Set("X-Public", "visible")
		return resp, nil
	}), http.DefaultClient)

	send := func() *HTTPExchangeEvent {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/items?token=tok-secret&api_key=key-secret&page=2", nil)
		req.Header.Set("Authorization", "Bearer top-secret")
		req.Header.Set("Cookie", "a=1; b=2")
		req.Header.Set("X-Api-Key", "k-999")
		req.Header.Set("Referer", "https://example.com/?access_token=private&page=2")
		req.Header.Set("X-Normal", "plain")
		handler.ServeHTTP(httptest.NewRecorder(), req)
		return obs.next(t)
	}

	// Default RedactHeaders == true
	ev := send()
	if strings.Contains(ev.URL, "tok-secret") || strings.Contains(ev.URL, "key-secret") || !strings.Contains(ev.URL, "page=2") {
		t.Fatalf("URL query redaction failed: %q", ev.URL)
	}
	findHeader := func(hs []HeaderField, name string) (HeaderField, bool) {
		for _, h := range hs {
			if strings.EqualFold(h.Name, name) {
				return h, true
			}
		}
		return HeaderField{}, false
	}
	for _, secret := range []struct {
		name string
		orig string
	}{
		{"Authorization", "Bearer top-secret"},
		{"Cookie", "a=1; b=2"},
		{"X-Api-Key", "k-999"},
	} {
		h, ok := findHeader(ev.RequestHeaders, secret.name)
		if !ok || !h.Redacted || h.Value != "[REDACTED]" || h.Length != len(secret.orig) {
			t.Fatalf("header %s not properly redacted: %+v", secret.name, h)
		}
	}
	if h, ok := findHeader(ev.RequestHeaders, "X-Normal"); !ok || h.Redacted || h.Value != "plain" {
		t.Fatalf("non-sensitive header altered: %+v", h)
	}
	if h, ok := findHeader(ev.ResponseHeaders, "Set-Cookie"); !ok || !h.Redacted || h.Value != "[REDACTED]" {
		t.Fatalf("Set-Cookie not redacted: %+v", h)
	}

	for _, h := range []struct {
		fields []HeaderField
		name   string
	}{{ev.RequestHeaders, "Referer"}, {ev.ResponseHeaders, "Location"}} {
		field, ok := findHeader(h.fields, h.name)
		if !ok || !field.Redacted || strings.Contains(field.Value, "private") || !strings.Contains(field.Value, "page=2") {
			t.Fatalf("URL header %s = %+v", h.name, field)
		}
	}

	// RedactHeaders == false preserves raw values
	ins := host.Inspect()
	ins.RedactHeaders = false
	host.SetInspect(ins)
	evRaw := send()
	if !strings.Contains(evRaw.URL, "tok-secret") {
		t.Fatalf("unredacted mode redacted URL: %q", evRaw.URL)
	}
	if h, ok := findHeader(evRaw.RequestHeaders, "Authorization"); !ok || h.Redacted || h.Value != "Bearer top-secret" {
		t.Fatalf("unredacted mode altered Authorization: %+v", h)
	}
}

func TestBoundedBodyCaptureAndSubBudgetIsolation(t *testing.T) {
	obs := newTestFlowObserver(true)
	// BufferMemoryLimit = 4096 -> dedicated inspector sub-budget = 1024 bytes.
	host := testHost(t, Options{BufferMemoryLimit: 4096, Observer: obs, Inspect: &testInspection})
	handler := host.handlerForFlow("http", plugin.Flow{Host: "example.com", Port: 80}, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		in, _ := io.ReadAll(r.Body)
		resp := response(strings.Repeat("R", 40) + ":" + string(in))
		resp.Header.Set("Content-Type", "text/plain")
		return resp, nil
	}), http.DefaultClient)

	// 1. Metadata-only default (CaptureBody: false)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://example.com/meta", strings.NewReader("payload-123")))
	evMeta := obs.next(t)
	if evMeta.RequestBody != nil || evMeta.ResponseBody != nil {
		t.Fatalf("CaptureBody=false captured bodies: req=%+v resp=%+v", evMeta.RequestBody, evMeta.ResponseBody)
	}
	if evMeta.RequestBytes != int64(len("payload-123")) || evMeta.ResponseBytes != int64(40+1+len("payload-123")) {
		t.Fatalf("byte counts mismatch: req=%d resp=%d", evMeta.RequestBytes, evMeta.ResponseBytes)
	}

	// 2. CaptureBody: true with MaxBodyBytes: 16 truncates cleanly without failing request.
	host.SetInspect(InspectConfig{
		Scope:         testInspectedScope,
		Enabled:       true,
		CaptureBody:   true,
		MaxBodyBytes:  16,
		RedactHeaders: true,
	})
	recCap := httptest.NewRecorder()
	handler.ServeHTTP(recCap, httptest.NewRequest(http.MethodPost, "http://example.com/cap", strings.NewReader("0123456789abcdefghij")))
	if recCap.Code != http.StatusOK || len(recCap.Body.Bytes()) != 40+1+20 {
		t.Fatalf("proxied response was truncated or failed: code=%d len=%d", recCap.Code, recCap.Body.Len())
	}
	evCap := obs.next(t)
	if evCap.RequestBody == nil || string(evCap.RequestBody.Data) != "0123456789abcdef" || !evCap.RequestBody.Truncated || evCap.RequestBody.OmittedReason != "exceeds_max_body_bytes" || evCap.RequestBody.RawBytes != 20 {
		t.Fatalf("unexpected RequestBody capture: %+v", evCap.RequestBody)
	}
	if evCap.ResponseBody == nil || string(evCap.ResponseBody.Data) != strings.Repeat("R", 16) || !evCap.ResponseBody.Truncated || evCap.ResponseBody.OmittedReason != "exceeds_max_body_bytes" {
		t.Fatalf("unexpected ResponseBody capture: %+v", evCap.ResponseBody)
	}
	if used := host.InspectBudgetStatus().Used; used != 0 {
		t.Fatalf("inspector budget leaked %d bytes", used)
	}

	// 3. Exhausting dedicated inspectBudget never starves plugin BodyMemory or fails requests.
	limit := host.InspectBudgetStatus().Limit
	res, err := host.inspectBudget.Reserve(limit)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()

	recExhaust := httptest.NewRecorder()
	handler.ServeHTTP(recExhaust, httptest.NewRequest(http.MethodPost, "http://example.com/full", strings.NewReader("small")))
	if recExhaust.Code != http.StatusOK {
		t.Fatalf("budget exhaustion failed request: code=%d", recExhaust.Code)
	}
	evExhaust := obs.next(t)
	if evExhaust.ResponseBody == nil || evExhaust.ResponseBody.OmittedReason != "budget_exceeded" {
		t.Fatalf("expected budget_exceeded omission, got %+v", evExhaust.ResponseBody)
	}
}

func makeWSFrame(fin bool, opcode byte, masked bool, payload []byte) []byte {
	var b bytes.Buffer
	b0 := opcode & 0x0f
	if fin {
		b0 |= 0x80
	}
	b.WriteByte(b0)
	var b1 byte
	if masked {
		b1 = 0x80
	}
	switch {
	case len(payload) < 126:
		b.WriteByte(b1 | byte(len(payload)))
	case len(payload) <= 65535:
		b.WriteByte(b1 | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(len(payload)))
		b.Write(ext[:])
	default:
		b.WriteByte(b1 | 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(len(payload)))
		b.Write(ext[:])
	}
	if masked {
		mask := [4]byte{0x12, 0x34, 0x56, 0x78}
		b.Write(mask[:])
		for i, c := range payload {
			b.WriteByte(c ^ mask[i&3])
		}
	} else {
		b.Write(payload)
	}
	return b.Bytes()
}

func TestWebSocketFrameTapAndDesyncFallback(t *testing.T) {
	obs := newTestFlowObserver(true)
	host := testHost(t, Options{
		Observer: obs,
		Inspect: &InspectConfig{
			Scope:         testInspectedScope,
			Enabled:       true,
			CaptureBody:   true,
			MaxBodyBytes:  4096,
			RedactHeaders: true,
		},
	})

	// Raw upstream TCP server speaking HTTP/1.1 101 WebSocket upgrade + RFC 6455 frames.
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close()

	go func() {
		conn, err := upstreamLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		_, err = http.ReadRequest(br)
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n")
		// Read client frames (masked "hello-ws" + masked ping "p")
		wantClient := len(makeWSFrame(true, 0x1, true, []byte("hello-ws"))) + len(makeWSFrame(true, 0x9, true, []byte("p")))
		_, _ = io.ReadFull(br, make([]byte, wantClient))
		// Send server frames (unmasked "world-ws" + unmasked pong "p")
		_, _ = conn.Write(makeWSFrame(true, 0x1, false, []byte("world-ws")))
		_, _ = conn.Write(makeWSFrame(true, 0xA, false, []byte("p")))
	}()

	mitmLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mitmLn.Close()
	go func() {
		conn, err := mitmLn.Accept()
		if err != nil {
			return
		}
		plan := testUpstream(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstreamLn.Addr().String())
		})
		_ = host.ServeConnContext(WithIngressMeta(context.Background(), IngressMeta{FlowID: 555}), conn, plugin.Flow{Host: "ws.example", Port: 80}, plan)
	}()

	c, err := net.Dial("tcp", mitmLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "GET /chat HTTP/1.1\r\nHost: ws.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade failed: resp=%v err=%v", resp, err)
	}
	_, _ = c.Write(makeWSFrame(true, 0x1, true, []byte("hello-ws")))
	_, _ = c.Write(makeWSFrame(true, 0x9, true, []byte("p")))
	wantServer := len(makeWSFrame(true, 0x1, false, []byte("world-ws"))) + len(makeWSFrame(true, 0xA, false, []byte("p")))
	_, _ = io.ReadFull(br, make([]byte, wantServer))
	_ = c.Close()

	ev := obs.next(t)
	if ev.Kind != "websocket" || ev.Scheme != "ws" || ev.Outcome != "upgraded" || ev.FlowID != 555 {
		t.Fatalf("unexpected WS event header: %+v", ev)
	}
	if ev.WSTxFrames != 2 || ev.WSRxFrames != 2 || ev.WSTxBytes == 0 || ev.WSRxBytes == 0 {
		t.Fatalf("unexpected WS counts: txF=%d rxF=%d txB=%d rxB=%d", ev.WSTxFrames, ev.WSRxFrames, ev.WSTxBytes, ev.WSRxBytes)
	}
	var sawHello, sawWorld bool
	for _, f := range ev.WSFrames {
		if f.Direction == "tx" && f.Opcode == "text" && string(f.Preview) == "hello-ws" {
			sawHello = true
		}
		if f.Direction == "rx" && f.Opcode == "text" && string(f.Preview) == "world-ws" {
			sawWorld = true
		}
	}
	if !sawHello || !sawWorld {
		t.Fatalf("missing unmasked WS frame previews: %+v", ev.WSFrames)
	}

	// Unit test WS ring cap (256 frames) and desync fallback.
	tap := newWSTap(nil, false, 0)
	frame := makeWSFrame(true, 0x2, false, []byte("x"))
	for range 300 {
		tap.observeRX(frame)
	}
	rxB, _, rxF, _, frames := tap.snapshot()
	if rxF != 300 || len(frames) != wsMaxStoredFrames || rxB != uint64(300*len(frame)) {
		t.Fatalf("WS ring cap failed: rxF=%d stored=%d rxB=%d", rxF, len(frames), rxB)
	}
	// Invalid opcode 0x7 triggers desync fallback to raw byte counter only.
	desyncTap := newWSTap(nil, false, 0)
	desyncTap.observeTX([]byte{0x87, 0x05, 'a', 'b', 'c', 'd', 'e'})
	_, txB, _, txF, _ := desyncTap.snapshot()
	if txF != 0 || txB != 7 {
		t.Fatalf("WS desync fallback failed: txF=%d txB=%d", txF, txB)
	}
}

func TestInspectionReportsRejectedWebSocketUpgrade(t *testing.T) {
	obs := newTestFlowObserver(true)
	host := testHost(t, Options{Observer: obs, Inspect: &testInspection})
	flow := plugin.Flow{Host: "example.com", Port: 80}
	handler := host.handlerForFlow("http", flow, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			Request:    r,
			StatusCode: http.StatusSwitchingProtocols,
			Header:     http.Header{"Connection": {"Upgrade"}, "Upgrade": {"other-protocol"}},
			Body:       http.NoBody,
		}, nil
	}), http.DefaultClient)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/ws", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	event := obs.next(t)
	if w.Code != http.StatusBadGateway || event.Status != w.Code || event.Outcome != "error" {
		t.Fatalf("client HTTP status = %d, Observe status = %d outcome = %q", w.Code, event.Status, event.Outcome)
	}
}

func makeGRPCFrame(compressed byte, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = compressed
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out
}

func TestGRPCFrameTap(t *testing.T) {
	authority, roots := http3TestAuthority(t)
	obs := newTestFlowObserver(true)
	host := testHost(t, Options{
		Authority:         authority,
		UpstreamTLSConfig: &tls.Config{RootCAs: roots},
		Observer:          obs,
		Inspect:           &testInspection,
	})

	reqPayload := append(makeGRPCFrame(0, []byte("first-req")), makeGRPCFrame(0, []byte("second-request-msg"))...)
	respPayload := append(makeGRPCFrame(1, []byte("r1")), makeGRPCFrame(1, []byte("response-two"))...)

	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/grpc+proto")
		w.Header().Set("Grpc-Encoding", "gzip")
		w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
		_, _ = w.Write(respPayload)
		w.Header().Set("Grpc-Status", "0")
		w.Header().Set("Grpc-Message", "all%20good")
	}))
	upstream.EnableHTTP2 = true
	upstream.TLS = authority.TLSConfig("grpc.example")
	upstream.TLS.NextProtos = []string{"h2", "http/1.1"}
	upstream.StartTLS()
	defer upstream.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		plan := testUpstream(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		})
		_ = host.ServeConn(conn, plugin.Flow{Host: "grpc.example", Port: 443}, plan)
	}()

	client := &http.Client{
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: "grpc.example"},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
			},
		},
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://grpc.example/pkg.EchoService/BidiEcho", bytes.NewReader(reqPayload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc+proto")
	req.Header.Set("Te", "trailers")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("gRPC request failed: %v", err)
	}
	gotBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || !bytes.Equal(gotBody, respPayload) {
		t.Fatalf("gRPC body mismatch: err=%v len=%d", err, len(gotBody))
	}

	ev := obs.next(t)
	if ev.Kind != "grpc" || ev.GRPC == nil {
		t.Fatalf("expected gRPC event, got %+v", ev)
	}
	g := ev.GRPC
	if g.Service != "pkg.EchoService" || g.Method != "BidiEcho" || g.Encoding != "gzip" || g.Status != "0" || g.Message != "all good" {
		t.Fatalf("unexpected gRPC metadata: %+v", g)
	}
	if g.RequestFrames != 2 || g.ResponseFrames != 2 {
		t.Fatalf("unexpected gRPC frame counts: req=%d resp=%d", g.RequestFrames, g.ResponseFrames)
	}
	if fmt.Sprint(g.RequestLengths) != "[9 18]" || fmt.Sprint(g.ResponseLengths) != "[2 12]" {
		t.Fatalf("unexpected gRPC frame lengths: req=%v resp=%v", g.RequestLengths, g.ResponseLengths)
	}
}

func TestRedactionBypassesAndAdditionalSensitiveKeys(t *testing.T) {
	urlCases := []struct {
		name      string
		raw       string
		forbidden []string
		preserved []string
	}{
		{
			name:      "semicolon_separator",
			raw:       "https://example.com/api?a=1;token=SEMI_SECRET&page=2",
			forbidden: []string{"SEMI_SECRET"},
			preserved: []string{"a=1", "page=2"},
		},
		{
			name:      "semicolon_inside_sensitive_value",
			raw:       "https://example.com/api?token=part1;part2&ok=yes",
			forbidden: []string{"part1"},
			preserved: []string{"ok=yes"},
		},
		{
			name:      "malformed_percent_in_query",
			raw:       "https://example.com/api?token=BAD%ZZSECRET&page=3",
			forbidden: []string{"BAD%ZZSECRET"},
			preserved: []string{"page=3"},
		},
		{
			name:      "malformed_url_with_userinfo_and_query",
			raw:       "https://alice:topsecret@example.com/p%ZZ?refresh_token=RT_999&client_secret=CS_888&ok=1",
			forbidden: []string{"alice", "topsecret", "RT_999", "CS_888"},
			preserved: []string{"ok=1", "[REDACTED]"},
		},
		{
			name:      "cloud_and_federated_credentials",
			raw:       "https://s3.example.com/obj?X-Amz-Credential=AKIA123&X-Amz-Signature=SIG999&X-Amz-Security-Token=TOK777&id_token=ID111&code=ONE&client_assertion=TWO&SAMLResponse=THREE&X-Goog-Signature=FOUR&v=1",
			forbidden: []string{"AKIA123", "SIG999", "TOK777", "ID111", "ONE", "TWO", "THREE", "FOUR"},
			preserved: []string{"v=1"},
		},
	}
	for _, tc := range urlCases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatObservedURL(tc.raw, true)
			for _, bad := range tc.forbidden {
				if strings.Contains(got, bad) {
					t.Fatalf("secret %q leaked in redacted URL %q", bad, got)
				}
			}
			for _, want := range tc.preserved {
				if !strings.Contains(got, want) {
					t.Fatalf("expected %q preserved in redacted URL %q", want, got)
				}
			}
		})
	}

	hdr := http.Header{
		"Api-Key":              []string{"k1"},
		"Apikey":               []string{"k2"},
		"X-Amz-Security-Token": []string{"aws-tok"},
		"X-Goog-Api-Key":       []string{"goog-k"},
		"Private-Token":        []string{"gl-tok"},
		"X-Gitlab-Token":       {"hook"}, "X-Hub-Signature-256": {"sig"}, "DPoP": {"proof"}, "X-Amz-Credential": {"access"},
		"X-Forwarded-Authorization": []string{"Bearer fwd"},
		"x-DeViCe-ToKeN":            {"t"}, "X-Client-Secret": {"s"}, "Credential": {"c"}, "X-Vendor-Credential": {"c"},
		"X-Ms-Authorization-Auxiliary": {"b"}, "X-Ms-Copy-Source-Authorization": {"b"}, "X-Ms-Encryption-Key": {"k"},
		"X-Ms-Request-Id": {"ok"}, "X-Retoken": {"ok"}, "X-Secret-Count": {"ok"},
	}
	captured := captureHeaders(hdr, true)
	for _, f := range captured {
		if hdr[f.Name][0] == "ok" {
			if f.Redacted || f.Value != "ok" {
				t.Fatalf("safe header altered: %+v", f)
			}
			continue
		}
		if !f.Redacted || f.Value != "[REDACTED]" {
			t.Fatalf("sensitive header %q not redacted: %+v", f.Name, f)
		}
	}
}

type fakeTryEOFBody struct {
	io.ReadCloser
	eof bool
}

func (f *fakeTryEOFBody) TryReadEOF() (bool, error) { return f.eof, nil }

func TestObservedRequestBodyForwardsTryReadEOF(t *testing.T) {
	obs := newTestFlowObserver(true)
	host := testHost(t, Options{Observer: obs, Inspect: &testInspection})
	req := httptest.NewRequest(http.MethodPost, "http://example.com/h2", nil)
	req.Body = &fakeTryEOFBody{ReadCloser: io.NopCloser(strings.NewReader("")), eof: true}

	flow := plugin.Flow{Host: "example.com", Port: 80}
	o := host.observeRequest(httptest.NewRecorder(), req, "http", flow, flow, true)
	o.observeRequestBody(req)
	defer o.reqBody.capture.Close()

	tryEOF, ok := req.Body.(interface{ TryReadEOF() (bool, error) })
	if !ok {
		t.Fatal("observedRequestBody stripped TryReadEOF interface")
	}
	eof, err := tryEOF.TryReadEOF()
	if err != nil || !eof {
		t.Fatalf("TryReadEOF() = (%v, %v), want (true, nil)", eof, err)
	}
}

func TestSameRuntimeDetectsInspectAndObserverChanges(t *testing.T) {
	authority, _ := http3TestAuthority(t)
	h1 := testHost(t, Options{Authority: authority, Inspect: &InspectConfig{Enabled: false, RedactHeaders: true}})
	h2 := testHost(t, Options{Authority: authority, Inspect: &InspectConfig{Enabled: false, RedactHeaders: true}})
	if !h1.SameRuntime(h2) {
		t.Fatal("identical hosts should report SameRuntime == true")
	}
	h2.SetInspect(InspectConfig{Enabled: true, Scope: plugin.Scope{{Host: "example.com", Ports: []uint16{443}}}, RedactHeaders: true})
	if h1.SameRuntime(h2) {
		t.Fatal("hosts with differing InspectConfig must report SameRuntime == false")
	}

	h3 := testHost(t, Options{Authority: authority, Observer: newTestFlowObserver(false)})
	if h1.SameRuntime(h3) {
		t.Fatal("hosts with differing Observer must report SameRuntime == false")
	}
}

func TestGRPCDualDirectionEncodingAndGRPCWebText(t *testing.T) {
	if isGRPCContentType("application/grpc-web-text") || isGRPCContentType("application/grpc-web") {
		t.Fatal("grpc-web content types must not match binary gRPC")
	}
	if !isGRPCContentType("application/grpc") || !isGRPCContentType("application/grpc+proto; charset=utf-8") {
		t.Fatal("valid gRPC content types must match")
	}

	obs := newTestFlowObserver(true)
	host := testHost(t, Options{
		Observer: obs,
		Inspect: &InspectConfig{
			Scope:         testInspectedScope,
			Enabled:       true,
			CaptureBody:   true,
			MaxBodyBytes:  4096,
			RedactHeaders: true,
		},
	})
	handler := host.handlerForFlow("http", plugin.Flow{Host: "grpc.example", Port: 80}, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/web" {
			resp := response("AAAA")
			resp.Header.Set("Content-Type", "application/grpc-web-text")
			return resp, nil
		}
		resp := response(string(makeGRPCFrame(1, []byte("compressed-resp"))))
		resp.Header.Set("Content-Type", "application/grpc+proto")
		resp.Header.Set("Content-Encoding", "identity")
		resp.Header.Set("Grpc-Encoding", "gzip")
		resp.Header.Set("Grpc-Status", "0")
		return resp, nil
	}), http.DefaultClient)

	// 1. grpc-web-text is NOT misclassified as binary grpc.
	reqWeb := httptest.NewRequest(http.MethodPost, "http://grpc.example/web", strings.NewReader("AAAA"))
	reqWeb.Header.Set("Content-Type", "application/grpc-web-text")
	handler.ServeHTTP(httptest.NewRecorder(), reqWeb)
	evWeb := obs.next(t)
	if evWeb.Kind != "http" || evWeb.GRPC != nil {
		t.Fatalf("grpc-web-text misclassified: kind=%q grpc=%+v", evWeb.Kind, evWeb.GRPC)
	}

	// 2. Dual-direction gRPC preserves request Grpc-Encoding separately from response Grpc-Encoding.
	reqGRPC := httptest.NewRequest(http.MethodPost, "http://grpc.example/pkg.Svc/Call", bytes.NewReader(makeGRPCFrame(0, []byte("plain-req"))))
	reqGRPC.Header.Set("Content-Type", "application/grpc+proto")
	reqGRPC.Header.Set("Grpc-Encoding", "identity")
	handler.ServeHTTP(httptest.NewRecorder(), reqGRPC)
	evGRPC := obs.next(t)
	if evGRPC.RequestBody == nil || evGRPC.RequestBody.ContentEncoding != "" || evGRPC.RequestBody.GRPCEncoding != "identity" {
		t.Fatalf("request body lost Grpc-Encoding: %+v", evGRPC.RequestBody)
	}
	if evGRPC.ResponseBody == nil || evGRPC.ResponseBody.ContentEncoding != "identity" || evGRPC.ResponseBody.GRPCEncoding != "gzip" {
		t.Fatalf("response body lost Grpc-Encoding: %+v", evGRPC.ResponseBody)
	}
}

func TestPluginPanicRecordsStepTrace(t *testing.T) {
	authority, _ := http3TestAuthority(t)
	obs := newTestFlowObserver(true)
	panicker := &testPlugin{
		plan: plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: testScope("example.com")}}},
		wrap: func(_ plugin.Flow, _ plugin.Handler) plugin.Handler {
			return func(e *plugin.Exchange) (*plugin.Response, error) {
				if e.Request.Head.URL.Path == "/abort-panic" {
					panic(http.ErrAbortHandler)
				}
				panic("boom")
			}
		},
	}
	host := testHost(t, Options{Authority: authority, Observer: obs, Inspect: &testInspection}, Instance{ID: "p-panic", Type: "surge", Plugin: panicker, Plan: panicker.plan})
	handler := host.handlerForFlow("http", plugin.Flow{Host: "example.com", Port: 80}, roundTripFunc(func(*http.Request) (*http.Response, error) {
		return response("ok"), nil
	}), http.DefaultClient)

	for _, tc := range []struct {
		path       string
		wantAction string
	}{
		{"/abort-panic", "abort"},
		{"/err-panic", "error"},
	} {
		func() {
			defer func() { _ = recover() }()
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://example.com"+tc.path, nil))
		}()
		ev := obs.next(t)
		if len(ev.PluginSteps) != 1 || ev.PluginSteps[0].InstanceID != "p-panic" || ev.PluginSteps[0].Action != tc.wantAction {
			t.Fatalf("path %s step trace = %+v, want instance=p-panic action=%s", tc.path, ev.PluginSteps, tc.wantAction)
		}
	}
}

func TestWebSocketPreviewBudgetBoundedAndReleased(t *testing.T) {
	budget := membuffer.NewBudget(32)
	tap := newWSTap(budget, true, 4096)

	// Frame 1 (20 bytes) fits in 32-byte budget.
	tap.observeRX(makeWSFrame(true, 0x1, false, bytes.Repeat([]byte("a"), 20)))
	if used := budget.Status().Used; used != 20 {
		t.Fatalf("budget used after frame 1 = %d, want 20", used)
	}
	// Frame 2 (20 bytes) exceeds remaining 12 bytes -> preview dropped cleanly.
	tap.observeTX(makeWSFrame(true, 0x1, true, bytes.Repeat([]byte("b"), 20)))
	if used := budget.Status().Used; used != 20 {
		t.Fatalf("budget used after denied frame 2 = %d, want 20", used)
	}

	_, _, rxF, txF, frames := tap.snapshotAndClose()
	if rxF != 1 || txF != 1 || len(frames) != 2 {
		t.Fatalf("unexpected WS snapshot: rxF=%d txF=%d len=%d", rxF, txF, len(frames))
	}
	if string(frames[0].Preview) != strings.Repeat("a", 20) || frames[0].Truncated {
		t.Fatalf("frame 0 preview mismatch: %+v", frames[0])
	}
	if len(frames[1].Preview) != 0 || !frames[1].Truncated {
		t.Fatalf("frame 1 should have dropped preview on budget exhaustion: %+v", frames[1])
	}
	if used := budget.Status().Used; used != 0 {
		t.Fatalf("budget leaked %d bytes after snapshotAndClose", used)
	}
}

func TestDownstreamTLSDurationClaimedOnce(t *testing.T) {
	ctx := withDownstreamTLSDuration(context.Background(), 42*time.Millisecond)
	if got := claimDownstreamTLSDuration(ctx); got != 42*time.Millisecond {
		t.Fatalf("first claim = %v, want 42ms", got)
	}
	if got := claimDownstreamTLSDuration(ctx); got != 0 {
		t.Fatalf("second claim on reused connection = %v, want 0", got)
	}
}
