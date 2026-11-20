package mitm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	localca "github.com/daeuniverse/dae/component/ca"
	"github.com/daeuniverse/dae/component/plugin"
)

type testPlugin struct {
	plan plugin.Plan
	wrap func(plugin.Flow, plugin.Handler) plugin.Handler
}

func testScope(hosts ...string) plugin.Scope {
	var scope plugin.Scope
	for _, host := range hosts {
		scope = append(scope, plugin.HostRule{Host: strings.TrimPrefix(host, "-"), Ports: []uint16{80, 443}, Exclude: strings.HasPrefix(host, "-")})
	}
	return scope
}

func testUpstream(dial DialContext) UpstreamPlanner {
	return func(*http.Request) (UpstreamPlan, error) {
		if dial == nil {
			return UpstreamPlan{}, errors.New("unexpected upstream request")
		}
		return UpstreamPlan{Key: "test", Dial: dial}, nil
	}
}

func testPacketUpstream(dial DialPacketContext) UpstreamPlanner {
	return func(*http.Request) (UpstreamPlan, error) { return UpstreamPlan{Key: "test", DialPacket: dial}, nil }
}

func (p *testPlugin) Plan() plugin.Plan { return p.plan }
func (p *testPlugin) Wrap(flow plugin.Flow, next plugin.Handler) plugin.Handler {
	return p.wrap(flow, next)
}
func response(body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}
func testHost(t testing.TB, options Options, instances ...Instance) *Host {
	t.Helper()
	for i := range instances {
		if instances[i].owner == nil && instances[i].Plan.IsZero() {
			if p, ok := instances[i].Plugin.(interface{ Plan() plugin.Plan }); ok {
				instances[i].Plan = p.Plan()
			}
		}
	}
	h, err := New(options, instances...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func TestPluginChainOrderAndScope(t *testing.T) {
	var instances []Instance
	var calls []string
	wraps := 0
	for _, name := range []string{"a", "b", "excluded"} {
		scope := []string{"api.example.com"}
		if name == "excluded" {
			scope = []string{"-api.example.com", "*"}
		}
		p := &testPlugin{plan: plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: testScope(scope...)}}}, wrap: func(flow plugin.Flow, next plugin.Handler) plugin.Handler {
			wraps++
			if flow.Host != "api.example.com" {
				t.Errorf("mutated connection identity: %+v", flow)
			}
			return func(e *plugin.Exchange) (*plugin.Response, error) {
				calls = append(calls, name+" request")
				e.Request.Head.URL.Host = "changed.example.com"
				r, err := next(e)
				calls = append(calls, name+" response")
				return r, err
			}
		}}
		instances = append(instances, Instance{ID: name, Type: "test", Plugin: p, Plan: p.plan})
	}
	h := testHost(t, Options{Authority: &localca.Authority{}}, instances...)
	chain := h.chain(plugin.Flow{Host: "api.example.com", Port: 443}, func(e *plugin.Exchange) (*plugin.Response, error) {
		calls = append(calls, "upstream")
		return e.NewResponse(response("ok")), nil
	})
	for range 2 {
		calls = nil
		r, err := chain.handle(&plugin.Exchange{Request: plugin.NewRequest(httptest.NewRequest("GET", "https://api.example.com/", nil), nil)})
		if err != nil {
			t.Fatal(err)
		}
		r.Close()
		want := []string{"a request", "b request", "upstream", "b response", "a response"}
		if !reflect.DeepEqual(calls, want) {
			t.Fatalf("got %v want %v", calls, want)
		}
	}
	if wraps != 2 {
		t.Fatalf("middleware rebuilt per request: wraps=%d", wraps)
	}
}

func TestPluginLocalResponse(t *testing.T) {
	p := &testPlugin{plan: plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: testScope("*")}}}, wrap: func(plugin.Flow, plugin.Handler) plugin.Handler {
		return func(e *plugin.Exchange) (*plugin.Response, error) { return e.NewResponse(response("local")), nil }
	}}
	h := testHost(t, Options{Authority: &localca.Authority{}}, Instance{ID: "local", Plugin: p, Plan: p.plan})
	chain := h.chain(plugin.Flow{Host: "example.com", Port: 443}, func(*plugin.Exchange) (*plugin.Response, error) {
		t.Error("local response reached upstream")
		return nil, errors.New("unexpected upstream")
	})
	r, err := chain.handle(&plugin.Exchange{Request: plugin.NewRequest(httptest.NewRequest("GET", "https://example.com/", nil), nil)})
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := plugin.TakeHTTPResponse(r)
	if err != nil {
		r.Close()
		t.Fatal(err)
	}
	defer raw.Body.Close()
	body, err := io.ReadAll(raw.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "local" {
		t.Fatal(string(body))
	}
}

func TestPluginHandoffResetsReadDeadlineAndBindsResponse(t *testing.T) {
	var deadline time.Time
	outer := &testPlugin{plan: plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: testScope("example.com")}}}, wrap: func(_ plugin.Flow, next plugin.Handler) plugin.Handler {
		return func(e *plugin.Exchange) (*plugin.Response, error) {
			_ = e.Request.SetReadDeadline(time.Now().Add(time.Second))
			r, err := next(e)
			if err == nil && r.Head.Request != e.Request.Head {
				t.Error("downstream response has no associated exchange request")
			}
			return r, err
		}
	}}
	inner := &testPlugin{plan: outer.plan, wrap: func(plugin.Flow, plugin.Handler) plugin.Handler {
		return func(e *plugin.Exchange) (*plugin.Response, error) {
			if !deadline.IsZero() {
				t.Error("previous plugin's read deadline leaked into the next plugin")
			}
			return e.NewResponse(response("local")), nil
		}
	}}
	h := testHost(t, Options{Authority: &localca.Authority{}}, Instance{Plugin: outer, Plan: outer.plan}, Instance{Plugin: inner, Plan: inner.plan})
	chain := h.chain(plugin.Flow{Host: "example.com", Port: 443}, func(*plugin.Exchange) (*plugin.Response, error) {
		t.Fatal("local response reached upstream")
		return nil, nil
	})
	req, _ := plugin.NewHostRequest(httptest.NewRequest("GET", "https://example.com/", nil), plugin.RequestOptions{
		SetReadDeadline: func(value time.Time) error { deadline = value; return nil },
	})
	r, err := chain.handle(&plugin.Exchange{Request: req})
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
}

type workerPlugin struct {
	testPlugin
	started, stopped chan struct{}
	closed           bool
}

func (p *workerPlugin) Run(ctx context.Context) error {
	close(p.started)
	<-ctx.Done()
	close(p.stopped)
	return ctx.Err()
}
func (p *workerPlugin) Close() error { p.closed = true; return nil }
func TestPluginLifecycle(t *testing.T) {
	p := &workerPlugin{started: make(chan struct{}), stopped: make(chan struct{})}
	h := testHost(t, Options{}, Instance{ID: "worker", Plugin: p})
	select {
	case <-p.started:
		t.Fatal("worker started in preparation")
	default:
	}
	if err := h.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.started:
	case <-time.After(time.Second):
		t.Fatal("worker did not start")
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.stopped:
	default:
		t.Fatal("worker was not joined")
	}
	if !p.closed {
		t.Fatal("plugin resources were not closed")
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.Start(context.Background()); err == nil {
		t.Fatal("restarted closed host")
	}
}

func TestLoadRollsBackPreparedPlugins(t *testing.T) {
	p := &workerPlugin{started: make(chan struct{}), stopped: make(chan struct{})}
	name := "rollback_test"
	definitions := map[string]plugin.Definition{
		name: testDefinition(func(context.Context, plugin.Spec, plugin.RuntimeServices) (plugin.Plugin, error) { return p, nil }),
		"failing": testDefinition(func(context.Context, plugin.Spec, plugin.RuntimeServices) (plugin.Plugin, error) {
			return nil, errors.New("resource preparation failed")
		}),
	}
	_, err := loadTestPlugins(t.Context(), definitions, []plugin.Spec{{ID: "first", Type: name}, {ID: "second", Type: "failing"}}, Options{}, plugin.ResourceServices{}, plugin.RuntimeServices{})
	if err == nil || !p.closed {
		t.Fatalf("failed preparation leaked resources: err=%v closed=%v", err, p.closed)
	}
	select {
	case <-p.started:
		t.Fatal("failed preparation started a worker")
	default:
	}
}

func TestHostRequiresCAForHTTPScopes(t *testing.T) {
	_, err := New(Options{}, Instance{ID: "tls", Plugin: &testPlugin{}, Plan: plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: testScope("*")}}}})
	if err == nil {
		t.Fatal("accepted HTTPS scope without a CA")
	}
	// Workers and destination-only plugins have no HTTP scopes.
	testHost(t, Options{}, Instance{ID: "no_http", Plugin: &testPlugin{}})
}

func TestRequestAuthority(t *testing.T) {
	for _, test := range []struct {
		host, authority string
		want            int
	}{
		{"example.com", "example.com", 200},
		{"example.com", "EXAMPLE.COM.:0080", 200},
		{"example.com", "wrong.example", 421},
		{"example.com", "example.com:443", 421},
		{"127.0.0.1", "127.0.0.1", 200},
		{"127.0.0.1", "[::ffff:127.0.0.1]", 200},
		{"127.0.0.1", "127.0.0.2", 421},
		{"2001:db8::1", "[2001:0db8:0:0:0:0:0:1]", 200},
		{"2001:db8::1", "[2001:db8::2]", 421},
	} {
		t.Run(test.host+"/"+test.authority, func(t *testing.T) {
			p := &testPlugin{plan: plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: testScope(test.host)}}}, wrap: func(plugin.Flow, plugin.Handler) plugin.Handler {
				return func(e *plugin.Exchange) (*plugin.Response, error) { return e.NewResponse(response("local")), nil }
			}}
			h := testHost(t, Options{Authority: &localca.Authority{}}, Instance{ID: "test", Plugin: p, Plan: p.plan})
			handler, closeTransport := h.Handler("http", test.host, 80, nil)
			defer closeTransport()
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", "http://"+test.authority+"/", nil))
			if w.Code != test.want {
				t.Fatalf("status %d, want %d", w.Code, test.want)
			}
		})
	}
}
