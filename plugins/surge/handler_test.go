// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	localca "github.com/daeuniverse/dae/component/ca"
	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/membuffer"
)

func TestSyntheticResponseDiscardsForbiddenBody(t *testing.T) {
	for _, test := range []struct {
		method string
		status int
	}{
		{http.MethodHead, http.StatusOK},
		{http.MethodHead, http.StatusNoContent},
		{http.MethodHead, http.StatusResetContent},
		{http.MethodHead, http.StatusNotModified},
		{http.MethodGet, http.StatusNoContent},
		{http.MethodGet, http.StatusResetContent},
		{http.MethodGet, http.StatusNotModified},
	} {
		t.Run(fmt.Sprintf("%s/%d", test.method, test.status), func(t *testing.T) {
			budget := membuffer.NewBudget(1 << 16)
			body, err := membuffer.Read(strings.NewReader("x"), 1024, budget)
			if err != nil {
				t.Fatal(err)
			}
			result := &Result{Status: test.status, Body: body, Trailers: http.Header{"X-Example": {"unused"}}}
			raw, err := responseFromResult(httptest.NewRequest(test.method, "https://example.com/", nil), result)
			result.Close()
			if err != nil {
				t.Fatal(err)
			}
			response := takeTestResponse(t, plugin.NewResponse(raw, budget))
			defer response.Body.Close()
			if response.Body != http.NoBody || len(response.TransferEncoding) != 0 || len(response.Trailer) != 0 || budget.Status().Used != 0 {
				t.Fatalf("forbidden body still retains resources: response=%+v budget=%+v", response, budget.Status())
			}
			if test.status == http.StatusNoContent {
				if response.ContentLength != 0 || response.Header.Get("Content-Length") != "" {
					t.Fatalf("204 retained a content length: %+v", response)
				}
			} else if test.status == http.StatusResetContent {
				if response.ContentLength != 0 || response.Header.Get("Content-Length") != "0" {
					t.Fatalf("205 is not framed as zero content: %+v", response)
				}
			} else if response.ContentLength != 1 || test.method == http.MethodHead && test.status != http.StatusNotModified && response.Header.Get("Content-Length") != "1" {
				t.Fatalf("representation length was lost: %+v", response)
			}
		})
	}
}

func TestSyntheticBodylessRepresentationLength(t *testing.T) {
	for _, test := range []struct {
		name   string
		body   *string
		header []string
		want   int64
	}{
		{"declared", nil, []string{"1234"}, 1234},
		{"unknown", nil, nil, -1},
		{"declared empty", nil, []string{"0"}, 0},
		{"explicit empty", new(""), []string{"1234"}, 0},
		{"explicit body", new("x"), []string{"1234"}, 1},
		{"negative", nil, []string{"-1"}, -1},
		{"signed", nil, []string{"+1234"}, -1},
		{"overflow", nil, []string{"9223372036854775808"}, -1},
		{"conflicting", nil, []string{"1234", "5678"}, -1},
	} {
		for _, method := range []string{http.MethodHead, http.MethodGet} {
			t.Run(test.name+"/"+method, func(t *testing.T) {
				result := &Result{Headers: http.Header{"Content-Length": test.header}}
				if method == http.MethodGet {
					result.Status = http.StatusNotModified
				}
				if test.body != nil {
					var err error
					result.Body, err = membuffer.Copy([]byte(*test.body), testBodyMemory)
					if err != nil {
						t.Fatal(err)
					}
				}
				defer result.Close()
				raw, err := responseFromResult(httptest.NewRequest(method, "https://example.com/", nil), result)
				if err != nil {
					t.Fatal(err)
				}
				response := takeTestResponse(t, plugin.NewResponse(raw, testBodyMemory))
				defer response.Body.Close()
				wantHeader := ""
				if test.want >= 0 {
					wantHeader = strconv.FormatInt(test.want, 10)
				}
				if response.Body != http.NoBody || response.ContentLength != test.want || response.Header.Get("Content-Length") != wantHeader {
					t.Fatalf("incorrect representation length: response=%+v want=%d", response, test.want)
				}
			})
		}
	}
}

func testUpstream(dial mitm.DialContext) mitm.UpstreamPlanner {
	return func(*http.Request) (mitm.UpstreamPlan, error) {
		if dial == nil {
			return mitm.UpstreamPlan{}, errors.New("unexpected upstream request")
		}
		return mitm.UpstreamPlan{Key: "test", Dial: dial}, nil
	}
}

func testProxyEngine(t *testing.T, module, source string) *Engine {
	t.Helper()
	m, err := Parse(module, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range m.Scripts {
		m.Scripts[i].Source = source
	}
	if len(m.Hostnames) == 0 {
		m.Hostnames = []string{"example.com"}
	}
	rt, err := NewRuntime(t.Context(), RuntimeOptions{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	cleanupBackend(t, rt.backend)
	return newTestEngine(t, EngineOptions{Modules: []*Module{m}, Runtime: rt})
}

func TestSurgeProxyRequestRewriteAndFirstMatch(t *testing.T) {
	engine := testProxyEngine(t, `[Script]
first = type=http-request,pattern=^http://example.com/,requires-body=1,script-path=a.js
second = type=http-request,pattern=^http://example.com/,requires-body=1,script-path=b.js
`, `const headers=$request.headers; headers["X-Script"]="yes"; $done({headers, body:$request.body+"!"});`)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if string(body) != "hello!" || r.Header.Get("X-Script") != "yes" || r.Host != "example.com" {
			t.Errorf("received body=%q headers=%v host=%s", body, r.Header, r.Host)
		}
		if r.ContentLength != 6 {
			t.Errorf("content length=%d", r.ContentLength)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	handler, close := proxyTestHost(t, engine).Handler("http", "example.com", 80, testUpstream(func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", strings.TrimPrefix(upstream.URL, "http://"))
	}))
	defer close()
	req := httptest.NewRequest("POST", "http://example.com/test", strings.NewReader("hello"))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
}

func TestSurgeProxyRepeatedCookieHeaders(t *testing.T) {
	for _, name := range []string{"Cookie", "cookie", "cOoKiE"} {
		for _, rewrite := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/rewrite=%t", name, rewrite), func(t *testing.T) {
				engine := testProxyEngine(t, "[Script]\ncookie = type=http-request,pattern=.,requires-body=false,script-path=a.js", fmt.Sprintf(`
                  const cookie = $request.headers.cookie;
                  const token = cookie.split(";").map(s => s.trim()).find(s => s.startsWith("serviceToken="));
                  $persistentStore.write(token, "captured");
                  if (%t) {
                    $request.headers.cookie = [cookie, "extra=ok"];
                    $done({headers:$request.headers});
                  } else $done();
                `, rewrite))
				req := httptest.NewRequest("POST", "https://example.com/", strings.NewReader("unchanged"))
				req.Header[name] = []string{"mjclient=YouPin", "serviceToken=abc=123", "youpin_sessionid=session"}
				original := req.Header.Clone()
				req = req.WithContext(context.WithValue(req.Context(), scriptScopeKey{}, func(context.Context) ScriptScope { return testLocalScope }))
				controlledRequest, forward := plugin.NewHostRequest(req, plugin.RequestOptions{Budget: engine.options.BodyMemory})
				defer controlledRequest.Body().Close()
				_, err := engine.processRequest(&plugin.Exchange{Request: controlledRequest})
				if err != nil {
					t.Fatal(err)
				}
				req, err = forward()
				if err != nil {
					t.Fatal(err)
				}
				if got, err := engine.options.Runtime.data.read(t.Context(), testLocalScope, "captured"); err != nil || got != "serviceToken=abc=123" {
					t.Fatalf("captured token=%v error=%v", got, err)
				}
				if rewrite {
					if got := req.Header.Get("Cookie"); got != "mjclient=YouPin; serviceToken=abc=123; youpin_sessionid=session; extra=ok" {
						t.Fatalf("rewritten cookie=%q", got)
					}
				} else if !reflect.DeepEqual(req.Header, original) {
					t.Fatalf("capture changed original headers: %v", req.Header)
				}
				body, err := io.ReadAll(req.Body)
				_ = req.Body.Close()
				if err != nil || string(body) != "unchanged" {
					t.Fatalf("capture changed body: %q %v", body, err)
				}
			})
		}
	}
}

func TestSurgeProxySyntheticDoesNotDialAndChecksAuthority(t *testing.T) {
	engine := testProxyEngine(t, `[Script]
mock = type=http-request,pattern=.,script-path=a.js
`, `$done({response:{status:201,headers:{"Content-Type":"application/json"},body:'{"ok":true}'}});`)
	handler, close := proxyTestHost(t, engine).Handler("https", "example.com", 443, testUpstream(func(context.Context, string, string) (net.Conn, error) {
		t.Error("synthetic response dialed upstream")
		return nil, nil
	}))
	defer close()
	for _, test := range []struct {
		host   string
		status int
	}{{"example.com", 201}, {"evil.example", 421}, {"example.com:8443", 421}} {
		req := httptest.NewRequest("GET", "https://"+test.host+"/", nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != test.status {
			t.Fatalf("host=%s code=%d", test.host, w.Code)
		}
	}
}

func TestSurgeProxyCompressedBinaryResponseAndTrailers(t *testing.T) {
	engine := testProxyEngine(t, `[Script]
rewrite = type=http-response,pattern=.,requires-body=1,binary-body-mode=1,script-path=a.js
`, `if (!($response.body instanceof Uint8Array)) throw Error("expected bytes"); $done({body:new Uint8Array([...$response.body,255])});`)
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	_, _ = z.Write([]byte{0, 1, 128})
	_ = z.Close()
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	controlledRequest := plugin.NewRequest(req, engine.options.BodyMemory)
	t.Cleanup(func() { _ = controlledRequest.Body().Close() })
	response := &http.Response{Request: controlledRequest.Head, StatusCode: 200, Body: io.NopCloser(bytes.NewReader(compressed.Bytes())), ContentLength: int64(compressed.Len()), Header: http.Header{"Content-Encoding": {"gzip"}, "Etag": {"old"}}, Trailer: http.Header{"Grpc-Status": {"0"}}}
	controlledResponse := plugin.NewResponse(response, engine.options.BodyMemory)
	t.Cleanup(func() { _ = controlledResponse.Close() })
	if err := engine.processResponse(&plugin.Exchange{Request: controlledRequest, Client: http.DefaultClient}, controlledResponse); err != nil {
		t.Fatal(err)
	}
	response = takeTestResponse(t, controlledResponse)
	body, _ := io.ReadAll(response.Body)
	if !bytes.Equal(body, []byte{0, 1, 128, 255}) {
		t.Fatalf("body=%v", body)
	}
	if response.Header.Get("Content-Encoding") != "" || response.Header.Get("Etag") != "" || response.ContentLength != -1 || response.Header.Get("Content-Length") != "" || response.Trailer.Get("Grpc-Status") != "0" {
		t.Fatalf("response=%+v", response)
	}
}

func TestSurgeProxyRejectsOversizedDecompressedBody(t *testing.T) {
	engine := testProxyEngine(t, `[Script]
bounded = type=http-request,pattern=.,requires-body=1,max-size=16,script-path=a.js
`, `$done({});`)
	req := httptest.NewRequest("POST", "https://example.com/", strings.NewReader(strings.Repeat("x", 17)))
	controlledRequest, _ := plugin.NewHostRequest(req, plugin.RequestOptions{Budget: engine.options.BodyMemory, SetReadDeadline: http.NewResponseController(httptest.NewRecorder()).SetReadDeadline})
	t.Cleanup(func() { _ = controlledRequest.Body().Close() })
	if _, err := engine.processRequest(&plugin.Exchange{Request: controlledRequest, Client: http.DefaultClient}); err != membuffer.ErrTooLarge {
		t.Fatalf("error=%v", err)
	}
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	_, _ = z.Write([]byte(strings.Repeat("x", 100)))
	_ = z.Close()
	view, err := membuffer.Read(bytes.NewReader(compressed.Bytes()), 1024, testBodyMemory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeBodyView(t.Context(), view, "gzip", 16); err != membuffer.ErrTooLarge {
		t.Fatalf("decode error=%v", err)
	}
}

func TestSurgeProxyStreamsOversizedResponse(t *testing.T) {
	for _, encoding := range []string{"", "gzip"} {
		t.Run(encoding, func(t *testing.T) {
			engine := testProxyEngine(t, `[Script]
bounded = type=http-response,pattern=.,requires-body=1,max-size=64,script-path=a.js
`, `$done({body:"must not replace oversized response"});`)
			var capture proxyTraceCapture
			engine.options.Logger = capture.logger()
			raw := encodeBodyRewriteTest(t, []byte(strings.Repeat("x", 1024)), encoding)
			response := bodyRewriteResponse(raw, encoding)
			response.ContentLength = -1
			response.Header.Del("Content-Length")
			response.Trailer = http.Header{"X-Final": {"keep"}}
			headers := response.Header.Clone()
			tracked := &bodyRewriteTrackedReader{Reader: bytes.NewReader(raw)}
			response.Body = tracked
			controlledRequest := plugin.NewRequest(response.Request, engine.options.BodyMemory)
			t.Cleanup(func() { _ = controlledRequest.Body().Close() })
			response.Request = controlledRequest.Head
			controlledResponse := plugin.NewResponse(response, engine.options.BodyMemory)
			t.Cleanup(func() { _ = controlledResponse.Close() })
			if err := engine.processResponse(&plugin.Exchange{Request: controlledRequest, Client: http.DefaultClient}, controlledResponse); err != nil {
				t.Fatal(err)
			}
			response = takeTestResponse(t, controlledResponse)
			if tracked.closed || tracked.readBytes > 65 {
				t.Fatalf("response was closed or read beyond buffer limit: %+v", tracked)
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || !bytes.Equal(body, raw) || !tracked.closed || !reflect.DeepEqual(response.Header, headers) || response.Trailer.Get("X-Final") != "keep" || response.ContentLength != -1 {
				t.Fatalf("fallback changed response or lost body ownership: response=%+v err=%v closed=%t", response, err, tracked.closed)
			}
			events := capture.trace
			var skipped bool
			for _, event := range events {
				if event["event"] == "script_start" {
					t.Fatal("oversized response executed its script")
				}
				skipped = skipped || event["outcome"] == "skipped" && event["reason"] == "body_limit"
			}
			if !skipped {
				t.Fatalf("missing skip diagnostic: %v", events)
			}
		})
	}
}

func TestSurgeProxyPreservesUnbufferedStreaming(t *testing.T) {
	engine := testProxyEngine(t, `[Script]
headers = type=http-response,pattern=.,script-path=a.js
`, `$done({headers:{"X-Header":"done"}});`)
	body := &unreadBody{}
	controlledRequest := plugin.NewRequest(httptest.NewRequest("GET", "https://example.com/", nil), engine.options.BodyMemory)
	t.Cleanup(func() { _ = controlledRequest.Body().Close() })
	response := &http.Response{Request: controlledRequest.Head, StatusCode: 200, Body: body, Header: make(http.Header)}
	controlledResponse := plugin.NewResponse(response, engine.options.BodyMemory)
	t.Cleanup(func() { _ = controlledResponse.Close() })
	if err := engine.processResponse(&plugin.Exchange{Request: controlledRequest, Client: http.DefaultClient}, controlledResponse); err != nil {
		t.Fatal(err)
	}
	response = takeTestResponse(t, controlledResponse)
	if body.read {
		t.Fatal("header-only script read the streaming body")
	}
}

func TestSurgeProxyAbort(t *testing.T) {
	engine := testProxyEngine(t, `[Script]
abort = type=http-request,pattern=.,script-path=a.js
`, `$done({abort:true});`)
	handler, close := proxyTestHost(t, engine).Handler("https", "example.com", 443, testUpstream(nil))
	defer close()
	defer func() {
		if got := recover(); got != http.ErrAbortHandler {
			t.Errorf("abort=%v", got)
		}
	}()
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "https://example.com/", nil))
}

func TestSurgeProxyAdmissionHonorsCancellation(t *testing.T) {
	for _, test := range []struct {
		name, option string
		global       time.Duration
	}{
		{"inherit", "", 10 * time.Millisecond},
		{"override", ",timeout=0.01", time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine := testProxyEngine(t, "[Script]\nbounded = type=http-request,pattern=.,requires-body=1,script-path=a.js"+test.option, `$done({});`)
			engine.slots = make(chan struct{}, 1)
			engine.slots <- struct{}{}
			engine.options.ScriptTimeout = test.global
			body := &unreadBody{}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
			defer cancel()
			req := httptest.NewRequestWithContext(ctx, "POST", "https://example.com/", nil)
			req.Body = body
			start := time.Now()
			controlledRequest, _ := plugin.NewHostRequest(req, plugin.RequestOptions{Budget: engine.options.BodyMemory, SetReadDeadline: http.NewResponseController(httptest.NewRecorder()).SetReadDeadline})
			t.Cleanup(func() { _ = controlledRequest.Body().Close() })
			if _, err := engine.processRequest(&plugin.Exchange{Request: controlledRequest, Client: http.DefaultClient}); err != context.DeadlineExceeded {
				t.Fatalf("error=%v", err)
			}
			if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
				t.Fatalf("waiting for script capacity exceeded its budget: %v", elapsed)
			}
			if body.read {
				t.Error("body buffered before acquiring script capacity")
			}
		})
	}
}

type unreadBody struct{ read bool }

func (b *unreadBody) Read([]byte) (int, error) { b.read = true; return 0, io.EOF }
func (b *unreadBody) Close() error             { return nil }

func proxyTestHost(t *testing.T, engine *Engine) *mitm.Host {
	t.Helper()
	host, err := mitm.New(mitm.Options{Authority: &localca.Authority{}}, mitm.Instance{ID: "surge", Type: "surge", Plugin: engine, Plan: modulePlan(engine.options.HTTPPolicies, engine.options.Modules)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	return host
}

func newTestHostRequest(raw *http.Request, budget *membuffer.Budget) (*plugin.Request, func(*testing.T) *http.Request) {
	req, forward := plugin.NewHostRequest(raw, plugin.RequestOptions{Budget: budget})
	return req, func(t *testing.T) *http.Request {
		t.Helper()
		wire, err := forward()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
}

func testProcessResponse(e *Engine, response *plugin.Response, client *http.Client) error {
	req := plugin.NewRequest(response.Head.Request, e.options.BodyMemory)
	defer req.Body().Close()
	response.Head.Request = req.Head
	return e.processResponse(&plugin.Exchange{Request: req, Client: client}, response)
}

func takeTestResponse(t *testing.T, response *plugin.Response) *http.Response {
	t.Helper()
	wire, _, err := plugin.TakeHTTPResponse(response)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}
