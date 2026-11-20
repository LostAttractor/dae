// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/internal/benchfixture"
	"github.com/daeuniverse/dae/internal/mitmtest"
	"github.com/daeuniverse/dae/internal/testutil/https"
	"github.com/sirupsen/logrus"
)

func integrationEngine(t testing.TB, scripts map[string]string, upstreamTLS *tls.Config) (*integrationFixture, *x509.CertPool) {
	t.Helper()
	authority, roots := https.NewTLSAuthority(t)
	return &integrationFixture{
		Engine:      newIntegrationEngine(t, scripts),
		hostOptions: mitm.Options{Authority: authority, UpstreamTLSConfig: upstreamTLS},
	}, roots
}

func newIntegrationEngine(t testing.TB, scripts map[string]string) *Engine {
	t.Helper()
	runtime, err := NewRuntime(t.Context(), RuntimeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupBackend(t, runtime.backend)
	moduleText := "[MITM]\nhostname=example.com\n[Script]\n"
	for _, kind := range []string{"http-request", "http-response"} {
		if _, ok := scripts[kind]; ok {
			moduleText += kind + " = type=" + kind + ",pattern=^https://example\\.com/,script-path=unused.js,requires-body=true\n"
		}
	}
	module, err := Parse(moduleText, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range module.Scripts {
		module.Scripts[i].Source = scripts[module.Scripts[i].Type]
	}
	engine, err := NewEngine(EngineOptions{BodyMemory: testBodyMemory,
		Modules: []*Module{module}, Runtime: runtime,
		MaxBodySize: 1 << 20, MaxConcurrentScripts: 4, ScriptTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

type integrationFixture struct {
	*Engine
	hostOptions mitm.Options
}

func integrationHost(t testing.TB, engine *Engine, opts mitm.Options) *mitm.Host {
	t.Helper()
	host, err := mitm.New(opts, mitm.Instance{ID: "surge", Type: "surge", Plugin: engine, Plan: modulePlan(engine.options.HTTPPolicies, engine.options.Modules)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	return host
}

func integrationClient(t testing.TB, engine *integrationFixture, roots *x509.CertPool, dial mitm.DialContext, http2 bool, hosts ...*mitm.Host) *http.Client {
	t.Helper()
	var host *mitm.Host
	if len(hosts) != 0 {
		host = hosts[0]
	} else {
		host = integrationHost(t, engine.Engine, engine.hostOptions)
	}
	return mitmtest.NewTCPClient(t, roots, host, plugin.Flow{Host: "example.com", Port: 443}, testUpstream(dial), http2)
}

func integrationUpstream(t testing.TB, handler http.Handler) (*httptest.Server, *tls.Config, mitm.DialContext) {
	t.Helper()
	upstream := httptest.NewUnstartedServer(handler)
	upstream.EnableHTTP2 = true
	upstream.Config.ErrorLog = log.New(io.Discard, "", 0)
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	trust := upstream.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	// The httptest certificate contains example.com and is trusted explicitly;
	// certificate verification remains enabled for the upstream TLS session.
	if trust.InsecureSkipVerify {
		t.Fatal("test upstream unexpectedly disables certificate verification")
	}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "example.com:443" {
			return nil, fmt.Errorf("unexpected upstream target %q", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
	}
	return upstream, trust, dial
}

func BenchmarkMITMSurgeResponse(b *testing.B) {
	b.Run(compiledJSRuntime, func(b *testing.B) {
		body := bytes.Repeat([]byte("0123456789abcdef"), (256<<10)/16)
		want := bytes.Clone(body)
		want[0] ^= 255
		want[len(want)-1] ^= 255
		length := fmt.Sprint(len(body))
		for _, major := range []int{1, 2, 3} {
			b.Run(fmt.Sprintf("h%d", major), func(b *testing.B) {
				fixture := mitmtest.NewHTTP(b, major, "example.com", benchfixture.OriginIP(b), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Length", length)
					_, _ = w.Write(body)
				}))
				engine := newIntegrationEngine(b, map[string]string{"http-response": `
const body = $response.body;
body[0] ^= 255;
body[body.length - 1] ^= 255;
$done({body});
`})
				engine.options.Modules[0].Scripts[0].BinaryBodyMode = true
				host := integrationHost(b, engine, mitm.Options{Authority: fixture.Authority, UpstreamTLSConfig: &tls.Config{RootCAs: fixture.Roots}})
				client := fixture.Client(b, host, benchfixture.ConfiguredOutbound(b))
				buffers := make([]bytes.Buffer, min(runtime.GOMAXPROCS(0), cap(engine.slots)))
				mitmtest.RunParallel(b, len(buffers), int64(len(body)), func(worker int) error {
					resp, err := client.Get(fixture.URL + "/bytes")
					if err != nil {
						return err
					}
					defer resp.Body.Close()
					if err := fixture.CheckResponse(resp); err != nil {
						return err
					}
					if resp.StatusCode != http.StatusOK {
						return fmt.Errorf("unexpected response: %s", resp.Status)
					}
					buf := &buffers[worker]
					buf.Reset()
					if _, err := buf.ReadFrom(resp.Body); err != nil {
						return err
					}
					if !bytes.Equal(buf.Bytes(), want) {
						return fmt.Errorf("incorrect rewritten body (%d bytes)", buf.Len())
					}
					return nil
				})
			})
		}
	})
}

func TestProxyIntegrationScriptTimeoutOverridesDefault(t *testing.T) {
	for _, useHTTP2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%t", useHTTP2), func(t *testing.T) {
			_, trust, dial := integrationUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/script" {
					time.Sleep(200 * time.Millisecond)
					_, _ = io.WriteString(w, "-script")
					return
				}
				body, _ := io.ReadAll(r.Body)
				if string(body) != "request-script" {
					t.Errorf("request script failed: body=%q", body)
				}
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				time.Sleep(200 * time.Millisecond)
				_, _ = io.WriteString(w, "upstream")
			}))
			const source = `
const message = $script.type === "http-request" ? $request : $response;
$httpClient.get("https://example.com/script", (error, response, body) => {
  if (error) throw Error(error);
  $done({body: message.body + body});
});`
			engine, roots := integrationEngine(t, map[string]string{"http-request": source, "http-response": source}, trust)
			engine.options.ScriptTimeout = 50 * time.Millisecond
			engine.options.Runtime.opts.Timeout = 50 * time.Millisecond
			for i := range engine.options.Modules[0].Scripts {
				engine.options.Modules[0].Scripts[i].Timeout = 3 * time.Second
			}
			started := make(chan struct{})
			engine.options.Logger = testSurgeLogger(func(event *logrus.Entry) {
				if event.Data["event"] == "request_begin" {
					close(started)
				}
			})
			client := integrationClient(t, engine, roots, dial, useHTTP2)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			reader, writer := io.Pipe()
			defer reader.Close()
			defer writer.Close()
			go func() {
				select {
				case <-started:
				case <-ctx.Done():
					return
				}
				// Delay the upload until the handler has installed its read deadline.
				time.Sleep(200 * time.Millisecond)
				_, _ = io.WriteString(writer, "request")
				_ = writer.Close()
			}()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/", reader)
			if err != nil {
				t.Fatal(err)
			}
			req.ContentLength = int64(len("request"))
			response, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != http.StatusOK || string(body) != "upstream-script" {
				t.Fatalf("response script failed: status=%d body=%q err=%v", response.StatusCode, body, err)
			}
		})
	}
}

func TestProxyIntegrationHeaderScriptDoesNotLimitUpload(t *testing.T) {
	for _, useHTTP2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%t", useHTTP2), func(t *testing.T) {
			_, trust, dial := integrationUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Header.Get("X-Script") != "yes" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = w.Write(body)
			}))
			engine, roots := integrationEngine(t, map[string]string{"http-request": `$done({headers:{...$request.headers,"X-Script":"yes"}});`}, trust)
			engine.options.ScriptTimeout = 100 * time.Millisecond
			engine.options.Modules[0].Scripts[0].RequiresBody = false
			forwarding := make(chan struct{})
			engine.options.Logger = testSurgeLogger(func(event *logrus.Entry) {
				if event.Data["event"] == "request_forward" {
					close(forwarding)
				}
			})
			client := integrationClient(t, engine, roots, dial, useHTTP2)
			reader, writer := io.Pipe()
			defer reader.Close()
			defer writer.Close()
			go func() {
				select {
				case <-forwarding:
				case <-t.Context().Done():
					return
				}
				// The script has finished; its deadline must not govern the upload.
				time.Sleep(200 * time.Millisecond)
				_, _ = io.WriteString(writer, "slow upload")
				_ = writer.Close()
			}()
			response, err := client.Post("https://example.com/", "text/plain", reader)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != http.StatusOK || string(body) != "slow upload" {
				t.Fatalf("upload interrupted after header script: status=%d body=%q err=%v", response.StatusCode, body, err)
			}
		})
	}
}

func TestProxyIntegrationHTTP1AndHTTP2TLSRewrite(t *testing.T) {
	for _, useHTTP2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%t", useHTTP2), func(t *testing.T) {
			var upstreamCalls atomic.Int32
			_, trust, dial := integrationUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamCalls.Add(1)
				data, err := io.ReadAll(r.Body)
				if err != nil || string(data) != "request-rewritten" || r.Header.Get("X-Request-Script") != "yes" || r.Host != "example.com" {
					t.Errorf("upstream received wrong request: body=%q host=%q header=%q err=%v", data, r.Host, r.Header.Get("X-Request-Script"), err)
				}
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Set("ETag", `"stale-original"`)
				w.Header().Set("Alt-Svc", `h3=":443"; ma=3600`)
				writer := gzip.NewWriter(w)
				_, _ = writer.Write([]byte("upstream:" + string(data)))
				_ = writer.Close()
			}))
			engine, roots := integrationEngine(t, map[string]string{
				"http-request":  `$done({headers:{...$request.headers,"X-Request-Script":"yes","Content-Length":"999"},body:"request-rewritten"})`,
				"http-response": `$done({headers:{...$response.headers,"X-Response-Script":"yes"},body:$response.body+":response-rewritten"})`,
			}, trust)
			client := integrationClient(t, engine, roots, dial, useHTTP2)
			for i := range 2 {
				response, err := client.Post("https://example.com/path", "text/plain", strings.NewReader("original"))
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if err != nil || string(body) != "upstream:request-rewritten:response-rewritten" || response.StatusCode != http.StatusOK {
					t.Fatalf("request %d response: %d %q %v", i, response.StatusCode, body, err)
				}
				wantProtocol := 1
				if useHTTP2 {
					wantProtocol = 2
				}
				if response.ProtoMajor != wantProtocol {
					t.Fatalf("client HTTP version %s, want major=%d", response.Proto, wantProtocol)
				}
				if response.Header.Get("X-Response-Script") != "yes" || response.Header.Get("Content-Encoding") != "" || response.Header.Get("ETag") != "" || response.Header.Get("Alt-Svc") != "" {
					t.Fatalf("response headers were not updated: %v", response.Header)
				}
				if response.ContentLength != int64(len(body)) {
					t.Fatalf("rewritten framing = %d, body has %d bytes", response.ContentLength, len(body))
				}
			}
			if upstreamCalls.Load() != 2 {
				t.Fatalf("upstream call count = %d", upstreamCalls.Load())
			}
		})
	}
}

func TestProxyIntegrationRejectsUntrustedUpstreamTLS(t *testing.T) {
	var upstreamCalls atomic.Int32
	_, _, dial := integrationUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		_, _ = io.WriteString(w, "must not reach untrusted upstream")
	}))
	engine, roots := integrationEngine(t, nil, &tls.Config{RootCAs: x509.NewCertPool()})
	client := integrationClient(t, engine, roots, dial, true)
	response, err := client.Get("https://example.com/untrusted")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadGateway || upstreamCalls.Load() != 0 {
		t.Fatalf("untrusted TLS reached application: status=%d calls=%d", response.StatusCode, upstreamCalls.Load())
	}
}

func TestProxyIntegrationRestrictsSNIButForwardsAuthority(t *testing.T) {
	var dialCalls atomic.Int32
	engine, roots := integrationEngine(t, nil, nil)
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialCalls.Add(1)
		return nil, fmt.Errorf("unexpected upstream connection")
	}
	client := integrationClient(t, engine, roots, dial, true)
	if response, err := client.Get("https://different.example/"); err == nil {
		response.Body.Close()
		t.Fatal("TLS accepted SNI different from sniffed hostname")
	}
	if dialCalls.Load() != 0 {
		t.Fatal("mismatched SNI triggered an upstream probe")
	}
	request, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "different.example"
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	// The fronted authority reaches forwarding, where the fixture dial fails.
	if response.StatusCode != http.StatusBadGateway || dialCalls.Load() != 1 {
		t.Fatalf("fronted authority did not reach ingress: status=%d dials=%d", response.StatusCode, dialCalls.Load())
	}
}

func TestProxyIntegrationScriptFailurePreservesCompressedBody(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, _ = writer.Write([]byte("original response"))
	_ = writer.Close()
	_, trust, dial := integrationUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(compressed.Bytes())
	}))
	engine, roots := integrationEngine(t, map[string]string{"http-response": `throw Error("intentional script failure")`}, trust)
	client := integrationClient(t, engine, roots, dial, false)
	response, err := client.Get("https://example.com/failure")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "gzip" || !bytes.Equal(body, compressed.Bytes()) {
		t.Fatalf("script failure corrupted original response: status=%d body=%x err=%v", response.StatusCode, body, err)
	}
}

func TestProxyIntegrationBodylessResponses(t *testing.T) {
	for _, useHTTP2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%t", useHTTP2), func(t *testing.T) {
			_, trust, dial := integrationUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("ETag", `"original"`)
				w.Header().Set("Last-Modified", "Mon, 26 Oct 2026 00:00:00 GMT")
				if strings.HasPrefix(r.URL.Path, "/to") {
					w.Header().Set("Trailer", "X-Upstream")
				}
				if r.URL.Path == "/204" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if r.URL.Path == "/205" {
					w.Header().Set("Content-Length", "0")
					w.WriteHeader(http.StatusResetContent)
					return
				}
				if r.URL.Path == "/304" {
					w.WriteHeader(http.StatusNotModified)
					return
				}
				writer := gzip.NewWriter(w)
				_, _ = writer.Write([]byte("original body"))
				_ = writer.Close()
			}))
			engine, roots := integrationEngine(t, map[string]string{
				"http-request": `
                  if($request.url.endsWith("/syntheticheadlength")) {
                    $done({response:{status:200,headers:{"X-Script":"ran","Content-Length":"1234"}}});
                  } else if($request.url.endsWith("/syntheticheadunknown")) {
                    $done({response:{status:200,headers:{"X-Script":"ran"}}});
                  } else if($request.url.endsWith("/syntheticheadempty")) {
                    $done({response:{status:200,headers:{"X-Script":"ran","Content-Length":"1234"},body:""}});
                  } else if($request.url.includes("/synthetic")) {
                    const status = $request.url.endsWith("204") ? 204 : $request.url.endsWith("205") ? 205 : $request.url.endsWith("304") ? 304 : 200;
                    $done({response:{status,headers:{"X-Script":"ran"},body:"x"}});
                  } else $done({});`,
				"http-response": `
                  const headers = {...$response.headers,"X-Script":"ran"};
                  if($request.url.endsWith("/to204")) $done({status:204,headers});
                  else if($request.url.endsWith("/to205")) $done({status:205,headers});
                  else if($request.url.endsWith("/to304")) $done({status:304,headers});
                  else $done({headers});`,
			}, trust)
			local, err := Parse(`[Map Local]
^https://example.com/map204 data-type=text data="x" status-code=204 header="x-script: ran"
^https://example.com/map205 data-type=text data="x" status-code=205 header="x-script: ran"
^https://example.com/map304 data-type=text data="x" status-code=304 header="x-script: ran"
^https://example.com/maphead data-type=text data="x" header="x-script: ran"
`, nil)
			if err != nil {
				t.Fatal(err)
			}
			engine.options.Modules[0].MapLocals = local.MapLocals
			client := integrationClient(t, engine, roots, dial, useHTTP2)
			for i, test := range []struct {
				method string
				path   string
				status int
				length *int64
			}{
				{http.MethodHead, "/head", http.StatusOK, nil},
				{http.MethodGet, "/204", http.StatusNoContent, nil},
				{http.MethodGet, "/205", http.StatusResetContent, new(int64(0))},
				{http.MethodGet, "/304", http.StatusNotModified, nil},
				{http.MethodGet, "/to204", http.StatusNoContent, nil},
				{http.MethodGet, "/to205", http.StatusResetContent, new(int64(0))},
				{http.MethodGet, "/to304", http.StatusNotModified, nil},
				{http.MethodGet, "/synthetic204", http.StatusNoContent, nil},
				{http.MethodGet, "/synthetic205", http.StatusResetContent, new(int64(0))},
				{http.MethodHead, "/synthetic205", http.StatusResetContent, new(int64(0))},
				{http.MethodGet, "/synthetic304", http.StatusNotModified, nil},
				{http.MethodHead, "/synthetichead", http.StatusOK, new(int64(1))},
				{http.MethodGet, "/map204", http.StatusNoContent, nil},
				{http.MethodGet, "/map205", http.StatusResetContent, new(int64(0))},
				{http.MethodHead, "/map205", http.StatusResetContent, new(int64(0))},
				{http.MethodGet, "/map304", http.StatusNotModified, nil},
				{http.MethodHead, "/maphead", http.StatusOK, new(int64(1))},
				{http.MethodHead, "/syntheticheadlength", http.StatusOK, new(int64(1234))},
				{http.MethodHead, "/syntheticheadunknown", http.StatusOK, new(int64(-1))},
				{http.MethodHead, "/syntheticheadempty", http.StatusOK, new(int64(0))},
			} {
				var reused atomic.Bool
				ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) }})
				request, err := http.NewRequestWithContext(ctx, test.method, "https://example.com"+test.path, nil)
				if err != nil {
					t.Fatal(err)
				}
				response, err := client.Do(request)
				if err != nil {
					t.Fatalf("%s %s: %v", test.method, test.path, err)
				}
				body, err := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if err != nil || response.StatusCode != test.status || len(body) != 0 || response.Header.Get("X-Script") != "ran" {
					t.Fatalf("%s %s: status=%d body=%q headers=%v err=%v", test.method, test.path, response.StatusCode, body, response.Header, err)
				}
				if !strings.HasPrefix(test.path, "/synthetic") && !strings.HasPrefix(test.path, "/map") {
					if response.Header.Get("ETag") != `"original"` || response.Header.Get("Last-Modified") == "" || response.Header.Get("Content-Encoding") != "gzip" {
						t.Fatalf("%s %s: representation metadata lost: %v", test.method, test.path, response.Header)
					}
				}
				if response.Header.Get("Trailer") != "" || len(response.Trailer) != 0 || len(response.TransferEncoding) != 0 {
					t.Fatalf("%s %s: bodyless response retained trailers or transfer framing: %+v", test.method, test.path, response)
				}
				if test.status == http.StatusResetContent && response.Header.Get("Content-Length") != "0" {
					t.Fatalf("%s %s: 205 is not framed as zero content: %+v", test.method, test.path, response)
				}
				if i != 0 && !reused.Load() {
					t.Fatalf("%s %s: bodyless response interrupted the client connection", test.method, test.path)
				}
				if test.length != nil && response.ContentLength != *test.length {
					t.Fatalf("%s: content length=%d, want %d", test.path, response.ContentLength, *test.length)
				}
			}
		})
	}
}
