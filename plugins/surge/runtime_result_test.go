// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/pkg/membuffer"
)

func TestRuntimeBinaryResultBridge(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	for _, test := range []struct {
		name, script, failure string
		want, synthetic       []byte
	}{
		{name: "absent", script: `$done()`},
		{name: "empty", script: `$done({body: new Uint8Array()})`, want: []byte{}},
		{name: "view and synthetic", script: `$done({body: new Uint8Array([7, 0, 255]).subarray(1), response: {status: 201, body: new Uint8Array([3])}})`, want: []byte{0, 255}, synthetic: []byte{3}},
		{name: "custom JSON.stringify", script: `JSON.stringify = () => '{"bodyBase64":"eA=="}'; $done({body:new Uint8Array([1])});`, want: []byte("x")},
		{name: "stringifier evaluation and proxy", script: `
const stringify = JSON.stringify;
let order = [];
Object.defineProperty(JSON, "stringify", {get() { order.push("stringify"); return stringify; }});
const result = new Proxy({body: new Uint8Array([33])}, {
  get(target, key, receiver) {
    order.push(key);
    return Reflect.get(target, key, receiver);
  }
});
$done(result);
if (order[0] !== "stringify" || !order.includes("body")) throw Error("changed access order");
`, want: []byte{33}},
		{name: "custom replacer", script: `
const stringify = JSON.stringify;
JSON.stringify = value => stringify(value, (key, value) => key === "bodyBase64" ? "eg==" : value);
$done({body:new Uint8Array([1])});
`, want: []byte("z")},
		{name: "custom done properties", script: `
const done = $done;
done.test = "preserved";
$done = new Proxy(done, {apply(target, receiver, args) {
  if (target.test !== "preserved") throw Error("missing done property");
  return Reflect.apply(target, receiver, args);
}});
$done({body:new Uint8Array([255])});
`, want: []byte{255}},
		{name: "getter exception before done", script: `
try {
  $done({get body() { throw Error("unavailable") }});
  throw Error("missing getter error");
} catch (e) {
  if (e.message !== "unavailable") throw e;
}
$done({body:new Uint8Array([255])});
`, want: []byte{255}},
		{name: "custom toJSON", script: `Object.prototype.toJSON = function() { return Array.isArray(this) ? this : {bodyBase64: "eQ=="} }; $done({body:new Uint8Array([1])});`, want: []byte("y")},
		{name: "base64 with newlines", script: `const stringify = JSON.stringify; JSON.stringify = () => stringify({bodyBase64:"a\nGk="}); $done({body:new Uint8Array([1])});`, want: []byte("hi")},
		{name: "invalid binary", script: `JSON.stringify = () => '{"bodyBase64":"!!!!"}'; $done({body:new Uint8Array([1])});`, failure: "illegal base64 data"},
		{name: "invalid status", script: `$done({status:99,body:new Uint8Array([1])})`, failure: "status must be between 100 and 599"},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := r.Run(t.Context(), test.script, Invocation{})
			if test.failure != "" {
				if err == nil || !strings.Contains(err.Error(), test.failure) {
					t.Fatalf("error = %v, want %q", err, test.failure)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if test.want == nil {
				if result.Body != nil {
					t.Fatal("absent result acquired a body")
				}
				return
			}
			if result.Body == nil || !bytes.Equal(result.Body.Bytes(), test.want) {
				t.Fatalf("body = %v, want %v", result.Body, test.want)
			}
			if test.synthetic != nil && (result.Response == nil || result.Response.Status != 201 ||
				result.Response.Body == nil || !bytes.Equal(result.Response.Body.Bytes(), test.synthetic)) {
				t.Fatalf("synthetic response = %+v", result.Response)
			}
		})
	}
}

func TestRuntimeBinaryResultLimits(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	for _, test := range []struct {
		name, script, failure string
		limit, available      int64
	}{
		{name: "size", script: `$done({body:new Uint8Array(512)})`, failure: "buffer exceeds size limit", limit: 511, available: 1 << 20},
		{name: "budget", script: `$done({body:new Uint8Array(512)})`, limit: 1 << 20, available: 511},
		{name: "invalid binary over budget", script: `JSON.stringify = () => '{"bodyBase64":"!!!!"}'; $done({body:new Uint8Array([1])});`, limit: 1 << 20, available: 3},
		{name: "nested error", script: `$done({body:new Uint8Array(512), response:{status:700}})`, failure: "status must be between 100 and 599", limit: 1 << 20, available: 1 << 20},
	} {
		t.Run(test.name, func(t *testing.T) {
			budget := membuffer.NewBudget(test.available)
			result, err := r.Runtime.Run(t.Context(), test.script, Invocation{BodyLimit: test.limit, BodyMemory: budget})
			result.Close()
			if test.failure == "" {
				if !errors.Is(err, membuffer.ErrBudgetExhausted) {
					t.Fatalf("error = %v, want budget exhaustion", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.failure) {
				t.Fatalf("error = %v, want %q", err, test.failure)
			}
			if got := budget.Status().Used; got != 0 {
				t.Fatalf("result retained %d bytes", got)
			}
		})
	}
}

func TestRuntimeResultUsesExactBudget(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	for _, script := range []string{
		`$done({body:"x"})`,
		`$done({body:new Uint8Array([120])})`,
	} {
		budget := membuffer.NewBudget(1)
		result, err := r.Runtime.Run(t.Context(), script, Invocation{BodyLimit: 512, BodyMemory: budget})
		if err != nil {
			t.Fatal(err)
		}
		if result.Body == nil || string(result.Body.Bytes()) != "x" || budget.Status().Used != 1 {
			result.Close()
			t.Fatalf("unexpected body or budget usage for %s", script)
		}
		result.Close()
		if used := budget.Status().Used; used != 0 {
			t.Fatalf("result retained %d bytes", used)
		}
	}
}

func TestScriptResultBinaryDecoding(t *testing.T) {
	for _, test := range []struct {
		encoded, want, failure string
	}{
		{encoded: ""},
		{encoded: "Zg==", want: "f"},
		{encoded: "Zm8=", want: "fo"},
		{encoded: "Zm9v", want: "foo"},
		{encoded: "Zg\r\n==", want: "f"},
		{encoded: "Zg=0", failure: "illegal base64 data"},
		{encoded: "Zg==AAAA", failure: "illegal base64 data"},
		{encoded: "Zg=", failure: io.ErrUnexpectedEOF.Error()},
	} {
		t.Run(test.encoded, func(t *testing.T) {
			budget := membuffer.NewBudget(512)
			view, err := readScriptBody(nil, &test.encoded, 512, budget)
			if test.failure == "" {
				if err != nil || view == nil || string(view.Bytes()) != test.want {
					t.Fatal(view, err)
				}
				view.Close()
			} else if err == nil || !strings.Contains(err.Error(), test.failure) || view != nil {
				t.Fatal(view, err)
			}
			if budget.Status().Used != 0 {
				t.Fatal(budget.Status())
			}
		})
	}
}

func TestScriptResultTextDeniesOnce(t *testing.T) {
	budget := membuffer.NewBudget(1)
	view, err := readScriptBody(new("ab"), nil, 512, budget)
	if view != nil || !errors.Is(err, membuffer.ErrBudgetExhausted) {
		t.Fatal(view, err)
	}
	if status := budget.Status(); status.Used != 0 || status.Denied != 1 {
		t.Fatal(status)
	}
}

func TestRuntimeJSONBoundaryInvalidUTF8Headers(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	client := &http.Client{Transport: runtimeRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Status:     "200 OK",
			Header:     http.Header{"X-Bad-Utf8": {"cb\xffend"}},
			Body:       io.NopCloser(strings.NewReader("ok")),
		}, nil
	})}
	for _, fullHeaders := range []bool{false, true} {
		t.Run(fmt.Sprintf("fullHeaders=%t", fullHeaders), func(t *testing.T) {
			result, err := r.Run(t.Context(), fmt.Sprintf(`
				const getHeader = (h, name) => Array.isArray(h)
					? h.find(e => e.field.toLowerCase() === name.toLowerCase())?.value
					: h[name];
				const reqVal = getHeader($request.headers, "X-Req-Bad");
				const respVal = getHeader($response.headers, "X-Resp-Bad");
				if (reqVal !== "req\ufffdend" || respVal !== "resp\ufffdend") {
					throw Error("unexpected sanitized message headers: " + JSON.stringify({reqVal, respVal}));
				}
				$httpClient.get({url: "https://example.test/", "full-header-mode": %t}, (error, response, data) => {
					if (error) throw Error(error);
					const cbVal = getHeader(response.headers, "X-Bad-Utf8");
					if (cbVal !== "cb\ufffdend" || data !== "ok") {
						throw Error("unexpected sanitized callback header: " + JSON.stringify({cbVal, data}));
					}
					$done({body: reqVal + "|" + respVal + "|" + cbVal});
				});
			`, fullHeaders), Invocation{
				FullHeaderMode: fullHeaders,
				HTTPClient:     client,
				Request: &Message{
					URL:     "https://example.test/",
					Method:  "GET",
					Headers: http.Header{"X-Req-Bad": {"req\xffend"}},
				},
				Response: &Message{
					Status:  200,
					Headers: http.Header{"X-Resp-Bad": {"resp\xffend"}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			want := "req\ufffdend|resp\ufffdend|cb\ufffdend"
			if result.Body == nil || string(result.Body.Bytes()) != want {
				t.Fatalf("body = %q, want %q", result.Body.Bytes(), want)
			}
		})
	}
}

func TestRuntimeJSONBoundaryLoneSurrogates(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	t.Run("http body and headers", func(t *testing.T) {
		result, err := r.Run(t.Context(), `
			const hi = "😀".slice(0, 1);
			const lo = "😀".slice(1, 2);
			$done({
				body: "a" + hi + "b" + lo + "c",
				headers: {"X-Surrogate": hi},
				response: {status: 200, body: lo + hi}
			});
		`, Invocation{ScriptType: "http-response"})
		if err != nil {
			t.Fatal(err)
		}
		if result.Body == nil || string(result.Body.Bytes()) != "a\ufffdb\ufffdc" {
			t.Fatalf("body = %q, want %q", result.Body.Bytes(), "a\ufffdb\ufffdc")
		}
		if got := result.Headers.Get("X-Surrogate"); got != "\ufffd" {
			t.Fatalf("header = %q, want %q", got, "\ufffd")
		}
		if result.Response == nil || result.Response.Body == nil || string(result.Response.Body.Bytes()) != "\ufffd\ufffd" {
			t.Fatalf("nested response body = %#v", result.Response)
		}
	})
	t.Run("generic output", func(t *testing.T) {
		result, err := r.Run(t.Context(), `$done("😀".slice(0, 1));`, Invocation{ScriptType: "generic"})
		if err != nil {
			t.Fatal(err)
		}
		if result.Output != "\ufffd" {
			t.Fatalf("output = %q, want %q", result.Output, "\ufffd")
		}
	})
}

func TestRuntimeJSONBoundaryDNSCaseInsensitiveFields(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	t.Run("address and TTL", func(t *testing.T) {
		result, err := r.Run(t.Context(), `$done({Address: "1.2.3.4", TTL: 60});`, Invocation{
			ScriptType: "dns",
			Domain:     "example.test",
		})
		if err != nil {
			t.Fatal(err)
		}
		if result.DNS.Address != "1.2.3.4" || result.DNS.TTL == nil || *result.DNS.TTL != 60 {
			t.Fatalf("DNS result = %+v", result.DNS)
		}
	})
	t.Run("addresses server servers TTL", func(t *testing.T) {
		result, err := r.Run(t.Context(), `$done({Addresses: ["1.1.1.1", "2606:4700:4700::1111"], Server: "8.8.8.8", Servers: ["9.9.9.9"], TTL: 120});`, Invocation{
			ScriptType: "dns",
			Domain:     "example.test",
		})
		if err != nil {
			t.Fatal(err)
		}
		wantAddrs := []string{"1.1.1.1", "2606:4700:4700::1111"}
		wantServers := []string{"9.9.9.9"}
		if !slices.Equal(result.DNS.Addresses, wantAddrs) || result.DNS.Server != "8.8.8.8" ||
			!slices.Equal(result.DNS.Servers, wantServers) || result.DNS.TTL == nil || *result.DNS.TTL != 120 {
			t.Fatalf("DNS result = %+v", result.DNS)
		}
	})
}
