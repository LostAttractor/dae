// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"bytes"
	"errors"
	"io"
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
