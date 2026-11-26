// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/config_parser"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	log "github.com/sirupsen/logrus"
)

func TestRuntimeTrailersAndH2TrailersCompat(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	upstream := http.Header{"Grpc-Status": {"7"}, "X-Trace": {"a", "b"}}

	t.Run("default mode read and precedence", func(t *testing.T) {
		res, err := r.Run(t.Context(), `
			if ($response.trailers["grpc-status"] !== "7") throw Error("missing standard trailers");
			if ($response.h2_trailers["grpc-status"] !== "7") throw Error("missing legacy h2_trailers");
			if ($response.trailers["x-trace"] !== "a, b") throw Error("joined trailer mismatch");
			$done({trailers: {"X-Std": "1"}, h2_trailers: {"X-Legacy": "2"}});
		`, Invocation{ScriptType: "http-response", Response: &Message{Status: 200, Trailers: upstream}})
		if err != nil {
			t.Fatal(err)
		}
		if res.Trailers.Get("X-Std") != "1" || res.Trailers.Get("X-Legacy") != "" {
			t.Fatalf("trailers precedence failed: %v", res.Trailers)
		}
	})

	t.Run("legacy h2_trailers write still works", func(t *testing.T) {
		res, err := r.Run(t.Context(), `$done({h2_trailers: {"X-Legacy": "ok"}});`, Invocation{ScriptType: "http-response"})
		if err != nil {
			t.Fatal(err)
		}
		if res.Trailers.Get("X-Legacy") != "ok" {
			t.Fatalf("legacy h2_trailers write failed: %v", res.Trailers)
		}
	})

	t.Run("legacy h2_trailers reassignment syncs with trailers", func(t *testing.T) {
		res, err := r.Run(t.Context(), `
			if ($response.h2_trailers["grpc-status"] !== "13") throw Error("missing upstream trailer");
			$response.h2_trailers = {"Grpc-Status": "0"};
			if ($response.trailers["Grpc-Status"] !== "0") throw Error("trailers alias not synced");
			$done($response);
		`, Invocation{ScriptType: "http-response", Response: &Message{Status: 200, Trailers: http.Header{"Grpc-Status": {"13"}}}})
		if err != nil {
			t.Fatal(err)
		}
		if res.Trailers.Get("Grpc-Status") != "0" {
			t.Fatalf("reassigned h2_trailers lost: %v", res.Trailers)
		}

		cleared, err := r.Run(t.Context(), `
			$response.h2_trailers = {};
			$done($response);
		`, Invocation{ScriptType: "http-response", Response: &Message{Status: 200, Trailers: http.Header{"Grpc-Status": {"13"}}}})
		if err != nil {
			t.Fatal(err)
		}
		if cleared.Trailers == nil || len(cleared.Trailers) != 0 {
			t.Fatalf("cleared h2_trailers did not clear trailers: %#v", cleared.Trailers)
		}
	})

	t.Run("full header mode trailers array", func(t *testing.T) {
		res, err := r.Run(t.Context(), `
			if (!Array.isArray($response.trailers) || !Array.isArray($response.h2_trailers)) throw Error("expected array trailers");
			if ($response.trailers.length !== 3) throw Error("unexpected trailer count: " + $response.trailers.length);
			$done({trailers: [...$response.trailers, {field: "X-Added", value: "yes"}]});
		`, Invocation{ScriptType: "http-response", FullHeaderMode: true, Response: &Message{Status: 200, Trailers: upstream}})
		if err != nil {
			t.Fatal(err)
		}
		if res.Trailers.Get("X-Added") != "yes" || !reflect.DeepEqual(res.Trailers.Values("X-Trace"), []string{"a", "b"}) {
			t.Fatalf("full-header-mode trailers roundtrip failed: %v", res.Trailers)
		}
	})

	t.Run("empty trailers vs omitted", func(t *testing.T) {
		for _, script := range []string{`$done({trailers: {}});`, `$done({trailers: []});`, `$done({h2_trailers: {}});`} {
			res, err := r.Run(t.Context(), script, Invocation{ScriptType: "http-response"})
			if err != nil {
				t.Fatalf("%s: %v", script, err)
			}
			if res.Trailers == nil || len(res.Trailers) != 0 {
				t.Fatalf("%s: got %#v, want non-nil empty header map", script, res.Trailers)
			}
		}
		res, err := r.Run(t.Context(), `$done({});`, Invocation{ScriptType: "http-response"})
		if err != nil {
			t.Fatal(err)
		}
		if res.Trailers != nil {
			t.Fatalf("omitted trailers should be nil, got %#v", res.Trailers)
		}
	})

	t.Run("synthetic response trailers", func(t *testing.T) {
		res, err := r.Run(t.Context(), `
			$done({response: {status: 200, body: "ok", trailers: {"Grpc-Status": "0"}, h2_trailers: {"Grpc-Status": "9"}}});
		`, Invocation{ScriptType: "http-request"})
		if err != nil {
			t.Fatal(err)
		}
		if res.Response == nil || res.Response.Trailers.Get("Grpc-Status") != "0" {
			t.Fatalf("synthetic response trailers failed: %#v", res.Response)
		}
	})
}

func TestRuntimeHTTPTrailers(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/unsent":
			w.Header().Set("Trailer", "X-Never-Sent")
			_, _ = io.WriteString(w, "empty-trailers")
		case "/partial":
			w.Header().Set("Trailer", "X-Never-Sent, X-Sent")
			_, _ = io.WriteString(w, "partial-trailers")
			w.Header().Set("X-Sent", "yes")
		default:
			w.Header().Set("Trailer", "Grpc-Status, X-Multi")
			_, _ = io.WriteString(w, "payload")
			w.Header().Set("Grpc-Status", "0")
			w.Header().Add("X-Multi", "first")
			w.Header().Add("X-Multi", "second")
		}
	}))
	defer server.Close()

	r := testRuntime(t, RuntimeOptions{})
	_, err := r.Run(t.Context(), fmt.Sprintf(`
		const base = %q;
		const call = (path, opts = {}) => new Promise((resolve, reject) => $httpClient.get({url: base + path, ...opts}, (e, resp, data) => e ? reject(Error(e)) : resolve({resp, data})));
		(async () => {
			const a = await call("/");
			if (a.data !== "payload") throw Error("body mismatch");
			if (a.resp.trailers["grpc-status"] !== "0") throw Error("missing response.trailers");
			if (a.resp.h2_trailers["grpc-status"] !== "0") throw Error("missing response.h2_trailers");
			if (a.resp.trailers["x-multi"] !== "first, second") throw Error("multi trailer mismatch: " + a.resp.trailers["x-multi"]);
			a.resp.h2_trailers = {"X-Updated": "1"};
			if (a.resp.trailers["X-Updated"] !== "1") throw Error("httpClient h2_trailers alias not synced");
			const b = await call("/", {"full-header-mode": true});
			if (!Array.isArray(b.resp.trailers) || !Array.isArray(b.resp.h2_trailers)) throw Error("full-header-mode trailers not array");
			const multi = b.resp.trailers.filter(h => h.field.toLowerCase() === "x-multi").map(h => h.value);
			if (multi.join("|") !== "first|second") throw Error("full-header-mode values lost: " + multi.join("|"));
			const unsent = await call("/unsent");
			if ("trailers" in unsent.resp || "h2_trailers" in unsent.resp) throw Error("unsent Trailer header exposed");
			const unsentFull = await call("/unsent", {"full-header-mode": true});
			if ("trailers" in unsentFull.resp || "h2_trailers" in unsentFull.resp) throw Error("unsent full-header-mode Trailer exposed");
			const partial = await call("/partial");
			if (partial.resp.trailers["x-sent"] !== "yes" || "x-never-sent" in partial.resp.trailers) throw Error("unpopulated trailer leaked");
			$done();
		})().catch(e => { setTimeout(() => { throw e; }, 0); });
	`, server.URL), Invocation{HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
}

func TestProxyResponseTrailersRequiresBodyAndClear(t *testing.T) {
	t.Run("hidden when requires-body is false", func(t *testing.T) {
		engine := testProxyEngine(t, "[Script]\na=type=http-response,pattern=.,script-path=a.js", `
			if ("trailers" in $response || "h2_trailers" in $response) throw Error("trailers exposed without requires-body");
			$done({headers: {...$response.headers, "X-Script-Verified": "ok"}});
		`)
		resp := plugin.NewResponse(&http.Response{
			Request:    httptest.NewRequest(http.MethodGet, "https://example.com/", nil),
			StatusCode: http.StatusOK,
			Header:     http.Header{"Trailer": {"X-Upstream"}},
			Trailer:    http.Header{"X-Upstream": {"keep"}},
			Body:       io.NopCloser(strings.NewReader("hello")),
		}, engine.options.BodyMemory)
		defer resp.Close()
		if err := testProcessResponse(engine, resp, http.DefaultClient); err != nil {
			t.Fatal(err)
		}
		wire := takeTestResponse(t, resp)
		if wire.Header.Get("X-Script-Verified") != "ok" {
			t.Fatalf("script assertions did not pass: missing X-Script-Verified header (%v)", wire.Header)
		}
		if wire.Trailer.Get("X-Upstream") != "keep" {
			t.Fatalf("omitted trailers modified upstream trailers: %v", wire.Trailer)
		}
	})

	t.Run("hidden on 206 partial or unpopulated Trailer keys", func(t *testing.T) {
		engine := testProxyEngine(t, "[Script]\na=type=http-response,pattern=.,requires-body=true,script-path=a.js", `
			if ("trailers" in $response || "h2_trailers" in $response) throw Error("unpopulated trailers exposed");
			$done({headers: {...$response.headers, "X-Script-Verified": "ok"}});
		`)
		for _, tc := range []struct {
			name    string
			status  int
			trailer http.Header
		}{
			{"206-partial", http.StatusPartialContent, http.Header{"X-Range": {"val"}}},
			{"nil-trailer-values", http.StatusOK, http.Header{"X-Announced": nil}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resp := plugin.NewResponse(&http.Response{
					Request:    httptest.NewRequest(http.MethodGet, "https://example.com/", nil),
					StatusCode: tc.status,
					Header:     http.Header{"Trailer": {"X-Announced"}},
					Trailer:    tc.trailer,
					Body:       io.NopCloser(strings.NewReader("hello")),
				}, engine.options.BodyMemory)
				defer resp.Close()
				if err := testProcessResponse(engine, resp, http.DefaultClient); err != nil {
					t.Fatal(err)
				}
				wire := takeTestResponse(t, resp)
				if wire.Header.Get("X-Script-Verified") != "ok" {
					t.Fatalf("%s: script assertions did not pass: missing X-Script-Verified header (%v)", tc.name, wire.Header)
				}
			})
		}
	})

	for _, clearExpr := range []string{`{}`, `[]`} {
		t.Run("explicit empty clears upstream/"+clearExpr, func(t *testing.T) {
			engine := testProxyEngine(t, "[Script]\na=type=http-response,pattern=.,requires-body=true,script-path=a.js", fmt.Sprintf(`
				if ($response.trailers["x-upstream"] !== "drop-me") throw Error("missing upstream trailer");
				$done({trailers: %s});
			`, clearExpr))
			resp := plugin.NewResponse(&http.Response{
				Request:    httptest.NewRequest(http.MethodGet, "https://example.com/", nil),
				StatusCode: http.StatusOK,
				Header:     http.Header{"Trailer": {"X-Upstream"}},
				Trailer:    http.Header{"X-Upstream": {"drop-me"}},
				Body:       io.NopCloser(strings.NewReader("hello")),
			}, engine.options.BodyMemory)
			defer resp.Close()
			if err := testProcessResponse(engine, resp, http.DefaultClient); err != nil {
				t.Fatal(err)
			}
			wire := takeTestResponse(t, resp)
			if len(wire.Trailer) != 0 || wire.Header.Get("Trailer") != "" {
				t.Fatalf("empty trailers did not clear upstream trailers: trailer=%v header=%v", wire.Trailer, wire.Header)
			}
		})
	}

	t.Run("integration h1 and h2 standard trailers clear and replace", func(t *testing.T) {
		for _, h2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("http2=%t", h2), func(t *testing.T) {
				_, trust, dial := integrationUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/grpc")
					w.Header().Set("Trailer", "Grpc-Status")
					_, _ = io.WriteString(w, "orig")
					w.Header().Set("Grpc-Status", "7")
				}))
				engine, roots := integrationEngine(t, map[string]string{
					"http-response": `
						if ($response.trailers["grpc-status"] !== "7") throw Error("missing upstream trailers");
						if ($request.url.endsWith("/clear")) $done({body: "cleared", trailers: {}});
						else $done({body: "replaced", trailers: {"grpc-status": "0", "x-note": "ok"}});
					`,
				}, trust)
				client := integrationClient(t, engine, roots, dial, h2)

				resp, err := client.Get("https://example.com/clear")
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || string(body) != "cleared" || len(resp.Trailer) != 0 {
					t.Fatalf("clear trailers failed: body=%q trailer=%v err=%v", body, resp.Trailer, err)
				}

				resp, err = client.Get("https://example.com/replace")
				if err != nil {
					t.Fatal(err)
				}
				body, err = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || string(body) != "replaced" || resp.Trailer.Get("Grpc-Status") != "0" || resp.Trailer.Get("X-Note") != "ok" {
					t.Fatalf("replace trailers failed: body=%q trailer=%v err=%v", body, resp.Trailer, err)
				}
			})
		}
	})
}

func TestRuntimePersistentStoreJSONSerialization(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	_, err := r.Run(t.Context(), `
		const cases = [
			["plain", "plain"],
			[0, "0"],
			[42.5, "42.5"],
			[false, "false"],
			[true, "true"],
			[{a: 1, b: [true, null, "x"]}, '{"a":1,"b":[true,null,"x"]}'],
			[[1, 2, 3], "[1,2,3]"]
		];
		for (const [val, want] of cases) {
			if (!$persistentStore.write(val, "k")) throw Error("write failed for " + want);
			if ($persistentStore.read("k") !== want) throw Error("read mismatch: got " + $persistentStore.read("k") + " want " + want);
		}
		if (!$persistentStore.write(null, "k")) throw Error("delete failed");
		if ($persistentStore.read("k") !== null) throw Error("key not deleted");

		$persistentStore.write("keep", "k");
		const circular = {};
		circular.self = circular;
		for (const bad of [undefined, function f() {}, Symbol("sym"), circular, 10n]) {
			if ($persistentStore.write(bad, "k") !== false) throw Error("non-serializable write did not return false");
		}
		if ($persistentStore.read("k") !== "keep") throw Error("failed write overwrote existing value");
		$done();
	`, Invocation{})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeConsoleSafeSerialization(t *testing.T) {
	var logs []string
	r := testRuntime(t, RuntimeOptions{Logger: testSurgeLogger(func(e *log.Entry) {
		logs = append(logs, e.Level.String()+": "+e.Message)
	})})
	_, err := r.Run(t.Context(), `
		const circular = {name: "loop"};
		circular.self = circular;
		const shared = {a: 1};
		const errObj = new TypeError("boom");
		function helper() {}
		console.log({plain: [1, "a"]}, 123n, undefined, Symbol("tag"), helper, () => {});
		console.info(circular);
		console.warn(errObj);
		console.error({nested: {big: 9n, sym: Symbol("x"), fn: helper, err: new Error("inner"), loop: circular}});
		console.debug("ok", null, true);
		console.log({err: new Error("standalone"), fn: helper, sym: Symbol("solo")});
		console.log({p: shared, q: shared, big: 1n});
		$notification.post(circular, 42n, errObj);
		$done();
	`, Invocation{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 8 {
		t.Fatalf("expected 8 log entries, got %d: %v", len(logs), logs)
	}
	checks := []struct {
		index int
		want  []string
	}{
		{0, []string{`info: {"plain":[1,"a"]}`, "123n", "undefined", "Symbol(tag)", "[Function: helper]", "[Function]"}},
		{1, []string{"info:", `"name":"loop"`, "[Circular]"}},
		{2, []string{"warning:", "TypeError: boom"}},
		{3, []string{"error:", `"big":"9n"`, `"sym":"Symbol(x)"`, `"fn":"[Function: helper]"`, `"err":"Error: inner`, `"self":"[Circular]"`}},
		{4, []string{"debug: ok null true"}},
		{5, []string{"info:", `"err":"Error: standalone`, `"fn":"[Function: helper]"`, `"sym":"Symbol(solo)"`}},
		{6, []string{`info: {"p":{"a":1},"q":{"a":1},"big":"1n"}`}},
		{7, []string{"info:", "[Circular]", "42n", "TypeError: boom"}},
	}
	for _, c := range checks {
		for _, sub := range c.want {
			if !strings.Contains(logs[c.index], sub) {
				t.Errorf("log[%d] = %q, missing %q", c.index, logs[c.index], sub)
			}
		}
	}
}

func TestRuntimeTimersAndIntervals(t *testing.T) {
	t.Run("setInterval clearInterval and args", func(t *testing.T) {
		r := testRuntime(t, RuntimeOptions{})
		res, err := r.Run(t.Context(), `
			const events = [];
			setTimeout((a, b) => events.push("t:" + a + ":" + b), 1, "hi", 7);
			const cancelledTimeout = setTimeout(() => { throw Error("cancelled timeout ran"); }, 5);
			clearInterval(cancelledTimeout);
			let count = 0;
			const id = setInterval((prefix, step) => {
				count += step;
				events.push(prefix + count);
				if (count >= 3) {
					clearInterval(id);
					setTimeout(() => $done({body: events.join(",")}), 25);
				}
			}, 5, "i:", 1);
		`, Invocation{})
		if err != nil {
			t.Fatal(err)
		}
		got := string(res.Body.Bytes())
		if !strings.Contains(got, "t:hi:7") || !strings.Contains(got, "i:1,i:2,i:3") || strings.Contains(got, "i:4") {
			t.Fatalf("unexpected timer events: %q", got)
		}
	})

	t.Run("clearTimeout cancels interval and done stops active interval", func(t *testing.T) {
		r := testRuntime(t, RuntimeOptions{})
		res, err := r.Run(t.Context(), `
			const id = setInterval(() => { throw Error("cleared interval ran"); }, 2);
			clearTimeout(id);
			let ticks = 0;
			setInterval(() => {
				ticks++;
				if (ticks === 2) $done({body: "stopped:" + ticks});
			}, 2);
		`, Invocation{})
		if err != nil {
			t.Fatal(err)
		}
		if string(res.Body.Bytes()) != "stopped:2" {
			t.Fatalf("unexpected body: %q", res.Body.Bytes())
		}
	})

	t.Run("shared 64 timer limit", func(t *testing.T) {
		r := testRuntime(t, RuntimeOptions{})
		_, err := r.Run(t.Context(), `
			const ids = [];
			for (let i = 0; i < 32; i++) ids.push(setTimeout(() => {}, 10000));
			for (let i = 0; i < 32; i++) ids.push(setInterval(() => {}, 10000));
			let rejected = false;
			try { setInterval(() => {}, 10000); } catch (e) { rejected = true; }
			if (!rejected) throw Error("65th timer accepted");
			clearInterval(ids.pop());
			const extra = setInterval(() => {}, 10000);
			clearInterval(extra);
			for (const id of ids) clearTimeout(id);
			$done();
		`, Invocation{})
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("interval holds quota slot during callback", func(t *testing.T) {
		r := testRuntime(t, RuntimeOptions{})
		res, err := r.Run(t.Context(), `
			const timeouts = [];
			for (let i = 0; i < 63; i++) timeouts.push(setTimeout(() => {}, 10000));
			let ticks = 0;
			const id = setInterval(() => {
				ticks++;
				let rejected = false;
				try { setTimeout(() => {}, 10000); } catch (e) { rejected = true; }
				if (!rejected) throw Error("interval did not hold its timer quota slot during callback");
				if (ticks === 1) return; // verify interval still reschedules cleanly after caught setTimeout error
				clearInterval(id);
				// Clearing the interval inside its own callback frees the 64th slot immediately.
				const extra = setTimeout(() => {}, 10000);
				clearTimeout(extra);
				for (const t of timeouts) clearTimeout(t);
				$done({body: "quota-ok:" + ticks});
			}, 1);
		`, Invocation{})
		if err != nil {
			t.Fatal(err)
		}
		if string(res.Body.Bytes()) != "quota-ok:2" {
			t.Fatalf("unexpected body: %q", res.Body.Bytes())
		}

		// Calling $done() directly inside an interval callback at 64/64 timers completes cleanly.
		res2, err := r.Run(t.Context(), `
			for (let i = 0; i < 63; i++) setTimeout(() => {}, 10000);
			setInterval(() => {
				let rejected = false;
				try { setTimeout(() => {}, 10000); } catch (e) { rejected = true; }
				if (!rejected) throw Error("interval did not hold quota slot");
				$done({body: "done-in-interval"});
			}, 1);
		`, Invocation{})
		if err != nil {
			t.Fatal(err)
		}
		if string(res2.Body.Bytes()) != "done-in-interval" {
			t.Fatalf("unexpected body: %q", res2.Body.Bytes())
		}
	})

	t.Run("zero-delay interval respects timeout", func(t *testing.T) {
		r := testRuntime(t, RuntimeOptions{Timeout: 40 * time.Millisecond})
		start := time.Now()
		_, err := r.Run(t.Context(), `setInterval(() => {}, 0);`, Invocation{})
		if err == nil || time.Since(start) > time.Second {
			t.Fatalf("0ms interval did not respect timeout: err=%v elapsed=%v", err, time.Since(start))
		}
	})
}

func TestRuntimeWebCrypto(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	_, err := r.Run(t.Context(), `
		function toHex(buf) {
			return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
		}
		function fromHex(hex) {
			const out = new Uint8Array(hex.length / 2);
			for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
			return out;
		}
		async function expectReject(promise, name) {
			let err = null;
			try { await promise; } catch (e) { err = e; }
			if (!err) throw Error("expected rejection " + name);
			if (name && err.name !== name) throw Error("expected " + name + ", got " + err.name + ": " + err.message);
		}
		function expectThrow(fn, name) {
			let err = null;
			try { fn(); } catch (e) { err = e; }
			if (!err) throw Error("expected throw " + name);
			if (name && err.name !== name) throw Error("expected " + name + ", got " + err.name + ": " + err.message);
		}

		(async () => {
			// 1. getRandomValues
			for (const Ctor of [Int8Array, Uint8Array, Uint8ClampedArray, Int16Array, Uint16Array, Int32Array, Uint32Array, BigInt64Array, BigUint64Array]) {
				const arr = new Ctor(8);
				const ret = crypto.getRandomValues(arr);
				if (ret !== arr) throw Error("getRandomValues did not return same view for " + Ctor.name);
			}
			const backing = new Uint8Array(10);
			backing.fill(0xAA);
			const sub = backing.subarray(2, 8);
			crypto.getRandomValues(sub);
			if (backing[0] !== 0xAA || backing[1] !== 0xAA || backing[8] !== 0xAA || backing[9] !== 0xAA) {
				throw Error("getRandomValues wrote outside subarray");
			}
			const maxBuf = new Uint8Array(65536);
			crypto.getRandomValues(maxBuf);
			expectThrow(() => crypto.getRandomValues(new Uint8Array(65537)), "QuotaExceededError");
			expectThrow(() => crypto.getRandomValues(new Float32Array(4)), "TypeMismatchError");
			expectThrow(() => crypto.getRandomValues(new Float64Array(4)), "TypeMismatchError");
			expectThrow(() => crypto.getRandomValues(new DataView(new ArrayBuffer(8))), "TypeMismatchError");
			expectThrow(() => crypto.getRandomValues({}), "TypeError");

			// 2. randomUUID
			const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
			const u1 = crypto.randomUUID();
			const u2 = crypto.randomUUID();
			if (!uuidRe.test(u1) || !uuidRe.test(u2) || u1 === u2) throw Error("invalid randomUUID: " + u1 + " / " + u2);

			// 3. subtle.digest (NIST test vectors for "abc")
			const abc = new TextEncoder().encode("abc");
			const digestVectors = [
				["SHA-1", "a9993e364706816aba3e25717850c26c9cd0d89d"],
				["SHA-256", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
				[{name: "sha-384"}, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"],
				["SHA-512", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"]
			];
			for (const [alg, want] of digestVectors) {
				const out = await crypto.subtle.digest(alg, abc);
				if (!(out instanceof ArrayBuffer)) throw Error("digest did not return ArrayBuffer");
				if (toHex(out) !== want) throw Error("digest mismatch for " + JSON.stringify(alg) + ": " + toHex(out));
			}
			// Non-zero byteOffset subarray + DataView
			const padded = new Uint8Array([0, 97, 98, 99, 0]);
			const subDigest = await crypto.subtle.digest("SHA-256", padded.subarray(1, 4));
			if (toHex(subDigest) !== digestVectors[1][1]) throw Error("subarray digest mismatch");
			const dvDigest = await crypto.subtle.digest("SHA-256", new DataView(padded.buffer, 1, 3));
			if (toHex(dvDigest) !== digestVectors[1][1]) throw Error("DataView digest mismatch");
			await expectReject(crypto.subtle.digest("MD5", abc), "NotSupportedError");

			// 4. HMAC importKey / sign / verify (RFC 4231 test case 2)
			const hmacKeyData = new TextEncoder().encode("Jefe");
			const hmacMsg = new TextEncoder().encode("what do ya want for nothing?");
			const hmacVectors = [
				["SHA-1", "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"],
				["SHA-256", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"],
				["SHA-384", "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"],
				["SHA-512", "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"]
			];
			for (const [hash, want] of hmacVectors) {
				const key = await crypto.subtle.importKey("raw", hmacKeyData, {name: "HMAC", hash}, false, ["sign", "verify"]);
				if (key.type !== "secret" || key.extractable !== false || key.algorithm.name !== "HMAC" || key.algorithm.hash.name !== hash) {
					throw Error("unexpected CryptoKey metadata");
				}
				const sig = await crypto.subtle.sign("HMAC", key, hmacMsg);
				if (!(sig instanceof ArrayBuffer) || toHex(sig) !== want) throw Error("HMAC " + hash + " mismatch: " + toHex(sig));
				if (await crypto.subtle.verify("HMAC", key, sig, hmacMsg) !== true) throw Error("HMAC verify valid failed");
				const badSig = new Uint8Array(sig.slice(0));
				badSig[0] ^= 0xFF;
				if (await crypto.subtle.verify("HMAC", key, badSig, hmacMsg) !== false) throw Error("HMAC verify accepted tampered sig");
				if (await crypto.subtle.verify("HMAC", key, sig, abc) !== false) throw Error("HMAC verify accepted tampered msg");
			}
			const signOnlyKey = await crypto.subtle.importKey("raw", hmacKeyData, {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);
			await expectReject(crypto.subtle.verify("HMAC", signOnlyKey, new Uint8Array(32), hmacMsg), "InvalidAccessError");
			await expectReject(crypto.subtle.importKey("raw", new Uint8Array(0), {name: "HMAC", hash: "SHA-256"}, false, ["sign"]), "DataError");
			await expectReject(crypto.subtle.importKey("jwk", hmacKeyData, {name: "HMAC", hash: "SHA-256"}, false, ["sign"]), "NotSupportedError");

			// Non-byte-aligned HMAC key length clears trailing unused bits without mutating caller buffer.
			const kFF = new Uint8Array([0xFF]);
			const k80 = new Uint8Array([0x80]);
			const k7F = new Uint8Array([0x7F]);
			const k00 = new Uint8Array([0x00]);
			const hkFF = await crypto.subtle.importKey("raw", kFF, {name: "HMAC", hash: "SHA-256", length: 1}, false, ["sign", "verify"]);
			const hk80 = await crypto.subtle.importKey("raw", k80, {name: "HMAC", hash: "SHA-256", length: 1}, false, ["sign", "verify"]);
			const hk7F = await crypto.subtle.importKey("raw", k7F, {name: "HMAC", hash: "SHA-256", length: 1}, false, ["sign"]);
			const hk00 = await crypto.subtle.importKey("raw", k00, {name: "HMAC", hash: "SHA-256", length: 1}, false, ["sign"]);
			if (kFF[0] !== 0xFF || k7F[0] !== 0x7F) throw Error("importKey mutated caller buffer");
			const sigFF = await crypto.subtle.sign("HMAC", hkFF, abc);
			const sig80 = await crypto.subtle.sign("HMAC", hk80, abc);
			const sig7F = await crypto.subtle.sign("HMAC", hk7F, abc);
			const sig00 = await crypto.subtle.sign("HMAC", hk00, abc);
			if (toHex(sigFF) !== toHex(sig80)) throw Error("length:1 0xFF and 0x80 HMAC signatures differ: " + toHex(sigFF) + " vs " + toHex(sig80));
			if (await crypto.subtle.verify("HMAC", hkFF, sig80, abc) !== true) throw Error("length:1 cross-verify failed");
			if (toHex(sig7F) !== toHex(sig00)) throw Error("length:1 0x7F and 0x00 HMAC signatures differ");
			if (toHex(sigFF) === toHex(sig00)) throw Error("length:1 distinct MSB keys collided");

			// 5. AES-GCM (128, 192, 256-bit keys, AAD, custom tagLength, tampering)
			for (const bits of [128, 192, 256]) {
				const rawKey = crypto.getRandomValues(new Uint8Array(bits / 8));
				const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["encrypt", "decrypt"]);
				if (key.algorithm.name !== "AES-GCM" || key.algorithm.length !== bits) throw Error("AES-GCM key metadata");
				const iv = crypto.getRandomValues(new Uint8Array(12));
				const aad = new TextEncoder().encode("header-aad");
				for (const text of ["", "hello world", "你好世界🚀".repeat(50)]) {
					const plain = new TextEncoder().encode(text);
					for (const tagLength of [undefined, 96, 128]) {
						const params = tagLength ? {name: "AES-GCM", iv, additionalData: aad, tagLength} : {name: "AES-GCM", iv, additionalData: aad};
						const ct = await crypto.subtle.encrypt(params, key, plain);
						if (!(ct instanceof ArrayBuffer)) throw Error("AES-GCM encrypt not ArrayBuffer");
						const pt = await crypto.subtle.decrypt(params, key, ct);
						if (new TextDecoder().decode(pt) !== text) throw Error("AES-GCM roundtrip mismatch");
						const tampered = new Uint8Array(ct.slice(0));
						tampered[tampered.length - 1] ^= 0x01;
						await expectReject(crypto.subtle.decrypt(params, key, tampered), "OperationError");
						await expectReject(crypto.subtle.decrypt({...params, additionalData: new Uint8Array([1])}, key, ct), "OperationError");
					}
				}
				await expectReject(crypto.subtle.encrypt({name: "AES-GCM", iv: new Uint8Array(0)}, key, abc), "OperationError");
				await expectReject(crypto.subtle.encrypt({name: "AES-GCM", iv, tagLength: 0}, key, abc), "OperationError");
				await expectReject(crypto.subtle.encrypt({name: "AES-GCM", iv, tagLength: null}, key, abc), "OperationError");
				await expectReject(crypto.subtle.encrypt({name: "AES-GCM", iv, tagLength: 64}, key, abc), "NotSupportedError");
				await expectReject(crypto.subtle.encrypt({name: "AES-GCM", iv, tagLength: 100}, key, abc), "OperationError");
			}
			await expectReject(crypto.subtle.importKey("raw", new Uint8Array(15), "AES-GCM", false, ["encrypt"]), "DataError");

			// 6. AES-CBC (128, 192, 256-bit keys, PKCS#7 padding edge cases)
			for (const bits of [128, 192, 256]) {
				const rawKey = crypto.getRandomValues(new Uint8Array(bits / 8));
				const key = await crypto.subtle.importKey("raw", rawKey, {name: "AES-CBC"}, false, ["encrypt", "decrypt"]);
				const iv = crypto.getRandomValues(new Uint8Array(16));
				for (const len of [0, 1, 15, 16, 17, 32, 63]) {
					const plain = crypto.getRandomValues(new Uint8Array(len));
					const ct = await crypto.subtle.encrypt({name: "AES-CBC", iv}, key, plain);
					if (ct.byteLength !== len + (16 - (len % 16))) throw Error("unexpected AES-CBC padded length");
					const pt = await crypto.subtle.decrypt({name: "AES-CBC", iv}, key, ct);
					if (toHex(pt) !== toHex(plain)) throw Error("AES-CBC roundtrip mismatch for len=" + len);
				}
				const ct = await crypto.subtle.encrypt({name: "AES-CBC", iv}, key, abc);
				const badIV = new Uint8Array(iv);
				badIV[15] ^= 13; // "abc" (3 bytes) has 13 bytes of 0x0d PKCS#7 padding -> decrypted last byte is deterministically 0x00
				await expectReject(crypto.subtle.decrypt({name: "AES-CBC", iv: badIV}, key, ct), "OperationError");
				await expectReject(crypto.subtle.encrypt({name: "AES-CBC", iv: new Uint8Array(12)}, key, abc), "OperationError");
				await expectReject(crypto.subtle.decrypt({name: "AES-CBC", iv}, key, new Uint8Array(15)), "OperationError");
				// Wrong algorithm key mismatch
				await expectReject(crypto.subtle.encrypt({name: "AES-GCM", iv: new Uint8Array(12)}, key, abc), "InvalidAccessError");
			}
			$done();
		})().catch(e => { setTimeout(() => { throw e; }, 0); });
	`, Invocation{})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeGenericDoneOutput(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	cases := []struct {
		name      string
		script    string
		want      string
		truncated bool
	}{
		{"string", `$done("hello\nworld");`, "hello\nworld", false},
		{"object", `$done({ok: true, count: 3});`, `{"ok":true,"count":3}`, false},
		{"array", `$done([1, "two", false]);`, `[1,"two",false]`, false},
		{"number", `$done(42);`, "42", false},
		{"undefined", `$done();`, "", false},
		{"circular", `const a = {}; a.self = a; $done(a);`, "", false},
		{"truncated", `$done("界".repeat(2000));`, strings.Repeat("界", maxTaskOutputBytes/3), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := r.Run(t.Context(), tc.script, Invocation{ScriptType: "generic"})
			if err != nil {
				t.Fatal(err)
			}
			if res.Output != tc.want || res.OutputTruncated != tc.truncated {
				t.Fatalf("output=(%q, trunc=%t), want (%q, trunc=%t)", res.Output, res.OutputTruncated, tc.want, tc.truncated)
			}
			if !utf8.ValidString(res.Output) || len(res.Output) > maxTaskOutputBytes {
				t.Fatalf("invalid or oversized output: len=%d valid=%t", len(res.Output), utf8.ValidString(res.Output))
			}
		})
	}
	res, err := r.Run(t.Context(), `$done({ignored: true});`, Invocation{ScriptType: "cron"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Output != "" || res.OutputTruncated {
		t.Fatalf("cron surfaced output: %+v", res)
	}
}

func TestGenericDoneOutputStatusAndTruncation(t *testing.T) {
	runtimeFakeClockTest(t, func(t *testing.T) {
		m := cronModule(t, `[Script]
str=type=generic,script-path=str.js
obj=type=generic,script-path=obj.js
big=type=generic,script-path=big.js
empty=type=generic,script-path=empty.js
fail=type=generic,script-path=fail.js
cronjob=type=cron,cronexp="* * * * *",script-path=cron.js`)
		m.Name = "tools"
		e := cronTestEngine(t, m, map[string]string{
			"str":     `$done("hello\nworld");`,
			"obj":     `$done({ok: true, count: 3});`,
			"big":     `$done("界".repeat(2000));`,
			"empty":   `$done();`,
			"fail":    `if ($persistentStore.read("fail")) throw Error("boom"); $done({ok: true});`,
			"cronjob": `$done({ignored: true});`,
		}, 2)
		host := startCronTestHost(t, e, http.DefaultClient)

		runAndWait := func(script string, index int) surgeapi.ScriptTaskStatus {
			t.Helper()
			accepted, err := triggerTestScript(t.Context(), host, "test", surgeapi.ScriptRunRequest{Script: script})
			if err != nil {
				t.Fatalf("trigger %s: %v", script, err)
			}
			if accepted.Status.LastOutput != "" || accepted.Status.LastOutputTruncated {
				t.Fatalf("acceptance snapshot leaked previous output: %+v", accepted.Status)
			}
			synctest.Wait()
			return cronStatus(t, e, index)
		}

		if st := runAndWait("str", 0); st.LastOutput != "hello\nworld" || st.LastOutputTruncated {
			t.Fatalf("string output = %+v", st)
		}
		if st := runAndWait("obj", 1); st.LastOutput != `{"ok":true,"count":3}` || st.LastOutputTruncated {
			t.Fatalf("object output = %+v", st)
		}
		if st := runAndWait("big", 2); len(st.LastOutput) > maxTaskOutputBytes || !utf8.ValidString(st.LastOutput) || !st.LastOutputTruncated {
			t.Fatalf("truncated output = len=%d valid=%t trunc=%t", len(st.LastOutput), utf8.ValidString(st.LastOutput), st.LastOutputTruncated)
		}
		if st := runAndWait("empty", 3); st.LastOutput != "" || st.LastOutputTruncated {
			t.Fatalf("empty output = %+v", st)
		}
		if st := runAndWait("fail", 4); st.LastOutput != `{"ok":true}` {
			t.Fatalf("initial success output = %+v", st)
		}
		if !e.options.Runtime.data.write(t.Context(), testLocalScope, "fail", "1", false) {
			t.Fatal("store write failed")
		}
		if st := runAndWait("fail", 4); st.LastResult != "failed" || st.LastOutput != "" || st.LastOutputTruncated {
			t.Fatalf("failed run kept stale output: %+v", st)
		}
		if st := runAndWait("cronjob", 5); st.LastResult != "success" || st.LastOutput != "" || st.LastOutputTruncated {
			t.Fatalf("cron task surfaced output: %+v", st)
		}
	})
}

type stubGeoIPRecord struct {
	country string
	asn     uint32
	org     string
}

type stubGeoIPService struct {
	records map[netip.Addr]stubGeoIPRecord
}

func (s stubGeoIPService) LookupCountry(_ context.Context, addr netip.Addr) string {
	return strings.ToUpper(s.records[addr.Unmap()].country)
}

func (s stubGeoIPService) LookupASN(_ context.Context, addr netip.Addr) (uint32, string) {
	rec := s.records[addr.Unmap()]
	return rec.asn, rec.org
}

func TestRuntimeUtilsGeoIP(t *testing.T) {
	geo := stubGeoIPService{records: map[netip.Addr]stubGeoIPRecord{
		netip.MustParseAddr("1.1.1.1"):              {country: "us", asn: 13335, org: "Cloudflare, Inc."},
		netip.MustParseAddr("2606:4700:4700::1111"): {country: "AU", asn: 13335, org: "Cloudflare, Inc."},
	}}
	r := testRuntime(t, RuntimeOptions{GeoIP: geo})
	_, err := r.Run(t.Context(), `
		if ($utils.geoip("1.1.1.1") !== "US") throw Error("v4 country: " + $utils.geoip("1.1.1.1"));
		if ($utils.ipasn("1.1.1.1") !== 13335 || typeof $utils.ipasn("1.1.1.1") !== "number") throw Error("v4 asn");
		if ($utils.ipaso("1.1.1.1") !== "Cloudflare, Inc.") throw Error("v4 aso");

		if ($utils.geoip("2606:4700:4700::1111") !== "AU") throw Error("v6 country");
		if ($utils.ipasn("::ffff:1.1.1.1") !== 13335) throw Error("v4-mapped v6 asn");
		if ($utils.ipaso(" 1.1.1.1 ") !== "Cloudflare, Inc.") throw Error("trimmed ip aso");

		for (const bad of ["192.168.1.1", "not-an-ip", "", null, undefined, 123, {}]) {
			if ($utils.geoip(bad) !== null) throw Error("geoip non-null for " + String(bad));
			if ($utils.ipasn(bad) !== null) throw Error("ipasn non-null for " + String(bad));
			if ($utils.ipaso(bad) !== null) throw Error("ipaso non-null for " + String(bad));
		}
		$done();
	`, Invocation{})
	if err != nil {
		t.Fatal(err)
	}

	nilRuntime := testRuntime(t, RuntimeOptions{})
	_, err = nilRuntime.Run(t.Context(), `
		if ($utils.geoip("1.1.1.1") !== null || $utils.ipasn("1.1.1.1") !== null || $utils.ipaso("1.1.1.1") !== null) {
			throw Error("nil GeoIPService returned non-null");
		}
		$done();
	`, Invocation{})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeLazyFeatureLoading(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	_, err := r.Run(t.Context(), `
		for (const hidden of ["__daeHost", "__daeHostBin", "__daeInput", "__daeLoad", "__daeRequestBody", "__daeResponseBody", "__daeInstallWeb", "__daeInstallFetch", "__daeInstallCrypto"]) {
			if (hidden in globalThis) throw Error("internal global leaked: " + hidden);
		}
		// Overriding one lazy global before load must work cleanly.
		const custom = { custom: true };
		globalThis.DOMParser = custom;
		if (globalThis.DOMParser !== custom) throw Error("lazy setter override failed");
		Object.defineProperty(globalThis, "URLSearchParams", {value: custom});
		// Accessing another member of the group loads web features cleanly.
		const u = new URL("https://example.test/p?a=1&b=2");
		if (u.pathname !== "/p" || u.searchParams.get("b") !== "2") throw Error("lazy web load failed");
		if (DOMParser !== custom || URLSearchParams !== custom) throw Error("lazy web load replaced a script global");
		delete globalThis.Request;
		if (typeof fetch !== "function" || typeof Headers !== "function") throw Error("lazy fetch load failed");
		if ("Request" in globalThis) throw Error("lazy fetch load restored a deleted global");
		if (typeof crypto !== "object" || typeof crypto.subtle.digest !== "function") throw Error("lazy crypto load failed");
		if (Object.getOwnPropertyDescriptor(globalThis, "crypto").writable) throw Error("crypto is writable");
		for (const hidden of ["__daeInstallWeb", "__daeInstallFetch", "__daeInstallCrypto"]) {
			if (hidden in globalThis) throw Error("installer leaked after lazy load: " + hidden);
		}
		$done();
	`, Invocation{})
	if err != nil {
		t.Fatal(err)
	}
}

type blockingGeoIPService struct{ started chan struct{} }

func (s blockingGeoIPService) LookupCountry(ctx context.Context, _ netip.Addr) string {
	close(s.started)
	<-ctx.Done()
	return ""
}

func (s blockingGeoIPService) LookupASN(ctx context.Context, addr netip.Addr) (uint32, string) {
	return 0, s.LookupCountry(ctx, addr)
}

func TestGeoIPHostCallsUseExecutionContext(t *testing.T) {
	for _, method := range []string{"geoip", "ipasn", "ipaso"} {
		t.Run(method, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				started := make(chan struct{})
				execution := scriptExecution{
					ctx:     ctx,
					runtime: &Runtime{opts: RuntimeOptions{GeoIP: blockingGeoIPService{started: started}}},
				}
				done := make(chan error, 1)
				go func() {
					_, err := execution.hostCall([]string{method, "1.1.1.1"})
					done <- err
				}()
				<-started
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatalf("host call returned %v, want context.Canceled", err)
				}
			})
		})
	}
}

type policyAndInsecureTransport struct {
	secure   http.RoundTripper
	insecure http.RoundTripper
	policies []string
	used     []string
}

func (t *policyAndInsecureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.used = append(t.used, "secure")
	return t.secure.RoundTrip(r)
}

func (t *policyAndInsecureTransport) RoundTripPolicy(r *http.Request, policy string) (*http.Response, error) {
	t.policies = append(t.policies, policy)
	if plugin.HTTPInsecure(r.Context()) {
		t.used = append(t.used, "policy+insecure")
		return t.insecure.RoundTrip(r)
	}
	t.used = append(t.used, "policy+secure")
	return t.secure.RoundTrip(r)
}

func (t *policyAndInsecureTransport) RoundTripInsecure(r *http.Request) (*http.Response, error) {
	t.used = append(t.used, "insecure")
	return t.insecure.RoundTrip(r)
}

func TestConfigAllowInsecureAndRuntimeHTTPInsecure(t *testing.T) {
	sections, err := config_parser.Parse(`surge { module { 'file:m.sgmodule' } }`)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := ParseConfig(sections[0])
	if err != nil || conf.AllowInsecure {
		t.Fatalf("default allow_insecure: %+v %v", conf, err)
	}
	sections, err = config_parser.Parse(`surge { module { 'file:m.sgmodule' } allow_insecure: true }`)
	if err != nil {
		t.Fatal(err)
	}
	conf, err = ParseConfig(sections[0])
	if err != nil || !conf.AllowInsecure {
		t.Fatalf("allow_insecure true: %+v %v", conf, err)
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "self-signed-ok")
	}))
	defer server.Close()

	secureTransport := http.DefaultTransport.(*http.Transport).Clone()
	defer secureTransport.CloseIdleConnections()
	insecureTransport := secureTransport.Clone()
	insecureTransport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	defer insecureTransport.CloseIdleConnections()

	tr := &policyAndInsecureTransport{secure: secureTransport, insecure: insecureTransport}
	client := &http.Client{Transport: tr}

	// Disabled instance rejects insecure: true immediately.
	rDisabled := testRuntime(t, RuntimeOptions{AllowInsecure: false})
	_, err = rDisabled.Run(t.Context(), fmt.Sprintf(`
		let rejected = false;
		try { $httpClient.get({url: %q, insecure: true}, () => {}); }
		catch (e) { rejected = e instanceof TypeError; }
		if (!rejected) throw Error("insecure accepted while disabled");
		$done();
	`, server.URL), Invocation{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}

	// Enabled instance allows insecure: true (standalone and composed with policy) while keeping default strict.
	rEnabled := testRuntime(t, RuntimeOptions{AllowInsecure: true})
	_, err = rEnabled.Run(t.Context(), fmt.Sprintf(`
		const url = %q;
		const call = opts => new Promise(resolve => $httpClient.get({url, ...opts}, (error, resp, data) => resolve({error, resp, data})));
		(async () => {
			const strict = await call({});
			if (!strict.error) throw Error("default call skipped TLS verification");
			const direct = await call({insecure: true});
			if (direct.error || direct.data !== "self-signed-ok") throw Error("insecure call failed: " + direct.error);
			const policied = await call({insecure: true, policy: "proxy"});
			if (policied.error || policied.data !== "self-signed-ok") throw Error("policy+insecure failed: " + policied.error);
			$done();
		})();
	`, server.URL), Invocation{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(tr.policies, []string{"proxy"}) || !reflect.DeepEqual(tr.used, []string{"secure", "insecure", "policy+insecure"}) {
		t.Fatalf("unexpected transport calls: policies=%v used=%v", tr.policies, tr.used)
	}

	// Plain client lacking plugin.InsecureTransport fails loudly.
	plainClient := &http.Client{Transport: secureTransport}
	_, err = rEnabled.Run(t.Context(), fmt.Sprintf(`
		$httpClient.get({url: %q, insecure: true}, (error) => {
			if (typeof error !== "string" || !error.includes("does not support insecure TLS")) {
				throw Error("expected unsupported insecure error, got: " + error);
			}
			$done();
		});
	`, server.URL), Invocation{HTTPClient: plainClient})
	if err != nil {
		t.Fatal(err)
	}

	// End-to-end integration with real mitm.Host.RoutedHTTPClient (strict verification vs insecure: true).
	_, _, dial := integrationUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "mitm-self-signed-ok")
	}))
	host, err := mitm.New(mitm.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	routedClient, closeRouted := host.RoutedHTTPClient(testUpstream(dial))
	defer closeRouted()
	_, err = rEnabled.Run(t.Context(), `
		const call = opts => new Promise(resolve => $httpClient.get({url: "https://example.com/check", ...opts}, (error, resp, data) => resolve({error, resp, data})));
		(async () => {
			const strict = await call({});
			if (!strict.error) throw Error("strict call accepted untrusted cert");
			const insecure = await call({insecure: true});
			if (insecure.error || insecure.data !== "mitm-self-signed-ok") throw Error("mitm insecure failed: " + insecure.error);
			const strictAgain = await call({});
			if (!strictAgain.error) throw Error("insecure connection leaked into strict pool");
			$done();
		})().catch(e => { setTimeout(() => { throw e; }, 0); });
	`, Invocation{HTTPClient: routedClient})
	if err != nil {
		t.Fatal(err)
	}
}
