// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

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

func TestRuntimeLazyFeatureLoading(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	_, err := r.Run(t.Context(), `
		for (const hidden of ["__daeHost", "__daeHostBin", "__daeInput", "__daeLoad", "__daeRequestBody", "__daeResponseBody", "__daeInstallWeb", "__daeInstallFetch"]) {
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
		for (const hidden of ["__daeInstallWeb", "__daeInstallFetch"]) {
			if (hidden in globalThis) throw Error("installer leaked after lazy load: " + hidden);
		}
		$done();
	`, Invocation{})
	if err != nil {
		t.Fatal(err)
	}
}
