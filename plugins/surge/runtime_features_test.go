// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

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
