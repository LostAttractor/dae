// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"strings"
	"testing"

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
