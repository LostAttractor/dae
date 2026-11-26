// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"testing"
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
