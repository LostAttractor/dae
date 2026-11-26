// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import "testing"

func TestPayloadCheck(t *testing.T) {
	check := payloadCheck{expected: []byte("abcd")}
	if n, err := check.Write([]byte("ab")); err != nil || n != 2 {
		t.Fatalf("first chunk wrote %d bytes, %v", n, err)
	}
	if err := check.complete(); err == nil {
		t.Fatal("accepted a truncated payload")
	}
	for _, wrong := range []string{"cx", "cde"} {
		if n, err := check.Write([]byte(wrong)); err == nil || n != 0 {
			t.Fatalf("invalid chunk %q wrote %d bytes, %v", wrong, n, err)
		}
	}
	if n, err := check.Write([]byte("cd")); err != nil || n != 2 {
		t.Fatalf("final chunk wrote %d bytes, %v", n, err)
	}
	if err := check.complete(); err != nil {
		t.Fatal(err)
	}
}
