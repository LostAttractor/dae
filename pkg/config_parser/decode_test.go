// SPDX-License-Identifier: AGPL-3.0-only

package config_parser

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestFuzzyDecodeBasics(t *testing.T) {
	var i int
	if !FuzzyDecode(&i, "-0x2a") || i != -42 {
		t.Fatalf("int = %d", i)
	}
	var u uint16
	if !FuzzyDecode(&u, "65535") || u != 65535 {
		t.Fatalf("uint16 = %d", u)
	}
	var b bool
	if !FuzzyDecode(&b, "yes") || !b {
		t.Fatalf("bool = %v", b)
	}
	var d time.Duration
	if !FuzzyDecode(&d, "1h30m") || d != 90*time.Minute {
		t.Fatalf("duration = %v", d)
	}
	var list []string
	if !FuzzyDecode(&list, "a,b") || !slices.Equal(list, []string{"a", "b"}) {
		t.Fatalf("list = %v", list)
	}
	if !FuzzyDecode(&list, "") || list != nil {
		t.Fatalf("empty list = %#v, want nil", list)
	}
	var durations []time.Duration
	if !FuzzyDecode(&durations, "5s") || !reflect.DeepEqual(durations, []time.Duration{5 * time.Second}) {
		t.Fatalf("durations = %v", durations)
	}
	if FuzzyDecode(nil, "1") || FuzzyDecode((*int)(nil), "1") || FuzzyDecode(1, "1") {
		t.Fatal("accepted invalid destination")
	}
}
