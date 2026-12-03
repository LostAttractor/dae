// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"testing"
	"time"
)

func TestRecentRowsWrapAndUpdate(t *testing.T) {
	type item struct {
		id    string
		value int
	}
	rows := newRecentRows(3, func(row item) string { return row.id }, func(item) time.Time { return time.Time{} })
	rows.reset([]item{{id: "b"}, {id: "a"}})
	for _, id := range []string{"c", "d", "e"} {
		rows.put(item{id: id}, time.Time{})
	}
	if rows.put(item{"d", 42}, time.Time{}) {
		t.Fatal("update inserted a duplicate row")
	}
	for i, want := range []item{{"e", 0}, {"d", 42}, {"c", 0}} {
		if pos, ok := rows.position(want.id); !ok || pos != i || rows.at(i) != want {
			t.Fatalf("position %d: got %+v, index returned (%d, %v), want %+v", i, rows.at(i), pos, ok, want)
		}
	}
	if _, ok := rows.position("b"); ok {
		t.Fatal("evicted row still indexed")
	}
	rows.reset(nil)
	if len(rows.rows) != 0 || len(rows.slots) != 0 {
		t.Fatal("cleared history retained entries")
	}
}
