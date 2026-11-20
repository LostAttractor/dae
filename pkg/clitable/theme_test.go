// SPDX-License-Identifier: AGPL-3.0-only

package clitable

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

func TestNewThemeAndPlainTheme(t *testing.T) {
	t.Setenv("FORCE_COLOR", "")
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	var buf bytes.Buffer
	theme, err := NewTheme(&buf, "")
	if err != nil || theme.Color || theme.Width != 0 {
		t.Fatalf("NewTheme(empty) = (%+v, %v), want plain width 0", theme, err)
	}
	theme, err = NewTheme(&buf, "always")
	if err != nil || !theme.Color {
		t.Fatalf("NewTheme(always) = (%+v, %v), want color enabled", theme, err)
	}
	if _, err := NewTheme(&buf, "bogus"); err == nil {
		t.Fatal("expected error for invalid color mode")
	}

	plain := PlainTheme(80)
	if plain.Color || plain.Width != 80 {
		t.Fatalf("PlainTheme(80) = %+v", plain)
	}
	if got := plain.OK("ok"); got != "ok" || strings.Contains(got, "\x1b") {
		t.Fatalf("PlainTheme emitted ANSI: %q", got)
	}
}

func TestThemeStylingAndLayoutMethods(t *testing.T) {
	colored := Theme{Width: 40, Color: true}
	if colored.Bold("") != "" || colored.Style("x") != "x" {
		t.Fatal("empty string or empty colors should be unchanged")
	}
	for name, got := range map[string]string{
		"Bold":      colored.Bold("b"),
		"Dim":       colored.Dim("d"),
		"OK":        colored.OK("ok"),
		"Warn":      colored.Warn("w"),
		"Error":     colored.Error("e"),
		"Accent":    colored.Accent("a"),
		"Highlight": colored.Highlight("h"),
	} {
		if !strings.Contains(got, "\x1b[") {
			t.Fatalf("%s did not emit ANSI: %q", name, got)
		}
	}

	sec := colored.Section("Overview")
	if text.StringWidthWithoutEscSequences(sec) != 40 || !strings.Contains(sec, "\x1b[1mOverview\x1b[0m") {
		t.Fatalf("Section = %q", sec)
	}

	kv := PlainTheme(0).KV([][2]string{{"Name", "dae"}, {"Not after:", "2030"}})
	if kv != "Name:       dae\nNot after:  2030" {
		t.Fatalf("KV = %q", kv)
	}
	if PlainTheme(0).KV(nil) != "" {
		t.Fatal("empty KV should be empty")
	}

	tbl := colored.Table(table.Row{"K", "V"}, []table.Row{{"a", colored.OK("ok")}})
	if !strings.Contains(tbl, "\x1b[32mok\x1b[0m") {
		t.Fatalf("Table lost ANSI: %q", tbl)
	}

	cols := []Column{
		{Header: "NAME", Align: text.AlignLeft, MinWidth: 8},
		{Header: "EXTRA", Align: text.AlignLeft, DropGroup: 1},
		{Header: "VAL", Align: text.AlignLeft},
	}
	rows := []table.Row{{"long-item-name", "optional-column-text", "123"}}
	narrow := PlainTheme(24)
	layout := narrow.LayoutAdaptive(cols, rows)
	if !layout.Dropped[1] {
		t.Fatalf("LayoutAdaptive did not drop optional column: %+v", layout)
	}
	if got := narrow.AdaptiveTable(cols, rows); strings.Contains(got, "EXTRA") {
		t.Fatalf("AdaptiveTable retained dropped column:\n%s", got)
	}
	if parts := narrow.WrapParts("p: ", "   ", []string{"alpha", "beta", "gamma", "delta"}, " · ", nil); len(parts) < 2 {
		t.Fatalf("WrapParts did not wrap: %v", parts)
	}
	if lines := narrow.WrapText("  ", "msg: ", "one two three four five six", nil, nil); len(lines) < 2 {
		t.Fatalf("WrapText did not wrap: %v", lines)
	}
}
