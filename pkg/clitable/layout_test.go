// SPDX-License-Identifier: AGPL-3.0-only

package clitable

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

func TestColorEnabledAndTerminalWidth(t *testing.T) {
	var buf bytes.Buffer
	if w := terminalWidth(&buf); w != 0 {
		t.Fatalf("terminalWidth(buffer) = %d, want 0", w)
	}

	t.Setenv("FORCE_COLOR", "")
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	if on, err := colorEnabled(&buf, "always"); err != nil || !on {
		t.Fatalf("always = (%v, %v), want (true, nil)", on, err)
	}
	if on, err := colorEnabled(&buf, "never"); err != nil || on {
		t.Fatalf("never = (%v, %v), want (false, nil)", on, err)
	}
	if on, err := colorEnabled(&buf, "auto"); err != nil || on {
		t.Fatalf("auto non-TTY = (%v, %v), want (false, nil)", on, err)
	}
	if _, err := colorEnabled(&buf, "bogus"); err == nil {
		t.Fatal("expected error for invalid color mode")
	}

	t.Setenv("FORCE_COLOR", "1")
	if on, err := colorEnabled(&buf, "auto"); err != nil || !on {
		t.Fatalf("auto with FORCE_COLOR=1 = (%v, %v), want (true, nil)", on, err)
	}
	t.Setenv("FORCE_COLOR", "0")
	t.Setenv("NO_COLOR", "1")
	if on, err := colorEnabled(&buf, "auto"); err != nil || on {
		t.Fatalf("auto with NO_COLOR=1 = (%v, %v), want (false, nil)", on, err)
	}

	// Verify NO_COLOR and TERM=dumb actually suppress color on a TTY writer.
	prevTTY := isTerminal
	isTerminal = func(int) bool { return true }
	t.Cleanup(func() { isTerminal = prevTTY })
	tty := fakeTTY{}

	t.Setenv("FORCE_COLOR", "")
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	if on, err := colorEnabled(tty, "auto"); err != nil || !on {
		t.Fatalf("auto on TTY = (%v, %v), want (true, nil)", on, err)
	}
	t.Setenv("NO_COLOR", "1")
	if on, err := colorEnabled(tty, "auto"); err != nil || on {
		t.Fatalf("auto on TTY with NO_COLOR=1 = (%v, %v), want (false, nil)", on, err)
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if on, err := colorEnabled(tty, "auto"); err != nil || on {
		t.Fatalf("auto on TTY with TERM=dumb = (%v, %v), want (false, nil)", on, err)
	}
}

type fakeTTY struct{}

func (fakeTTY) Write(p []byte) (int, error) { return len(p), nil }
func (fakeTTY) Fd() uintptr                 { return 1 }

func TestSectionAndTruncate(t *testing.T) {
	plain := PlainTheme(0).Section("Groups\n\x1b[31m1\x1b[0m")
	if strings.Contains(plain, "\x1b") || strings.Contains(plain, "\n") {
		t.Fatalf("Section leaked control or newline: %q", plain)
	}
	if got := text.StringWidthWithoutEscSequences(plain); got != 72 {
		t.Fatalf("default Section width = %d, want 72: %q", got, plain)
	}
	if got := text.StringWidthWithoutEscSequences(PlainTheme(200).Section("Groups")); got != 120 {
		t.Fatalf("wide Section width = %d, want 120", got)
	}
	narrow := PlainTheme(10).Section("Very Long Title")
	if got := text.StringWidthWithoutEscSequences(narrow); got > 10 || !strings.HasSuffix(narrow, "…") {
		t.Fatalf("narrow Section = %q (width %d)", narrow, got)
	}
	styled := Theme{Width: 40, Color: true}.Section("Title")
	if !strings.Contains(styled, "\x1b[1mTitle\x1b[0m") || text.StringWidthWithoutEscSequences(styled) != 40 {
		t.Fatalf("styled Section = %q", styled)
	}
	if got := Truncate("网络节点", 5); text.StringWidthWithoutEscSequences(got) != 5 || got != "网络…" {
		t.Fatalf("Truncate CJK = %q", got)
	}
	if got := Truncate("abc", 0); got != "" {
		t.Fatalf("Truncate(0) = %q", got)
	}
}

func TestRenderPreservesANSIAndAdaptiveLayout(t *testing.T) {
	green := "\x1b[32mok\x1b[0m"
	rendered := PlainTheme(0).Table(table.Row{"NAME", "STATE"}, []table.Row{{"a", green}})
	if !strings.Contains(rendered, green) {
		t.Fatalf("Table stripped ANSI: %q", rendered)
	}
	if strings.Contains(RenderLog(table.Row{"NAME", "STATE"}, []table.Row{{"a", green}}), "\x1b") {
		t.Fatal("RenderLog retained ANSI")
	}

	cols := []Column{
		{Header: "NAME", Align: text.AlignLeft, MinWidth: 8, MaxWidth: 16},
		{Header: "OPT", Align: text.AlignLeft, DropGroup: 1},
		{Header: "VAL", Align: text.AlignLeft},
	}
	rows := []table.Row{
		{"very-long-identifier-name", "optional-detail", Slash("1", "100")},
		{"short", "opt", Slash("20", "3")},
	}
	layout := PlainTheme(24).LayoutAdaptive(cols, rows)
	if !layout.Dropped[1] {
		t.Fatalf("expected dropGroup 1 to drop at width 24: %+v", layout)
	}
	for _, line := range append([]string{layout.Header}, layout.Rows...) {
		if w := text.StringWidthWithoutEscSequences(line); w > 24 {
			t.Fatalf("adaptive line exceeded 24 (%d): %q", w, line)
		}
	}
	full := PlainTheme(80).AdaptiveTable(cols, rows)
	if !strings.Contains(full, "OPT") || !strings.Contains(full, "1 /100") || !strings.Contains(full, "20/3") {
		t.Fatalf("AdaptiveTable(80) lost columns or alignment:\n%s", full)
	}

	// Multiline cells measure max per-line width rather than summing across newlines.
	mlCols := []Column{
		{Header: "ID", Align: text.AlignLeft},
		{Header: "OPT", Align: text.AlignLeft, DropGroup: 1},
		{Header: "LINES", Align: text.AlignLeft},
	}
	mlRows := []table.Row{
		{"a", "keep", "line1\nline2\nline3\nline4"},
	}
	mlLayout := PlainTheme(20).LayoutAdaptive(mlCols, mlRows)
	if mlLayout.Dropped[1] {
		t.Fatalf("multiline cell width was summed across newlines and dropped OPT: %+v", mlLayout)
	}
}

func TestWrapPartsAndWrapText(t *testing.T) {
	parts := []string{"alpha=1", "beta=2", "gamma=3", "delta=4"}
	wrapped := PlainTheme(24).WrapParts("item: ", "      ", parts, " · ", nil)
	if len(wrapped) < 2 {
		t.Fatalf("expected WrapParts to wrap: %v", wrapped)
	}
	for i, line := range wrapped {
		if w := text.StringWidthWithoutEscSequences(line); w > 24 {
			t.Fatalf("WrapParts line %d exceeded 24 (%d): %q", i, w, line)
		}
		if i > 0 && !strings.HasPrefix(line, "      ") {
			t.Fatalf("WrapParts continuation missing indent: %q", line)
		}
	}

	textLines := PlainTheme(28).WrapText("  ", "cause: ", "timeout connecting to superlongunspacedhostname.example.com:443", nil, nil)
	if len(textLines) < 3 {
		t.Fatalf("expected WrapText to wrap long token: %v", textLines)
	}
	for i, line := range textLines {
		if w := text.StringWidthWithoutEscSequences(line); w > 28 {
			t.Fatalf("WrapText line %d exceeded 28 (%d): %q", i, w, line)
		}
	}
}
