// SPDX-License-Identifier: AGPL-3.0-only

package clitable

import (
	"io"
	"strings"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

// Theme bundles terminal width and ANSI color settings so commands share one
// cohesive rendering style across dae, dae-client, and plugins.
type Theme struct {
	Width int
	Color bool
}

// NewTheme resolves colorMode ("", "auto", "always", or "never") and terminal
// width against w. An empty colorMode defaults to "auto".
func NewTheme(w io.Writer, colorMode string) (Theme, error) {
	if colorMode == "" {
		colorMode = "auto"
	}
	enabled, err := colorEnabled(w, colorMode)
	if err != nil {
		return Theme{}, err
	}
	return Theme{
		Width: terminalWidth(w),
		Color: enabled,
	}, nil
}

// PlainTheme returns an uncolored Theme with the given display width (0 means
// unconstrained).
func PlainTheme(width int) Theme {
	return Theme{Width: width, Color: false}
}

// Style wraps s in the given ANSI colors when t.Color is enabled and s is non-empty.
func (t Theme) Style(s string, colors ...text.Color) string {
	if !t.Color || s == "" || len(colors) == 0 {
		return s
	}
	return text.Escape(s, text.Colors(colors).EscapeSeq())
}

func (t Theme) Bold(s string) string      { return t.Style(s, text.Bold) }
func (t Theme) Dim(s string) string       { return t.Style(s, text.FgHiBlack) }
func (t Theme) OK(s string) string        { return t.Style(s, text.FgGreen) }
func (t Theme) Warn(s string) string      { return t.Style(s, text.FgYellow) }
func (t Theme) Error(s string) string     { return t.Style(s, text.FgRed) }
func (t Theme) Accent(s string) string    { return t.Style(s, text.FgCyan) }
func (t Theme) Highlight(s string) string { return t.Style(s, text.FgCyan, text.Bold) }

// Section renders a "── Title ───" header sized to t.Width and styled with t.Color.
func (t Theme) Section(title string) string {
	return sectionStyled(title, t.Width, t.Dim, t.Bold)
}

// KV renders aligned key-value pairs with dimmed "key:" labels and no trailing newline.
func (t Theme) KV(pairs [][2]string) string {
	if len(pairs) == 0 {
		return ""
	}
	rows := make([]table.Row, 0, len(pairs))
	for _, pair := range pairs {
		key := pair[0]
		if !strings.HasSuffix(key, ":") {
			key += ":"
		}
		rows = append(rows, table.Row{t.Dim(key), pair[1]})
	}
	return strings.TrimRight(renderTable(nil, rows), "\n")
}

// Table formats a borderless table using AlignRows while preserving ANSI styling.
func (t Theme) Table(header table.Row, rows []table.Row) string {
	return renderTable(header, rows)
}

// AdaptiveTable renders cols and rows adapted to t.Width.
func (t Theme) AdaptiveTable(cols []Column, rows []table.Row) string {
	return renderAdaptive(cols, rows, t.Width)
}

// LayoutAdaptive computes an adaptive table layout for t.Width.
func (t Theme) LayoutAdaptive(cols []Column, rows []table.Row) Layout {
	return layoutAdaptive(cols, rows, t.Width)
}

// WrapParts wraps sep-joined parts within t.Width using hanging continuation indentation.
func (t Theme) WrapParts(prefix, contPrefix string, parts []string, sep string, style func(string) string) []string {
	return wrapParts(prefix, contPrefix, parts, sep, t.Width, style)
}

// WrapText wraps body prose within t.Width using hanging continuation indentation.
func (t Theme) WrapText(indent, label, body string, labelStyle, bodyStyle func(string) string) []string {
	return wrapText(indent, label, body, t.Width, labelStyle, bodyStyle)
}
