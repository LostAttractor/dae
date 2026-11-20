// SPDX-License-Identifier: AGPL-3.0-only

package clitable

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

// Truncate clips value to maxWidth display columns with a trailing ellipsis,
// preserving ANSI escape sequences and wide UTF-8 characters.
func Truncate(value string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	return text.Snip(value, maxWidth, "…")
}

func sectionStyled(title string, width int, ruleStyle, titleStyle func(string) string) string {
	title = terminaltext.Line(title)
	target := 72
	if width > 0 {
		target = min(width, 120)
	}
	titleWidth := text.StringWidthWithoutEscSequences(title)
	if width > 0 && target < titleWidth+6 {
		return Truncate(applyStyle(titleStyle, title), width)
	}
	ruleLen := max(2, target-titleWidth-4)
	return applyStyle(ruleStyle, "──") + " " + applyStyle(titleStyle, title) + " " + applyStyle(ruleStyle, strings.Repeat("─", ruleLen))
}

// Column configures one column of an adaptive terminal table.
type Column struct {
	Header       any
	Align        text.Align
	MinWidth     int
	HardMinWidth int
	MaxWidth     int
	DropGroup    int
	Truncate     func(string, int) string
}

// Layout holds the rendered lines and dropped optional column groups produced
// by LayoutAdaptive.
type Layout struct {
	Header  string
	Rows    []string
	Dropped map[int]bool
}

func layoutAdaptive(cols []Column, rows []table.Row, width int) Layout {
	if len(cols) == 0 {
		return Layout{}
	}
	rawHeader := make(table.Row, len(cols))
	for i, col := range cols {
		rawHeader[i] = col.Header
	}
	allRows := append([]table.Row{rawHeader}, rows...)
	aligned := AlignRows(allRows)

	nat := make([]int, len(cols))
	for _, row := range aligned {
		for c := 0; c < len(cols) && c < len(row); c++ {
			for line := range strings.SplitSeq(fmt.Sprint(row[c]), "\n") {
				if w := text.StringWidthWithoutEscSequences(line); w > nat[c] {
					nat[c] = w
				}
			}
		}
	}

	active := make([]int, len(cols))
	for i := range cols {
		active[i] = i
	}
	dropped := make(map[int]bool)

	capWidths := func(indices []int) []int {
		w := make([]int, len(indices))
		for pos, idx := range indices {
			w[pos] = nat[idx]
			if cols[idx].MaxWidth > 0 && w[pos] > cols[idx].MaxWidth {
				w[pos] = cols[idx].MaxWidth
			}
		}
		return w
	}

	totalWidth := func(widths []int) int {
		if len(widths) == 0 {
			return 0
		}
		sum := 2 * (len(widths) - 1)
		for _, w := range widths {
			sum += w
		}
		return sum
	}

	caps := capWidths(active)
	if width > 0 {
		for {
			caps = capWidths(active)
			total := totalWidth(caps)
			for total > width {
				bestPos := -1
				bestExcess := 0
				for pos, idx := range active {
					minW := cols[idx].MinWidth
					if minW > 0 && caps[pos] > minW {
						excess := caps[pos] - minW
						if bestPos == -1 || caps[pos] > caps[bestPos] || (caps[pos] == caps[bestPos] && excess > bestExcess) {
							bestPos = pos
							bestExcess = excess
						}
					}
				}
				if bestPos == -1 {
					break
				}
				caps[bestPos]--
				total--
			}
			if total <= width {
				break
			}
			minDrop := 0
			for _, idx := range active {
				dg := cols[idx].DropGroup
				if dg > 0 && (minDrop == 0 || dg < minDrop) {
					minDrop = dg
				}
			}
			if minDrop == 0 {
				// Final shrink pass when no optional columns remain, preserving right-side metrics.
				for total > width {
					bestPos := -1
					bestExcess := 0
					for pos, idx := range active {
						minW := cols[idx].HardMinWidth
						if minW > 0 && caps[pos] > minW {
							excess := caps[pos] - minW
							if bestPos == -1 || caps[pos] > caps[bestPos] || (caps[pos] == caps[bestPos] && excess > bestExcess) {
								bestPos = pos
								bestExcess = excess
							}
						}
					}
					if bestPos == -1 {
						break
					}
					caps[bestPos]--
					total--
				}
				break
			}
			dropped[minDrop] = true
			next := make([]int, 0, len(active))
			for _, idx := range active {
				if cols[idx].DropGroup != minDrop {
					next = append(next, idx)
				}
			}
			active = next
		}
	}

	writer := New()
	if width > 0 {
		writer.Style().Size.WidthMax = width
		writer.Style().Box.UnfinishedRow = ""
	}
	configs := make([]table.ColumnConfig, len(active))
	for pos, idx := range active {
		col := cols[idx]
		cfg := table.ColumnConfig{
			Number:      pos + 1,
			Align:       col.Align,
			AlignHeader: col.Align,
		}
		if caps[pos] < nat[idx] {
			fn := col.Truncate
			if fn == nil {
				fn = Truncate
			}
			cfg.WidthMax = caps[pos]
			cfg.WidthMaxEnforcer = fn
		}
		configs[pos] = cfg
	}
	writer.SetColumnConfigs(configs)

	projectRow := func(row table.Row) table.Row {
		out := make(table.Row, len(active))
		for pos, idx := range active {
			if idx < len(row) {
				out[pos] = row[idx]
			}
		}
		return out
	}

	writer.AppendHeader(projectRow(aligned[0]))
	projectedRows := make([]table.Row, 0, len(aligned)-1)
	for _, row := range aligned[1:] {
		projectedRows = append(projectedRows, projectRow(row))
	}
	writer.AppendRows(projectedRows)

	rendered := writer.Render()
	lines := strings.Split(rendered, "\n")
	if len(lines) == 0 {
		return Layout{Dropped: dropped}
	}
	return Layout{
		Header:  lines[0],
		Rows:    slices.Clone(lines[1:]),
		Dropped: dropped,
	}
}

func renderAdaptive(cols []Column, rows []table.Row, width int) string {
	layout := layoutAdaptive(cols, rows, width)
	if len(layout.Rows) == 0 {
		return layout.Header
	}
	return layout.Header + "\n" + strings.Join(layout.Rows, "\n")
}

func applyStyle(style func(string) string, value string) string {
	if style == nil || value == "" {
		return value
	}
	return style(value)
}

func wrapParts(prefix, contPrefix string, parts []string, sep string, width int, style func(string) string) []string {
	if len(parts) == 0 {
		return nil
	}
	if width <= 0 {
		return []string{prefix + applyStyle(style, strings.Join(parts, sep))}
	}
	sepWidth := text.StringWidthWithoutEscSequences(sep)
	var lines []string
	curPrefix := prefix
	var cur strings.Builder
	curWidth := 0

	flush := func() {
		if cur.Len() > 0 {
			line := curPrefix + applyStyle(style, cur.String())
			if text.StringWidthWithoutEscSequences(line) > width {
				line = text.Snip(line, width, "")
			}
			lines = append(lines, line)
			cur.Reset()
			curWidth = 0
			curPrefix = contPrefix
		}
	}

	for _, part := range parts {
		partW := text.StringWidthWithoutEscSequences(part)
		avail := max(1, width-text.StringWidthWithoutEscSequences(curPrefix))
		if cur.Len() == 0 {
			if partW > avail {
				line := curPrefix + applyStyle(style, Truncate(part, avail))
				if text.StringWidthWithoutEscSequences(line) > width {
					line = text.Snip(line, width, "")
				}
				lines = append(lines, line)
				curPrefix = contPrefix
				continue
			}
			cur.WriteString(part)
			curWidth = partW
			continue
		}
		if curWidth+sepWidth+partW <= avail {
			cur.WriteString(sep)
			cur.WriteString(part)
			curWidth += sepWidth + partW
			continue
		}
		flush()
		avail = max(1, width-text.StringWidthWithoutEscSequences(curPrefix))
		if partW > avail {
			line := curPrefix + applyStyle(style, Truncate(part, avail))
			if text.StringWidthWithoutEscSequences(line) > width {
				line = text.Snip(line, width, "")
			}
			lines = append(lines, line)
			curPrefix = contPrefix
			continue
		}
		cur.WriteString(part)
		curWidth = partW
	}
	flush()
	return lines
}

func wrapText(indent, label, body string, width int, labelStyle, bodyStyle func(string) string) []string {
	body = strings.Join(strings.Fields(body), " ")
	if body == "" {
		return nil
	}
	contIndent := indent + strings.Repeat(" ", text.StringWidthWithoutEscSequences(label))
	if width <= 0 {
		return []string{indent + applyStyle(labelStyle, label) + applyStyle(bodyStyle, body)}
	}
	leadWidth := text.StringWidthWithoutEscSequences(indent) + text.StringWidthWithoutEscSequences(label)
	contWidth := text.StringWidthWithoutEscSequences(contIndent)

	words := strings.Fields(body)
	var lines []string
	isFirst := true
	var cur strings.Builder
	curW := 0

	lineAvail := func() int {
		if isFirst {
			return max(1, width-leadWidth)
		}
		return max(1, width-contWidth)
	}
	emitLine := func(content string) {
		var line string
		if isFirst {
			line = indent + applyStyle(labelStyle, label) + applyStyle(bodyStyle, content)
			isFirst = false
		} else {
			line = contIndent + applyStyle(bodyStyle, content)
		}
		if text.StringWidthWithoutEscSequences(line) > width {
			line = text.Snip(line, width, "")
		}
		lines = append(lines, line)
	}
	flush := func() {
		if cur.Len() > 0 {
			emitLine(cur.String())
			cur.Reset()
			curW = 0
		}
	}

	for _, word := range words {
		wordW := text.StringWidthWithoutEscSequences(word)
		avail := lineAvail()
		if cur.Len() > 0 && curW+1+wordW <= avail {
			cur.WriteByte(' ')
			cur.WriteString(word)
			curW += 1 + wordW
			continue
		}
		if cur.Len() > 0 {
			flush()
			avail = lineAvail()
		}
		if wordW <= avail {
			cur.WriteString(word)
			curW = wordW
			continue
		}
		// Break an overlong unspaced token cleanly across lines by display width.
		rem := word
		for rem != "" {
			avail = lineAvail()
			chunk := text.Trim(rem, avail)
			if chunk == "" {
				// Avoid infinite loop if terminal width is smaller than a wide rune.
				_, size := utf8.DecodeRuneInString(rem)
				chunk = rem[:size]
			}
			rem = rem[len(chunk):]
			if rem != "" {
				emitLine(chunk)
			} else {
				cur.WriteString(chunk)
				curW = text.StringWidthWithoutEscSequences(chunk)
			}
		}
	}
	flush()
	return lines
}
