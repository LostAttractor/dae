// SPDX-License-Identifier: AGPL-3.0-only

package clitable

import (
	"slices"
	"strings"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

// Cell holds single-line fields aligned independently within a table column.
// Fields keep the same order across rows, with padding after each value.
// Plain table strings, including multiline text, are handled by the table writer.
type Cell struct {
	parts    []string
	decorate func(string) string
}

// Parts creates a composite cell without adding separators. Include separators
// explicitly and keep units with their values: Parts("800", "/", "10Mbps").
// String returns the compact form for summaries outside a table.
func Parts(values ...string) Cell { return Cell{parts: slices.Clone(values)} }

// Joined creates a composite cell with sep inserted between consecutive values
// so each separator aligns vertically across rows in the same column.
func Joined(sep string, values ...string) Cell {
	if len(values) <= 1 {
		return Parts(values...)
	}
	parts := make([]string, 0, len(values)*2-1)
	for i, value := range values {
		if i > 0 {
			parts = append(parts, sep)
		}
		parts = append(parts, value)
	}
	return Cell{parts: parts}
}

// Slash creates a composite cell whose values are separated by "/".
func Slash(values ...string) Cell { return Joined("/", values...) }

// WithParen creates a composite cell with a primary value followed by an
// optional parenthesized annotation whose "(" (and any internal parts) align
// across rows in the same column.
func WithParen(primary string, noteParts ...string) Cell {
	return Parts(primary).WithParen(noteParts...)
}

// WithSuffix appends additional aligned parts to a copy of the cell.
func (cell Cell) WithSuffix(parts ...string) Cell {
	if len(parts) == 0 {
		return cell
	}
	merged := make([]string, 0, len(cell.parts)+len(parts))
	merged = append(merged, cell.parts...)
	merged = append(merged, parts...)
	cell.parts = merged
	return cell
}

// WithParen appends an aligned parenthesized annotation to a copy of the cell.
// The opening " (" aligns after the cell's existing parts, and the closing ")"
// attaches to the final note part so it never floats past padding spaces.
// If noteParts is empty or a single empty string, the cell is returned unchanged.
func (cell Cell) WithParen(noteParts ...string) Cell {
	if len(noteParts) == 0 || (len(noteParts) == 1 && noteParts[0] == "") {
		return cell
	}
	merged := make([]string, 0, len(cell.parts)+len(noteParts)+1)
	merged = append(merged, cell.parts...)
	merged = append(merged, " (")
	merged = append(merged, noteParts...)
	merged[len(merged)-1] += ")"
	cell.parts = merged
	return cell
}

// Decorate sets the cell's ANSI styling function, replacing any previous one.
// It must preserve visible text and width. The original cell is unchanged.
func (cell Cell) Decorate(fn func(string) string) Cell {
	cell.decorate = fn
	return cell
}

func (cell Cell) String() string { return cell.styled(strings.Join(cell.parts, "")) }

func (cell Cell) styled(value string) string {
	if cell.decorate == nil {
		return value
	}
	// Keep padding outside the ANSI reset so the table can trim trailing spaces.
	content := strings.TrimRight(value, " ")
	return cell.decorate(content) + value[len(content):]
}

func (cell Cell) aligned(widths []int) string {
	var out strings.Builder
	var size int
	for i, part := range cell.parts {
		size += max(len(part), widths[i])
	}
	out.Grow(size)
	for i, value := range cell.parts {
		out.WriteString(value)
		out.WriteString(strings.Repeat(" ", widths[i]-text.StringWidthWithoutEscSequences(value)))
	}
	return cell.styled(out.String())
}

// AlignRows returns a copy with composite cells padded to their column's shared
// field widths. Include the header alongside data rows to align its Parts with
// the values beneath them. Ordinary strings, numbers and placeholders are not
// interpreted or changed.
func AlignRows(rows []table.Row) []table.Row {
	var columns int
	for _, row := range rows {
		columns = max(columns, len(row))
	}
	widths := make([][]int, columns)
	for _, row := range rows {
		for column, value := range row {
			cell, ok := value.(Cell)
			if !ok {
				continue
			}
			for len(widths[column]) < len(cell.parts) {
				widths[column] = append(widths[column], 0)
			}
			for i, part := range cell.parts {
				widths[column][i] = max(widths[column][i], text.StringWidthWithoutEscSequences(part))
			}
		}
	}
	out := make([]table.Row, len(rows))
	for i, row := range rows {
		out[i] = slices.Clone(row)
		for column, value := range row {
			if cell, ok := value.(Cell); ok {
				out[i][column] = cell.aligned(widths[column])
			}
		}
	}
	return out
}
