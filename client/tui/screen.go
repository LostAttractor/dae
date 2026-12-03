// SPDX-License-Identifier: AGPL-3.0-only

// Package tui provides a zero-dependency terminal UI engine and interactive
// Moon observability console for dae and dae-client.
package tui

import (
	"bytes"
	"io"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/jedib0t/go-pretty/v6/text"
)

// Color represents a standard ANSI color index (-1 = default terminal color,
// 0..15 = standard/bright 16-color palette, 16..255 = xterm 256-color palette).
type Color int16

const (
	ColorDefault Color = -1
	ColorBlack   Color = 0
	ColorRed     Color = 1
	ColorGreen   Color = 2
	ColorYellow  Color = 3
	ColorBlue    Color = 4
	ColorMagenta Color = 5
	ColorCyan    Color = 6
	ColorWhite   Color = 7
	ColorGray    Color = 8
	ColorHiRed   Color = 9
	ColorHiGreen Color = 10
	ColorHiYel   Color = 11
	ColorHiBlue  Color = 12
	ColorHiMag   Color = 13
	ColorHiCyan  Color = 14
	ColorHiWhite Color = 15
)

// Style describes foreground/background colors and text attributes for a cell.
type Style struct {
	FG        Color
	BG        Color
	Bold      bool
	Dim       bool
	Underline bool
	Reverse   bool
}

// DefaultStyle returns a plain terminal style with default fg/bg colors.
func DefaultStyle() Style {
	return Style{FG: ColorDefault, BG: ColorDefault}
}

func (s Style) WithFG(c Color) Style { s.FG = c; return s }
func (s Style) WithBG(c Color) Style { s.BG = c; return s }
func (s Style) WithBold() Style      { s.Bold = true; return s }
func (s Style) WithDim() Style       { s.Dim = true; return s }
func (s Style) WithUnderline() Style { s.Underline = true; return s }
func (s Style) WithReverse() Style   { s.Reverse = true; return s }

// Cell stores one display column in the virtual screen buffer.
// Width == 0 marks the trailing half of a wide (2-column) character.
type Cell struct {
	Rune  rune
	Width uint8
	Style Style
}

// Screen is a double-buffered terminal cell grid with line-diff ANSI flushing.
type Screen struct {
	width  int
	height int
	color  bool
	back   []Cell
	front  []Cell
	dirty  bool
	outBuf bytes.Buffer
}

// NewScreen allocates a Screen sized w x h.
func NewScreen(w, h int, color bool) *Screen {
	s := &Screen{color: color}
	s.Resize(w, h)
	return s
}

func (s *Screen) Width() int  { return s.width }
func (s *Screen) Height() int { return s.height }

// Resize updates screen dimensions and marks the entire buffer dirty.
func (s *Screen) Resize(w, h int) {
	w = max(w, 1)
	h = max(h, 1)
	if w == s.width && h == s.height && len(s.back) == w*h {
		return
	}
	s.width = w
	s.height = h
	n := w * h
	s.back = make([]Cell, n)
	s.front = make([]Cell, n)
	s.Clear(DefaultStyle())
	s.dirty = true
}

// Invalidate forces a full redraw on the next Flush.
func (s *Screen) Invalidate() {
	s.dirty = true
}

// Clear fills the back buffer with spaces using style.
func (s *Screen) Clear(style Style) {
	blank := Cell{Rune: ' ', Width: 1, Style: style}
	for i := range s.back {
		s.back[i] = blank
	}
}

// FillRect fills the rectangle [x, x+w) x [y, y+h) with ch and style.
func (s *Screen) FillRect(x, y, w, h int, ch rune, style Style) {
	if w <= 0 || h <= 0 {
		return
	}
	x0 := max(0, x)
	y0 := max(0, y)
	x1 := min(s.width, x+w)
	y1 := min(s.height, y+h)
	cell := Cell{Rune: ch, Width: 1, Style: style}
	for row := y0; row < y1; row++ {
		base := row * s.width
		for col := x0; col < x1; col++ {
			s.back[base+col] = cell
		}
	}
}

// SetCell places a single 1-column rune at (x, y).
func (s *Screen) SetCell(x, y int, ch rune, style Style) {
	if x < 0 || x >= s.width || y < 0 || y >= s.height {
		return
	}
	s.back[y*s.width+x] = Cell{Rune: ch, Width: 1, Style: style}
}

// DrawHLine draws a horizontal line starting at (x, y) of length w.
func (s *Screen) DrawHLine(x, y, w int, ch rune, style Style) {
	s.FillRect(x, y, w, 1, ch, style)
}

// DrawVLine draws a vertical line starting at (x, y) of height h.
func (s *Screen) DrawVLine(x, y, h int, ch rune, style Style) {
	s.FillRect(x, y, 1, h, ch, style)
}

// DrawBox draws a crisp Unicode single-line border with an optional title.
func (s *Screen) DrawBox(x, y, w, h int, title string, borderStyle, titleStyle Style) {
	if w < 2 || h < 2 {
		return
	}
	s.SetCell(x, y, '┌', borderStyle)
	s.SetCell(x+w-1, y, '┐', borderStyle)
	s.SetCell(x, y+h-1, '└', borderStyle)
	s.SetCell(x+w-1, y+h-1, '┘', borderStyle)
	s.DrawHLine(x+1, y, w-2, '─', borderStyle)
	s.DrawHLine(x+1, y+h-1, w-2, '─', borderStyle)
	s.DrawVLine(x, y+1, h-2, '│', borderStyle)
	s.DrawVLine(x+w-1, y+1, h-2, '│', borderStyle)
	if title != "" && w > 4 {
		s.PutString(x+2, y, w-4, " "+title+" ", titleStyle)
	}
}

// PutString sanitizes text (stripping ANSI/control sequences) and writes it at
// (x, y) clamped to maxW display columns. Returns the number of columns written.
func (s *Screen) PutString(x, y, maxW int, value string, style Style) int {
	if y < 0 || y >= s.height || maxW <= 0 || x >= s.width {
		return 0
	}
	clean := terminaltext.Line(value)
	col := x
	limit := min(s.width, x+maxW)
	base := y * s.width
	for _, r := range clean {
		rw := runeDisplayWidth(r)
		if rw == 0 {
			continue
		}
		if col+rw > limit {
			break
		}
		if col >= 0 {
			s.back[base+col] = Cell{Rune: r, Width: uint8(rw), Style: style}
			if rw == 2 && col+1 < limit {
				s.back[base+col+1] = Cell{Rune: 0, Width: 0, Style: style}
			}
		}
		col += rw
	}
	return max(0, col-x)
}

// PutTruncated writes value truncated with '…' when it exceeds maxW columns.
func (s *Screen) PutTruncated(x, y, maxW int, value string, style Style) int {
	if maxW <= 0 {
		return 0
	}
	clean := terminaltext.Line(value)
	if DisplayWidth(clean) <= maxW {
		return s.PutString(x, y, maxW, clean, style)
	}
	if maxW == 1 {
		return s.PutString(x, y, 1, "…", style)
	}
	var b strings.Builder
	w := 0
	for _, r := range clean {
		rw := runeDisplayWidth(r)
		if rw == 0 {
			continue
		}
		if w+rw > maxW-1 {
			break
		}
		b.WriteRune(r)
		w += rw
	}
	b.WriteRune('…')
	return s.PutString(x, y, maxW, b.String(), style)
}

// PutRight writes value right-aligned inside [x, x+maxW).
func (s *Screen) PutRight(x, y, maxW int, value string, style Style) {
	if maxW <= 0 {
		return
	}
	clean := terminaltext.Line(value)
	w := DisplayWidth(clean)
	if w >= maxW {
		s.PutTruncated(x, y, maxW, clean, style)
		return
	}
	s.PutString(x+maxW-w, y, w, clean, style)
}

// DisplayWidth returns the sanitized terminal column width of value.
func DisplayWidth(value string) int {
	clean := terminaltext.Line(value)
	w := 0
	for _, r := range clean {
		w += runeDisplayWidth(r)
	}
	return w
}

func runeDisplayWidth(r rune) int {
	if r < 0x20 || r == 0x7f {
		return 0
	}
	if r < 0x7f {
		return 1
	}
	w := text.RuneWidth(r)
	if w < 0 {
		return 0
	}
	return w
}

// Flush writes minimal ANSI updates to w to synchronize the terminal with back.
func (s *Screen) Flush(w io.Writer) error {
	s.outBuf.Reset()
	buf := &s.outBuf
	buf.WriteString("\x1b[?2026h") // Synchronized output begin (ignored cleanly by terminals without it).

	curStyle := Style{FG: -99, BG: -99}
	anyWritten := false

	for row := range s.height {
		base := row * s.width
		rowChanged := s.dirty
		if !rowChanged {
			for col := range s.width {
				if s.back[base+col] != s.front[base+col] {
					rowChanged = true
					break
				}
			}
		}
		if !rowChanged {
			continue
		}
		anyWritten = true
		buf.WriteString("\x1b[")
		buf.WriteString(strconv.Itoa(row + 1))
		buf.WriteString(";1H")

		for col := range s.width {
			cell := s.back[base+col]
			s.front[base+col] = cell
			if cell.Width == 0 {
				continue
			}
			if cell.Style != curStyle {
				writeSGR(buf, cell.Style, s.color)
				curStyle = cell.Style
			}
			ch := cell.Rune
			if ch == 0 {
				ch = ' '
			}
			buf.WriteRune(ch)
		}
	}

	if anyWritten {
		buf.WriteString("\x1b[0m")
	}
	buf.WriteString("\x1b[?2026l")
	s.dirty = false

	if !anyWritten {
		return nil
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// PlainLines returns the current back buffer as plain text rows for tests.
func (s *Screen) PlainLines() []string {
	lines := make([]string, s.height)
	var b strings.Builder
	for row := range s.height {
		b.Reset()
		base := row * s.width
		for col := range s.width {
			cell := s.back[base+col]
			if cell.Width == 0 {
				continue
			}
			ch := cell.Rune
			if ch == 0 {
				ch = ' '
			}
			b.WriteRune(ch)
		}
		lines[row] = strings.TrimRight(b.String(), " ")
	}
	return lines
}

func writeSGR(buf *bytes.Buffer, st Style, color bool) {
	buf.WriteString("\x1b[0")
	if st.Bold {
		buf.WriteString(";1")
	}
	if st.Dim {
		buf.WriteString(";2")
	}
	if st.Underline {
		buf.WriteString(";4")
	}
	if st.Reverse {
		buf.WriteString(";7")
	}
	if color {
		if st.FG >= 0 {
			switch {
			case st.FG < 8:
				buf.WriteByte(';')
				buf.WriteString(strconv.Itoa(30 + int(st.FG)))
			case st.FG < 16:
				buf.WriteByte(';')
				buf.WriteString(strconv.Itoa(90 + int(st.FG-8)))
			default:
				buf.WriteString(";38;5;")
				buf.WriteString(strconv.Itoa(int(st.FG)))
			}
		}
		if st.BG >= 0 {
			switch {
			case st.BG < 8:
				buf.WriteByte(';')
				buf.WriteString(strconv.Itoa(40 + int(st.BG)))
			case st.BG < 16:
				buf.WriteByte(';')
				buf.WriteString(strconv.Itoa(100 + int(st.BG-8)))
			default:
				buf.WriteString(";48;5;")
				buf.WriteString(strconv.Itoa(int(st.BG)))
			}
		}
	}
	buf.WriteByte('m')
}
