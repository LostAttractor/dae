// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"bytes"
	"context"
	"io"
	"time"
	"unicode/utf8"
)

// Key identifies a normalized keyboard input event.
type Key uint8

const (
	KeyNone Key = iota
	KeyRune
	KeyEnter
	KeyEsc
	KeyBackspace
	KeyDelete
	KeyTab
	KeyBackTab
	KeyUp
	KeyDown
	KeyLeft
	KeyRight
	KeyHome
	KeyEnd
	KeyPgUp
	KeyPgDn
	KeyCtrlC
	KeyCtrlD
	KeyCtrlL
	KeyCtrlU
	KeyCtrlW
	KeyCtrlA
	KeyCtrlE
)

// KeyEvent represents a decoded terminal keystroke.
type KeyEvent struct {
	Key  Key
	Rune rune
}

// ReadKeys reads raw terminal bytes from r and emits decoded KeyEvents on out
// until EOF or read error, then closes out.
func ReadKeys(r io.Reader, out chan<- KeyEvent) {
	readKeys(context.Background(), r.Read, out)
}

func readKeys(ctx context.Context, read func([]byte) (int, error), out chan<- KeyEvent) {
	defer close(out)
	send := func(ev KeyEvent) bool {
		select {
		case out <- ev:
			return true
		case <-ctx.Done():
			return false
		}
	}
	buf := make([]byte, 256)
	var pending []byte
	var escapeTimer *time.Timer
	escapeSent := make(chan struct{}, 1)
	for {
		n, err := read(buf)
		if n == 0 && err == nil && ctx.Err() == nil {
			continue
		}
		if escapeTimer != nil {
			if !escapeTimer.Stop() {
				<-escapeSent
				pending = pending[:0]
			}
			escapeTimer = nil
		}
		if ctx.Err() != nil {
			return
		}
		if n > 0 {
			pending = append(pending, buf[:n]...)
			for len(pending) > 0 {
				ev, consumed, needMore := decodeKey(pending)
				if needMore {
					break
				}
				if consumed <= 0 {
					pending = pending[1:]
					continue
				}
				pending = pending[consumed:]
				if ev.Key != KeyNone && !send(ev) {
					return
				}
			}
		}
		if err != nil {
			// Flush a standalone Esc if the stream ended right after 0x1b.
			if len(pending) == 1 && pending[0] == 0x1b {
				send(KeyEvent{Key: KeyEsc})
			}
			return
		}
		// A terminal can deliver the ESC prefix before the rest of an arrow key.
		if len(pending) == 1 && pending[0] == 0x1b {
			escapeTimer = time.AfterFunc(50*time.Millisecond, func() {
				send(KeyEvent{Key: KeyEsc})
				escapeSent <- struct{}{}
			})
		}
	}
}

// ParseKeyBytes decodes all complete key events from a byte slice (used in tests).
func ParseKeyBytes(data []byte) []KeyEvent {
	var events []KeyEvent
	for len(data) > 0 {
		ev, consumed, needMore := decodeKey(data)
		if needMore {
			if len(data) == 1 && data[0] == 0x1b {
				events = append(events, KeyEvent{Key: KeyEsc})
			}
			break
		}
		if consumed <= 0 {
			data = data[1:]
			continue
		}
		data = data[consumed:]
		if ev.Key != KeyNone {
			events = append(events, ev)
		}
	}
	return events
}

func decodeKey(b []byte) (ev KeyEvent, consumed int, needMore bool) {
	if len(b) == 0 {
		return KeyEvent{}, 0, true
	}
	c := b[0]
	switch c {
	case 0x01:
		return KeyEvent{Key: KeyCtrlA}, 1, false
	case 0x03:
		return KeyEvent{Key: KeyCtrlC}, 1, false
	case 0x04:
		return KeyEvent{Key: KeyCtrlD}, 1, false
	case 0x05:
		return KeyEvent{Key: KeyCtrlE}, 1, false
	case 0x08, 0x7f:
		return KeyEvent{Key: KeyBackspace}, 1, false
	case 0x09:
		return KeyEvent{Key: KeyTab}, 1, false
	case 0x0a, 0x0d:
		return KeyEvent{Key: KeyEnter}, 1, false
	case 0x0c:
		return KeyEvent{Key: KeyCtrlL}, 1, false
	case 0x15:
		return KeyEvent{Key: KeyCtrlU}, 1, false
	case 0x17:
		return KeyEvent{Key: KeyCtrlW}, 1, false
	case 0x1b:
		return decodeEscape(b)
	}
	if c < 0x20 {
		return KeyEvent{}, 1, false
	}
	if !utf8.FullRune(b) {
		if len(b) < utf8.UTFMax {
			return KeyEvent{}, 0, true
		}
		return KeyEvent{}, 1, false
	}
	r, size := utf8.DecodeRune(b)
	if r == utf8.RuneError && size == 1 {
		return KeyEvent{}, 1, false
	}
	return KeyEvent{Key: KeyRune, Rune: r}, size, false
}

func decodeEscape(b []byte) (KeyEvent, int, bool) {
	if len(b) == 1 {
		return KeyEvent{}, 0, true
	}
	switch b[1] {
	case '[':
		if len(b) < 3 {
			return KeyEvent{}, 0, true
		}
		// Find the CSI final byte in 0x40..0x7E.
		end := -1
		for i := 2; i < len(b) && i < 16; i++ {
			if b[i] >= 0x40 && b[i] <= 0x7e {
				end = i
				break
			}
		}
		if end == -1 {
			if len(b) < 16 {
				return KeyEvent{}, 0, true
			}
			return KeyEvent{Key: KeyEsc}, 1, false
		}
		seq := b[2 : end+1]
		n := end + 1
		switch {
		case bytes.Equal(seq, []byte("A")):
			return KeyEvent{Key: KeyUp}, n, false
		case bytes.Equal(seq, []byte("B")):
			return KeyEvent{Key: KeyDown}, n, false
		case bytes.Equal(seq, []byte("C")):
			return KeyEvent{Key: KeyRight}, n, false
		case bytes.Equal(seq, []byte("D")):
			return KeyEvent{Key: KeyLeft}, n, false
		case bytes.Equal(seq, []byte("H")), bytes.Equal(seq, []byte("1~")), bytes.Equal(seq, []byte("7~")):
			return KeyEvent{Key: KeyHome}, n, false
		case bytes.Equal(seq, []byte("F")), bytes.Equal(seq, []byte("4~")), bytes.Equal(seq, []byte("8~")):
			return KeyEvent{Key: KeyEnd}, n, false
		case bytes.Equal(seq, []byte("Z")):
			return KeyEvent{Key: KeyBackTab}, n, false
		case bytes.Equal(seq, []byte("3~")):
			return KeyEvent{Key: KeyDelete}, n, false
		case bytes.Equal(seq, []byte("5~")):
			return KeyEvent{Key: KeyPgUp}, n, false
		case bytes.Equal(seq, []byte("6~")):
			return KeyEvent{Key: KeyPgDn}, n, false
		default:
			// Ignore unrecognized CSI sequence cleanly.
			return KeyEvent{}, n, false
		}
	case 'O':
		if len(b) < 3 {
			return KeyEvent{}, 0, true
		}
		switch b[2] {
		case 'A':
			return KeyEvent{Key: KeyUp}, 3, false
		case 'B':
			return KeyEvent{Key: KeyDown}, 3, false
		case 'C':
			return KeyEvent{Key: KeyRight}, 3, false
		case 'D':
			return KeyEvent{Key: KeyLeft}, 3, false
		case 'H':
			return KeyEvent{Key: KeyHome}, 3, false
		case 'F':
			return KeyEvent{Key: KeyEnd}, 3, false
		default:
			return KeyEvent{}, 3, false
		}
	case 0x1b:
		return KeyEvent{Key: KeyEsc}, 1, false
	default:
		// Bare Esc followed by another key: return Esc first, leave next byte intact.
		return KeyEvent{Key: KeyEsc}, 1, false
	}
}
