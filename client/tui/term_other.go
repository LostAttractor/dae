//go:build !unix

// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

type terminalSession struct {
	inFD     int
	outFD    int
	out      io.Writer
	state    *term.State
	restored bool
}

func openTerminal(in io.Reader, out io.Writer) (*terminalSession, error) {
	inFile, ok := in.(*os.File)
	if !ok || !term.IsTerminal(int(inFile.Fd())) {
		return nil, fmt.Errorf("interactive UI requires a terminal (stdin is not a TTY)")
	}
	outFile, ok := out.(*os.File)
	if !ok || !term.IsTerminal(int(outFile.Fd())) {
		return nil, fmt.Errorf("interactive UI requires a terminal (stdout is not a TTY)")
	}
	inFD := int(inFile.Fd())
	outFD := int(outFile.Fd())
	oldState, err := term.MakeRaw(inFD)
	if err != nil {
		return nil, fmt.Errorf("enter raw terminal mode: %w", err)
	}
	if _, err := io.WriteString(out, "\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H"); err != nil {
		_ = term.Restore(inFD, oldState)
		return nil, err
	}
	return &terminalSession{
		inFD:  inFD,
		outFD: outFD,
		out:   out,
		state: oldState,
	}, nil
}

func (t *terminalSession) Size() (int, int) {
	w, h, err := term.GetSize(t.outFD)
	if err != nil || w <= 0 || h <= 0 {
		return 100, 30
	}
	return w, h
}

func (t *terminalSession) ResizeCh() <-chan os.Signal {
	return nil
}

func (t *terminalSession) Close() {
	if t == nil || t.restored {
		return
	}
	t.restored = true
	_, _ = io.WriteString(t.out, "\x1b[0m\x1b[?25h\x1b[?1049l")
	_ = term.Restore(t.inFD, t.state)
}
