//go:build unix

// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

type terminalSession struct {
	inFD     int
	outFD    int
	out      io.Writer
	state    *term.State
	sigCh    chan os.Signal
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
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGWINCH)

	// Switch to alternate screen buffer, hide cursor, clear screen.
	if _, err := io.WriteString(out, "\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H"); err != nil {
		signal.Stop(sigCh)
		_ = term.Restore(inFD, oldState)
		return nil, err
	}
	return &terminalSession{
		inFD:  inFD,
		outFD: outFD,
		out:   out,
		state: oldState,
		sigCh: sigCh,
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
	return t.sigCh
}

func (t *terminalSession) Close() {
	if t == nil || t.restored {
		return
	}
	t.restored = true
	signal.Stop(t.sigCh)
	_, _ = io.WriteString(t.out, "\x1b[0m\x1b[?25h\x1b[?1049l")
	_ = term.Restore(t.inFD, t.state)
}

func startTerminalKeys(ctx context.Context, input *os.File, out chan<- KeyEvent) (func(), error) {
	wake, stop, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	poll := []unix.PollFd{{Fd: int32(input.Fd()), Events: unix.POLLIN}, {Fd: int32(wake.Fd()), Events: unix.POLLIN}}
	read := func(buf []byte) (int, error) {
		for {
			_, err := unix.Poll(poll, -1)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return 0, err
			}
			if poll[1].Revents != 0 {
				return 0, io.EOF
			}
			return input.Read(buf)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		readKeys(ctx, read, out)
	}()
	return func() {
		_ = stop.Close()
		<-done
		_ = wake.Close()
	}, nil
}
