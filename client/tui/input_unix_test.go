//go:build unix

// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestTerminalKeysStopWithoutConsumingMoreInput(t *testing.T) {
	input, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	defer writer.Close()
	ctx, cancel := context.WithCancel(t.Context())
	keys := make(chan KeyEvent)
	stop, err := startTerminalKeys(ctx, input, keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.WriteString("a"); err != nil {
		t.Fatal(err)
	}
	if ev := <-keys; ev.Rune != 'a' {
		t.Fatalf("first key: %+v", ev)
	}
	cancel()
	done := make(chan struct{})
	go func() { stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("key reader remained blocked on idle input")
	}
	if _, ok := <-keys; ok {
		t.Fatal("key stream stayed open")
	}
	if _, err := writer.WriteString("b"); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if _, err := input.Read(buf[:]); err != nil || buf[0] != 'b' {
		t.Fatalf("caller input: got %q, err %v", buf, err)
	}
}
