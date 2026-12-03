//go:build !unix && !windows

// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"context"
	"os"
	"time"
)

func startTerminalKeys(ctx context.Context, input *os.File, out chan<- KeyEvent) (func(), error) {
	if err := input.SetReadDeadline(time.Time{}); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		readKeys(ctx, input.Read, out)
	}()
	return func() {
		_ = input.SetReadDeadline(time.Now())
		<-done
		_ = input.SetReadDeadline(time.Time{})
	}, nil
}
