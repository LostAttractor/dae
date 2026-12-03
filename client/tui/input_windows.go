// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"context"
	"os"
	"time"

	win "golang.org/x/sys/windows"
)

func startTerminalKeys(ctx context.Context, input *os.File, out chan<- KeyEvent) (func(), error) {
	// Cancel only our console reads, leaving the caller's handle usable after Run.
	var handle win.Handle
	process := win.CurrentProcess()
	if err := win.DuplicateHandle(process, win.Handle(input.Fd()), process, &handle, 0, false, win.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	reader := os.NewFile(uintptr(handle), input.Name())
	done := make(chan struct{})
	go func() {
		defer close(done)
		readKeys(ctx, reader.Read, out)
	}()
	return func() {
		for {
			// A read can start between the context check and the system call.
			_ = win.CancelIoEx(handle, nil)
			select {
			case <-done:
				_ = reader.Close()
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}, nil
}
