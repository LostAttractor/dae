//go:build unix

// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func withInterruptContext(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}
