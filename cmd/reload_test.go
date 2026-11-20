/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/internal/daemon"
)

func TestSuspendUsesAcceptedConfigAfterFailedReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.dae")
	if err := os.WriteFile(path, []byte("invalid configuration"), 0600); err != nil {
		t.Fatal(err)
	}
	current := &config.Config{Global: config.Global{
		LanInterface: []string{"lan0"}, WanInterface: []string{"wan0"},
		TproxyPort: 12345, LogLevel: "debug",
	}}
	if _, _, err := daemon.LoadReloadConfig(path, current, false); err == nil {
		t.Fatal("invalid reload succeeded")
	}
	next, _, err := daemon.LoadReloadConfig(path, current, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Global.LanInterface) != 0 || len(next.Global.WanInterface) != 0 || next.Global.LogLevel != "warning" || next.Global.TproxyPort != current.Global.TproxyPort {
		t.Fatalf("suspended configuration = %+v", next.Global)
	}
	if current.Global.LanInterface[0] != "lan0" || current.Global.WanInterface[0] != "wan0" || current.Global.LogLevel != "debug" {
		t.Fatal("preparing suspend mutated the active configuration")
	}
}

func TestWaitForOperationCanceledIncludesContinuationHint(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	_, err := waitForOperation(ctx, operationWaitOptions{
		id:           "op-42",
		kind:         "reload",
		timeout:      time.Minute,
		pollInterval: time.Millisecond,
		poll: func(context.Context, string) (*api.Operation, error) {
			cancel()
			return &api.Operation{ID: "op-42", Kind: "reload", State: "running"}, nil
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected wrapped context.Canceled, got %v", err)
	}
	if !strings.Contains(err.Error(), "dae operation get op-42") {
		t.Fatalf("missing continuation hint: %v", err)
	}
}

func TestReloadProgressLogPipeHandlesLargeLines(t *testing.T) {
	var stderr, stdout bytes.Buffer
	display := newReloadProgress(&stderr, &stdout, "reload")
	writer, err := display.openLogPipe()
	if err != nil {
		t.Fatal(err)
	}
	// Exceed bufio.Scanner's default 64 KiB token cap to verify the 1 MiB buffer.
	longLine := strings.Repeat("x", 80*1024)
	if _, err := writer.WriteString(longLine + "\ntail-marker\n"); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	display.Stop()
	if !strings.Contains(stderr.String(), "tail-marker") {
		t.Fatalf("log pipe truncated after >64 KiB line (stderr len=%d)", stderr.Len())
	}
}
