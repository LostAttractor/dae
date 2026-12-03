//go:build !unix && !windows

// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func downloadKeylogOutput(path string, stdout io.Writer, download func(io.Writer) error) error {
	return downloadOutput(path, 0600, stdout, download)
}

func openKeylogPullSink(ctx context.Context, path string, truncate, fifo bool, stdout io.Writer, _ bool, _ io.Writer) (keylogPullSink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if path == "" {
		return &stdoutKeylogSink{w: stdout}, nil
	}
	if fifo {
		return nil, fmt.Errorf("--fifo is only supported on Unix platforms")
	}
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("create keylog output directory %q: %w", dir, err)
		}
	}
	flags := os.O_CREATE | os.O_WRONLY
	if truncate {
		flags |= os.O_TRUNC
	} else {
		flags |= os.O_APPEND
	}
	f, err := os.OpenFile(clean, flags, 0600)
	if err != nil {
		return nil, fmt.Errorf("open keylog file %q: %w", clean, err)
	}
	return &fileKeylogSink{f: f, sync: true}, nil
}
