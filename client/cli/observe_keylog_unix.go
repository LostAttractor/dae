//go:build unix

// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func downloadKeylogOutput(path string, stdout io.Writer, download func(io.Writer) error) error {
	return downloadOutput(path, 0600, stdout, download)
}

func verifyOwnerAndMode(path string, st *syscall.Stat_t, mode os.FileMode, requireExact0600 bool) error {
	euid := uint32(os.Geteuid())
	if st.Uid != euid {
		return fmt.Errorf("keylog output %q is owned by uid %d, expected current user uid %d", path, st.Uid, euid)
	}
	if requireExact0600 && mode.Perm() != 0600 {
		return fmt.Errorf("keylog output %q has permissions %04o, require 0600 before writing secrets", path, mode.Perm())
	}
	return nil
}

func openKeylogPullSink(ctx context.Context, path string, truncate, fifo bool, stdout io.Writer, quiet bool, errOut io.Writer) (keylogPullSink, error) {
	if path == "" {
		return &stdoutKeylogSink{w: stdout}, nil
	}
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("create keylog output directory %q: %w", dir, err)
		}
	}
	if fifo {
		return openKeylogFIFOSink(ctx, clean, quiet, errOut)
	}

	// Open non-blocking without O_TRUNC so we never block on a FIFO or truncate a
	// file before verifying regular-file type, owner, and 0600 permissions on this fd.
	flags := syscall.O_CREAT | syscall.O_WRONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	if !truncate {
		flags |= syscall.O_APPEND
	}
	fd, openErr := syscall.Open(clean, flags, 0600)
	if openErr != nil {
		if errors.Is(openErr, syscall.ENXIO) {
			return nil, fmt.Errorf("keylog output %q must be a regular file (use --fifo for a named pipe)", clean)
		}
		return nil, fmt.Errorf("open keylog file %q: %w", clean, openErr)
	}
	var st syscall.Stat_t
	if fstatErr := syscall.Fstat(fd, &st); fstatErr != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("fstat keylog file %q: %w", clean, fstatErr)
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("keylog output %q must be a regular file (use --fifo for a named pipe)", clean)
	}
	if err := verifyOwnerAndMode(clean, &st, os.FileMode(st.Mode&0o777), true); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), clean)
	if truncate {
		if err := f.Truncate(0); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("truncate keylog file %q: %w", clean, err)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("seek keylog file %q: %w", clean, err)
		}
	}
	return &fileKeylogSink{f: f, sync: true}, nil
}

func openKeylogFIFOSink(ctx context.Context, clean string, quiet bool, errOut io.Writer) (keylogPullSink, error) {
	info, err := os.Lstat(clean)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := syscall.Mkfifo(clean, 0600); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return nil, fmt.Errorf("create keylog FIFO %q: %w", clean, mkErr)
		}
		info, err = os.Lstat(clean)
	}
	if err != nil {
		return nil, fmt.Errorf("stat keylog FIFO %q: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("keylog FIFO %q must not be a symlink", clean)
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		return nil, fmt.Errorf("%q is not a named pipe (FIFO)", clean)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := verifyOwnerAndMode(clean, st, info.Mode(), true); err != nil {
			return nil, err
		}
	}

	// Open with O_NONBLOCK so waiting for a reader honors ctx cancellation.
	announced := false
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		fd, openErr := syscall.Open(clean, syscall.O_WRONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if openErr == nil {
			var st syscall.Stat_t
			if fstatErr := syscall.Fstat(fd, &st); fstatErr != nil {
				_ = syscall.Close(fd)
				return nil, fmt.Errorf("fstat keylog FIFO %q: %w", clean, fstatErr)
			}
			if (st.Mode & syscall.S_IFMT) != syscall.S_IFIFO {
				_ = syscall.Close(fd)
				return nil, fmt.Errorf("%q is not a named pipe (FIFO)", clean)
			}
			if err := verifyOwnerAndMode(clean, &st, os.FileMode(st.Mode&0o777), true); err != nil {
				_ = syscall.Close(fd)
				return nil, err
			}
			// O_NONBLOCK allows Go's runtime poller to support SetWriteDeadline on the FIFO.
			return &fileKeylogSink{f: os.NewFile(uintptr(fd), clean), sync: false, isFIFO: true}, nil
		}
		if !errors.Is(openErr, syscall.ENXIO) {
			return nil, fmt.Errorf("open keylog FIFO %q: %w", clean, openErr)
		}
		if !announced && !quiet && errOut != nil {
			announced = true
			fmt.Fprintf(errOut, "Waiting for reader on FIFO %s (mode 0600)...\n", clean)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}
