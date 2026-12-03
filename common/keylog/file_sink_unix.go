// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package keylog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func checkKeylogDir(fd int, dir string) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	// Trusted sticky directories such as /tmp protect entries owned by this process.
	if (stat.Uid != 0 && int(stat.Uid) != os.Geteuid()) || (stat.Mode&0022 != 0 && stat.Mode&unix.S_ISVTX == 0) {
		return fmt.Errorf("keylog: unsafe owner or permissions on directory %q", dir)
	}
	return nil
}

// Resolve each component relative to the preceding directory fd so creation
// and rotation cannot follow a symlink anywhere in the path.
func openParentDir(dir string, create bool) (*os.File, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	start, rest := ".", dir
	if filepath.IsAbs(dir) {
		start, rest = "/", strings.TrimLeft(dir, "/")
	}
	fd, err := unix.Open(start, flags, 0)
	if err != nil {
		return nil, fmt.Errorf("keylog: open parent directory %q: %w", start, err)
	}
	if err := checkKeylogDir(fd, start); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	current := start
	for part := range strings.SplitSeq(rest, "/") {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		next, err := unix.Openat(fd, part, flags, 0)
		if create && errors.Is(err, unix.ENOENT) {
			if err := unix.Mkdirat(fd, part, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
				_ = unix.Close(fd)
				return nil, fmt.Errorf("keylog: create parent directory %q: %w", current, err)
			}
			next, err = unix.Openat(fd, part, flags, 0)
		}
		if err != nil {
			symlink := errors.Is(err, unix.ELOOP)
			if errors.Is(err, unix.ENOTDIR) {
				var stat unix.Stat_t
				symlink = unix.Fstatat(fd, part, &stat, unix.AT_SYMLINK_NOFOLLOW) == nil && stat.Mode&unix.S_IFMT == unix.S_IFLNK
			}
			_ = unix.Close(fd)
			if symlink {
				return nil, fmt.Errorf("%w: parent directory %q", ErrSymlinkPath, current)
			}
			return nil, fmt.Errorf("keylog: open parent directory %q: %w", current, err)
		}
		_ = unix.Close(fd)
		if err := checkKeylogDir(next, current); err != nil {
			_ = unix.Close(next)
			return nil, err
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), dir), nil
}

// openTargetFile atomically opens baseName relative to the pinned parent dirFD
// with O_NOFOLLOW (and O_EXCL on rotation), verifies it is a regular file owned by
// this process's effective UID, and enforces mode 0600 before returning it.
func openTargetFile(dirHandle *os.File, fullPath, baseName string, exclusive bool) (*os.File, int64, error) {
	flags := unix.O_WRONLY | unix.O_CREAT | unix.O_APPEND | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	if exclusive {
		flags |= unix.O_EXCL
	}
	fd, err := unix.Openat(int(dirHandle.Fd()), baseName, flags, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, 0, fmt.Errorf("%w: %q", ErrSymlinkPath, fullPath)
		}
		return nil, 0, fmt.Errorf("keylog: open %q: %w", fullPath, err)
	}
	f := os.NewFile(uintptr(fd), fullPath)

	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("keylog: stat %q: %w", fullPath, err)
	}
	if err := checkKeylogTarget(&stat, fullPath); err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	if stat.Mode&0o777 != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return nil, 0, fmt.Errorf("keylog: chmod 0600 %q: %w", fullPath, err)
		}
	}
	return f, stat.Size, nil
}

func checkKeylogTarget(stat *unix.Stat_t, fullPath string) error {
	if stat.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("%w: %q", ErrSymlinkPath, fullPath)
	}
	if stat.Nlink != 1 {
		return fmt.Errorf("keylog: target %q has %d links", fullPath, stat.Nlink)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("keylog: target %q is not a regular file", fullPath)
	}
	if uid := os.Geteuid(); int(stat.Uid) != uid {
		return fmt.Errorf("keylog: target %q is owned by uid %d, expected %d", fullPath, stat.Uid, uid)
	}
	return nil
}

func validateExistingTarget(dir *os.File, path, base string, active bool) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), base, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			if active {
				return unix.Faccessat(int(dir.Fd()), ".", unix.W_OK|unix.X_OK, unix.AT_EACCESS)
			}
			return nil
		}
		return err
	}
	if err := checkKeylogTarget(&stat, path); err != nil || !active {
		return err
	}
	return unix.Faccessat(int(dir.Fd()), base, unix.W_OK, unix.AT_EACCESS|unix.AT_SYMLINK_NOFOLLOW)
}

func renameInDir(dirHandle *os.File, _, oldBase, newBase string) error {
	dirFD := int(dirHandle.Fd())
	return unix.Renameat(dirFD, oldBase, dirFD, newBase)
}

func readDirEntries(dirHandle *os.File, _ string) ([]os.DirEntry, error) {
	fd, err := unix.Openat(int(dirHandle.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), dirHandle.Name())
	defer dir.Close()
	return dir.ReadDir(-1)
}

func unlinkInDir(dirHandle *os.File, _, name string) error {
	return unix.Unlinkat(int(dirHandle.Fd()), name, 0)
}
