//go:build unix

// SPDX-License-Identifier: AGPL-3.0-only

package geoip

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

func fileIdentityFromInfo(path string, info os.FileInfo) (FileIdentity, error) {
	if !info.Mode().IsRegular() {
		return FileIdentity{}, fmt.Errorf("%s is not a regular file: %w", path, fs.ErrInvalid)
	}
	id := FileIdentity{
		Size:        info.Size(),
		ModTimeNano: info.ModTime().UnixNano(),
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		id.Dev = uint64(st.Dev)
		id.Ino = uint64(st.Ino)
	}
	return id, nil
}

func statFileIdentity(path string) (FileIdentity, error) {
	info, err := os.Stat(path)
	if err != nil {
		return FileIdentity{}, err
	}
	return fileIdentityFromInfo(path, info)
}
