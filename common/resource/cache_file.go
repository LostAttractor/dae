// SPDX-License-Identifier: AGPL-3.0-only

package resource

import (
	"context"
	"errors"
	"os"

	"github.com/daeuniverse/dae/common/fileio"
	"github.com/daeuniverse/dae/common/persist"
	"golang.org/x/sys/unix"
)

func openCacheDir(path string, create bool) (*os.File, error) {
	if create {
		if err := persist.MkdirAll(path, 0700); err != nil {
			return nil, err
		}
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	var stat unix.Stat_t
	err = unix.Fstat(fd, &stat)
	if err == nil && (stat.Uid != uint32(os.Geteuid()) || stat.Mode&0022 != 0) {
		err = errors.New("resource cache directory must be owned by dae and not writable by group or others")
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func readCacheFile(ctx context.Context, dir *os.File, name string, limit int64) ([]byte, *unix.Stat_t, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, nil, err
	}
	if stat.Uid != uint32(os.Geteuid()) || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0077 != 0 || stat.Size > limit {
		return nil, nil, errors.New("resource cache must be an owned, private regular file within the size limit")
	}
	data, err := fileio.ReadBounded(ctx, f, limit)
	return data, &stat, err
}

func writeCacheFile(ctx context.Context, dir *os.File, name string, data []byte) (*unix.Stat_t, error) {
	stat, err := persist.ReplaceFileWithStat(ctx, dir, name, data)
	if err != nil {
		return nil, err
	}
	if err := dir.Sync(); err != nil {
		return nil, persist.AfterPublish(err)
	}
	return stat, nil
}

func (c Cache) stillPublished(snapshot *cacheSnapshot) bool {
	prev := snapshot.file
	if prev == nil {
		return false
	}
	dir, err := openCacheDir(c.Dir, false)
	if err != nil {
		return false
	}
	defer dir.Close()
	var cur unix.Stat_t
	return unix.Fstatat(int(dir.Fd()), cacheName(snapshot.Key), &cur, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		cur.Dev == prev.Dev && cur.Ino == prev.Ino && cur.Size == prev.Size && cur.Mtim == prev.Mtim &&
		cur.Mode == prev.Mode && cur.Uid == prev.Uid
}
