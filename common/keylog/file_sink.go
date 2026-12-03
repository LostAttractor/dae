// SPDX-License-Identifier: AGPL-3.0-only

package keylog

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrSymlinkPath is returned when a keylog target path or parent directory is a symlink.
var ErrSymlinkPath = errors.New("keylog: refusing symlink path")

var errSinkClosed = errors.New("keylog: file sink closed")

// secureRotatingSink writes NSS keylog lines directly to a 0600 regular file
// without following symlinks on open or rotation:
//   - verifies parent directory chain (rejecting symlink parents) and creates missing dirs 0700
//   - pins the parent directory fd on Unix and opens active/rotated files with O_NOFOLLOW|O_CLOEXEC
//   - enforces mode 0600 via fchmod BEFORE any secret bytes are written
//   - writes complete lines for live Wireshark tailing
//   - rotates atomically by size and prunes backups per MaxBackups / MaxAgeDays
type secureRotatingSink struct {
	mu           sync.Mutex
	path         string
	dir          string
	base         string
	prefix       string
	ext          string
	maxBytes     int64
	maxBackups   int
	maxAge       time.Duration
	bytesWritten int64
	rotateSeq    uint64
	active       bool
	closed       bool
	pruneTimer   *time.Timer
	pruneErr     atomic.Pointer[string]

	dirHandle *os.File // pinned parent directory fd on Unix (nil on non-Unix)
	file      *os.File
}

// The caller holds configMu. On reactivation, resolve the full path again:
// the pinned directory and the active file may both have been renamed.
func (m *Manager) prepareFileSink(path string, active bool) (*secureRotatingSink, error) {
	if path == "" {
		return nil, nil
	}
	if s := m.sink; s != nil && path == m.cfg.FilePath {
		if !active {
			return s, nil
		}
		if m.cfg.Enabled && m.cfg.Legs != 0 {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s, s.openFileLocked()
		}
	}
	return prepareSecureRotatingSink(path, active)
}

// ValidateFilePath checks existing components during replacement preflight.
func ValidateFilePath(path string, active bool) error {
	for {
		sink, err := prepareSecureRotatingSink(path, false)
		if err != nil {
			return err
		}
		if sink != nil {
			defer sink.Close()
			return validateExistingTarget(sink.dirHandle, sink.path, sink.base, active)
		}
		if !active {
			return nil
		}
		// Check creation permission at the first existing ancestor.
		path = filepath.Dir(filepath.Clean(path))
	}
}

func prepareSecureRotatingSink(path string, active bool) (*secureRotatingSink, error) {
	if path == "" || path[len(path)-1] == os.PathSeparator {
		return nil, fmt.Errorf("keylog: invalid file path %q", path)
	}
	cleanPath := filepath.Clean(path)
	if cleanPath == "" || cleanPath == "." || cleanPath == string(filepath.Separator) {
		return nil, fmt.Errorf("keylog: invalid file path %q", path)
	}

	dir := filepath.Dir(cleanPath)
	base := filepath.Base(cleanPath)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("keylog: invalid file path %q", path)
	}

	dirHandle, err := openParentDir(dir, active)
	if err != nil {
		if !active && errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext)
	sink := &secureRotatingSink{
		path:      cleanPath,
		dir:       dir,
		base:      base,
		prefix:    prefix,
		ext:       ext,
		dirHandle: dirHandle,
	}
	if active {
		if err := sink.openFileLocked(); err != nil {
			_ = sink.Close()
			return nil, err
		}
	}
	return sink, nil
}

func (s *secureRotatingSink) openFileLocked() error {
	if s.closed {
		return errSinkClosed
	}
	if s.file != nil {
		return nil
	}
	f, size, err := openTargetFile(s.dirHandle, s.path, s.base, false)
	if err != nil {
		return err
	}
	s.file = f
	s.bytesWritten = size
	return nil
}

func (s *secureRotatingSink) configure(cfg Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxBytes = int64(cfg.MaxFileMB) << 20
	s.maxBackups = cfg.MaxBackups
	s.maxAge = time.Duration(cfg.MaxAgeDays) * 24 * time.Hour
	s.active = cfg.Enabled && cfg.Legs != 0
	_ = s.pruneBackupsLocked(time.Now().UTC())
	if !s.active && s.file != nil {
		err := s.file.Close()
		s.file = nil
		return err
	}
	return nil
}

func (s *secureRotatingSink) Write(line []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.active {
		return 0, errSinkClosed
	}

	if err := s.openFileLocked(); err != nil {
		return 0, err
	}

	if s.maxBytes > 0 && s.bytesWritten > 0 && s.bytesWritten+int64(len(line)) > s.maxBytes {
		if err := s.rotateLocked(); err != nil {
			return 0, err
		}
	}

	n, err := s.file.Write(line)
	s.bytesWritten += int64(n)
	return n, err
}

func (s *secureRotatingSink) Rotate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.active {
		return errSinkClosed
	}
	return s.rotateLocked()
}

func (s *secureRotatingSink) rotateLocked() error {
	if s.maxBackups == 0 && s.file != nil {
		if err := s.file.Truncate(0); err != nil {
			return err
		}
		s.bytesWritten = 0
		return nil
	}
	if s.file != nil {
		if err := s.file.Close(); err != nil {
			s.file = nil
			return err
		}
		s.file = nil
	}

	s.rotateSeq++
	backupBase := s.backupNameLocked(time.Now().UTC())
	if err := renameInDir(s.dirHandle, s.dir, s.base, backupBase); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("keylog: rotate %q: %w", s.path, err)
	}

	// Open the fresh active file atomically with O_EXCL|O_NOFOLLOW and 0600
	// BEFORE any subsequent secret bytes are written.
	f, size, err := openTargetFile(s.dirHandle, s.path, s.base, true)
	if err != nil {
		return err
	}
	s.file = f
	s.bytesWritten = size
	return s.pruneBackupsLocked(time.Now().UTC())
}

func (s *secureRotatingSink) backupNameLocked(now time.Time) string {
	stamp := now.Format(backupTimeLayout)
	return fmt.Sprintf("%s-%s-%d%s", s.prefix, stamp, s.rotateSeq, s.ext)
}

const backupTimeLayout = "2006-01-02T15-04-05.000"

func (s *secureRotatingSink) pruneBackupsLocked(now time.Time) (err error) {
	var earliestExpiry time.Time
	defer func() {
		if err == nil {
			s.pruneErr.Store(nil)
		} else {
			s.pruneErr.Store(new(err.Error()))
		}
		if s.maxAge <= 0 {
			earliestExpiry = time.Time{}
		} else if err != nil {
			earliestExpiry = now.Add(time.Minute)
		}
		if earliestExpiry.IsZero() {
			if s.pruneTimer != nil {
				s.pruneTimer.Stop()
			}
		} else if s.pruneTimer != nil {
			s.pruneTimer.Reset(time.Until(earliestExpiry))
		} else {
			s.pruneTimer = time.AfterFunc(time.Until(earliestExpiry), func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				if !s.closed {
					_ = s.pruneBackupsLocked(time.Now().UTC())
				}
			})
		}
	}()
	entries, err := readDirEntries(s.dirHandle, s.dir)
	if err != nil {
		return fmt.Errorf("keylog: read backups: %w", err)
	}
	type backupFile struct {
		name string
		at   time.Time
		seq  uint64
	}
	var backups []backupFile
	pfx := s.prefix + "-"
	for _, entry := range entries {
		name := entry.Name()
		if name == s.base || entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		stem, prefixOK := strings.CutPrefix(name, pfx)
		stem, suffixOK := strings.CutSuffix(stem, s.ext)
		stamp, sequence, sequenceOK := strings.CutLast(stem, "-")
		if !prefixOK || !suffixOK || !sequenceOK {
			continue
		}
		at, err := time.Parse(backupTimeLayout, stamp)
		seq, seqErr := strconv.ParseUint(sequence, 10, 64)
		if err != nil || at.Format(backupTimeLayout) != stamp ||
			seqErr != nil || seq == 0 || strconv.FormatUint(seq, 10) != sequence ||
			!entry.Type().IsRegular() {
			continue
		}
		backups = append(backups, backupFile{name: name, at: at, seq: seq})
	}
	if len(backups) == 0 {
		return nil
	}
	// Newest first.
	slices.SortFunc(backups, func(a, b backupFile) int {
		if c := b.at.Compare(a.at); c != 0 {
			return c
		}
		return cmp.Compare(b.seq, a.seq)
	})
	for i, b := range backups {
		expiry := b.at.Add(s.maxAge)
		if i >= s.maxBackups || s.maxAge > 0 && !expiry.After(now) {
			if removeErr := unlinkInDir(s.dirHandle, s.dir, b.name); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, fmt.Errorf("keylog: remove backup %q: %w", b.name, removeErr))
			}
		} else if s.maxAge > 0 && (earliestExpiry.IsZero() || expiry.Before(earliestExpiry)) {
			earliestExpiry = expiry
		}
	}
	return err
}

func (s *secureRotatingSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.pruneTimer != nil {
		s.pruneTimer.Stop()
	}
	var err error
	if s.file != nil {
		err = errors.Join(err, s.file.Close())
		s.file = nil
	}
	if s.dirHandle != nil {
		err = errors.Join(err, s.dirHandle.Close())
		s.dirHandle = nil
	}
	return err
}
