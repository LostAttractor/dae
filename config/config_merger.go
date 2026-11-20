/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/daeuniverse/dae/common/resource"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

var (
	ErrCircularInclude = fmt.Errorf("circular include is not allowed")
)

const (
	maxConfigFileSize   = 4 * 1024 * 1024
	maxMergedConfigSize = 16 * 1024 * 1024
	maxConfigFiles      = 1024
	maxIncludeDepth     = 32
)

type InvalidFilenameError struct {
	Path string
}

func (e *InvalidFilenameError) Error() string {
	return fmt.Sprintf("invalid config filename %v: must have suffix .dae", e.Path)
}

type UnsafePermissionsError struct {
	Path string
	Mode os.FileMode
}

func (e *UnsafePermissionsError) Error() string {
	return fmt.Sprintf("permissions %04o for '%v' are too open; requires the file is NOT writable by the same group and NOT accessible by others; suggest 0640 or 0600", e.Mode.Perm(), e.Path)
}

type Merger struct {
	entry    string
	entryDir string
	initErr  error
}

type configMerge struct {
	*Merger
	sections    map[string]*config_parser.Section
	visits      map[string]bool // true while the file is on the DFS stack
	opener      *secureFileOpener
	mergedBytes int64
}

func NewMerger(entry string) *Merger {
	entry, err := filepath.Abs(entry)
	return &Merger{
		entry:    entry,
		entryDir: filepath.Dir(entry),
		initErr:  err,
	}
}

func (m *Merger) Merge() ([]*config_parser.Section, []string, error) {
	return m.MergeContext(context.Background())
}

// MergeContext freezes file selection and validated source bytes, not parsed state.
func (m *Merger) MergeContext(ctx context.Context) ([]*config_parser.Section, []string, error) {
	if m.initErr != nil {
		return nil, nil, fmt.Errorf("failed to resolve config entry path: %w", m.initErr)
	}
	merge := configMerge{
		Merger:   m,
		sections: make(map[string]*config_parser.Section),
		visits:   make(map[string]bool),
	}
	defer func() {
		if merge.opener != nil {
			_ = merge.opener.Close()
		}
	}()

	err := merge.dfsMerge(ctx, m.entry, "", 0)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, nil, ctxErr
	}
	if err != nil {
		return nil, nil, err
	}
	sections := slices.AppendSeq(make([]*config_parser.Section, 0, len(merge.sections)), maps.Values(merge.sections))
	return sections, slices.Collect(maps.Keys(merge.visits)), nil
}

func relativePathWithin(root, path string) (string, error) {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return "", err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("file is out of scope: %v", rel)
	}
	return rel, nil
}

func (m *Merger) relativeEntryPath(entry string) (string, error) {
	return relativePathWithin(m.entryDir, entry)
}

func (m *configMerge) readEntry(ctx context.Context, entry string) ([]*config_parser.Section, error) {
	// Check filename
	if !strings.HasSuffix(entry, ".dae") {
		return nil, &InvalidFilenameError{Path: entry}
	}
	if strings.ContainsRune(entry, 0) {
		return nil, fmt.Errorf("config path contains NUL: %w", os.ErrInvalid)
	}
	b, err := resource.ReadInput(ctx, "config/file:"+m.entryDir+"\x00"+entry, func(ctx context.Context) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if m.opener == nil {
			var err error
			m.opener, err = newSecureFileOpener(m.entryDir)
			if err != nil {
				return nil, fmt.Errorf("failed to initialize config file opener for %v: %w", m.entryDir, err)
			}
		}
		return m.readConfigFile(entry)
	})
	if err != nil {
		return nil, err
	}
	if len(b) > maxConfigFileSize {
		return nil, fmt.Errorf("config file %v exceeds %d bytes", entry, maxConfigFileSize)
	}
	m.mergedBytes += int64(len(b))
	if m.mergedBytes > maxMergedConfigSize {
		return nil, fmt.Errorf("merged configuration exceeds %d bytes", maxMergedConfigSize)
	}
	entrySections, err := config_parser.Parse(string(b))
	if err != nil {
		return nil, fmt.Errorf("failed to parse config file %v:\n%w", entry, err)
	}
	config_parser.SetSourceFile(entrySections, entry)
	return entrySections, nil
}

func (m *configMerge) readConfigFile(entry string) ([]byte, error) {
	var f *os.File
	var err error
	if entry == m.entry {
		// The entry is explicitly selected by the user and may itself be a
		// symlink managed by systems such as NixOS. Includes remain confined to
		// the lexical entry directory below.
		f, err = openConfigEntry(entry)
	} else {
		f, err = m.opener.Open(entry)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to securely open config file %v: %w", entry, err)
	}
	defer f.Close()
	// Check file access.
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("config is not a regular file: %v", entry)
	}
	if fi.Mode()&0037 > 0 {
		return nil, &UnsafePermissionsError{Path: entry, Mode: fi.Mode()}
	}
	// Bound reads even if the file grows after Stat.
	if fi.Size() > maxConfigFileSize {
		return nil, fmt.Errorf("config file %v exceeds %d bytes", entry, maxConfigFileSize)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxConfigFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxConfigFileSize {
		return nil, fmt.Errorf("config file %v exceeds %d bytes", entry, maxConfigFileSize)
	}
	return b, nil
}

func unsqueezeEntries(patternEntries []string, limit int) (unsqueezed []string, err error) {
	if limit < 0 {
		return nil, fmt.Errorf("configuration includes more than %d files", maxConfigFiles)
	}
	unsqueezed = make([]string, 0, min(len(patternEntries), limit))
	seen := make(map[string]bool)
	seenPatterns := make(map[string]bool)
	for _, pattern := range patternEntries {
		if seenPatterns[pattern] {
			continue
		}
		seenPatterns[pattern] = true
		files, err := globConfigFiles(pattern, limit)
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			if seen[file] {
				continue
			}
			if len(unsqueezed) == limit {
				return nil, fmt.Errorf("configuration includes more than %d files", maxConfigFiles)
			}
			seen[file] = true
			unsqueezed = append(unsqueezed, file)
		}
	}
	if len(unsqueezed) == 0 {
		unsqueezed = nil
	}
	return unsqueezed, nil
}

func globConfigFiles(pattern string, limit int) ([]string, error) {
	if _, err := filepath.Match(pattern, ""); err != nil {
		return nil, err
	}
	volume := filepath.VolumeName(pattern)
	remainder := strings.TrimPrefix(pattern, volume)
	base := volume
	if filepath.IsAbs(pattern) {
		base += string(filepath.Separator)
		remainder = strings.TrimLeft(remainder, string(filepath.Separator))
	}
	parts := strings.Split(remainder, string(filepath.Separator))
	matches := make([]string, 0, min(limit, len(parts)))

	var walk func(string, int) error
	walk = func(path string, part int) error {
		if part == len(parts) {
			if !strings.HasSuffix(path, ".dae") {
				return nil
			}
			fi, err := os.Stat(path)
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if !fi.Mode().IsRegular() {
				return nil
			}
			if len(matches) == limit {
				return fmt.Errorf("configuration includes more than %d files", maxConfigFiles)
			}
			matches = append(matches, path)
			return nil
		}

		component := parts[part]
		if !strings.ContainsAny(component, `*?[\`) {
			return walk(filepath.Join(path, component), part+1)
		}
		dir := path
		if dir == "" {
			dir = "."
		}
		fi, err := os.Stat(dir)
		if err != nil || !fi.IsDir() {
			return nil
		}
		f, err := os.Open(dir)
		if err != nil {
			return nil
		}
		defer f.Close()
		for {
			entries, readErr := f.ReadDir(128)
			for _, entry := range entries {
				matched, matchErr := filepath.Match(component, entry.Name())
				if matchErr != nil {
					return matchErr
				}
				if matched {
					if err := walk(filepath.Join(path, entry.Name()), part+1); err != nil {
						return err
					}
				}
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil {
				return nil
			}
		}
		return nil
	}

	if err := walk(base, 0); err != nil {
		return nil, err
	}
	slices.Sort(matches)
	return matches, nil
}

func (m *configMerge) dfsMerge(ctx context.Context, entry, parent string, depth int) error {
	if active, visited := m.visits[entry]; visited {
		if active {
			return fmt.Errorf("%w: %v -> %v -> ... -> %v", ErrCircularInclude, parent, entry, parent)
		}
		return nil
	}
	if depth > maxIncludeDepth {
		return fmt.Errorf("configuration include depth exceeds %d at %v", maxIncludeDepth, entry)
	}
	if len(m.visits) == maxConfigFiles {
		return fmt.Errorf("configuration includes more than %d files", maxConfigFiles)
	}
	m.visits[entry] = true
	sections, err := m.readEntry(ctx, entry)
	if err != nil {
		return err
	}
	// Append before descending to preserve depth-first order within each section.
	var patternEntries []string
	for _, section := range sections {
		merged, repeated := m.sections[section.Name]
		if repeated {
			merged.Items = append(merged.Items, section.Items...)
		} else {
			merged = section
			m.sections[section.Name] = merged
		}
		// A lone root section keeps its parsed slice; merged sections use an empty slice.
		if merged.Items == nil && (repeated || depth > 0) {
			merged.Items = []*config_parser.Item{}
		}
		if section.Name != "include" {
			continue
		}
		for _, include := range section.Items {
			param, ok := include.Value.(*config_parser.Param)
			if !ok {
				return fmt.Errorf("unsupported include grammar in %v: expected a configuration file path or glob pattern", entry)
			}
			nextEntry := param.String(true, false)
			if !filepath.IsAbs(nextEntry) {
				nextEntry = filepath.Join(m.entryDir, nextEntry)
			}
			nextEntry = filepath.Clean(nextEntry)
			if _, err := m.relativeEntryPath(nextEntry); err != nil {
				return fmt.Errorf("invalid include path %v in %v: %w", nextEntry, entry, err)
			}
			patternEntries = append(patternEntries, nextEntry)
		}
	}
	// DFS and merge children recursively.
	var childEntries []string
	if resource.HasInputs(ctx) {
		selection, readErr := resource.ReadInput(ctx, "config/includes:"+m.entryDir+"\x00"+entry, func(context.Context) ([]byte, error) {
			children, err := unsqueezeEntries(patternEntries, maxConfigFiles)
			if err != nil {
				return nil, err
			}
			// Glob results are nonempty Linux paths; NUL preserves their raw bytes.
			return []byte(strings.Join(children, "\x00")), nil
		})
		if readErr != nil {
			return readErr
		}
		if len(selection) != 0 {
			childEntries = strings.Split(string(selection), "\x00")
		}
	} else {
		childEntries, err = unsqueezeEntries(patternEntries, maxConfigFiles)
		if err != nil {
			return err
		}
	}
	if len(childEntries) > maxConfigFiles {
		return fmt.Errorf("configuration includes more than %d files", maxConfigFiles)
	}
	for _, nextEntry := range childEntries {
		nextEntry = filepath.Clean(nextEntry)
		if _, err := m.relativeEntryPath(nextEntry); err != nil {
			return err
		}
		if err := m.dfsMerge(ctx, nextEntry, entry, depth+1); err != nil {
			return err
		}
	}
	m.visits[entry] = false
	return nil
}
