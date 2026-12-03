// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix

package keylog

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const fileSinkSupported = false

func TestUnsupportedFileCaptureLeavesPathUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture", "keys.log")
	for _, enabled := range []bool{false, true} {
		_, err := NewManager(Config{Enabled: enabled, FilePath: path, Legs: AllLegs})
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("enabled=%t: got %v", enabled, err)
		}
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("capture directory should be absent: %v", err)
	}
}
