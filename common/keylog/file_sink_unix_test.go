// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package keylog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fileSinkSupported = true

func TestFileSinkRejectsForeignOwnerBeforeChmod(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing the fixture's owner requires privilege")
	}
	path := filepath.Join(t.TempDir(), "sslkeylog.log")
	if err := os.WriteFile(path, []byte("existing log"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 65534, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareSecureRotatingSink(path, true); err == nil || !strings.Contains(err.Error(), "owned by uid 65534") {
		t.Fatalf("opening foreign-owned keylog file returned %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("rejected file's permissions changed to %o", info.Mode().Perm())
	}
}

func TestValidateKeylogPathWithoutSideEffects(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "new", "keylog")
	if err := ValidateFilePath(path, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("preflight created directory: %v", err)
	}
	path = filepath.Join(dir, "keylog")
	if err := os.WriteFile(path, []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateFilePath(path, true); err == nil {
		t.Fatal("hard-linked target passed preflight")
	}
	if _, err := prepareSecureRotatingSink(path, true); err == nil {
		t.Fatal("opened hard-linked target")
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareSecureRotatingSink(filepath.Join(dir, "unsafe"), true); err == nil {
		t.Fatal("opened file in writable directory")
	}
}

func TestActivePreflightRequiresWritableAncestor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("mode bits do not restrict root")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	if err := ValidateFilePath(filepath.Join(dir, "missing", "keylog"), true); err == nil {
		t.Fatal("unwritable ancestor passed active preflight")
	}
}
