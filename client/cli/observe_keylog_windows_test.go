// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsKeylogPullAndDump(t *testing.T) {
	dir := t.TempDir()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	private := "D:P(A;;FA;;;" + user.User.Sid.String() + ")"
	setKeylogTestDACL(t, dir, private)
	path := filepath.Join(dir, "keys.log")
	for _, line := range []string{"initial", "appended"} {
		sink, err := openKeylogPullSink(t.Context(), path, false, false, io.Discard, true, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		writeErr := sink.WriteLine(t.Context(), line)
		if err := errors.Join(writeErr, sink.Close()); err != nil {
			t.Fatal(err)
		}
	}
	check := func(path, want string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil || string(data) != want {
			t.Fatalf("read %q: got %q, want %q, error %v", path, data, want, err)
		}
	}
	check(path, "initial\nappended\n")

	interrupted := errors.New("download interrupted")
	err = downloadKeylogOutput(path, io.Discard, func(w io.Writer) error {
		_, _ = io.WriteString(w, "partial")
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatalf("download error = %v", err)
	}
	check(path, "initial\nappended\n")

	download := func(w io.Writer) error {
		_, err := io.WriteString(w, "dumped")
		return err
	}
	for _, target := range []string{path, filepath.Join(dir, "new.log")} {
		if err := downloadKeylogOutput(target, io.Discard, download); err != nil {
			t.Fatal(err)
		}
		check(target, "dumped")
		parent, name, err := openKeylogDirectory(target)
		if err != nil {
			t.Fatal(err)
		}
		f, err := openWindowsKeylog(parent, name, user.User.Sid, 0, windows.FILE_OPEN)
		_ = parent.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	setKeylogTestDACL(t, dir, private+"(A;;FW;;;WD)")
	sharedTarget := filepath.Join(dir, "shared.log")
	if err := downloadKeylogOutput(sharedTarget, io.Discard, download); err != nil {
		t.Fatal(err)
	}
	if err := downloadKeylogOutput(sharedTarget, io.Discard, func(w io.Writer) error {
		_, err := io.WriteString(w, "replacement")
		return err
	}); err == nil {
		t.Fatal("dump overwrote an existing file in a shared directory")
	}
	check(sharedTarget, "dumped")
	setKeylogTestDACL(t, dir, private)
	setKeylogTestDACL(t, path, private+"(A;;FR;;;WD)")
	if sink, err := openKeylogPullSink(t.Context(), path, true, false, io.Discard, true, io.Discard); err == nil {
		_ = sink.Close()
		t.Fatal("truncate accepted file readable by Everyone")
	}
	if err := downloadKeylogOutput(path, io.Discard, download); err == nil {
		t.Fatal("dump replaced a file readable by Everyone")
	}
	check(path, "dumped")
	if files, err := filepath.Glob(filepath.Join(dir, ".dae-keylog-*")); err != nil || len(files) != 0 {
		t.Fatalf("temporary files after failed downloads: %v, error %v", files, err)
	}
}

func TestWindowsKeylogWriteWithoutDirectoryListing(t *testing.T) {
	dir := t.TempDir()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	// Allow traverse, attributes and file creation, and reserve ACL changes for cleanup.
	const access = windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES | windows.FILE_WRITE_DATA | windows.WRITE_DAC
	setKeylogTestDACL(t, dir, fmt.Sprintf("D:P(A;;0x%x;;;%s)", access, sid))
	defer setKeylogTestDACL(t, dir, "D:P(A;;FA;;;"+sid+")")
	path := filepath.Join(dir, "drop.log")
	if err := downloadKeylogOutput(path, io.Discard, func(w io.Writer) error {
		_, err := io.WriteString(w, "first\n")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sink, err := openKeylogPullSink(t.Context(), path, false, false, io.Discard, true, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(sink.WriteLine(t.Context(), "second"), sink.Close()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "first\nsecond\n" {
		t.Fatalf("read drop.log = %q, %v", data, err)
	}
}

func setKeylogTestDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}
