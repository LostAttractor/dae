// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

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
	dir, name, err := openKeylogDirectory(path)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	access := uint32(windows.GENERIC_WRITE)
	if !truncate {
		access = windows.FILE_GENERIC_WRITE &^ windows.FILE_WRITE_DATA
	}
	f, err := openWindowsKeylog(dir, name, user.User.Sid, access, windows.FILE_CREATE)
	if errors.Is(err, os.ErrExist) {
		f, err = openWindowsKeylog(dir, name, user.User.Sid, access, windows.FILE_OPEN)
	}
	if err != nil {
		return nil, err
	}
	if truncate {
		if err := f.Truncate(0); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return &fileKeylogSink{f: f, sync: true}, nil
}

func downloadKeylogOutput(path string, stdout io.Writer, download func(io.Writer) error) (result error) {
	if path == "" || path == "-" {
		return download(stdout)
	}
	dir, name, err := openKeylogDirectory(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	owner := user.User.Sid
	f, err := openWindowsKeylog(dir, ".dae-keylog-"+rand.Text(), owner, windows.GENERIC_WRITE|windows.DELETE, windows.FILE_CREATE)
	if err != nil {
		return err
	}
	published := false
	h := windows.Handle(f.Fd())
	defer func() {
		if !published {
			remove := byte(1)
			if err := windows.NtSetInformationFile(h, &windows.IO_STATUS_BLOCK{}, &remove, 1, windows.FileDispositionInformation); err != nil {
				result = errors.Join(result, fmt.Errorf("remove temporary keylog: %w", err))
			}
		}
		if err := f.Close(); err != nil {
			result = errors.Join(result, err)
		}
	}()
	if err := download(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	err = renameWindowsKeylog(h, dir, name, false)
	if errors.Is(err, os.ErrExist) {
		// Windows rename identifies its destination by name, even when the source is a handle.
		if err := verifyKeylogReplaceDirectory(dir, owner); err != nil {
			return fmt.Errorf("cannot replace %q: %w", path, err)
		}
		existing, err := openWindowsKeylog(dir, name, owner, 0, windows.FILE_OPEN)
		if err != nil {
			return err
		}
		if err := existing.Close(); err != nil {
			return err
		}
		if err := renameWindowsKeylog(h, dir, name, true); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	published = true
	return nil
}

func openKeylogDirectory(path string) (*os.File, string, error) {
	parent, name := filepath.Split(path)
	if !filepath.IsLocal(name) || strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return nil, "", fmt.Errorf("invalid keylog file name %q", name)
	}
	parent = filepath.Clean(parent)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return nil, "", err
	}
	p, err := windows.UTF16PtrFromString(parent)
	if err != nil {
		return nil, "", err
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	open := func(access uint32) (windows.Handle, error) {
		return windows.CreateFile(p, access, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	}
	h, err := open(windows.FILE_TRAVERSE | windows.READ_CONTROL)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// Creating a new file or appending to a known file needs no directory ACL read.
		h, err = open(windows.FILE_TRAVERSE)
	}
	if err != nil {
		return nil, "", &os.PathError{Op: "open keylog directory", Path: parent, Err: err}
	}
	return os.NewFile(uintptr(h), parent), name, nil
}

func openWindowsKeylog(dir *os.File, name string, owner *windows.SID, access, disposition uint32) (*os.File, error) {
	child, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attrs := windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(dir.Fd()), ObjectName: child, Attributes: windows.OBJ_CASE_INSENSITIVE}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	if disposition == windows.FILE_CREATE {
		sid := owner.String()
		attrs.SecurityDescriptor, err = windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
		if err != nil {
			return nil, err
		}
	}
	var h windows.Handle
	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		&attrs, &windows.IO_STATUS_BLOCK{}, nil, windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ, disposition,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	path := filepath.Join(dir.Name(), name)
	if err != nil {
		return nil, &os.PathError{Op: "open keylog", Path: path, Err: err.(windows.NTStatus).Errno()}
	}
	if err := verifyWindowsKeylog(h, owner); err != nil {
		_ = windows.CloseHandle(h)
		return nil, &os.PathError{Op: "verify keylog", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func renameWindowsKeylog(h windows.Handle, dir *os.File, name string, replace bool) error {
	u, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}
	// FILE_RENAME_INFORMATION ends in a variable-length UTF-16 name.
	type renameInfo struct {
		replace uint32
		root    windows.Handle
		length  uint32
		name    [1]uint16
	}
	buf := make([]byte, int(unsafe.Sizeof(renameInfo{}))+2*len(u))
	info := (*renameInfo)(unsafe.Pointer(&buf[0]))
	if replace {
		info.replace = 1
	}
	info.root = windows.Handle(dir.Fd())
	info.length = uint32(2 * (len(u) - 1))
	copy(unsafe.Slice(&info.name[0], len(u)), u)
	if err := windows.NtSetInformationFile(h, &windows.IO_STATUS_BLOCK{}, &buf[0], uint32(len(buf)), windows.FileRenameInformation); err != nil {
		return &os.PathError{Op: "publish keylog", Path: filepath.Join(dir.Name(), name), Err: err.(windows.NTStatus).Errno()}
	}
	return nil
}

func verifyKeylogReplaceDirectory(dir *os.File, owner *windows.SID) error {
	sd, err := windows.GetSecurityInfo(windows.Handle(dir.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	trusted := func(sid *windows.SID) bool {
		return sid != nil && (sid.Equals(owner) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid))
	}
	actualOwner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	privateDirRequired := errors.New("use a private directory or a new file name")
	if !trusted(actualOwner) || dacl == nil {
		return privateDirRequired
	}
	const readOnly = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE | windows.GENERIC_READ | windows.GENERIC_EXECUTE
	for i := range dacl.AceCount {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return err
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || (ace.Mask&^readOnly != 0 && !trusted((*windows.SID)(unsafe.Pointer(&ace.SidStart)))) {
			return privateDirRequired
		}
	}
	return nil
}

func verifyWindowsKeylog(h windows.Handle, owner *windows.SID) error {
	kind, err := windows.GetFileType(h)
	if err != nil {
		return err
	}
	var info windows.ByHandleFileInformation
	if kind != windows.FILE_TYPE_DISK {
		return fmt.Errorf("output must be a regular file")
	}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 || info.NumberOfLinks != 1 {
		return fmt.Errorf("output must be a regular file without links")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	actualOwner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if actualOwner == nil || !actualOwner.Equals(owner) {
		return fmt.Errorf("output must be owned by the current user")
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if control&windows.SE_DACL_PROTECTED == 0 || dacl == nil || dacl.AceCount != 1 {
		return fmt.Errorf("output must have a protected owner-only DACL")
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		return err
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !owner.Equals((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
		return fmt.Errorf("output must have a protected owner-only DACL")
	}
	return nil
}
