// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix

package keylog

import (
	"errors"
	"fmt"
	"os"
)

var errSecureFileUnsupported = fmt.Errorf("keylog: secure file capture on this platform: %w", errors.ErrUnsupported)

func openParentDir(string, bool) (*os.File, error) { return nil, errSecureFileUnsupported }

func validateExistingTarget(*os.File, string, string, bool) error {
	return errSecureFileUnsupported
}

func openTargetFile(*os.File, string, string, bool) (*os.File, int64, error) {
	return nil, 0, errSecureFileUnsupported
}

func renameInDir(*os.File, string, string, string) error { return errSecureFileUnsupported }

func readDirEntries(*os.File, string) ([]os.DirEntry, error) { return nil, errSecureFileUnsupported }

func unlinkInDir(*os.File, string, string) error { return errSecureFileUnsupported }
