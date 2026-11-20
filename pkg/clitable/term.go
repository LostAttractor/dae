// SPDX-License-Identifier: AGPL-3.0-only

package clitable

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

type fdWriter interface {
	Fd() uintptr
}

var isTerminal = term.IsTerminal

func colorEnabled(w io.Writer, mode string) (bool, error) {
	switch mode {
	case "auto":
		forceColor, noColor := os.Getenv("FORCE_COLOR"), os.Getenv("NO_COLOR")
		forced := forceColor != "" && forceColor != "0" && forceColor != "false"
		disabled := noColor != "" && noColor != "0"
		if forced {
			return true, nil
		}
		if disabled || os.Getenv("TERM") == "dumb" {
			return false, nil
		}
		fd, ok := w.(fdWriter)
		return ok && isTerminal(int(fd.Fd())), nil
	case "always":
		return true, nil
	case "never":
		return false, nil
	default:
		return false, fmt.Errorf("invalid --color value %q: expected auto, always, or never", mode)
	}
}

func terminalWidth(w io.Writer) int {
	fd, ok := w.(fdWriter)
	if !ok {
		return 0
	}
	width, _, err := term.GetSize(int(fd.Fd()))
	if err != nil || width <= 0 {
		return 0
	}
	return width
}
