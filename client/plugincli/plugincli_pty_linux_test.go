// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package plugincli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

func openTestPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("open /dev/ptmx unavailable: %v", err)
	}
	ptyNum, err := unix.IoctlGetInt(int(ptmx.Fd()), unix.TIOCGPTN)
	if err != nil {
		ptmx.Close()
		t.Skipf("TIOCGPTN unavailable: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		ptmx.Close()
		t.Skipf("TIOCSPTLCK unavailable: %v", err)
	}
	pts, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", ptyNum), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		ptmx.Close()
		t.Skipf("open /dev/pts/%d unavailable: %v", ptyNum, err)
	}
	t.Cleanup(func() {
		_ = pts.Close()
		_ = ptmx.Close()
	})
	return ptmx, pts
}

func readAllPTY(master *os.File) <-chan string {
	ch := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, master)
		ch <- buf.String()
	}()
	return ch
}

func TestNewReportCommandSlowFetchTerminalPromptAndJSONQuiet(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")

	slowFetch := func(ctx context.Context) (api.PluginStatus, error) {
		select {
		case <-time.After(260 * time.Millisecond):
			return api.PluginStatus{}, nil
		case <-ctx.Done():
			return api.PluginStatus{}, ctx.Err()
		}
	}

	// Non-JSON slow fetch on a terminal emits the waiting prompt on stderr.
	master, slave := openTestPTY(t)
	stderrCh := readAllPTY(master)
	var out bytes.Buffer
	cmd := NewReportCommand(slowFetch, func(c *cobra.Command, _ api.PluginStatus, _ clitable.Theme) error {
		_, err := fmt.Fprintln(c.OutOrStdout(), "rendered")
		return err
	})
	cmd.SetOut(&out)
	cmd.SetErr(slave)
	cmd.SetArgs([]string{"--color", "never"})
	if err := cmd.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	_ = slave.Close()
	gotStderr := <-stderrCh
	if !strings.Contains(gotStderr, "Fetching plugin status...") {
		t.Fatalf("expected terminal waiting prompt on slow fetch, got %q", gotStderr)
	}
	if strings.TrimSpace(out.String()) != "rendered" {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	// --json slow fetch on a terminal suppresses the waiting prompt completely.
	masterJSON, slaveJSON := openTestPTY(t)
	stderrJSONCh := readAllPTY(masterJSON)
	out.Reset()
	jsonCmd := NewReportCommand(slowFetch, func(*cobra.Command, api.PluginStatus, clitable.Theme) error {
		t.Fatal("render should not run in --json mode")
		return nil
	})
	jsonCmd.SetOut(&out)
	jsonCmd.SetErr(slaveJSON)
	jsonCmd.SetArgs([]string{"--json"})
	if err := jsonCmd.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	_ = slaveJSON.Close()
	gotJSONStderr := <-stderrJSONCh
	if gotJSONStderr != "" {
		t.Fatalf("--json should suppress terminal waiting prompt, got %q", gotJSONStderr)
	}
}
