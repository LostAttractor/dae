// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"io"
	"strings"
	"testing"
)

func TestRunArgumentsAfterConfigRepair(t *testing.T) {
	for _, configArg := range [][]string{{"-c", "config"}, {"--config=config"}, {"-cconfig"}} {
		t.Run(configArg[0], func(t *testing.T) {
			command := newRunCommand(nil)
			args := append([]string{"--disable-sudo", "--disable-timestamp=false", "--logfile=--config", "--logfile-maxsize=17"}, configArg...)
			args = append(args, "--")
			if err := command.ParseFlags(args); err != nil {
				t.Fatal(err)
			}
			cfgFile = "repaired config.dae"
			launch := commandArguments(command)
			if launch[0] != "run" {
				t.Fatalf("subcommand: %v", launch)
			}
			candidate := newRunCommand(nil)
			if err := candidate.ParseFlags(launch[1:]); err != nil {
				t.Fatal(err)
			}
			if cfgFile != "repaired config.dae" || !disableAuthSudo || disableTimestamp || logFile != "--config" || logFileMaxSize != 17 {
				t.Fatalf("candidate arguments changed effective options: %v", launch)
			}
		})
	}
}

func TestRunValidatesFlagsBeforeElevation(t *testing.T) {
	prevCfg, prevSize, prevBackups, prevDisableSudo := cfgFile, logFileMaxSize, logFileMaxBackups, disableAuthSudo
	t.Cleanup(func() {
		cfgFile, logFileMaxSize, logFileMaxBackups, disableAuthSudo = prevCfg, prevSize, prevBackups, prevDisableSudo
	})

	cmd := newRunCommand(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--config") {
		t.Fatalf("expected missing --config error, got %v", err)
	}

	cmd = newRunCommand(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"-c", "config.dae", "--logfile-maxsize", "-1"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "logfile-maxsize") {
		t.Fatalf("expected negative logfile-maxsize error, got %v", err)
	}

	cmd = newRunCommand(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"-c", "config.dae", "--logfile-maxbackups", "-1"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "logfile-maxbackups") {
		t.Fatalf("expected negative logfile-maxbackups error, got %v", err)
	}

	cmd = newRunCommand(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"config.dae"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected unexpected positional argument error")
	}
}
