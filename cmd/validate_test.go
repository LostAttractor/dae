// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/spf13/cobra"
)

func TestValidateUsesStartupChecks(t *testing.T) {
	for _, test := range []struct {
		name, global, sections, wantError string
		preflightError                    bool
	}{
		{name: "unknown plugin", sections: `plugins { absent {} }`, wantError: "not compiled"},
		{name: "plugin settings", sections: `plugins { fixture { unknown: private-value } }`, wantError: "unknown setting"},
		{name: "invalid target", sections: `api { listen: '127.0.0.1:2023' mitm_test_ipv4: invalid } mitm { enabled: true }`, wantError: "api.mitm_test_ipv4"},
		{name: "unpaired certificate", sections: `certificate { ca_cert: absent.pem }`, wantError: "configured together"},
		{name: "runtime preflight", sections: `plugins { fixture {} }`, preflightError: true, wantError: "runtime unavailable"},
		{name: "valid", sections: `api { listen: '127.0.0.1:2023' } mitm { enabled: true } plugins { fixture {} }`},
		{name: "bare API port without LAN", sections: `api { listen: 2023 }`, wantError: "global.lan_interface"},
		{name: "unmatched LAN pattern", global: `lan_interface: dae-test-nonexistent-*`, sections: `api { listen: 2023 }`},
		{name: "disabled plugin", sections: `plugins { absent { enabled: false } }`},
	} {
		t.Run(test.name, func(t *testing.T) {
			cache := t.TempDir()
			t.Setenv("DAE_LOCATION_CACHE", cache)
			path := filepath.Join(t.TempDir(), "config.dae")
			content := "global { " + test.global + " }\nrouting { fallback: direct }\n" + test.sections
			if err := os.WriteFile(path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			definitions := map[string]plugin.Definition{"fixture": {
				Configure: func(spec plugin.Spec) (plugin.Configured, error) {
					err := plugin.DecodeSettings(spec.Config, &struct{}{})
					return plugin.Configured{
						Preflight: func(context.Context) error {
							if test.preflightError {
								return errors.New("runtime unavailable")
							}
							return nil
						},
						Build: func(context.Context, plugin.RuntimeServices) (plugin.Plugin, error) {
							t.Error("validation prepared plugin resources")
							return nil, nil
						},
					}, err
				},
			}}
			command := newValidateCommand(definitions)
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)
			command.SetArgs([]string{"--config", path})
			err := command.ExecuteContext(t.Context())
			if test.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.wantError) || strings.Contains(err.Error(), "private-value") {
				t.Fatalf("want error containing %q without configuration values, got %v", test.wantError, err)
			}
			if entries, err := os.ReadDir(cache); err != nil || len(entries) != 0 {
				t.Fatalf("validation wrote daemon resources: %v, %v", entries, err)
			}
		})
	}
}

func TestValidatePositionalAndConfirmationOutput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(path, []byte("global {}\nrouting { fallback: direct }\n"), 0600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{{"-c", path}, {path}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			command := newValidateCommand(nil)
			var out, errOut bytes.Buffer
			command.SetOut(&out)
			command.SetErr(&errOut)
			command.SetArgs(args)
			if err := command.ExecuteContext(t.Context()); err != nil {
				t.Fatalf("validate failed: %v", err)
			}
			want := "Configuration valid: " + path + "\n"
			if out.String() != want {
				t.Fatalf("stdout = %q, want %q", out.String(), want)
			}
		})
	}

	// Includes count is reported when multiple files are loaded.
	child := filepath.Join(dir, "child.dae")
	if err := os.WriteFile(child, []byte("routing { fallback: direct }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mainCfg := filepath.Join(dir, "main.dae")
	if err := os.WriteFile(mainCfg, []byte("include { child.dae }\nglobal {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	command := newValidateCommand(nil)
	var out bytes.Buffer
	command.SetOut(&out)
	command.SetArgs([]string{mainCfg})
	if err := command.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("validate with include failed: %v", err)
	}
	if !strings.Contains(out.String(), "(2 files)") {
		t.Fatalf("expected include file count, got %q", out.String())
	}

	// Reject passing both -c and positional path.
	command = newValidateCommand(nil)
	command.SetOut(&bytes.Buffer{})
	command.SetErr(&bytes.Buffer{})
	command.SetArgs([]string{"-c", path, mainCfg})
	if err := command.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("expected mutual-exclusion error, got %v", err)
	}
}

func TestCompletionWritesToCommandStdoutAndIsVisible(t *testing.T) {
	if completionCmd.Hidden {
		t.Fatal("completion command should be visible in help")
	}
	parent := &cobra.Command{Use: "dae"}
	parent.AddCommand(&cobra.Command{
		Use:       completionCmd.Use,
		Args:      completionCmd.Args,
		ValidArgs: completionCmd.ValidArgs,
		RunE:      completionCmd.RunE,
	})
	for _, shell := range []string{"bash", "zsh", "fish"} {
		t.Run(shell, func(t *testing.T) {
			var out bytes.Buffer
			parent.SetOut(&out)
			parent.SetErr(&bytes.Buffer{})
			parent.SetArgs([]string{"completion", shell})
			if err := parent.Execute(); err != nil {
				t.Fatalf("completion %s: %v", shell, err)
			}
			if out.Len() == 0 {
				t.Fatalf("completion %s wrote nothing to command stdout", shell)
			}
		})
	}
}

func TestAssignCommandGroups(t *testing.T) {
	expected := []struct{ name, group string }{
		{"run", groupDaemon},
		{"reload", groupDaemon},
		{"suspend", groupDaemon},
		{"validate", groupDaemon},
		{"check-kernel", groupDaemon},
		{"ca", groupDaemon},
		{"status", groupControl},
		{"selector", groupControl},
		{"client", groupControl},
		{"plugins", groupControl},
		{"operation", groupControl},
		{"explain", groupDiagnostics},
		{"certificate", groupDiagnostics},
		{"pprof", groupDiagnostics},
		{"benchmark", groupDiagnostics},
		{"registry", groupDiagnostics},
		{"sysdump", groupDiagnostics},
		{"trace", groupDiagnostics},
		{"completion", groupDiagnostics},
	}
	root := &cobra.Command{Use: "dae"}
	for _, tc := range expected {
		root.AddCommand(&cobra.Command{Use: tc.name})
	}
	assignCommandGroups(root)
	if !root.ContainsGroup(groupDaemon) || !root.ContainsGroup(groupControl) || !root.ContainsGroup(groupDiagnostics) {
		t.Fatal("missing expected command groups")
	}
	for _, tc := range expected {
		cmd, _, err := root.Find([]string{tc.name})
		if err != nil || cmd.GroupID != tc.group {
			t.Fatalf("command %s group = %q, want %q (err=%v)", tc.name, cmd.GroupID, tc.group, err)
		}
	}
}
