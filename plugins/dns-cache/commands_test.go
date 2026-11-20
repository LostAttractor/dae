// SPDX-License-Identifier: AGPL-3.0-only

package dnscache

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/pkg/clitable"
)

func TestCacheStatusCommandRendering(t *testing.T) {
	instances := []api.PluginInstanceStatus{
		{
			ID: "dns-cache", Type: "dns-cache", Enabled: true, State: "active",
			Details: json.RawMessage(`{"entries":42,"limit":32768,"bytes":131072,"memory_limit":67108864,"hits":100,"misses":25}`),
		},
	}
	fetch := func(context.Context) (api.PluginStatus, error) {
		return api.PluginStatus{Plugins: instances}, nil
	}
	cmds := Commands(plugincli.Services{Status: fetch})
	if len(cmds) != 1 || cmds[0].Name() != "status" {
		t.Fatalf("unexpected commands: %v", cmds)
	}
	if cmds[0].Flags().Lookup("verbose") != nil || cmds[0].Flags().ShorthandLookup("v") != nil {
		t.Fatal("dns-cache status should not register -v/--verbose")
	}

	var out bytes.Buffer
	cmds[0].SetOut(&out)
	cmds[0].SetErr(&out)
	cmds[0].SetArgs([]string{"--color", "never"})
	if err := cmds[0].ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"── DNS cache (dns-cache)",
		"STATE", "ENTRIES", "MEMORY", "HITS/MISSES",
		"active", "42/32768 (0.1%)", "128 KiB/64 MiB (0.2%)", "100/25 (80.0% hit)",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("dns-cache status missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b") || strings.Contains(got, "INSTANCE") {
		t.Fatalf("unexpected ANSI or redundant INSTANCE column:\n%q", got)
	}

	// JSON output preserves full PluginStatus with trailing newline.
	out.Reset()
	jsonCmd := Commands(plugincli.Services{Status: fetch})[0]
	jsonCmd.SetOut(&out)
	jsonCmd.SetErr(&out)
	jsonCmd.SetArgs([]string{"--json"})
	if err := jsonCmd.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(out.String(), "\n") || !strings.Contains(out.String(), `"memory_limit":67108864`) {
		t.Fatalf("unexpected JSON output: %q", out.String())
	}

	// Color output works when requested.
	out.Reset()
	colorCmd := Commands(plugincli.Services{Status: fetch})[0]
	colorCmd.SetOut(&out)
	colorCmd.SetErr(&out)
	colorCmd.SetArgs([]string{"--color", "always"})
	if err := colorCmd.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("expected ANSI colors with --color always:\n%q", out.String())
	}

	// Multi-instance aligns "/" and "(" across rows.
	multi, err := renderCacheStatus([]plugincli.DecodedInstance[Report]{
		{
			Status:     instances[0],
			HasDetails: true,
			Report:     Report{Entries: 42, Limit: 32768, Bytes: 131072, MemoryLimit: 67108864, Hits: 100, Misses: 25},
		},
		{
			Status:     api.PluginInstanceStatus{ID: "secondary", Type: "dns-cache", Enabled: true, State: "active"},
			HasDetails: true,
			Report:     Report{Entries: 1200, Limit: 32768, Bytes: 4194304, MemoryLimit: 67108864, Hits: 5, Misses: 5},
		},
	}, clitable.PlainTheme(0))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(multi, "\n")
	if len(lines) != 4 || !strings.Contains(lines[1], "INSTANCE") {
		t.Fatalf("unexpected multi-instance output:\n%s", multi)
	}
	if strings.Index(lines[2], "/32768") != strings.Index(lines[3], "/32768") {
		t.Fatalf("ENTRIES '/' misaligned:\n%s", multi)
	}

	// Null / whitespace details: disabled renders cleanly, enabled hints administrator access.
	disabled, err := renderCacheStatus([]plugincli.DecodedInstance[Report]{
		{Status: api.PluginInstanceStatus{ID: "off", Type: "dns-cache", Enabled: false, State: "disabled", Details: json.RawMessage(` null `)}, HasDetails: false},
	}, clitable.PlainTheme(0))
	if err != nil || !strings.Contains(disabled, "disabled") {
		t.Fatalf("disabled null details: out=%q err=%v", disabled, err)
	}
	if _, err := renderCacheStatus([]plugincli.DecodedInstance[Report]{
		{Status: api.PluginInstanceStatus{ID: "priv", Type: "dns-cache", Enabled: true, Details: json.RawMessage(`null`)}, HasDetails: false},
	}, clitable.PlainTheme(0)); err == nil || !strings.Contains(err.Error(), "administrator access") {
		t.Fatalf("enabled null details expected admin error, got %v", err)
	}

	// Offline construction with nil Status returns a clean error without panicking.
	offlineCmds := Commands(plugincli.Services{})
	if len(offlineCmds) != 1 {
		t.Fatalf("expected offline status command, got %v", offlineCmds)
	}
	offlineCmds[0].SetOut(&bytes.Buffer{})
	offlineCmds[0].SetErr(&bytes.Buffer{})
	if err := offlineCmds[0].ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("offline dns-cache status err = %v, want unavailable error", err)
	}
}
