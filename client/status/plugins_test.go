// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/api"
	"github.com/jedib0t/go-pretty/v6/text"
)

func TestRenderPluginsRealisticSummaryAndMultibyteWrap(t *testing.T) {
	withoutStatusColors(t)
	snap := api.PluginStatus{
		CompiledPlugins: []string{"bilijump", "surge", "youtube"},
		BufferMemory:    api.BufferMemoryStatus{Used: 0, Limit: 256 << 20, Peak: 1480 << 10, Denied: 0},
		Plugins: []api.PluginInstanceStatus{
			{
				ID: "surge", Type: "surge", Enabled: true, State: "active",
				DeclaredScopes: 12, HTTPActive: true, Scopes: 12, DestinationRules: 8,
				Details: json.RawMessage(`{"enabled":true}`),
			},
			{
				ID: "bilijump", Type: "bilijump", Enabled: true, State: "active",
				DeclaredScopes: 1, HTTPActive: true, Scopes: 1, DestinationRules: 0,
				Details: json.RawMessage(`{
					"awaiting_danmaku":0,"cached":0,"configured_model":"gpt-6.1-sol",
					"danmaku_prefix_ms":120000,"danmaku_window_ms":15000,"failed":0,
					"invalid_cookie":0,"missing_cookie":0,"no_subtitle":0,"partial":0,
					"queued":0,"retry_wait":0,"running":0,"skipped":0,"task_timeout_ms":120000
				}`),
			},
			{
				ID: "dae-mitm-test", Type: "mitm-test", Enabled: true, State: "active",
				DeclaredScopes: 1, HTTPActive: true, Scopes: 1, DestinationRules: 0,
			},
		},
	}

	out := RenderPlugins(snap, true)
	if strings.Contains(out, "surge: enabled=true") {
		t.Fatalf("redundant surge enabled=true appeared in summary:\n%s", out)
	}
	if strings.Contains(out, "dae-mitm-test:") {
		t.Fatalf("empty details produced unexpected summary line:\n%s", out)
	}
	for _, want := range []string{
		"Plugins  bilijump, surge, youtube",
		"Buffers  0.00 / 256.00 MiB",
		"12/12",
		"bilijump: configured_model=gpt-6.1-sol",
		"(11 zero counters hidden; -v for full)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("RenderPlugins missing %q:\n%s", want, out)
		}
	}
	for line := range strings.SplitSeq(out, "\n") {
		if w := text.StringWidthWithoutEscSequences(line); w > 100 {
			t.Fatalf("RenderPlugins line exceeded 100 cols (%d): %q", w, line)
		}
	}

	// Multibyte instance ID continuation indentation must use display width (10), not byte length (14).
	cjkSnap := api.PluginStatus{
		Plugins: []api.PluginInstanceStatus{{
			ID: "代理插件", Type: "custom", Enabled: true, State: "active",
			DeclaredScopes: 1, HTTPActive: true, Scopes: 1,
			Details: json.RawMessage(`{
				"alpha":"11111111111111111111","beta":"22222222222222222222",
				"gamma":"33333333333333333333","delta":"44444444444444444444"
			}`),
		}},
	}
	cjkOut := RenderPlugins(cjkSnap, true)
	_, after, found := strings.Cut(cjkOut, "\n代理插件: ")
	if !found {
		t.Fatalf("missing CJK plugin summary:\n%s", cjkOut)
	}
	lines := strings.Split(strings.TrimSuffix(after, "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected CJK summary to wrap across lines:\n%s", cjkOut)
	}
	wantIndent := text.StringWidthWithoutEscSequences("代理插件: ")
	if wantIndent != 10 {
		t.Fatalf("unexpected label display width %d", wantIndent)
	}
	cont := lines[1]
	leadingSpaces := len(cont) - len(strings.TrimLeft(cont, " "))
	if leadingSpaces != wantIndent {
		t.Fatalf("continuation indent = %d spaces, want display width %d (line: %q)\n%s", leadingSpaces, wantIndent, cont, cjkOut)
	}
}

func TestRenderPluginsAdaptiveWidthAndColors(t *testing.T) {
	withoutStatusColors(t)
	withStatusTerminalWidth(t, 80)
	colorsEnabled = true
	snap := api.PluginStatus{
		CompiledPlugins: []string{"surge", "youtube"},
		BufferMemory:    api.BufferMemoryStatus{Used: 1 << 20, Limit: 64 << 20, Peak: 2 << 20, Denied: 4},
		Plugins: []api.PluginInstanceStatus{
			{
				ID: "surge", Type: "surge", Enabled: true, State: "active",
				DeclaredScopes: 12, HTTPActive: true, Scopes: 12, DestinationRules: 8,
				Details: json.RawMessage(`{"model":"alpha\u001b[31m\nnext","beta":"11111111111111111111","gamma":"22222222222222222222","delta":"33333333333333333333"}`),
			},
			{
				ID: "broken", Type: "custom", Enabled: false, State: "error",
				DeclaredScopes: 1, HTTPActive: false, HTTPReason: "certificate authority unavailable for long host list",
			},
		},
	}
	out := RenderPlugins(snap, true)
	for line := range strings.SplitSeq(out, "\n") {
		if w := text.StringWidthWithoutEscSequences(line); w > 80 {
			t.Fatalf("RenderPlugins exceeded 80 cols (%d): %q", w, line)
		}
	}
	if !strings.Contains(out, colorize("active", text.FgGreen)) || !strings.Contains(out, colorize("denied 4", text.FgYellow)) {
		t.Fatalf("RenderPlugins missing semantic colors:\n%q", out)
	}
	plain := text.StripEscape(out)
	if !strings.Contains(plain, "model=alpha next") {
		t.Fatalf("RenderPlugins did not sanitize scalar string:\n%s", plain)
	}
}

func TestRenderPluginsLargeIntegersAndOperationsSummary(t *testing.T) {
	withoutStatusColors(t)
	withStatusTerminalWidth(t, 0)
	snap := api.PluginStatus{
		CompiledPlugins: []string{"dns-cache", "youtube"},
		Plugins: []api.PluginInstanceStatus{
			{
				ID: "dns-cache", Type: "dns-cache", Enabled: true, State: "active",
				Details: json.RawMessage(`{"bytes":123456,"entries":42,"hits":100,"limit":32768,"memory_limit":67108864,"misses":20}`),
			},
			{
				ID: "youtube", Type: "youtube", Enabled: true, State: "active", HTTPActive: true, Scopes: 1, DeclaredScopes: 1,
				Details: json.RawMessage(`{"operations":[{"operation":"player","unit":"request","outcomes":[{"outcome":"rewritten","count":4},{"outcome":"not_modified","count":2}]},{"operation":"config","unit":"observation","outcomes":[{"outcome":"key_observed","count":1}]}]}`),
			},
			{
				ID: "youtube-idle", Type: "youtube", Enabled: true, State: "active", HTTPActive: true, Scopes: 1, DeclaredScopes: 1,
				Details: json.RawMessage(`{"operations":[]}`),
			},
		},
	}
	out := RenderPlugins(snap, true)
	if strings.Contains(out, "e+07") {
		t.Fatalf("RenderPlugins printed scientific notation for large integer:\n%s", out)
	}
	for _, want := range []string{
		"memory_limit=67108864",
		"youtube: player/request: rewritten=4, not_modified=2 · config/observation: key_observed=1",
		"youtube-idle: no recorded operations",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("RenderPlugins missing %q:\n%s", want, out)
		}
	}
}
