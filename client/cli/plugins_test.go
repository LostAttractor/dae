// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/spf13/cobra"
)

func TestPluginsVerboseDisabledSelectionPreservesSnapshot(t *testing.T) {
	snapshot := api.PluginStatus{CompiledPlugins: []string{"fixture", "unused"}, BufferMemory: api.BufferMemoryStatus{Limit: 4096},
		Plugins: []api.PluginInstanceStatus{{ID: "disabled", Type: "fixture", State: "disabled", HTTPReason: "disabled"}, {ID: "other", Type: "other"}}}
	fetch := func(context.Context) (api.PluginStatus, error) { return snapshot, nil }
	called := false
	command := NewPluginStatusCommand(plugincli.Select(fetch, "", new("disabled")), func(kind string, scoped plugincli.StatusSource) (*cobra.Command, bool) {
		return plugincli.NewPluginGroup(kind, plugincli.Services{Status: scoped}, nil, func(services plugincli.Services) []*cobra.Command {
			return []*cobra.Command{plugincli.NewReportCommand(services.Status, func(_ *cobra.Command, got api.PluginStatus, _ clitable.Theme) error {
				called = true
				if !reflect.DeepEqual(got.CompiledPlugins, snapshot.CompiledPlugins) || got.BufferMemory != snapshot.BufferMemory || len(got.Plugins) != 1 || got.Plugins[0].ID != "disabled" {
					t.Fatalf("filtered renderer lost snapshot: %+v", got)
				}
				return nil
			})}
		}, nil)
	})
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs([]string{"--verbose"})
	if err := command.ExecuteContext(t.Context()); err != nil || !called {
		t.Fatalf("disabled selection failed: %v, %s", err, &output)
	}
	for _, want := range []string{"Plugins  fixture, unused", "disabled", "STATE", "HTTP", "SCOPES"} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("missing %q: %s", want, &output)
		}
	}
}

func TestPluginsProcessMemorySurvivesEmptySelection(t *testing.T) {
	memory := api.BufferMemoryStatus{Limit: 64 << 20, Used: 1 << 20, Peak: 2 << 20, Denied: 3}
	for _, instances := range [][]api.PluginInstanceStatus{nil, {{ID: "other", Type: "other"}}} {
		for _, raw := range []bool{false, true} {
			fetch := func(context.Context) (api.PluginStatus, error) {
				return api.PluginStatus{CompiledPlugins: []string{"selected", "other"}, BufferMemory: memory, Plugins: instances}, nil
			}
			command := NewPluginStatusCommand(plugincli.Select(fetch, "selected", new("")), nil)
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetErr(&output)
			args := []string{}
			if raw {
				args = append(args, "--json")
			}
			command.SetArgs(args)
			if err := command.ExecuteContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			if raw {
				var got api.PluginStatus
				if err := json.Unmarshal(output.Bytes(), &got); err != nil || got.BufferMemory != memory || len(got.Plugins) != 0 || !reflect.DeepEqual(got.CompiledPlugins, []string{"selected", "other"}) {
					t.Fatalf("empty selection lost process status: %s (%v)", &output, err)
				}
			} else if !strings.Contains(output.String(), "1.00 / 64.00 MiB") || !strings.Contains(output.String(), "no configured instances") {
				t.Fatalf("empty selection hides process budget: %s", &output)
			}
		}
	}
}

func TestPluginsCommandParentInstanceReachesSubgroup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.MarshalWrite(w, api.StatusSnapshot{
			Schema: api.StatusSchemaVersion,
			PluginStatus: api.PluginStatus{
				Plugins: []api.PluginInstanceStatus{
					{ID: "first", Type: "demo", State: "active"},
					{ID: "second", Type: "demo", State: "active"},
				},
			},
		}, jsonv1.FormatDurationAsNano(true)); err != nil {
			t.Errorf("marshal status snapshot: %v", err)
		}
	}))
	defer server.Close()

	var seen []string
	root := NewPluginsCommand(map[string]plugincli.CommandBuilder{
		"demo": func(services plugincli.Services) []*cobra.Command {
			return []*cobra.Command{{Use: "inspect", RunE: func(cmd *cobra.Command, _ []string) error {
				got, err := services.Status(cmd.Context())
				if err != nil {
					return err
				}
				for _, p := range got.Plugins {
					seen = append(seen, p.ID)
				}
				return nil
			}}}
		},
	})
	demoCmd, _, err := root.Find([]string{"demo"})
	if err != nil {
		t.Fatal(err)
	}
	if demoCmd.PersistentFlags().Lookup("instance") != nil {
		t.Fatal("attached plugin subgroup shadowed parent --instance flag")
	}

	for _, args := range [][]string{
		{"--api", server.URL, "--instance", "second", "demo", "inspect"},
		{"--api", server.URL, "demo", "--instance", "second", "inspect"},
		{"--api", server.URL, "demo", "inspect", "--instance", "second"},
	} {
		seen = nil
		root.SetArgs(args)
		if err := root.ExecuteContext(t.Context()); err != nil {
			t.Fatalf("%v failed: %v", args, err)
		}
		if !reflect.DeepEqual(seen, []string{"second"}) {
			t.Fatalf("%v saw %v, want [second]", args, seen)
		}
	}
}

func TestPluginsVerboseForwardsColorAndFormatsFallbackDetails(t *testing.T) {
	var seenColor bool
	snapshot := api.PluginStatus{
		CompiledPlugins: []string{"custom", "youtube"},
		Plugins: []api.PluginInstanceStatus{
			{ID: "c1", Type: "custom", Enabled: true, State: "active"},
			{ID: "yt", Type: "youtube", Enabled: true, State: "active", Details: []byte(`{"operations":[{"operation":"play` + "\u0085" + `er","unit":"request","outcomes":[{"outcome":"rewritten","count":3}]}]}`)},
			{ID: "empty", Type: "youtube", Enabled: true, State: "active", Details: []byte(`null`)},
		},
	}
	fetch := func(context.Context) (api.PluginStatus, error) { return snapshot, nil }
	command := NewPluginStatusCommand(fetch, func(kind string, scoped plugincli.StatusSource) (*cobra.Command, bool) {
		if kind != "custom" {
			return plugincli.NewPluginGroup(kind, plugincli.Services{Status: scoped}, nil, nil, nil)
		}
		return plugincli.NewPluginGroup(kind, plugincli.Services{Status: scoped}, nil, func(services plugincli.Services) []*cobra.Command {
			sub := plugincli.NewReportCommand(services.Status, func(cmd *cobra.Command, _ api.PluginStatus, theme clitable.Theme) error {
				seenColor = theme.Color
				_, err := cmd.OutOrStdout().Write([]byte("custom rendered\n"))
				return err
			})
			return []*cobra.Command{sub}
		}, nil)
	})

	var out bytes.Buffer
	command.SetOut(&out)
	command.SetErr(&out)
	command.SetArgs([]string{"-v", "--color=always"})
	if err := command.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !seenColor {
		t.Fatal("custom status did not receive Color=true from --color=always")
	}
	text := out.String()
	for _, want := range []string{"custom rendered", "youtube (yt)", `"operation": "player"`, `"count": 3`} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q:\n%s", want, text)
		}
	}
	for _, unwanted := range []string{`"declared_scopes"`, "youtube (empty)"} {
		if strings.Contains(text, unwanted) {
			t.Fatalf("fallback leaked %q:\n%s", unwanted, text)
		}
	}
}

func TestOutputHelpers(t *testing.T) {
	if HasDetails(nil) || HasDetails([]byte("")) || HasDetails([]byte("  \n ")) || HasDetails([]byte(" null ")) {
		t.Fatal("HasDetails accepted empty/null payload")
	}
	if !HasDetails([]byte(`{"ok":true}`)) {
		t.Fatal("HasDetails rejected valid JSON payload")
	}

	var buf bytes.Buffer
	if err := WriteJSON(&buf, map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "{\"a\":1}\n" {
		t.Fatalf("WriteJSON = %q", buf.String())
	}

	var mode string
	cmd := &cobra.Command{Use: "demo"}
	BindColorFlag(cmd, &mode)
	fn, ok := cmd.GetFlagCompletionFunc("color")
	if !ok {
		t.Fatal("BindColorFlag did not register completion")
	}
	got, dir := fn(cmd, nil, "")
	if !reflect.DeepEqual(got, []string{"auto", "always", "never"}) || dir != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("completion = %v, %v", got, dir)
	}

	fetched := false
	reportCmd := plugincli.NewReportCommand(func(context.Context) (api.PluginStatus, error) {
		fetched = true
		return api.PluginStatus{}, nil
	}, func(*cobra.Command, api.PluginStatus, clitable.Theme) error { return nil })
	reportCmd.SetOut(&bytes.Buffer{})
	reportCmd.SetErr(&bytes.Buffer{})
	reportCmd.SetArgs([]string{"--color=invalid"})
	if err := reportCmd.ExecuteContext(t.Context()); err == nil || fetched {
		t.Fatalf("invalid --color reached fetch=%v err=%v", fetched, err)
	}
}

func TestPluginsOfflineNilStatusReturnsCleanError(t *testing.T) {
	type report struct{}
	builders := map[string]plugincli.CommandBuilder{
		"custom": func(services plugincli.Services) []*cobra.Command {
			return []*cobra.Command{plugincli.NewStatusCommand(services.Status, func(*cobra.Command, api.PluginStatus, []plugincli.DecodedInstance[report], clitable.Theme) error {
				t.Fatal("render should not run when status source is nil")
				return nil
			})}
		},
		"fallback": nil,
	}

	for _, args := range [][]string{
		{"status"},
		{"status", "--json"},
		{"custom", "status"},
		{"fallback", "status"},
	} {
		root := NewPluginsCommandWithServices(builders, plugincli.Services{})
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetArgs(args)
		err := root.ExecuteContext(t.Context())
		if err == nil || !strings.Contains(err.Error(), "unavailable") {
			t.Fatalf("offline %v err = %v, want unavailable error", args, err)
		}
	}
}

func TestPluginsAggregateVerboseForwardsOnlyToVerboseSubcommands(t *testing.T) {
	type report struct{}
	var verboseFlagSaw bool
	var nonVerboseCalled bool

	builders := map[string]plugincli.CommandBuilder{
		"plain": func(services plugincli.Services) []*cobra.Command {
			return []*cobra.Command{plugincli.NewStatusCommand(services.Status, func(cmd *cobra.Command, _ api.PluginStatus, _ []plugincli.DecodedInstance[report], _ clitable.Theme) error {
				nonVerboseCalled = true
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "plain status rendered")
				return err
			})}
		},
		"verbose": func(services plugincli.Services) []*cobra.Command {
			var verbose bool
			cmd := plugincli.NewStatusCommand(services.Status, func(cmd *cobra.Command, _ api.PluginStatus, _ []plugincli.DecodedInstance[report], _ clitable.Theme) error {
				verboseFlagSaw = verbose
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "verbose status rendered=%v\n", verbose)
				return err
			})
			cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Show details")
			return []*cobra.Command{cmd}
		},
	}

	snapshot := api.PluginStatus{
		CompiledPlugins: []string{"plain", "verbose"},
		Plugins: []api.PluginInstanceStatus{
			{ID: "p1", Type: "plain", Enabled: true, State: "active"},
			{ID: "v1", Type: "verbose", Enabled: true, State: "active"},
		},
	}
	services := plugincli.Services{
		Status: func(context.Context) (api.PluginStatus, error) { return snapshot, nil },
	}

	root := NewPluginsCommandWithServices(builders, services)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"status", "-v", "--color=never"})
	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("aggregate plugins status -v failed: %v\n%s", err, out.String())
	}
	if !nonVerboseCalled || !verboseFlagSaw {
		t.Fatalf("nonVerboseCalled=%v verboseFlagSaw=%v\n%s", nonVerboseCalled, verboseFlagSaw, out.String())
	}
	if !strings.Contains(out.String(), "plain status rendered") || !strings.Contains(out.String(), "verbose status rendered=true") {
		t.Fatalf("unexpected aggregate output:\n%s", out.String())
	}

	// Non-verbose subcommand does not advertise or accept -v directly.
	direct := NewPluginsCommandWithServices(builders, services)
	direct.SetOut(io.Discard)
	direct.SetErr(io.Discard)
	direct.SetArgs([]string{"plain", "status", "-v"})
	if err := direct.ExecuteContext(t.Context()); err == nil {
		t.Fatal("expected plain status -v to fail with unknown flag")
	}
}
