// SPDX-License-Identifier: AGPL-3.0-only

package plugincli

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/spf13/cobra"
)

func TestNewStatusCommandDecodesTypedReportAndJSON(t *testing.T) {
	type report struct {
		Hits int `json:"hits"`
	}
	source := func(context.Context) (api.PluginStatus, error) {
		return api.PluginStatus{
			Plugins: []api.PluginInstanceStatus{{
				ID:      "cache1",
				Type:    "dns-cache",
				Enabled: true,
				State:   "active",
				Details: jsonv1.RawMessage(`{"hits":42}`),
			}},
		}, nil
	}
	var out bytes.Buffer
	cmd := NewStatusCommand(source, func(c *cobra.Command, _ api.PluginStatus, instances []DecodedInstance[report], _ clitable.Theme) error {
		_, err := fmt.Fprintf(c.OutOrStdout(), "id=%s hits=%d\n", instances[0].Status.ID, instances[0].Report.Hits)
		return err
	})
	if cmd.Flags().Lookup("verbose") != nil || cmd.Flags().ShorthandLookup("v") != nil {
		t.Fatal("NewStatusCommand unexpectedly registered -v/--verbose")
	}
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--color", "never"})
	if err := cmd.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != "id=cache1 hits=42" {
		t.Fatalf("unexpected output: %q", out.String())
	}

	// Non-verbose status commands reject -v/--verbose.
	rejectCmd := NewStatusCommand(source, func(*cobra.Command, api.PluginStatus, []DecodedInstance[report], clitable.Theme) error {
		t.Fatal("render called on unknown -v flag")
		return nil
	})
	rejectCmd.SetOut(io.Discard)
	rejectCmd.SetErr(io.Discard)
	rejectCmd.SetArgs([]string{"-v"})
	if err := rejectCmd.ExecuteContext(t.Context()); err == nil {
		t.Fatal("expected unknown shorthand flag error for -v")
	}

	out.Reset()
	cmdJSON := NewStatusCommand(source, func(*cobra.Command, api.PluginStatus, []DecodedInstance[report], clitable.Theme) error {
		t.Fatal("render called in --json mode")
		return nil
	})
	cmdJSON.SetOut(&out)
	cmdJSON.SetArgs([]string{"--json"})
	if err := cmdJSON.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"hits":42`) {
		t.Fatalf("unexpected json output: %q", out.String())
	}
}

func TestNewReportCommandNilFetchAndProgress(t *testing.T) {
	orig := startProgress
	t.Cleanup(func() { startProgress = orig })

	var starts atomic.Int32
	var active atomic.Bool
	var lastMsg string
	var lastWriter io.Writer
	startProgress = func(w io.Writer, message string) func() {
		starts.Add(1)
		active.Store(true)
		lastWriter = w
		lastMsg = message
		return func() {
			active.Store(false)
		}
	}

	// Nil fetch returns a clean error without panicking or starting progress.
	nilCmd := NewReportCommand(nil, func(*cobra.Command, api.PluginStatus, clitable.Theme) error {
		t.Fatal("render should not run when fetch is nil")
		return nil
	})
	nilCmd.SetOut(io.Discard)
	nilCmd.SetErr(io.Discard)
	if err := nilCmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("nil fetch err = %v, want unavailable error", err)
	}
	if starts.Load() != 0 {
		t.Fatalf("nil fetch started progress %d times", starts.Load())
	}

	// Non-JSON fetch starts progress against stderr and stops it before render.
	var errBuf bytes.Buffer
	var outBuf bytes.Buffer
	sawActiveDuringFetch := false
	sawActiveDuringRender := true
	cmd := NewReportCommand(func(context.Context) (api.PluginStatus, error) {
		sawActiveDuringFetch = active.Load()
		return api.PluginStatus{}, nil
	}, func(*cobra.Command, api.PluginStatus, clitable.Theme) error {
		sawActiveDuringRender = active.Load()
		return nil
	})
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{"--color", "never"})
	if err := cmd.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if starts.Load() != 1 || !sawActiveDuringFetch || sawActiveDuringRender || active.Load() {
		t.Fatalf("progress lifecycle mismatch: starts=%d duringFetch=%v duringRender=%v after=%v",
			starts.Load(), sawActiveDuringFetch, sawActiveDuringRender, active.Load())
	}
	if lastWriter != &errBuf || lastMsg != "Fetching plugin status..." {
		t.Fatalf("progress target/msg = %T / %q", lastWriter, lastMsg)
	}

	// --json suppresses progress completely.
	starts.Store(0)
	jsonCmd := NewReportCommand(func(context.Context) (api.PluginStatus, error) {
		if active.Load() {
			t.Error("progress active during --json fetch")
		}
		return api.PluginStatus{}, nil
	}, func(*cobra.Command, api.PluginStatus, clitable.Theme) error {
		t.Fatal("render called in --json mode")
		return nil
	})
	jsonCmd.SetOut(&outBuf)
	jsonCmd.SetErr(&errBuf)
	jsonCmd.SetArgs([]string{"--json"})
	if err := jsonCmd.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if starts.Load() != 0 {
		t.Fatalf("--json started progress %d times", starts.Load())
	}
}

func TestSelect(t *testing.T) {
	if Select(nil, "surge", nil) != nil {
		t.Fatal("Select(nil, ...) should return nil")
	}
	source := func(context.Context) (api.PluginStatus, error) {
		return api.PluginStatus{Plugins: []api.PluginInstanceStatus{
			{ID: "a", Type: "surge"},
			{ID: "b", Type: "dns-cache"},
		}}, nil
	}
	instance := ""
	scoped := Select(source, "surge", &instance)
	got, err := scoped(t.Context())
	if err != nil || len(got.Plugins) != 1 || got.Plugins[0].ID != "a" {
		t.Fatalf("scoped = %+v, %v", got.Plugins, err)
	}
	instance = "b"
	if _, err := scoped(t.Context()); err == nil || !strings.Contains(err.Error(), `has type "dns-cache", not "surge"`) {
		t.Fatalf("expected type mismatch error, got %v", err)
	}
}

func TestFallbackStatusReturnsReportWriteError(t *testing.T) {
	cmd := NewPluginsCommand(nil, Services{Status: func(context.Context) (api.PluginStatus, error) {
		return api.PluginStatus{Plugins: []api.PluginInstanceStatus{{
			ID: "cache1", Type: "dns-cache", Details: jsonv1.RawMessage(`{"hits":42}`),
		}}}, nil
	}}, nil)
	cmd.SetArgs([]string{"status", "--color=never"})
	cmd.SetOut(rejectReportDetails{})
	cmd.SetErr(io.Discard)
	if err := cmd.ExecuteContext(t.Context()); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("status error = %v, want %v", err, io.ErrClosedPipe)
	}
}

type rejectReportDetails struct{}

func (rejectReportDetails) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(`"hits"`)) {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func TestNewPluginGroupAndRenderPluginReportsVerboseForwarding(t *testing.T) {
	type report struct{}
	var verboseSaw bool
	var plainCalled bool

	builders := map[string]CommandBuilder{
		"plain": func(services Services) []*cobra.Command {
			return []*cobra.Command{NewStatusCommand(services.Status, func(cmd *cobra.Command, _ api.PluginStatus, _ []DecodedInstance[report], _ clitable.Theme) error {
				plainCalled = true
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "plain ok")
				return err
			})}
		},
		"detailed": func(services Services) []*cobra.Command {
			var verbose bool
			cmd := NewStatusCommand(services.Status, func(cmd *cobra.Command, _ api.PluginStatus, _ []DecodedInstance[report], _ clitable.Theme) error {
				verboseSaw = verbose
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "detailed verbose=%v\n", verbose)
				return err
			})
			cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Show details")
			return []*cobra.Command{cmd}
		},
	}

	plainGroup, _ := NewPluginGroup("plain", Services{}, nil, builders["plain"], nil)
	if strings.Contains(plainGroup.Example, "status -v") {
		t.Fatalf("plain group advertised -v in examples:\n%s", plainGroup.Example)
	}
	detailedGroup, _ := NewPluginGroup("detailed", Services{}, nil, builders["detailed"], nil)
	if !strings.Contains(detailedGroup.Example, "status -v") {
		t.Fatalf("detailed group omitted -v from examples:\n%s", detailedGroup.Example)
	}

	snapshot := api.PluginStatus{
		Plugins: []api.PluginInstanceStatus{
			{ID: "p1", Type: "plain", Enabled: true, State: "active"},
			{ID: "d1", Type: "detailed", Enabled: true, State: "active"},
		},
	}
	factory := func(kind string, fetch StatusSource) (*cobra.Command, bool) {
		return NewPluginGroup(kind, Services{Status: fetch}, nil, builders[kind], nil)
	}
	var out bytes.Buffer
	parent := &cobra.Command{Use: "status"}
	parent.SetOut(&out)
	parent.SetErr(&out)
	parent.SetContext(t.Context())
	if err := RenderPluginReports(parent, factory, snapshot, clitable.PlainTheme(0)); err != nil {
		t.Fatal(err)
	}
	if !plainCalled || !verboseSaw {
		t.Fatalf("plainCalled=%v verboseSaw=%v\n%s", plainCalled, verboseSaw, out.String())
	}
	if !strings.Contains(out.String(), "plain ok") || !strings.Contains(out.String(), "detailed verbose=true") {
		t.Fatalf("unexpected combined output:\n%s", out.String())
	}
}
