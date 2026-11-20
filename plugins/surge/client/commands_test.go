// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/cli"
	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/internal/testutil"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	"github.com/spf13/cobra"
)

func TestPluginCommandsUseAPIAndScopeReports(t *testing.T) {
	t.Setenv("DAE_API_ENDPOINT", "http://127.0.0.1:1")
	t.Setenv("DAE_API_KEY", "report-secret")
	instances := []api.PluginInstanceStatus{
		{ID: "personal", Type: "surge", State: "active", Details: jsonv1.RawMessage(`{"enabled":true,"modules":[{"name":"shared","state":"cached","warnings":["offline"],"tasks":[{"name":"有品签到","scope":"local","type":"cron","cronexp":"5 9 * * *","state":"scheduled","timeout_seconds":60,"next_run":"2026-09-29T09:05:00+08:00","last_result":"success","runs":1}]}],"notifications":[{"id":1,"created_at":"2026-09-29T09:05:00+08:00","module":"shared","scope":"local","script":"有品签到","script_type":"cron","title":"签到成功","subtitle":"账户一","body":"余额 1.2"}]}`)},
		{ID: "work", Type: "surge", State: "active", Details: jsonv1.RawMessage(`{"enabled":true,"modules":[{"name":"shared","state":"loaded"}]}`)},
		{ID: "native", Type: "demo", State: "active", Details: jsonv1.RawMessage(`{"running":7,"tasks":[{"name":"hidden-in-summary"}]}`)},
	}
	memory := api.BufferMemoryStatus{Limit: 64 << 20, Used: 1 << 20, Peak: 2 << 20, Denied: 3}
	var queries atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries.Add(1)
		if r.Method != "GET" || r.URL.Path != "/api/status" || r.Header.Get("Authorization") != "Bearer report-secret" {
			t.Errorf("unexpected API request: %s %s", r.Method, r.URL.Path)
		}
		// Encode durations as the API server does.
		if err := json.MarshalWrite(w, api.StatusSnapshot{Schema: api.StatusSchemaVersion, Plugins: instances, BufferMemory: memory}, jsonv1.FormatDurationAsNano(true)); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	t.Setenv("DAE_API_CA", testutil.TLSFile(t, server))
	for _, test := range []struct {
		name, want, absent string
		args               []string
		count              int
		wantError          bool
	}{
		{name: "all JSON", args: []string{"status", "--json"}, count: 3},
		{name: "verbose JSON", args: []string{"status", "--json", "-v"}, count: 3},
		{name: "all verbose", args: []string{"status", "--verbose"}, want: "hidden-in-summary"},
		{name: "verbose Surge instance", args: []string{"status", "-v", "--instance", "personal"}, want: "personal/shared: offline", absent: "native"},
		{name: "verbose native instance", args: []string{"status", "-v", "--instance", "native"}, want: "hidden-in-summary", absent: "personal"},
		{name: "instance JSON", args: []string{"surge", "status", "--json", "--instance", "personal"}, count: 1, absent: "work"},
		{name: "native summary", args: []string{"status", "--instance", "native"}, want: "running=7", absent: "hidden-in-summary"},
		{name: "Surge table", args: []string{"surge", "status"}, want: "personal/shared: offline", absent: "native"},
		{name: "cron details", args: []string{"surge", "status", "--instance", "personal"}, want: "有品签到", absent: "work"},
		{name: "cron in verbose plugins", args: []string{"status", "-v", "--instance", "personal"}, want: "── Surge tasks (personal)", absent: "work"},
		{name: "cron JSON", args: []string{"surge", "status", "--json", "--instance", "personal"}, count: 1, want: `"cronexp":"5 9 * * *"`, absent: "work"},
		{name: "list cron tasks", args: []string{"surge", "list"}, want: "有品签到", absent: "native"},
		{name: "list selected module JSON", args: []string{"surge", "list", "--instance", "personal", "--module", "shared", "--json"}, want: `"name":"有品签到"`, absent: "notifications"},
		{name: "list empty instance", args: []string{"surge", "list", "--instance", "work"}, want: "No configured Surge script tasks", absent: "有品签到"},
		{name: "list empty selection JSON", args: []string{"surge", "list", "--module", "missing", "--json"}, want: "[]", absent: "null"},
		{name: "recent notifications", args: []string{"surge", "status", "--instance", "personal"}, want: "── Recent Surge notifications", absent: "work"},
		{name: "notifications in verbose plugins", args: []string{"status", "-v", "--instance", "personal"}, want: "Body: 余额 1.2", absent: "work"},
		{name: "notifications JSON", args: []string{"surge", "status", "--json", "--instance", "personal"}, count: 1, want: `"title":"签到成功"`, absent: "work"},
		{name: "other instance excludes notifications", args: []string{"surge", "status", "--instance", "work"}, want: "work", absent: "签到成功"},
		{name: "wrong type", args: []string{"surge", "status", "--instance", "native"}, wantError: true},
		{name: "missing instance", args: []string{"status", "--instance", "absent"}, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := queries.Load()
			command := cli.NewPluginsCommand(map[string]plugincli.CommandBuilder{"surge": Commands})
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetErr(&output)
			command.SetArgs(append(test.args, "--api", server.URL, "--timeout", "1s"))
			err := command.Execute()
			if got := queries.Load() - before; got != 1 {
				t.Fatalf("queried daemon %d times, want one snapshot", got)
			}
			if (err != nil) != test.wantError {
				t.Fatalf("error=%v output=%s", err, output.String())
			}
			if test.wantError {
				return
			}
			if !strings.Contains(output.String(), test.want) || (test.absent != "" && strings.Contains(output.String(), test.absent)) {
				t.Fatalf("unexpected report: %s", output.String())
			}
			if test.count > 0 {
				var reports api.PluginStatus
				if err := json.Unmarshal(output.Bytes(), &reports); err != nil || len(reports.Plugins) != test.count || len(reports.Plugins[0].Details) == 0 {
					t.Fatalf("raw reports lost details: %v %s", err, output.String())
				}
				if reports.BufferMemory != memory {
					t.Fatalf("raw report lost buffer memory statistics: %+v", reports.BufferMemory)
				}
			} else if test.args[0] == "status" {
				const summary = "Buffers  1.00 / 64.00 MiB (peak 2.00 MiB, denied 3)"
				if strings.Count(output.String(), summary) != 1 {
					t.Fatalf("process memory summary missing or duplicated: %s", output.String())
				}
			}
		})
	}
}

func TestSurgeRunSelectsDefinitionsNotScopeRows(t *testing.T) {
	const mac = "02:00:00:00:00:50"
	for _, test := range []struct {
		name, mac string
		modules   []surgeapi.ModuleStatus
		ambiguous bool
	}{
		{name: "local and device rows", mac: mac, modules: []surgeapi.ModuleStatus{{Name: "tools", Tasks: []surgeapi.ScriptTaskStatus{{Name: "job", Scope: "local"}, {Name: "job", Scope: "device", MAC: mac}}}}},
		{name: "one device never auto selected", modules: []surgeapi.ModuleStatus{{Name: "tools", Tasks: []surgeapi.ScriptTaskStatus{{Name: "job", Scope: "local"}, {Name: "job", Scope: "device", MAC: mac}}}}},
		{name: "multiple devices", mac: mac, modules: []surgeapi.ModuleStatus{{Name: "tools", Tasks: []surgeapi.ScriptTaskStatus{{Name: "job", Scope: "device", MAC: mac}, {Name: "job", Scope: "device", MAC: "02:00:00:00:00:51"}}}}},
		{name: "omitted MAC remains local with multiple devices", modules: []surgeapi.ModuleStatus{{Name: "tools", Tasks: []surgeapi.ScriptTaskStatus{{Name: "job", Scope: "device", MAC: mac}, {Name: "job", Scope: "device", MAC: "02:00:00:00:00:51"}}}}},
		{name: "no devices still selects definition", modules: []surgeapi.ModuleStatus{{Name: "tools", Tasks: []surgeapi.ScriptTaskStatus{{Name: "job", Scope: "local", State: "ready"}}}}},
		{name: "different modules remain ambiguous", ambiguous: true, modules: []surgeapi.ModuleStatus{{Name: "tools", Tasks: []surgeapi.ScriptTaskStatus{{Name: "job", Scope: "device", MAC: mac}}}, {Name: "other", Tasks: []surgeapi.ScriptTaskStatus{{Name: "job", Scope: "device", MAC: mac}}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			details, err := json.Marshal(surgeapi.SurgeStatus{Enabled: true, Modules: test.modules})
			if err != nil {
				t.Fatal(err)
			}
			fetch := func(context.Context) (api.PluginStatus, error) {
				return api.PluginStatus{Plugins: []api.PluginInstanceStatus{{ID: "personal", Type: "surge", Details: details}}}, nil
			}
			calls := 0
			command := NewSurgeRunCommand(fetch, func(_ context.Context, instance, action string, req, resp any) error {
				calls++
				request := req.(surgeapi.ScriptRunRequest)
				if action != "scripts/run" || instance != "personal" || request.Module != "tools" || request.Script != "job" || request.MAC != test.mac {
					t.Fatalf("selection changed: action=%s instance=%s request=%+v", action, instance, request)
				}
				scope := "local"
				if request.MAC != "" {
					scope = "device"
				}
				*resp.(*surgeapi.ScriptRunResponse) = surgeapi.ScriptRunResponse{Instance: instance, Module: request.Module, Status: surgeapi.ScriptTaskStatus{Name: request.Script, Type: "generic", Scope: scope, MAC: request.MAC}}
				return nil
			})
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetErr(&output)
			args := []string{"job"}
			if test.mac != "" {
				args = append(args, "--mac", test.mac)
			}
			command.SetArgs(args)
			err = command.ExecuteContext(t.Context())
			if test.ambiguous {
				if err == nil || !strings.Contains(err.Error(), "ambiguous") || !strings.Contains(err.Error(), "personal/other") || !strings.Contains(err.Error(), "personal/tools") || calls != 0 {
					t.Fatalf("ambiguous definition triggered or lost candidates: calls=%d err=%v", calls, err)
				}
			} else {
				want := "local"
				if test.mac != "" {
					want = "device MAC " + test.mac
				}
				if err != nil || calls != 1 || !strings.Contains(output.String(), "("+want+",") {
					t.Fatalf("scope selection failed: calls=%d err=%v output=%s", calls, err, &output)
				}
			}
		})
	}
}

func TestReportCommandsPreserveCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fetch := func(ctx context.Context) (api.PluginStatus, error) { return api.PluginStatus{}, ctx.Err() }
	for _, command := range []*cobra.Command{cli.NewPluginStatusCommand(fetch, nil), NewSurgeStatusCommand(fetch), NewSurgeListCommand(fetch)} {
		command.SetContext(ctx)
		command.SetArgs(nil)
		command.SetOut(&bytes.Buffer{})
		command.SetErr(&bytes.Buffer{})
		if err := command.Execute(); !errors.Is(err, context.Canceled) {
			t.Fatalf("lost cancellation: %v", err)
		}
	}
}

func TestSurgeNotificationVerbosity(t *testing.T) {
	report := surgeapi.SurgeStatus{Enabled: true, Modules: []surgeapi.ModuleStatus{{Name: "account", State: "loaded"}}}
	for i := 5; i >= 0; i-- {
		report.Notifications = append(report.Notifications, surgeapi.SurgeNotification{
			Module: "account", Script: "busy", ScriptType: "cron", Title: fmt.Sprintf("notification-%d", i),
		})
	}
	report.Notifications = append(report.Notifications, surgeapi.SurgeNotification{Module: "account", Script: "quiet", ScriptType: "cron", Title: "quiet-notification"})
	details, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		args     []string
		all, raw bool
	}{
		{name: "default"},
		{name: "verbose", args: []string{"--verbose"}, all: true},
		{name: "short flag", args: []string{"-v"}, all: true},
		{name: "JSON is complete", args: []string{"--json"}, all: true, raw: true},
		{name: "verbose JSON", args: []string{"-v", "--json"}, all: true, raw: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			queries := 0
			command := NewSurgeStatusCommand(func(ctx context.Context) (api.PluginStatus, error) {
				queries++
				return api.PluginStatus{Plugins: []api.PluginInstanceStatus{{ID: "personal", Type: "surge", Details: details}}}, ctx.Err()
			})
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetErr(&output)
			command.SetArgs(test.args)
			if err := command.ExecuteContext(t.Context()); err != nil || queries != 1 {
				t.Fatalf("queries=%d err=%v output=%s", queries, err, &output)
			}
			if !strings.Contains(output.String(), "quiet-notification") || !strings.Contains(output.String(), "notification-5") || strings.Contains(output.String(), "notification-0") != test.all {
				t.Fatalf("wrong notification selection: %s", &output)
			}
			if test.raw {
				var instances api.PluginStatus
				if err := json.Unmarshal(output.Bytes(), &instances); err != nil || len(instances.Plugins) != 1 {
					t.Fatalf("invalid JSON report: %s %v", &output, err)
				}
				var detail surgeapi.SurgeStatus
				if err := json.Unmarshal(instances.Plugins[0].Details, &detail); err != nil || len(detail.Notifications) != 7 {
					t.Fatalf("JSON lost retained notifications: %+v %v", detail, err)
				}
			} else if strings.Contains(output.String(), "3 older notifications hidden") == test.all {
				t.Fatalf("incorrect omission hint: %s", &output)
			}
		})
	}

	t.Run("aggregate plugins status -v forwards verbose to surge", func(t *testing.T) {
		queries := 0
		fetch := func(ctx context.Context) (api.PluginStatus, error) {
			queries++
			return api.PluginStatus{Plugins: []api.PluginInstanceStatus{{ID: "personal", Type: "surge", Details: details}}}, ctx.Err()
		}
		flag := NewSurgeStatusCommand(fetch).Flags().Lookup("verbose")
		if flag == nil || flag.Shorthand != "v" {
			t.Fatalf("expected explicit -v/--verbose flag on surge status, got %+v", flag)
		}
		command := cli.NewPluginsCommandWithServices(
			map[string]plugincli.CommandBuilder{"surge": Commands},
			plugincli.Services{Status: fetch},
		)
		var output bytes.Buffer
		command.SetOut(&output)
		command.SetErr(&output)
		command.SetArgs([]string{"status", "-v"})
		if err := command.ExecuteContext(t.Context()); err != nil || queries != 1 {
			t.Fatalf("queries=%d err=%v output=%s", queries, err, &output)
		}
		if !strings.Contains(output.String(), "quiet-notification") || !strings.Contains(output.String(), "notification-5") || !strings.Contains(output.String(), "notification-0") {
			t.Fatalf("aggregate plugins status -v did not forward verbose to surge: %s", &output)
		}
		if strings.Contains(output.String(), "3 older notifications hidden") {
			t.Fatalf("aggregate plugins status -v hid older notifications: %s", &output)
		}
	})
}

func TestSurgeColorFlags(t *testing.T) {
	report := surgeapi.SurgeStatus{
		Enabled: true,
		Modules: []surgeapi.ModuleStatus{{
			Name: "tools", State: "loaded", Warnings: []string{"cached"},
			Tasks: []surgeapi.ScriptTaskStatus{{Name: "job", Scope: "local", Type: "generic", State: "ready", LastResult: "success", Runs: 1}},
		}},
	}
	details, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(context.Context) (api.PluginStatus, error) {
		return api.PluginStatus{Plugins: []api.PluginInstanceStatus{{ID: "personal", Type: "surge", Details: details}}}, nil
	}
	for _, tc := range []struct {
		name  string
		build func() *cobra.Command
	}{
		{"status", func() *cobra.Command { return NewSurgeStatusCommand(fetch) }},
		{"list", func() *cobra.Command { return NewSurgeListCommand(fetch) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			cmd := tc.build()
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{"--color", "always"})
			if err := cmd.ExecuteContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "\x1b[") {
				t.Fatalf("expected ANSI colors with --color always:\n%s", out.String())
			}

			out.Reset()
			cmd = tc.build()
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{"--color", "never"})
			if err := cmd.ExecuteContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), "\x1b[") {
				t.Fatalf("unexpected ANSI colors with --color never:\n%q", out.String())
			}

			out.Reset()
			cmd = tc.build()
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{"--color", "invalid"})
			if err := cmd.ExecuteContext(t.Context()); err == nil {
				t.Fatal("expected error for invalid --color value")
			}
		})
	}
}
