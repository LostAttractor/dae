// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/api"
)

func TestSurgeDisabledWithoutDetails(t *testing.T) {
	status, err := Surge([]api.PluginInstanceStatus{{ID: "disabled", Type: "surge", State: "disabled"}})
	if err != nil || status.Enabled || len(status.Modules) != 0 {
		t.Fatalf("disabled instance decoded a report: %+v, %v", status, err)
	}
}

func TestSurgeDetailsRequireAdministration(t *testing.T) {
	_, err := Surge([]api.PluginInstanceStatus{{ID: "private", Type: "surge", Enabled: true, State: "active"}})
	if err == nil || !strings.Contains(err.Error(), "plugin details require administrator access") {
		t.Fatalf("missing administration hint: %v", err)
	}
}

func TestSurgeUsesInstanceReports(t *testing.T) {
	instances := []api.PluginInstanceStatus{
		{ID: "other", Type: "demo", Details: json.RawMessage(`{"tasks":1}`)},
		{ID: "disabled", Type: "surge", State: "disabled", HTTPReason: "disabled"},
		{ID: "first", Type: "surge", Details: json.RawMessage(`{"enabled":true,"modules":[{"name":"one","state":"loaded"}],"future_field":true}`)},
		{ID: "second", Type: "surge", Details: json.RawMessage(`{"enabled":true,"modules":[{"name":"two","state":"cached","warnings":["offline"]}]}`)},
	}
	report, err := Surge(instances)
	if err != nil || !report.Enabled || len(report.Modules) != 2 {
		t.Fatalf("report = %+v, error = %v", report, err)
	}
	if report.Modules[0].Instance != "first" || report.Modules[1].Instance != "second" {
		t.Fatalf("instance identity lost: %+v", report.Modules)
	}
	output := RenderSurge(report, false)
	for _, want := range []string{"first", "second", "one", "two", "second/two: offline"} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in %s", want, output)
		}
	}
	for _, raw := range []string{"", "null", "{"} {
		if _, err := Surge([]api.PluginInstanceStatus{{ID: "broken", Type: "surge", Enabled: true, Details: json.RawMessage(raw)}}); err == nil {
			t.Errorf("invalid report %q accepted", raw)
		}
	}
}

func TestRenderSurgeTaskOutputs(t *testing.T) {
	instances := []api.PluginInstanceStatus{
		{
			ID:      "main",
			Type:    "surge",
			Enabled: true,
			Details: json.RawMessage(`{
				"enabled": true,
				"modules": [{
					"name": "tools",
					"state": "loaded",
					"tasks": [{
						"name": "check",
						"scope": "local",
						"type": "generic",
						"timeout_seconds": 5,
						"state": "ready",
						"last_finished_at": "2026-11-26T12:00:00Z",
						"last_duration_ms": 12,
						"last_result": "success",
						"last_trigger": "http-api",
						"last_output": "line1\n\u001b[31mline2",
						"last_output_truncated": true,
						"runs": 1,
						"failures": 0,
						"skipped": 0
					}]
				}]
			}`),
		},
	}
	report, err := Surge(instances)
	if err != nil {
		t.Fatal(err)
	}
	output := RenderSurge(report, false)
	for _, want := range []string{"Surge task outputs", "main/tools/check", "[local]", "[truncated]", "line1", "line2"} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in:\n%s", want, output)
		}
	}
	if strings.Contains(output, "\x1b[31m") {
		t.Errorf("terminal escape leaked into rendered output: %q", output)
	}
}
