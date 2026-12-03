// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/spf13/cobra"
)

func TestExplainCLIContextAndComparison(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/device/diagnostics/explain" || r.Method != "POST" || r.Header.Get("X-Dae-API") != "1" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		var request api.ExplainRequest
		if err := json.UnmarshalRead(r.Body, &request); err != nil {
			t.Fatal(err)
		}
		if request.Context.MAC != "" || request.Context.SourcePort == nil || *request.Context.SourcePort != 40000 || request.Context.DSCP == nil || *request.Context.DSCP != 0 || request.Flow.SNI == nil || *request.Flow.SNI != "example.com" || !request.Compare.ClientSets["work"] {
			t.Fatalf("context lost: %+v", request)
		}
		_ = json.MarshalWrite(w, api.ExplainResponse{Schema: api.DiagnosticsSchemaVersion, Current: api.ExplainResult{Decision: api.ExplainDecision{Verdict: "kernel_direct", Complete: true, Outbound: "direct"}}})
	}))
	defer server.Close()
	command := NewExplainCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetArgs([]string{"route", "198.51.100.1:443", "--self", "--api", server.URL, "--source-port", "40000", "--dscp", "0", "--sni", "example.com", "--join", "work", "--json"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "kernel_direct") {
		t.Fatal(output.String())
	}
}

func TestExplainJSONReplacesFlagDefaults(t *testing.T) {
	command := &cobra.Command{}
	var flags diagnosticFlags
	flags.bind(command.Flags())
	if err := command.ParseFlags([]string{"--input", "-", "--mac", "02:00:00:00:00:01", "--origin", "local", "--network", "udp6"}); err != nil {
		t.Fatal(err)
	}
	command.SetIn(strings.NewReader(`{"kind":"dns","dns":{"name":"example.test"}}`))
	request, err := flags.request(command, "flow", "198.51.100.10:443")
	if err != nil {
		t.Fatal(err)
	}
	if request.Context != (api.DiagnosticContext{}) || request.Flow.Protocol != "" || request.Detail != "" || request.Network != "" || request.Kind != "dns" {
		t.Fatalf("JSON inherited CLI input: %+v", request)
	}
}

func TestExplainCLIResolveFlag(t *testing.T) {
	command := &cobra.Command{}
	var flags diagnosticFlags
	flags.bind(command.Flags())
	if err := command.ParseFlags([]string{"--resolve"}); err != nil {
		t.Fatal(err)
	}
	request, err := flags.request(command, "flow", "https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !request.Resolve || request.Flow.HTTP == nil || request.Flow.HTTP.URL != "https://example.com" {
		t.Fatalf("resolve flag not applied: %+v", request)
	}
}

func TestClientCLIAdministratorMembership(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "PUT" || r.URL.Path != "/api/clients/work/members/02:00:00:00:00:10" || r.Header.Get("X-Dae-API") != "1" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		_ = json.MarshalWrite(w, api.ClientGroup{Name: "work", Members: []string{"02:00:00:00:00:10"}})
	}))
	defer server.Close()
	command := NewClientCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetArgs([]string{"join", "work", "--mac", "02:00:00:00:00:10", "--api", server.URL})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "02:00:00:00:00:10") {
		t.Fatal(output.String())
	}
}

func TestClientImpactCLIForwardsResolveFlag(t *testing.T) {
	var got api.ClientImpactRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/clients/work/impact" || r.Header.Get("X-Dae-API") != "1" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if err := json.UnmarshalRead(r.Body, &got); err != nil {
			t.Fatal(err)
		}
		_ = json.MarshalWrite(w, api.ClientImpact{Name: "work", JoinedAfter: true, ConnectionBehavior: "retain"})
	}))
	defer server.Close()
	command := NewClientCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetArgs([]string{"impact", "work", "--mac", "02:00:00:00:00:10", "--target", "https://example.com", "--resolve", "--api", server.URL, "--json"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !got.Resolve || got.Flow == nil || got.Flow.HTTP == nil || got.Flow.HTTP.URL != "https://example.com" {
		t.Fatalf("client impact did not forward --resolve: %+v", got)
	}
}

func TestExplainAndClientFlagScoping(t *testing.T) {
	hasFlag := func(cmd *cobra.Command, name string) bool {
		return cmd.Flags().Lookup(name) != nil || cmd.InheritedFlags().Lookup(name) != nil
	}
	explain := NewExplainCommand()
	routeCmd, _, err := explain.Find([]string{"route"})
	if err != nil {
		t.Fatal(err)
	}
	if hasFlag(routeCmd, "qtype") || hasFlag(routeCmd, "network") {
		t.Fatal("explain route exposed DNS/outbound-only flags")
	}
	if !hasFlag(routeCmd, "sni") || !hasFlag(routeCmd, "resolve") {
		t.Fatal("explain route missing flow flags")
	}
	dnsCmd, _, err := explain.Find([]string{"dns"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFlag(dnsCmd, "qtype") || hasFlag(dnsCmd, "sni") {
		t.Fatal("explain dns flag scoping mismatch")
	}
	outboundCmd, _, err := explain.Find([]string{"outbound"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFlag(outboundCmd, "network") || hasFlag(outboundCmd, "qtype") {
		t.Fatal("explain outbound flag scoping mismatch")
	}

	clientCmd := NewClientCommand()
	joinCmd, _, err := clientCmd.Find([]string{"join"})
	if err != nil {
		t.Fatal(err)
	}
	if hasFlag(joinCmd, "qtype") || hasFlag(joinCmd, "sni") || hasFlag(joinCmd, "joined") {
		t.Fatal("client join exposed diagnostic/impact flags")
	}
	impactCmd, _, err := clientCmd.Find([]string{"impact"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFlag(impactCmd, "joined") || !hasFlag(impactCmd, "target") || hasFlag(impactCmd, "qtype") {
		t.Fatal("client impact flag scoping mismatch")
	}
	for _, args := range [][]string{
		{"join", "work", "--api", "invalid://endpoint"},
		{"join", "work", "--self", "--mac", "02:00:00:00:00:01", "--api", "invalid://endpoint"},
		{"device", "--api", "invalid://endpoint"},
	} {
		cmd := NewClientCommand()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "specify exactly one of --self or --mac") {
			t.Fatalf("client %v did not validate identity before connection.Open: %v", args, err)
		}
	}
	for _, child := range clientCmd.Commands() {
		if strings.TrimSpace(child.Short) == "" {
			t.Fatalf("client subcommand %q missing Short description", child.Name())
		}
		for _, grandchild := range child.Commands() {
			if strings.TrimSpace(grandchild.Short) == "" {
				t.Fatalf("client subcommand %q %q missing Short description", child.Name(), grandchild.Name())
			}
		}
	}
}

func TestExplainPortValidationAndRendering(t *testing.T) {
	cmd := &cobra.Command{}
	var flags diagnosticFlags
	flags.bind(cmd.Flags())
	for _, bad := range []string{"example.com:0", "example.com:70000", "example.com:abc"} {
		if _, err := flags.request(cmd, "flow", bad); err == nil || !strings.Contains(err.Error(), "1-65535") {
			t.Fatalf("bad target %q error = %v", bad, err)
		}
	}

	resp := &api.ExplainResponse{
		Generation: 7,
		Context:    []api.DiagnosticField{{Name: "mac", Value: "02:00:00:00:00:01", Source: "input"}},
		Current: api.ExplainResult{
			Decision: api.ExplainDecision{
				Complete:         true,
				Verdict:          "userspace",
				Policy:           "default",
				OriginalOutbound: "direct",
				Outbound:         "proxy",
			},
			Steps: []api.ExplainStep{{
				Status:     "evaluated",
				Stage:      "ro\x00ute",
				Expression: "domain(example.com\x1b[31m) -> proxy",
				Match:      "match",
				Sources:    []api.DiagnosticSource{{Expression: "domain(example.com) -> proxy"}},
				Conditions: []api.ExplainCondition{{Match: "match", Status: "evaluated", Expression: "domain(example.com)"}},
			}},
			Outbounds: []api.ExplainOutbound{{
				Name: "proxy", Policy: "fixed", Network: "tcp4", Available: true,
				Nodes: []api.ExplainNode{
					{Name: "hk-1", Selected: true, Usable: true, Reason: "selected"},
					{Name: "jp-1", Selected: false, Usable: false, Reason: "unreachable"},
				},
			}},
		},
		Compared: &api.ExplainResult{
			Decision: api.ExplainDecision{Complete: true, Verdict: "kernel_direct", Outbound: "direct"},
		},
	}
	var out bytes.Buffer
	if err := printExplanation(&out, resp, clitable.PlainTheme(0)); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"── Context", "── Current", "── Comparison",
		"Comparison: verdict userspace → kernel_direct · outbound proxy → direct",
		"outbound=direct → proxy", "policy=default",
		"* hk-1: selected",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("explain output missing %q:\n%s", want, text)
		}
	}
	for _, unwanted := range []string{"\x1b", "\x00", "[31m", "mark=0", "must=false", ":0:0", "actual=", "(match; )"} {
		if strings.Contains(text, unwanted) {
			t.Fatalf("explain output contained %q:\n%s", unwanted, text)
		}
	}
}

func TestClientRenderingEmptyAndManagedDevice(t *testing.T) {
	plain := clitable.PlainTheme(0)
	var out bytes.Buffer
	if err := printClient(&out, &api.ClientGroups{}, false, plain); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No client groups configured.") {
		t.Fatalf("empty client groups: %q", out.String())
	}

	out.Reset()
	if err := printClient(&out, &api.ClientGroup{Name: "work", Members: []string{"02:00:00:00:00:01"}}, false, plain); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), " · ") {
		t.Fatalf("dangling separator in empty description:\n%s", out.String())
	}

	out.Reset()
	override := false
	err := printClient(&out, &api.ManagedDevice{
		MAC:           "02:00:00:00:00:10",
		MITMAvailable: true,
		MITMOverride:  &override,
		Sets:          []api.ClientSetState{{Name: "work", Joined: true}, {Name: "gaming", Description: "Consoles"}},
	}, false, plain)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"── Device 02:00:00:00:00:10", "MITM: disabled (override)", "SET", "JOINED", "DESCRIPTION", "work", "yes", "Consoles"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("managed device missing %q:\n%s", want, out.String())
		}
	}
}
