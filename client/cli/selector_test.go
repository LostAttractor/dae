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
	"github.com/daeuniverse/dae/internal/testutil"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/jedib0t/go-pretty/v6/text"
)

func TestSelectorCLIUsesCanonicalHealth(t *testing.T) {
	for _, test := range []struct {
		health api.NodeHealth
		want   string
	}{
		{api.NodeHealthUnknown, "not tested"},
		{api.NodeHealthHealthy, "healthy"},
		{api.NodeHealthConfirming, "confirming failure"},
		{api.NodeHealthUnhealthy, "unavailable"},
	} {
		t.Run(string(test.health), func(t *testing.T) {
			var output bytes.Buffer
			group := api.SelectorState{Name: "proxy", Nodes: []api.SelectorNode{{
				ID: "node", Name: "candidate", Health: test.health,
				Healthy: test.health != api.NodeHealthHealthy, Tested: true, Checking: true,
			}}}
			if err := printSelector(&output, group, false, clitable.PlainTheme(0)); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(output.String(), test.want+" (checking)") {
				t.Fatalf("canonical health hidden by readiness/check activity: %s", output.String())
			}
		})
	}
}

func TestSelectorCLIListsSelectsAndResets(t *testing.T) {
	t.Setenv("DAE_API_KEY", "selector-secret")
	state := api.SelectorState{Name: "proxy/香港", NodeID: "one", DefaultNodeID: "one", Nodes: []api.SelectorNode{
		{ID: "one", Name: "First"}, {ID: "two", Name: "香港 01"},
		{ID: "duplicate-a", Name: "Duplicate"}, {ID: "duplicate-b", Name: "Duplicate"},
	}}
	writes := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer selector-secret" {
			t.Error("missing configured credentials")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "GET" && r.URL.Path == "/api/selectors" {
			_ = json.MarshalWrite(w, api.SelectorsResponse{Selectors: []api.SelectorState{state}, AdminEnabled: true})
			return
		}
		if r.URL.EscapedPath() != "/api/selectors/proxy%2F%E9%A6%99%E6%B8%AF" || r.Header.Get("X-Dae-API") != "1" {
			t.Errorf("wrong selector mutation: %s %s", r.Method, r.URL.EscapedPath())
		}
		switch r.Method {
		case "PUT":
			var request api.SelectNodeRequest
			if err := json.UnmarshalRead(r.Body, &request); err != nil {
				t.Error(err)
			}
			state.NodeID, state.Overridden = request.NodeID, true
		case "DELETE":
			state.NodeID, state.Overridden = state.DefaultNodeID, false
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
		writes++
		_ = json.MarshalWrite(w, state)
	}))
	defer server.Close()
	t.Setenv("DAE_API_CA", testutil.TLSFile(t, server))
	t.Setenv("DAE_API_ENDPOINT", server.URL)
	t.Setenv("DAE_API_CA", testutil.TLSFile(t, server))
	run := func(args ...string) (string, error) {
		cmd := NewSelectorCommand()
		var output bytes.Buffer
		cmd.SetOut(&output)
		cmd.SetErr(&output)
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(t.Context())
		return output.String(), err
	}
	for _, args := range [][]string{nil, {"proxy/香港"}, {"--json"}} {
		if text, err := run(args...); err != nil || !strings.Contains(text, "香港 01") {
			t.Fatalf("list %v: %s, %v", args, text, err)
		}
	}
	if _, err := run("set", "proxy/香港", "香港 01"); err != nil || state.NodeID != "two" || writes != 1 {
		t.Fatalf("name selection failed: %+v %v", state, err)
	}
	for _, args := range [][]string{{"set", "proxy/香港", "Duplicate"}, {"set", "proxy/香港", "unknown"}, {"set", "missing", "one"}, {"set", "proxy/香港"}} {
		if _, err := run(args...); err == nil || writes != 1 {
			t.Fatalf("invalid selection %v reached mutation API: %v", args, err)
		} else if len(args) == 3 && args[2] == "Duplicate" && (!strings.Contains(err.Error(), "duplicate-a") || !strings.Contains(err.Error(), "duplicate-b")) {
			t.Fatalf("ambiguous error did not list matching IDs: %v", err)
		}
	}
	text, err := run("set", "proxy/香港", "duplicate-b", "--json")
	if !strings.HasSuffix(text, "\n") {
		t.Fatalf("selector JSON missing trailing newline: %q", text)
	}
	var selected api.SelectorState
	if err != nil || json.Unmarshal([]byte(text), &selected) != nil || selected.NodeID != "duplicate-b" || writes != 2 {
		t.Fatalf("ID selection: %s %v", text, err)
	}
	if _, err := run("reset", "proxy/香港"); err != nil || state.NodeID != "one" || state.Overridden || writes != 3 {
		t.Fatalf("reset failed: %+v %v", state, err)
	}
}

func TestSelectorSanitizesUntrustedText(t *testing.T) {
	var output bytes.Buffer
	group := api.SelectorState{
		Name:   "proxy\x1b[31m-bad\x1b[0m",
		NodeID: "one",
		Nodes: []api.SelectorNode{
			{ID: "one", Name: "香港\x1b[31m 01\x1b[0m", Health: api.NodeHealthHealthy},
			{ID: "two", Name: "First", Health: api.NodeHealthHealthy},
			{ID: "three", Name: "evil\x1b[2Jtail", Health: api.NodeHealthUnhealthy},
		},
	}
	if err := printSelector(&output, group, false, clitable.PlainTheme(0)); err != nil {
		t.Fatal(err)
	}
	rendered := output.String()
	if strings.Contains(rendered, "\x1b") || strings.Contains(rendered, "[31m") || strings.Contains(rendered, "[2J") {
		t.Fatalf("selector leaked escape sequence: %q", rendered)
	}
	if !strings.Contains(rendered, "── proxy-bad") || !strings.Contains(rendered, "香港 01") || !strings.Contains(rendered, "evil") {
		t.Fatalf("unexpected selector output:\n%s", rendered)
	}
	var cjkCol, asciiCol int
	for _, line := range strings.Split(rendered, "\n") {
		if strings.Contains(line, "香港 01") {
			prefix, _, ok := strings.Cut(line, "healthy")
			if !ok {
				t.Fatalf("missing healthy on CJK row: %q", line)
			}
			cjkCol = text.StringWidthWithoutEscSequences(prefix)
		}
		if strings.Contains(line, "First") {
			prefix, _, ok := strings.Cut(line, "healthy")
			if !ok {
				t.Fatalf("missing healthy on ASCII row: %q", line)
			}
			asciiCol = text.StringWidthWithoutEscSequences(prefix)
		}
	}
	if cjkCol == 0 || cjkCol != asciiCol {
		t.Fatalf("CJK STATE column misaligned: cjkCol=%d asciiCol=%d\n%s", cjkCol, asciiCol, rendered)
	}
}

func TestSelectorCLISavedFallbackAndAPIFailure(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != "GET" {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"selector has no configured default"}`))
			return
		}
		_ = json.MarshalWrite(w, api.SelectorsResponse{Selectors: []api.SelectorState{{Name: "proxy", NodeID: "one", Overridden: true,
			SavedSelection: &api.SavedSelectorSelection{Name: "Saved HK", Status: "missing"}, Nodes: []api.SelectorNode{{ID: "one", Name: "Temporary"}},
		}}})
	}))
	defer server.Close()
	t.Setenv("DAE_API_CA", testutil.TLSFile(t, server))
	cmd := NewSelectorCommand()
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetArgs([]string{"--api", server.URL, "proxy"})
	if err := cmd.ExecuteContext(t.Context()); err != nil || !strings.Contains(output.String(), "Saved HK (missing)") || !strings.Contains(output.String(), "temporarily") {
		t.Fatal(output.String(), err)
	}
	cmd = NewSelectorCommand()
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	cmd.SetArgs([]string{"--api", server.URL, "reset", "proxy"})
	if err := cmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), "no configured default") {
		t.Fatalf("API rejection was hidden: %v", err)
	}
}
