// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/client/cli"
	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/common/persist"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/internal/apiserver"
	"github.com/daeuniverse/dae/internal/testutil"
	"github.com/daeuniverse/dae/plugins/surge"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
)

type commandActionFunc func(context.Context, string, string, jsonv1.RawMessage) (plugin.ActionResult, error)

func (f commandActionFunc) InvokeAction(ctx context.Context, instance, action string, body jsonv1.RawMessage) (plugin.ActionResult, error) {
	return f(ctx, instance, action, body)
}

func TestSurgeStoreMigrationDaemonCommandAPI(t *testing.T) {
	t.Setenv("DAE_API_KEY", "secret")
	for _, published := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "published"}[published], func(t *testing.T) {
			var mutations atomic.Int32
			server := httptest.NewTLSServer(apiserver.NewHandler(apiserver.Options{AdminKey: "secret", Status: func() *api.StatusSnapshot {
				return &api.StatusSnapshot{Schema: api.StatusSchemaVersion, PluginStatus: api.PluginStatus{Plugins: []api.PluginInstanceStatus{{ID: "personal", Type: "surge"}}}}
			}, PluginActions: commandActionFunc(func(_ context.Context, instance, action string, body jsonv1.RawMessage) (plugin.ActionResult, error) {
				mutations.Add(1)
				var request surgeapi.ScriptStoreMigrateRequest
				if err := json.Unmarshal(body, &request); err != nil {
					t.Errorf("unmarshal request: %v", err)
				}
				if instance != "personal" || action != "store/migrate" || request.FromMAC != "02:00:00:00:00:aa" || request.ToMAC != "02:00:00:00:00:bb" {
					t.Errorf("wrong request: %s %s %+v", instance, action, request)
				}
				if published {
					return plugin.ActionResult{}, persist.AfterPublish(io.ErrUnexpectedEOF)
				}
				return plugin.ActionResult{Status: http.StatusOK, Body: surgeapi.ScriptStoreMigrateResponse{Instance: instance, FromMAC: request.FromMAC, ToMAC: request.ToMAC, KeysMoved: 3}}, nil
			})}))
			defer server.Close()
			t.Setenv("DAE_API_CA", testutil.TLSFile(t, server))
			var connection cli.Connection
			definition := surge.Plugin
			definition.Configure = func(plugin.Spec) (plugin.Configured, error) {
				t.Fatal("command initialized a local runtime")
				return plugin.Configured{}, nil
			}
			command := newPluginsCommand(map[string]plugin.Definition{"surge": definition}, plugincli.Services{Status: connection.Plugins, Action: connection.InvokePluginAction})
			connection.Bind(command.PersistentFlags())
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetErr(io.Discard)
			command.SetArgs([]string{"surge", "store", "migrate", "02-00-00-00-00-AA", "02:00:00:00:00:bb", "--instance", "personal", "--json", "--api", server.URL})
			err := command.ExecuteContext(t.Context())
			if mutations.Load() != 1 {
				t.Fatalf("mutation count: %d", mutations.Load())
			}
			if published {
				if err == nil || !strings.Contains(err.Error(), "was published, but durability is unconfirmed") || output.Len() != 0 {
					t.Fatalf("published result: %v %s", err, &output)
				}
			} else {
				var response surgeapi.ScriptStoreMigrateResponse
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(output.Bytes(), &response); err != nil || response.KeysMoved != 3 || response.Instance != "personal" {
					t.Fatalf("result: %s %v", &output, err)
				}
			}
		})
	}
}
