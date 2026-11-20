// SPDX-License-Identifier: AGPL-3.0-only

package apiserver

import (
	"context"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/api/client"
	"github.com/daeuniverse/dae/common/persist"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/internal/testutil"
)

type pluginActionFunc func(context.Context, string, string, jsonv1.RawMessage) (plugin.ActionResult, error)

func (f pluginActionFunc) InvokeAction(ctx context.Context, instance, action string, body jsonv1.RawMessage) (plugin.ActionResult, error) {
	return f(ctx, instance, action, body)
}

func TestPluginActionAPIValidationAndErrors(t *testing.T) {
	for _, test := range []struct {
		name, action, body, contentType, key, marker, origin string
		unix, unavailable, cancelled                         bool
		result                                               plugin.ActionResult
		storeErr                                             error
		want, calls                                          int
		wantSubstr                                           string
	}{
		{name: "ok default status", action: "store/migrate", body: `{"from":"a"}`, key: "secret", marker: "1", result: plugin.ActionResult{Body: map[string]int{"moved": 2}}, want: 200, calls: 1},
		{name: "accepted 202", action: "scripts/run", body: `{"script":"task"}`, key: "secret", marker: "1", result: plugin.ActionResult{Status: 202, Body: map[string]int{"run": 3}}, want: 202, calls: 1},
		{name: "empty body allowed", action: "cache/flush", body: "", key: "secret", marker: "1", result: plugin.ActionResult{Status: 204}, want: 204, calls: 1},
		{name: "unix admin", action: "scripts/run", body: `{"script":"task"}`, unix: true, marker: "1", result: plugin.ActionResult{Status: 200, Body: map[string]bool{"ok": true}}, want: 200, calls: 1},
		{name: "unix no marker", action: "scripts/run", body: `{}`, unix: true, want: 403},
		{name: "no auth", action: "scripts/run", body: `{}`, marker: "1", want: 401},
		{name: "no marker", action: "scripts/run", body: `{}`, key: "secret", want: 403},
		{name: "cross origin", action: "scripts/run", body: `{}`, key: "secret", marker: "1", origin: "http://evil.example", want: 403},
		{name: "wrong content type", action: "scripts/run", body: `{}`, contentType: "text/plain", key: "secret", marker: "1", want: 415},
		{name: "duplicate key", action: "scripts/run", body: `{"a":1,"a":2}`, key: "secret", marker: "1", want: 400},
		{name: "trailing json", action: "scripts/run", body: `{}{}`, key: "secret", marker: "1", want: 400},
		{name: "unavailable store", action: "scripts/run", body: `{}`, key: "secret", marker: "1", unavailable: true, want: 503},
		{name: "action 400", action: "scripts/run", body: `{}`, key: "secret", marker: "1", storeErr: &plugin.ActionError{Status: 400, Message: "bad request"}, want: 400, calls: 1, wantSubstr: "bad request"},
		{name: "action 404", action: "scripts/run", body: `{}`, key: "secret", marker: "1", storeErr: &plugin.ActionError{Status: 404, Message: "not found"}, want: 404, calls: 1, wantSubstr: "not found"},
		{name: "action 409", action: "scripts/run", body: `{}`, key: "secret", marker: "1", storeErr: &plugin.ActionError{Status: 409, Message: "busy"}, want: 409, calls: 1, wantSubstr: "busy"},
		{name: "action 503", action: "scripts/run", body: `{}`, key: "secret", marker: "1", storeErr: &plugin.ActionError{Status: 503, Message: "inactive"}, want: 503, calls: 1, wantSubstr: "inactive"},
		{name: "action invalid status clamped", action: "scripts/run", body: `{}`, key: "secret", marker: "1", storeErr: &plugin.ActionError{Status: 200, Message: "PRIVATE_DATA"}, want: 500, calls: 1},
		{name: "result invalid status", action: "scripts/run", body: `{}`, key: "secret", marker: "1", result: plugin.ActionResult{Status: 302}, want: 500, calls: 1},
		{name: "canceled", action: "scripts/run", body: `{}`, key: "secret", marker: "1", cancelled: true, want: 503, calls: 1},
		{name: "deadline", action: "scripts/run", body: `{}`, key: "secret", marker: "1", storeErr: context.DeadlineExceeded, want: 503, calls: 1},
		{name: "published unconfirmed", action: "store/migrate", body: `{}`, key: "secret", marker: "1", storeErr: persist.AfterPublish(fmt.Errorf("PRIVATE_DATA: %w", context.DeadlineExceeded)), want: 500, calls: 1, wantSubstr: "durability is unconfirmed"},
		{name: "internal error redacted", action: "scripts/run", body: `{}`, key: "secret", marker: "1", storeErr: errors.New("PRIVATE_DATA"), want: 500, calls: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			options := Options{
				AdminKey: "secret",
				PluginActions: pluginActionFunc(func(ctx context.Context, instance, action string, body jsonv1.RawMessage) (plugin.ActionResult, error) {
					calls++
					if instance != "personal" || action != test.action {
						t.Errorf("got instance=%q action=%q", instance, action)
					}
					if test.body == "" && body != nil {
						t.Errorf("expected nil body for empty request, got %q", body)
					}
					if test.cancelled {
						return plugin.ActionResult{}, ctx.Err()
					}
					return test.result, test.storeErr
				}),
			}
			if test.unavailable {
				options.PluginActions = nil
			}
			r := httptest.NewRequest("POST", "https://192.0.2.1:8081/api/plugins/personal/actions/"+test.action, strings.NewReader(test.body))
			var local net.Addr = &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 8081}
			if test.unix {
				local = &net.UnixAddr{Name: "dae.sock", Net: "unix"}
			}
			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), http.LocalAddrContextKey, local))
			defer cancel()
			if test.cancelled {
				cancel()
			}
			r = r.WithContext(ctx)
			if test.contentType != "" {
				r.Header.Set("Content-Type", test.contentType)
			} else if test.body != "" {
				r.Header.Set("Content-Type", "application/json")
			}
			if test.marker != "" {
				r.Header.Set("X-Dae-API", test.marker)
			}
			if test.key != "" {
				r.Header.Set("Authorization", "Bearer "+test.key)
			}
			if test.origin != "" {
				r.Header.Set("Origin", test.origin)
			}
			w := httptest.NewRecorder()
			NewHandler(options).ServeHTTP(w, r)
			if w.Code != test.want || calls != test.calls || strings.Contains(w.Body.String(), "PRIVATE_DATA") {
				t.Fatalf("status=%d calls=%d body=%s", w.Code, calls, w.Body)
			}
			if test.wantSubstr != "" && !strings.Contains(w.Body.String(), test.wantSubstr) {
				t.Fatalf("expected %q in %s", test.wantSubstr, w.Body)
			}
		})
	}
}

func TestPluginActionClientRoundTrip(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(NewHandler(Options{
		AdminKey: "secret",
		PluginActions: pluginActionFunc(func(_ context.Context, instance, action string, body jsonv1.RawMessage) (plugin.ActionResult, error) {
			calls++
			if instance != "personal / store" || action != "scripts/run" {
				t.Errorf("got instance=%q action=%q", instance, action)
			}
			var req struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(body, &req); err != nil || req.Name != "签到" {
				t.Errorf("body=%s err=%v", body, err)
			}
			switch calls {
			case 1:
				return plugin.ActionResult{Status: http.StatusAccepted, Body: map[string]any{"run": 1}}, nil
			case 2:
				return plugin.ActionResult{}, &plugin.ActionError{Status: http.StatusConflict, Message: "script is already running"}
			default:
				return plugin.ActionResult{}, persist.AfterPublish(errors.New("PRIVATE_DATA"))
			}
		}),
	}))
	defer server.Close()
	remote, err := client.New(client.Options{Endpoint: server.URL, RootCAs: testutil.TLSRoots(server), APIKey: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()

	var resp struct {
		Run int `json:"run"`
	}
	if err := remote.InvokePluginAction(t.Context(), "personal / store", "scripts/run", map[string]string{"name": "签到"}, &resp); err != nil || resp.Run != 1 {
		t.Fatalf("round trip: resp=%+v err=%v", resp, err)
	}
	err = remote.InvokePluginAction(t.Context(), "personal / store", "scripts/run", map[string]string{"name": "签到"}, &resp)
	apiErr, ok := errors.AsType[*client.Error](err)
	if !ok || apiErr.StatusCode != 409 || calls != 2 {
		t.Fatalf("conflict lost or retried: %v calls=%d", err, calls)
	}
	err = remote.InvokePluginAction(t.Context(), "personal / store", "scripts/run", map[string]string{"name": "签到"}, &resp)
	apiErr, ok = errors.AsType[*client.Error](err)
	if !ok || apiErr.StatusCode != 500 || !strings.Contains(err.Error(), "durability is unconfirmed") || strings.Contains(err.Error(), "PRIVATE_DATA") || calls != 3 {
		t.Fatalf("published error lost or leaked: %v calls=%d", err, calls)
	}
}
