// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/daeuniverse/dae/common/persist"
	"github.com/daeuniverse/dae/component/plugin"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
)

func requireActionError(t *testing.T, e *Engine, name, body string, wantStatus int, wantTarget error) *plugin.ActionError {
	t.Helper()
	_, err := e.HandleAction(t.Context(), plugin.ActionRequest{Name: name, Body: json.RawMessage(body)})
	actionErr, ok := errors.AsType[*plugin.ActionError](err)
	if !ok {
		t.Fatalf("expected *plugin.ActionError, got %T (%v)", err, err)
	}
	if actionErr.Status != wantStatus {
		t.Fatalf("status = %d, want %d (message=%q err=%v)", actionErr.Status, wantStatus, actionErr.Message, actionErr.Err)
	}
	if wantTarget != nil && !errors.Is(err, wantTarget) {
		t.Fatalf("error %v does not wrap %v", err, wantTarget)
	}
	return actionErr
}

func TestHandleActionUnknownAndValidation(t *testing.T) {
	e := &Engine{}
	requireActionError(t, e, "unknown", "", http.StatusNotFound, nil)
	for _, action := range []string{"scripts/run", "store/migrate"} {
		for _, body := range []string{
			"",
			"   ",
			"{",
			"null",
			"[]",
			"123",
			`"string"`,
			`{"unknown":1}`,
			`{"script":"a"}{"extra":1}`,
		} {
			requireActionError(t, e, action, body, http.StatusBadRequest, nil)
		}
	}
	for _, body := range []string{
		`{}`,
		`{"script":"first","SCRIPT":"second"}`,
		`{"SCRIPT":"first"}`,
		`{"script":"first","script":"second"}`,
		`{"script":"job","MODULE":"tools"}`,
		`{"script":"job","mac":"02:00:00:00:00:01","MAC":"02:00:00:00:00:02"}`,
		`{"script":"job","extra":"field"}`,
	} {
		requireActionError(t, e, "scripts/run", body, http.StatusBadRequest, nil)
	}
	for _, body := range []string{
		`{"from_mac":"02:00:00:00:00:01","FROM_MAC":"02:00:00:00:00:03","to_mac":"02:00:00:00:00:02"}`,
		`{"from_mac":"02:00:00:00:00:01","to_mac":"02:00:00:00:00:02","TO_MAC":"02:00:00:00:00:03"}`,
		`{"From_Mac":"02:00:00:00:00:01","To_Mac":"02:00:00:00:00:02"}`,
		`{"from_mac":"02:00:00:00:00:01","from_mac":"02:00:00:00:00:03","to_mac":"02:00:00:00:00:02"}`,
		`{"from_mac":"02:00:00:00:00:01","to_mac":"02:00:00:00:00:02","extra":true}`,
	} {
		requireActionError(t, e, "store/migrate", body, http.StatusBadRequest, nil)
	}
	requireActionError(t, e, "store/migrate", `{"from_mac":"02:00:00:00:00:01","to_mac":"02:00:00:00:00:01"}`, http.StatusBadRequest, ErrScriptStoreInvalid)
}

func TestHandleActionScriptsRunStatusCodes(t *testing.T) {
	runtimeFakeClockTest(t, func(t *testing.T) {
		m := cronModule(t, "[Script]\njob=type=generic,script-path=job.js")
		m.Name = "tools"
		e := cronTestEngine(t, m, map[string]string{"job": `$done();`}, 1)
		requireActionError(t, e, "scripts/run", `{"script":"job"}`, http.StatusServiceUnavailable, ErrScriptInactive)
		_ = startCronTestHost(t, e, http.DefaultClient)
		e.options.InstanceID = "personal"

		requireActionError(t, e, "scripts/run", `{"script":"missing","SCRIPT":"job"}`, http.StatusBadRequest, nil)
		requireActionError(t, e, "scripts/run", `{"script":"job","SCRIPT":"missing"}`, http.StatusBadRequest, nil)
		requireActionError(t, e, "scripts/run", `{"script":"missing"}`, http.StatusNotFound, ErrScriptNotFound)
		requireActionError(t, e, "scripts/run", `{"script":"job","mac":"invalid"}`, http.StatusBadRequest, ErrScriptDeviceInvalid)

		e.slots <- struct{}{}
		res, err := e.HandleAction(t.Context(), plugin.ActionRequest{Name: "scripts/run", Body: json.RawMessage(`{"script":"job"}`)})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != http.StatusAccepted {
			t.Fatalf("status = %d, want 202", res.Status)
		}
		body, ok := res.Body.(surgeapi.ScriptRunResponse)
		if !ok || body.Instance != "personal" || body.Module != "tools" || body.Run != 1 {
			t.Fatalf("unexpected body: %#v", res.Body)
		}
		requireActionError(t, e, "scripts/run", `{"script":"job"}`, http.StatusConflict, ErrScriptBusy)
		<-e.slots
		synctest.Wait()
	})
}

func TestHandleActionStoreMigrateStatusCodes(t *testing.T) {
	const validBody = `{"from_mac":"02-00-00-00-00-01","to_mac":"02-00-00-00-00-02"}`
	requireActionError(t, &Engine{}, "store/migrate", validBody, http.StatusServiceUnavailable, ErrScriptStoreUnavailable)

	path := filepath.Join(t.TempDir(), "store.json")
	rt := testRuntime(t, RuntimeOptions{StorePath: path})
	e := &Engine{options: EngineOptions{InstanceID: "personal", Runtime: rt.Runtime}}

	requireActionError(t, e, "store/migrate", validBody, http.StatusNotFound, ErrScriptStoreNotFound)

	if !rt.data.write(t.Context(), testDeviceScope, "k", "v", false) {
		t.Fatal("seed")
	}
	for _, badBody := range []string{
		`{"from_mac":"02-00-00-00-00-01","to_mac":"02-00-00-00-00-02","TO_MAC":"02-00-00-00-00-03"}`,
		`{"from_mac":"02-00-00-00-00-01","FROM_MAC":"02-00-00-00-00-03","to_mac":"02-00-00-00-00-02"}`,
	} {
		requireActionError(t, e, "store/migrate", badBody, http.StatusBadRequest, nil)
	}
	res, err := e.HandleAction(t.Context(), plugin.ActionRequest{Name: "store/migrate", Body: json.RawMessage(validBody)})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.Status)
	}
	body, ok := res.Body.(surgeapi.ScriptStoreMigrateResponse)
	if !ok || body.Instance != "personal" || body.FromMAC != "02:00:00:00:00:01" || body.ToMAC != "02:00:00:00:00:02" || body.KeysMoved != 1 {
		t.Fatalf("unexpected body: %#v", res.Body)
	}

	if !rt.data.write(t.Context(), testDeviceScope, "k2", "v2", false) {
		t.Fatal("reseed")
	}
	requireActionError(t, e, "store/migrate", validBody, http.StatusConflict, ErrScriptStoreConflict)

	rt.data.syncDir = func(string) error { return errors.New("simulated sync error") }
	const pubBody = `{"from_mac":"02:00:00:00:00:01","to_mac":"02:00:00:00:00:03"}`
	actionErr := requireActionError(t, e, "store/migrate", pubBody, http.StatusInternalServerError, nil)
	if !persist.Published(actionErr) || !strings.Contains(actionErr.Message, "was published, but durability is unconfirmed") {
		t.Fatalf("expected published error, got %+v", actionErr)
	}
}
