// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"

	"github.com/daeuniverse/dae/component/plugin"
)

type actionTestPlugin struct {
	handle func(context.Context, plugin.ActionRequest) (plugin.ActionResult, error)
}

func (p *actionTestPlugin) HandleAction(ctx context.Context, req plugin.ActionRequest) (plugin.ActionResult, error) {
	return p.handle(ctx, req)
}

func TestInvokeActionHostAdmissionAndErrors(t *testing.T) {
	p := &actionTestPlugin{handle: func(_ context.Context, req plugin.ActionRequest) (plugin.ActionResult, error) {
		return plugin.ActionResult{Status: http.StatusAccepted, Body: map[string]string{"action": req.Name}}, nil
	}}
	h := testHost(t, Options{DisableHTTP: true},
		Instance{ID: "worker", Plugin: p},
		Instance{ID: "plain", Plugin: &testPlugin{}},
	)
	if _, err := h.InvokeAction(t.Context(), "worker", "scripts/run", nil); !errors.Is(err, ErrActionUnavailable) {
		t.Fatalf("unstarted host accepted action: %v", err)
	}
	if err := h.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	res, err := h.InvokeAction(t.Context(), "worker", "scripts/run", json.RawMessage(`{"script":"a"}`))
	if err != nil || res.Status != http.StatusAccepted {
		t.Fatalf("InvokeAction = %+v, %v", res, err)
	}
	if _, err := h.InvokeAction(t.Context(), "missing", "scripts/run", nil); !errors.Is(err, ErrActionNotFound) {
		t.Fatalf("missing instance err = %v", err)
	}
	if _, err := h.InvokeAction(t.Context(), "plain", "scripts/run", nil); !errors.Is(err, ErrActionUnsupported) {
		t.Fatalf("unsupported instance err = %v", err)
	}
	h.StopWorkers()
	if _, err := h.InvokeAction(t.Context(), "worker", "scripts/run", nil); !errors.Is(err, ErrActionUnavailable) {
		t.Fatalf("stopped host accepted action: %v", err)
	}
	if _, err := (*Host)(nil).InvokeAction(t.Context(), "worker", "scripts/run", nil); !errors.Is(err, ErrActionUnavailable) {
		t.Fatalf("nil host accepted action: %v", err)
	}
}

func TestInvokeActionCloseCancelsAndJoins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{})
		exited := make(chan struct{})
		p := &actionTestPlugin{handle: func(ctx context.Context, _ plugin.ActionRequest) (plugin.ActionResult, error) {
			close(entered)
			<-ctx.Done()
			close(exited)
			return plugin.ActionResult{}, ctx.Err()
		}}
		h := testHost(t, Options{DisableHTTP: true}, Instance{ID: "worker", Plugin: p})
		if err := h.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := h.InvokeAction(t.Context(), "worker", "store/migrate", nil)
			done <- err
		}()
		<-entered
		h.Abort()
		if err := h.Close(); err != nil {
			t.Fatal(err)
		}
		<-exited
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("InvokeAction err = %v, want canceled", err)
		}
	})
}
