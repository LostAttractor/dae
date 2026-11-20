// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/daeuniverse/dae/component/plugin"
)

var (
	ErrActionUnavailable = &plugin.ActionError{Status: http.StatusServiceUnavailable, Message: "plugin action runtime is unavailable"}
	ErrActionNotFound    = &plugin.ActionError{Status: http.StatusNotFound, Message: "plugin instance not found"}
	ErrActionUnsupported = &plugin.ActionError{Status: http.StatusNotFound, Message: "plugin instance does not support actions"}
)

// InvokeAction dispatches an admin-gated action to the named plugin instance,
// retaining the instance and joining host drain while the action runs.
func (h *Host) InvokeAction(ctx context.Context, instance, action string, body json.RawMessage) (plugin.ActionResult, error) {
	if h == nil {
		return plugin.ActionResult{}, ErrActionUnavailable
	}
	h.mu.Lock()
	if !h.started || h.closed || h.workersStopped || h.forceContext.Err() != nil {
		h.mu.Unlock()
		return plugin.ActionResult{}, ErrActionUnavailable
	}
	for _, p := range h.instances {
		if p.ID != instance {
			continue
		}
		handler, ok := p.Plugin.(plugin.ActionHandler)
		if !ok {
			h.mu.Unlock()
			return plugin.ActionResult{}, ErrActionUnsupported
		}
		if !p.owner.Retain() {
			h.mu.Unlock()
			return plugin.ActionResult{}, ErrActionUnavailable
		}
		h.requests.Add(1)
		h.mu.Unlock()
		// Retain protects resources; request admission also joins the host drain.
		defer h.requests.Done()
		defer p.owner.Release()
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(h.forceContext, cancel)
		defer stop()
		return handler.HandleAction(ctx, plugin.ActionRequest{Name: action, Body: body})
	}
	h.mu.Unlock()
	return plugin.ActionResult{}, ErrActionNotFound
}
