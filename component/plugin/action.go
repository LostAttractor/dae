// SPDX-License-Identifier: AGPL-3.0-only

package plugin

import (
	"context"
	"encoding/json"
	"net/http"
)

// ActionError maps a plugin action failure to an HTTP status code and safe
// client-facing message without hardcoding plugin-specific errors in core.
type ActionError struct {
	Status  int
	Message string
	Err     error
}

func (e *ActionError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	if text := http.StatusText(e.Status); text != "" {
		return text
	}
	return "plugin action failed"
}

func (e *ActionError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ActionRequest carries an admin-gated RPC routed to a plugin instance via
// POST /api/plugins/{instance}/actions/{action...}.
type ActionRequest struct {
	Name string
	Body json.RawMessage
}

// ActionResult carries the JSON-serializable response and optional HTTP 2xx
// status code (defaults to 200 OK when zero).
type ActionResult struct {
	Status int
	Body   any
}

// ActionHandler is an optional capability for admin-gated instance RPCs.
// Admission, instance retention, and drain cancellation are managed by the host.
type ActionHandler interface {
	HandleAction(ctx context.Context, req ActionRequest) (ActionResult, error)
}
