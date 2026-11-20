// SPDX-License-Identifier: AGPL-3.0-only

package apiserver

import (
	"context"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/daeuniverse/dae/common/persist"
	"github.com/daeuniverse/dae/component/plugin"
)

const pluginActionBodyLimit = 64 << 10

func validPluginActionName(action string) bool {
	if action == "" {
		return false
	}
	for segment := range strings.SplitSeq(action, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func (s *Handler) servePluginAction(w http.ResponseWriter, r *http.Request, _ caller) {
	action := r.PathValue("action")
	if !validPluginActionName(action) {
		apiError(w, http.StatusBadRequest, "invalid plugin action name")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, pluginActionBodyLimit))
	if err != nil {
		apiError(w, http.StatusRequestEntityTooLarge, "request body exceeds endpoint limit or cannot be read")
		return
	}
	var rawBody jsonv1.RawMessage
	if len(body) != 0 {
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			apiError(w, http.StatusUnsupportedMediaType, "request requires application/json")
			return
		}
		var parsed any
		if err := json.Unmarshal(body, &parsed); err != nil {
			apiError(w, http.StatusBadRequest, "invalid JSON request: "+err.Error())
			return
		}
		rawBody = jsonv1.RawMessage(body)
	}
	if s.options.PluginActions == nil {
		apiError(w, http.StatusServiceUnavailable, "plugin action runtime is unavailable")
		return
	}
	result, err := s.options.PluginActions.InvokeAction(r.Context(), r.PathValue("instance"), action, rawBody)
	if err != nil {
		switch {
		case persist.Published(err):
			apiError(w, http.StatusInternalServerError, "plugin action was published, but durability is unconfirmed; do not automatically retry")
		default:
			if actionErr, ok := errors.AsType[*plugin.ActionError](err); ok {
				if actionErr.Status >= 400 && actionErr.Status <= 599 {
					msg := actionErr.Message
					if msg == "" {
						msg = http.StatusText(actionErr.Status)
					}
					apiError(w, actionErr.Status, msg)
					return
				}
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				apiError(w, http.StatusServiceUnavailable, "plugin action canceled or timed out")
				return
			}
			apiError(w, http.StatusInternalServerError, "plugin action failed")
		}
		return
	}
	status := result.Status
	if status == 0 {
		status = http.StatusOK
	}
	if status < 200 || status >= 300 {
		apiError(w, http.StatusInternalServerError, "plugin action returned invalid status")
		return
	}
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	payload := result.Body
	if payload == nil {
		payload = struct{}{}
	}
	writeAPIStatus(w, payload, status)
}
