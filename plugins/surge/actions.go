// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/daeuniverse/dae/common/macaddr"
	"github.com/daeuniverse/dae/common/persist"
	"github.com/daeuniverse/dae/component/plugin"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
)

var (
	ErrScriptNotFound          = errors.New("script task not found")
	ErrScriptAmbiguous         = errors.New("script task name is ambiguous; specify module")
	ErrScriptBusy              = errors.New("script task is already running or waiting")
	ErrScriptInactive          = errors.New("script task worker is inactive")
	ErrScriptDeviceInvalid     = errors.New("invalid target device MAC")
	ErrScriptDeviceUnsupported = errors.New("script does not isolate LAN devices; omit mac")
	ErrScriptDeviceDisabled    = errors.New("target device does not have MITM enabled")
	ErrScriptDeviceUnavailable = errors.New("device discovery is unavailable")

	ErrScriptStoreInvalid     = errors.New("script store migration requires two distinct nonzero unicast Ethernet MACs")
	ErrScriptStoreNotFound    = errors.New("source device partition not found")
	ErrScriptStoreConflict    = errors.New("target partition already exists")
	ErrScriptStoreBusy        = errors.New("script is running for source or target device")
	ErrScriptStoreUnavailable = errors.New("script storage is unavailable")
)

var _ plugin.ActionHandler = (*Engine)(nil)

const storeMigrateTimeout = 5 * time.Second

func (e *Engine) HandleAction(ctx context.Context, req plugin.ActionRequest) (plugin.ActionResult, error) {
	switch req.Name {
	case "scripts/run":
		var request surgeapi.ScriptRunRequest
		if err := decodeActionBody(req.Body, &request); err != nil {
			return plugin.ActionResult{}, err
		}
		if request.Script == "" {
			return plugin.ActionResult{}, &plugin.ActionError{Status: http.StatusBadRequest, Message: "script is required"}
		}
		response, err := e.TriggerScript(ctx, request)
		if err != nil {
			return plugin.ActionResult{}, mapScriptActionError(err)
		}
		return plugin.ActionResult{Status: http.StatusAccepted, Body: response}, nil

	case "store/migrate":
		var request surgeapi.ScriptStoreMigrateRequest
		if err := decodeActionBody(req.Body, &request); err != nil {
			return plugin.ActionResult{}, err
		}
		from, fromErr := macaddr.ParseClient(request.FromMAC)
		to, toErr := macaddr.ParseClient(request.ToMAC)
		if fromErr != nil || toErr != nil || from == to {
			return plugin.ActionResult{}, &plugin.ActionError{Status: http.StatusBadRequest, Message: ErrScriptStoreInvalid.Error(), Err: ErrScriptStoreInvalid}
		}
		request.FromMAC, request.ToMAC = net.HardwareAddr(from[:]).String(), net.HardwareAddr(to[:]).String()
		migrateCtx, cancel := context.WithTimeout(ctx, storeMigrateTimeout)
		defer cancel()
		response, err := e.MigrateScriptStore(migrateCtx, request)
		if err != nil {
			return plugin.ActionResult{}, mapStoreMigrateActionError(err)
		}
		return plugin.ActionResult{Status: http.StatusOK, Body: response}, nil

	default:
		return plugin.ActionResult{}, &plugin.ActionError{Status: http.StatusNotFound, Message: "unknown Surge plugin action"}
	}
}

func decodeActionBody(raw jsonv1.RawMessage, target any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return &plugin.ActionError{Status: http.StatusBadRequest, Message: "request body is required"}
	}
	if trimmed[0] != '{' {
		return &plugin.ActionError{Status: http.StatusBadRequest, Message: "invalid JSON request body"}
	}
	if err := json.Unmarshal(trimmed, target, json.RejectUnknownMembers(true)); err != nil {
		return &plugin.ActionError{Status: http.StatusBadRequest, Message: "invalid JSON request body", Err: err}
	}
	return nil
}

func mapScriptActionError(err error) error {
	switch {
	case errors.Is(err, ErrScriptNotFound):
		return &plugin.ActionError{Status: http.StatusNotFound, Message: err.Error(), Err: err}
	case errors.Is(err, ErrScriptAmbiguous), errors.Is(err, ErrScriptDeviceUnsupported), errors.Is(err, ErrScriptDeviceInvalid):
		return &plugin.ActionError{Status: http.StatusBadRequest, Message: err.Error(), Err: err}
	case errors.Is(err, ErrScriptBusy), errors.Is(err, ErrScriptDeviceDisabled):
		return &plugin.ActionError{Status: http.StatusConflict, Message: err.Error(), Err: err}
	case errors.Is(err, ErrScriptInactive), errors.Is(err, ErrScriptDeviceUnavailable), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return &plugin.ActionError{Status: http.StatusServiceUnavailable, Message: err.Error(), Err: err}
	default:
		return &plugin.ActionError{Status: http.StatusInternalServerError, Message: "could not trigger script task", Err: err}
	}
}

func mapStoreMigrateActionError(err error) error {
	switch {
	case persist.Published(err):
		return &plugin.ActionError{Status: http.StatusInternalServerError, Message: "script store migration was published, but durability is unconfirmed; do not automatically retry", Err: err}
	case errors.Is(err, ErrScriptStoreInvalid):
		return &plugin.ActionError{Status: http.StatusBadRequest, Message: ErrScriptStoreInvalid.Error(), Err: err}
	case errors.Is(err, ErrScriptStoreNotFound):
		return &plugin.ActionError{Status: http.StatusNotFound, Message: ErrScriptStoreNotFound.Error(), Err: err}
	case errors.Is(err, ErrScriptStoreConflict):
		return &plugin.ActionError{Status: http.StatusConflict, Message: ErrScriptStoreConflict.Error(), Err: err}
	case errors.Is(err, ErrScriptStoreBusy):
		return &plugin.ActionError{Status: http.StatusConflict, Message: ErrScriptStoreBusy.Error(), Err: err}
	case errors.Is(err, ErrScriptStoreUnavailable), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return &plugin.ActionError{Status: http.StatusServiceUnavailable, Message: ErrScriptStoreUnavailable.Error(), Err: err}
	default:
		return &plugin.ActionError{Status: http.StatusInternalServerError, Message: "could not migrate script storage", Err: err}
	}
}
