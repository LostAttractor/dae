// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"net"

	"github.com/daeuniverse/dae/common/macaddr"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
)

func (e *Engine) MigrateScriptStore(ctx context.Context, request surgeapi.ScriptStoreMigrateRequest) (surgeapi.ScriptStoreMigrateResponse, error) {
	from, fromErr := macaddr.ParseClient(request.FromMAC)
	to, toErr := macaddr.ParseClient(request.ToMAC)
	if fromErr != nil || toErr != nil || from == to {
		return surgeapi.ScriptStoreMigrateResponse{}, ErrScriptStoreInvalid
	}
	if e.options.Runtime == nil {
		return surgeapi.ScriptStoreMigrateResponse{}, ErrScriptStoreUnavailable
	}
	moved, err := e.options.Runtime.data.migrate(ctx, from, to)
	return surgeapi.ScriptStoreMigrateResponse{
		Instance: e.options.InstanceID, FromMAC: net.HardwareAddr(from[:]).String(), ToMAC: net.HardwareAddr(to[:]).String(), KeysMoved: moved,
	}, err
}
