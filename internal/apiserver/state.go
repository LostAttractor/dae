// SPDX-License-Identifier: AGPL-3.0-only
package apiserver

import (
	"context"
	"encoding/json"
	"net/netip"

	contract "github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/component/plugin"
)

// SelectorStore owns live selections and their persistent overrides.
type SelectorStore interface {
	Selectors() []contract.SelectorState
	Select(group, node, source string) (contract.SelectorState, error)
}

type ProbeStore interface {
	Probe(contract.ProbeRequest, string) (contract.ProbeResponse, error)
}

type PluginActionStore interface {
	InvokeAction(ctx context.Context, instance, action string, body json.RawMessage) (plugin.ActionResult, error)
}

// DeviceStore owns membership, MITM overrides, and atomic persistence.
type DeviceStore interface {
	HasClientSet(string) bool
	DeviceState(netip.Addr, [6]byte) contract.DeviceState
	UpdateClientSet(string, netip.Addr, [6]byte, bool) (contract.DeviceState, error)
	UpdateMITM(netip.Addr, [6]byte, *bool) (contract.DeviceState, error)
}
