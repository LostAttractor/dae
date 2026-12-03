// SPDX-License-Identifier: AGPL-3.0-only

package apiserver

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/macaddr"
)

type DiagnosticStore interface {
	Explain(context.Context, api.ExplainRequest, bool) (*api.ExplainResponse, error)
	DiagnosticDeviceContext(api.DiagnosticContext) api.DeviceContext
	ClientGroups() api.ClientGroups
	KnownDevices(context.Context) api.KnownDevices
	ManagedDevice([6]byte) api.ManagedDevice
	UpdateManagedMembership(string, [6]byte, bool) (api.ClientGroup, error)
	UpdateManagedMITM([6]byte, *bool) (api.ManagedDevice, error)
	ClientImpact(context.Context, string, api.ClientImpactRequest, bool) (*api.ClientImpact, error)
}

func (s *Handler) diagnosticsAvailable(w http.ResponseWriter) bool {
	if s.options.Diagnostics == nil {
		apiError(w, 503, "diagnostics unavailable")
		return false
	}
	return true
}

func inheritDiagnosticContext(w http.ResponseWriter, who caller, target *api.DiagnosticContext) bool {
	if target.SourceIP != "" || target.MAC != "" || target.LinkType != "" || target.IfIndex != nil || target.PhysicalIfIndex != nil || target.Interface != "" || target.Policy != "" || target.ProcessName != nil || target.Origin != "" && target.Origin != "lan" {
		apiError(w, 400, "device diagnostics inherit identity; use the administrator endpoint to override it")
		return false
	}
	ip, client := who.ip, who.identity
	inherited := api.DiagnosticContext{Origin: "lan", SourceIP: ip.WithZone("").String(), LinkType: client.LinkType, IfIndex: new(client.IfIndex), PhysicalIfIndex: new(client.PhysicalIfIndex)}
	if client.LinkType == "ethernet" {
		inherited.MAC = net.HardwareAddr(client.MAC[:]).String()
	}
	inherited.SourcePort, inherited.DSCP, inherited.Mark = target.SourcePort, target.DSCP, target.Mark
	*target = inherited
	return true
}

func (s *Handler) serveDiagnosticContext(w http.ResponseWriter, r *http.Request, who caller) {
	if !s.diagnosticsAvailable(w) || !apiBody(w, r, nil) {
		return
	}
	var input api.DiagnosticContext
	if !inheritDiagnosticContext(w, who, &input) {
		return
	}
	writeAPI(w, s.options.Diagnostics.DiagnosticDeviceContext(input))
}

func (s *Handler) serveExplain(w http.ResponseWriter, r *http.Request, who caller) {
	self := who.self
	if !s.diagnosticsAvailable(w) {
		return
	}
	var request api.ExplainRequest
	if !apiBodyLimit(w, r, &request, 64<<10) {
		return
	}
	if self && !inheritDiagnosticContext(w, who, &request.Context) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	response, err := s.options.Diagnostics.Explain(ctx, request, self)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	writeAPI(w, response)
}

func managedMAC(w http.ResponseWriter, r *http.Request) ([6]byte, bool) {
	parsed, err := macaddr.ParseClient(r.PathValue("mac"))
	if err != nil {
		apiError(w, 400, err.Error())
		return [6]byte{}, false
	}
	return parsed, true
}

func (s *Handler) serveClients(w http.ResponseWriter, r *http.Request, who caller) {
	if !s.diagnosticsAvailable(w) || !apiBody(w, r, nil) {
		return
	}
	groups := s.options.Diagnostics.ClientGroups()
	if name := r.PathValue("name"); name != "" {
		for _, group := range groups.Groups {
			if group.Name == name {
				writeAPI(w, group)
				return
			}
		}
		apiError(w, 404, "client set not found")
		return
	}
	writeAPI(w, groups)
}

func (s *Handler) serveKnownDevices(w http.ResponseWriter, r *http.Request, who caller) {
	if !s.diagnosticsAvailable(w) || !apiBody(w, r, nil) {
		return
	}
	writeAPI(w, s.options.Diagnostics.KnownDevices(r.Context()))
}

func (s *Handler) serveManagedDevice(w http.ResponseWriter, r *http.Request, who caller) {
	if !s.diagnosticsAvailable(w) || !apiBody(w, r, nil) {
		return
	}
	mac, ok := managedMAC(w, r)
	if !ok {
		return
	}
	writeAPI(w, s.options.Diagnostics.ManagedDevice(mac))
}

func (s *Handler) serveManagedMembership(w http.ResponseWriter, r *http.Request, who caller) {
	if !s.diagnosticsAvailable(w) || !apiBody(w, r, nil) {
		return
	}
	mac, ok := managedMAC(w, r)
	if !ok {
		return
	}
	if !s.options.Devices.HasClientSet(r.PathValue("name")) {
		apiError(w, 404, "client set not found")
		return
	}
	state, err := s.options.Diagnostics.UpdateManagedMembership(r.PathValue("name"), mac, r.Method == http.MethodPut)
	if err != nil {
		apiSaveError(w, err)
		return
	}
	writeAPI(w, state)
}

func (s *Handler) serveManagedMITM(w http.ResponseWriter, r *http.Request, who caller) {
	if !s.diagnosticsAvailable(w) {
		return
	}
	mac, ok := managedMAC(w, r)
	if !ok {
		return
	}
	device := s.options.Devices.DeviceState(netip.Addr{}, mac)
	if device.MITM == nil {
		apiError(w, 404, "HTTPS modules are disabled")
		return
	}
	if r.Header.Get("X-Dae-MITM") != device.MITM.CAFingerprint {
		apiError(w, 409, "MITM changes require the current CA fingerprint in X-Dae-MITM")
		return
	}
	var enabled *bool
	if r.Method == http.MethodPut {
		var request api.SetMITMRequest
		if !apiBody(w, r, &request) {
			return
		}
		if request.Enabled == nil {
			apiError(w, 400, "enabled is required")
			return
		}
		enabled = request.Enabled
	} else if !apiBody(w, r, nil) {
		return
	}
	state, err := s.options.Diagnostics.UpdateManagedMITM(mac, enabled)
	if err != nil {
		apiSaveError(w, err)
		return
	}
	writeAPI(w, state)
}

func (s *Handler) serveClientImpact(w http.ResponseWriter, r *http.Request, who caller) {
	self := who.self
	if !s.diagnosticsAvailable(w) {
		return
	}
	name := r.PathValue("name")
	if !s.options.Devices.HasClientSet(name) {
		apiError(w, 404, "client set not found")
		return
	}
	var request api.ClientImpactRequest
	if !apiBodyLimit(w, r, &request, 64<<10) {
		return
	}
	if request.Joined == nil {
		apiError(w, 400, "joined is required")
		return
	}
	if self && !inheritDiagnosticContext(w, who, &request.Context) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	response, err := s.options.Diagnostics.ClientImpact(ctx, name, request, self)
	if err != nil {
		apiError(w, 400, fmt.Sprint(err))
		return
	}
	writeAPI(w, response)
}
