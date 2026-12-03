// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"net/http"
	"sync"

	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/component/plugin"
)

// bindUpstreamRequest receives the private wire request from NewHostRequest.
// Its URL is still shared with the plugin, which must keep the business authority.
func bindUpstreamRequest(r *http.Request, scheme string, incoming plugin.Flow, originalAuthority string) {
	if r.URL.Scheme != scheme || !sameAuthority(r.URL.Host, incoming.Host, incoming.Port, scheme) {
		return
	}
	r.URL = r.URL.Clone()
	if r.Host == "" {
		r.Host = r.URL.Host
	}
	r.URL.Host = originalAuthority
}

// Select the original route lazily, once per downstream connection. Local
// responses and target rewrites need no original plan. Failed planning can be
// retried. Successful plans stay fixed, but plannedTransport checks their
// lifetime before every pool lookup, including after an unsuccessful dial.
func (h *Host) connectionTransport(scheme string, flow plugin.Flow, planner UpstreamPlanner, packet bool) *plannedTransport {
	return h.connectionTransportWithKeyLog(scheme, flow, planner, packet, keylog.ConnMeta{
		Host: flow.Host,
		Peer: flow.Destination.String(),
	})
}

func (h *Host) connectionTransportWithKeyLog(scheme string, flow plugin.Flow, planner UpstreamPlanner, packet bool, meta keylog.ConnMeta) *plannedTransport {
	var mu sync.Mutex
	var original UpstreamPlan
	transport := h.plannedTransportWithKeyLog(planner, packet, meta)
	transport.keylogFlowPort = flow.Port
	// Cache only validated selections. Pool lookup checks their lifetime on
	// every use, but need not revalidate an immutable plan's structure.
	selectPlan := transport.plan
	transport.plan = func(r *http.Request) (UpstreamPlan, error) {
		if r.URL.Scheme != scheme || !sameAuthority(r.URL.Host, flow.Host, flow.Port, scheme) {
			return selectPlan(r)
		}
		mu.Lock()
		defer mu.Unlock()
		if err := r.Context().Err(); err != nil {
			return UpstreamPlan{}, err
		}
		if original.Key == "" {
			selected, err := selectPlan(r)
			if err != nil {
				return UpstreamPlan{}, err
			}
			original = selected
		}
		return original, nil
	}
	return transport
}
