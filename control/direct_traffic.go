// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"fmt"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
)

// KernelDirectTraffic reads process counters shared by all routing generations.
func (r *Runtime) KernelDirectTraffic() (*[common.NetworkTypeCount]api.TrafficCounters, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// The shared map is set before first publication and closed after current is cleared.
	if r.current == nil {
		return nil, nil
	}
	m := r.shared["direct_traffic_map"]
	if m == nil {
		return nil, nil
	}
	var totals [common.NetworkTypeCount]api.TrafficCounters
	var perCPU []api.TrafficCounters
	for network := range totals {
		if err := m.Lookup(uint32(network), &perCPU); err != nil {
			return nil, fmt.Errorf("read kernel direct traffic: %w", err)
		}
		for _, counters := range perCPU {
			totals[network].UploadBytes += counters.UploadBytes
			totals[network].DownloadBytes += counters.DownloadBytes
		}
	}
	return &totals, nil
}
