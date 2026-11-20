// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/membuffer"
)

const DefaultBufferMemoryLimit int64 = 256 << 20

// NewBodyMemoryBudget creates a process- or runtime-owned MITM body memory budget.
func NewBodyMemoryBudget() *membuffer.Budget {
	return membuffer.NewBudget(DefaultBufferMemoryLimit)
}

func (o Options) bodyMemory() *membuffer.Budget {
	return o.BodyMemory
}

// BufferMemoryStatus returns the status of this host's body buffer budget.
func (h *Host) BufferMemoryStatus() api.BufferMemoryStatus {
	if h == nil || h.options.BodyMemory == nil {
		return api.BufferMemoryStatus{}
	}
	return api.BufferMemoryStatus(h.options.BodyMemory.Status())
}
