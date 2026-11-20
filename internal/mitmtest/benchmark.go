// SPDX-License-Identifier: AGPL-3.0-only

package mitmtest

import (
	"sync"
	"testing"
)

// RunParallel warms each client before timing requests. Each worker can reuse
// its own request buffers, and no more than clients requests are in flight.
func RunParallel(b *testing.B, clients int, payloadBytes int64, request func(worker int) error) {
	b.Helper()
	if clients < 1 {
		b.Fatal("need at least one benchmark client")
	}
	run := func(total int) {
		var workers sync.WaitGroup
		for i := range min(clients, total) {
			workers.Go(func() {
				for j := i; j < total; j += clients {
					if err := request(i); err != nil {
						b.Error(err)
						return
					}
				}
			})
		}
		workers.Wait()
	}
	run(clients)
	if b.Failed() {
		return
	}
	b.SetBytes(payloadBytes)
	b.ReportAllocs()
	b.ResetTimer()
	run(b.N)
}
