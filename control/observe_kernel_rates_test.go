// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/daeuniverse/dae/api"
)

func TestObserveKernelRateWaitsForNextSample(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 1})
		defer h.Close()
		const (
			rate      = 1000
			flowCount = 3072
		)
		for i := range flowCount {
			id := i + 1
			h.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowOpen, Flow: api.FlowRecord{
				FlowID: uint64(id), Protocol: "tcp",
				SourceIP: "192.0.2.10", SourcePort: id + 20000,
				DestIP: "198.51.100.10", DestPort: 443,
			}})
		}
		start := time.Now()
		var stoppedAt atomic.Uint64
		h.SetControlPlaneHooks(&ObserveControlPlaneHooks{
			KernelFlowEventsSupported: true,
			LookupKernelFlow: func(flow kernelFlowLookup) (kernelFlowState, error) {
				bytes := uint64(rate * time.Since(start).Seconds())
				if frozen := stoppedAt.Load(); flow.id == 1 && frozen != 0 {
					bytes = frozen
				}
				return kernelFlowState{active: true, uploadBytes: bytes}, nil
			},
		})
		synctest.Wait()
		time.Sleep(3 * directTCPPollInterval)
		synctest.Wait()
		got, ok, err := h.findFlowByID("1")
		if err != nil || !ok || got.UploadRateBPS != rate {
			t.Fatalf("flow lost its rate before being resampled: %+v, found=%v, err=%v", got, ok, err)
		}

		stoppedAt.Store(got.UploadBytes)
		time.Sleep(directTCPPollInterval)
		synctest.Wait()
		idle, ok, err := h.findFlowByID("1")
		if err != nil || !ok || idle.UploadRateBPS != 0 || idle.UploadBytes != got.UploadBytes || !idle.UpdatedAt.Equal(got.UpdatedAt) {
			t.Fatalf("equal counter sample must clear the rate and preserve activity: %+v, found=%v, err=%v", idle, ok, err)
		}
	})
}

func TestObserveKernelRateExcludesIdleSamples(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 1})
		t.Cleanup(func() { _ = h.Close() })
		flow := api.FlowRecord{FlowID: 1, Protocol: "tcp", SourceIP: "192.0.2.1", DestIP: "198.51.100.1"}
		h.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowOpen, Flow: flow})
		for range 2 {
			time.Sleep(directTCPPollInterval)
			h.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowUpdate, Flow: flow})
		}
		time.Sleep(directTCPPollInterval)
		flow.UploadBytes = 2500
		h.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowUpdate, Flow: flow})
		record, ok, err := h.findFlowByID("1")
		if err != nil || !ok || record.UploadRateBPS != 1000 {
			t.Fatalf("sampled 2500 bytes in 2.5s: rate=%d B/s, want 1000, found=%v err=%v", record.UploadRateBPS, ok, err)
		}
	})
}
