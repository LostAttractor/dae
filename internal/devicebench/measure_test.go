// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestMeasureCountsDeliveredBytesAndDrainTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls [2]int
		flows := make([]func(context.Context) (int64, error), len(calls))
		for i := range flows {
			flows[i] = func(context.Context) (int64, error) {
				calls[i]++
				time.Sleep(6 * time.Millisecond)
				return 750, nil
			}
		}
		// Both flows complete two transfers per 10 ms window, taking 12 ms.
		got, err := Measure(t.Context(), 10*time.Millisecond, flows)
		if err != nil || got != [3]float64{2, 2, 2} || calls != [2]int{7, 7} {
			t.Fatalf("rates %v, calls %v, error %v", got, calls, err)
		}
	})
}

func TestMeasureCancelsOtherFlowsOnFailure(t *testing.T) {
	failure := errors.New("transfer failed")
	started := make(chan struct{})
	_, err := Measure(t.Context(), time.Second, []func(context.Context) (int64, error){
		func(ctx context.Context) (int64, error) {
			close(started)
			<-ctx.Done()
			return 0, ctx.Err()
		},
		func(ctx context.Context) (int64, error) {
			<-started
			return 0, failure
		},
	})
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
}

func TestExpiredSampleStartsNoOperations(t *testing.T) {
	flow := func(context.Context) (int64, error) {
		t.Error("started an operation after the sample window closed")
		return 1, nil
	}
	if _, err := measureSample(t.Context(), 0, []Operation{flow, flow}); err == nil {
		t.Fatal("reported throughput for an empty sample")
	}
}
