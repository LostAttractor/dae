// SPDX-License-Identifier: AGPL-3.0-only

// Package devicebench measures local data processing with always-ready input and output.
package devicebench

import (
	"context"
	"errors"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"
)

// Operation returns the application payload bytes processed by one invocation.
// Measure calls each flow serially while independent flows may run in parallel.
type Operation = func(context.Context) (int64, error)

// Measure warms each flow, then returns three sorted samples in decimal Mbit/s.
// A flow reports the payload bytes processed by one completed operation.
func Measure(ctx context.Context, duration time.Duration, flows []Operation) ([3]float64, error) {
	var samples [3]float64
	if duration <= 0 || len(flows) == 0 {
		return samples, errors.New("benchmark needs a positive duration and at least one flow")
	}
	warmCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	warmup, workers := errgroup.WithContext(warmCtx)
	for _, flow := range flows {
		warmup.Go(func() error {
			_, err := runOperation(workers, flow)
			return err
		})
	}
	err := warmup.Wait()
	if err == nil {
		err = warmCtx.Err()
	}
	cancel()
	if err != nil {
		return samples, err
	}
	for i := range samples {
		value, err := measureSample(ctx, duration, flows)
		if err != nil {
			return samples, err
		}
		samples[i] = value
	}
	slices.Sort(samples[:])
	return samples, nil
}

func runOperation(ctx context.Context, flow Operation) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	n, err := flow(ctx)
	if err == nil && n <= 0 {
		return 0, errors.New("benchmark operation processed no payload")
	}
	return n, err
}

func measureSample(ctx context.Context, duration time.Duration, flows []Operation) (float64, error) {
	ctx, cancel := context.WithDeadline(ctx, time.Now().Add(duration).Add(30*time.Second))
	defer cancel()
	group, workers := errgroup.WithContext(ctx)
	delivered := make([]int64, len(flows))
	start := make(chan struct{})
	var end time.Time
	for i, flow := range flows {
		group.Go(func() error {
			<-start
			var bytes int64
			for time.Now().Before(end) {
				n, err := runOperation(workers, flow)
				if err != nil {
					return err
				}
				bytes += n
			}
			delivered[i] = bytes
			return nil
		})
	}
	begin := time.Now()
	end = begin.Add(duration)
	close(start)
	if err := group.Wait(); err != nil {
		return 0, err
	}
	elapsed := time.Since(begin)
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	var total int64
	for _, n := range delivered {
		total += n
	}
	if total == 0 {
		return 0, errors.New("sample too short to start an operation; increase --duration")
	}
	return float64(total) * 8 / 1e6 / elapsed.Seconds(), nil
}
