// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"errors"
	"os"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

type kernelEventSink struct {
	sample func([]byte) // borrowed until the callback returns
	poll   func(time.Time)
	exit   func(error)
	// Flush due work and return its next deadline, independently of periodic map polling.
	flushDue func(time.Time) time.Time
}

type kernelEventStream struct {
	reader   *ringbuf.Reader
	done     chan struct{}
	stopOnce sync.Once
}

func (r *kernelEventStream) running() bool {
	if r == nil {
		return false
	}
	select {
	case <-r.done:
		return false
	default:
		return true
	}
}

func startKernelEvents(events *ebpf.Map, interval time.Duration, sink kernelEventSink) (*kernelEventStream, error) {
	if events == nil || events.Type() != ebpf.RingBuf {
		return nil, errors.New("eBPF event ring unavailable or incompatible")
	}
	reader, err := ringbuf.NewReader(events)
	if err != nil {
		return nil, err
	}
	run := &kernelEventStream{reader: reader, done: make(chan struct{})}
	go func() {
		defer close(run.done)
		defer reader.Close()
		err := pumpKernelEvents(reader, interval, sink)
		if sink.exit != nil {
			sink.exit(err)
		}
	}()
	return run, nil
}

func pumpKernelEvents(reader *ringbuf.Reader, interval time.Duration, sink kernelEventSink) error {
	next := time.Now().Add(interval)
	deadline := next
	reader.SetDeadline(deadline)
	var record ringbuf.Record
	for {
		err := reader.ReadInto(&record)
		switch {
		case err == nil:
			sink.sample(record.RawSample)
		case errors.Is(err, os.ErrClosed), errors.Is(err, ringbuf.ErrFlushed):
			return nil
		case !errors.Is(err, os.ErrDeadlineExceeded):
			return err
		}
		// Poll even if continuous events keep the reader from blocking.
		now := time.Now()
		if !now.Before(next) {
			if sink.poll != nil {
				sink.poll(now)
			}
			next = now.Add(interval)
		}
		wake := next
		if sink.flushDue != nil {
			if early := sink.flushDue(now); !early.IsZero() && early.Before(wake) {
				wake = early
			}
		}
		if wake != deadline {
			deadline = wake
			reader.SetDeadline(wake)
		}
	}
}

// Drain is for private rings whose producers have stopped. An open producer's
// reader must be interrupted so sustained traffic cannot extend teardown.
func (r *kernelEventStream) stop(drain bool) {
	r.stopOnce.Do(func() {
		if drain && r.reader.Flush() == nil {
			timer := time.NewTimer(time.Second)
			defer timer.Stop()
			select {
			case <-r.done:
				return
			case <-timer.C:
			}
		}
		_ = r.reader.Close()
	})
	<-r.done
}

func validKernelEventLosses(losses *ebpf.Map) bool {
	return losses != nil && losses.Type() == ebpf.Array && losses.KeySize() == 4 &&
		losses.ValueSize() == 8 && losses.MaxEntries() == 1
}

func readKernelEventLosses(losses *ebpf.Map) (uint64, error) {
	var count uint64
	err := losses.Lookup(uint32(0), &count)
	return count, err
}
