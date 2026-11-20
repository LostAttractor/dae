// SPDX-License-Identifier: AGPL-3.0-only

// Package pluginhost owns protocol-independent plugin instances and workers.
package pluginhost

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/daeuniverse/dae/common/resource"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/prometheus/client_golang/prometheus"
	log "github.com/sirupsen/logrus"
)

// Instance is shared by protocol hosts while their requests drain. Every host
// owns one reference; an instance's worker runs once, independently of any host.
type Instance struct {
	ID, Type string
	Plugin   plugin.Plugin
	Plan     plugin.Plan
	Metrics  *prometheus.Registry

	input       instanceInput
	mu          sync.Mutex
	refs        int
	nextStopID  uint64
	parentStops map[uint64]func() bool
	started     time.Time
	cancel      context.CancelFunc
	done        chan struct{}
	logger      *log.Entry
}

func Adopt(id, typ string, implementation plugin.Plugin, plan plugin.Plan) *Instance {
	return &Instance{ID: id, Type: typ, Plugin: implementation, Plan: plan, refs: 1,
		logger: log.WithField("plugin_instance", id)}
}

// Retain acquires one protocol host reference while the instance is live.
func (i *Instance) Retain() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.refs == 0 {
		return false
	}
	i.refs++
	return true
}

// Activate starts the instance's optional Worker on first activation and binds
// parent's cancellation. It returns the instance's initial start time and an
// idempotent release function that retires this activation's ownership and
// deregisters its parent cancellation hook. When shared across overlapping
// hosts, the worker stays running until the final active owner releases or
// every active parent cancels.
func (i *Instance) Activate(parent context.Context) (time.Time, func(), error) {
	if parent == nil {
		parent = context.Background()
	}
	if err := parent.Err(); err != nil {
		return time.Time{}, nil, err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.refs == 0 || i.cancel != nil && len(i.parentStops) == 0 {
		return time.Time{}, nil, net.ErrClosed
	}
	if i.started.IsZero() {
		i.started = time.Now()
		if worker, ok := i.Plugin.(plugin.Worker); ok {
			ctx, cancel := context.WithCancel(context.Background())
			i.parentStops = make(map[uint64]func() bool)
			i.cancel, i.done = cancel, make(chan struct{})
			go func() {
				defer close(i.done)
				if err := worker.Run(ctx); err != nil && ctx.Err() == nil {
					i.logger.WithError(resource.RedactError(err)).Error("Plugin worker stopped")
				}
			}()
		}
	}
	if i.cancel == nil {
		return i.started, func() {}, nil
	}

	// An activation owns the worker until its parent cancels or the host releases it.
	id := i.nextStopID
	i.nextStopID++
	release := func() {
		i.mu.Lock()
		stop := i.parentStops[id]
		if stop == nil {
			i.mu.Unlock()
			return
		}
		delete(i.parentStops, id)
		if len(i.parentStops) == 0 {
			i.cancel()
		}
		i.mu.Unlock()
		stop()
	}
	i.parentStops[id] = context.AfterFunc(parent, release)
	return i.started, release, nil
}

func (i *Instance) Release() error {
	i.mu.Lock()
	i.refs--
	if i.refs != 0 {
		i.mu.Unlock()
		return nil
	}
	stops := i.parentStops
	i.parentStops = nil
	if i.cancel != nil {
		i.cancel()
	}
	done := i.done
	i.mu.Unlock()
	for _, stop := range stops {
		stop()
	}
	if done != nil {
		<-done
	}
	if closer, ok := i.Plugin.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}
