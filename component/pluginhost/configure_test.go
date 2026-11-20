// SPDX-License-Identifier: AGPL-3.0-only

package pluginhost

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
)

type interfaceSourcePlugin struct{ closed bool }

func (p *interfaceSourcePlugin) Close() error { p.closed = true; return nil }

type testDeviceService struct{ id int }

func (*testDeviceService) Identify(context.Context, netip.Addr, [6]byte) [6]byte { return [6]byte{} }
func (*testDeviceService) MITMEnabled(context.Context) ([][6]byte, error)        { return nil, nil }

type testInterfaceMonitor struct{ id int }

func (*testInterfaceMonitor) NewScope() plugin.InterfaceScope { return nil }

func TestPreparationReusesOnlyTheSameDeviceService(t *testing.T) {
	var received []plugin.DeviceService
	definition := plugin.Definition{Configure: func(plugin.Spec) (plugin.Configured, error) {
		return plugin.Configured{
			Build: func(_ context.Context, services plugin.RuntimeServices) (plugin.Plugin, error) {
				received = append(received, services.Devices)
				return new(interfaceSourcePlugin), nil
			},
		}, nil
	}}
	configuration, err := Configure(map[string]plugin.Definition{"fixture": definition}, []plugin.Spec{{ID: "a", Type: "fixture"}})
	if err != nil {
		t.Fatal(err)
	}
	firstService, secondService := &testDeviceService{id: 1}, &testDeviceService{id: 2}
	var previous *Instance
	for i, service := range []plugin.DeviceService{nil, nil, firstService, firstService, secondService, nil} {
		var old []*Instance
		if previous != nil {
			old = []*Instance{previous}
		}
		prepared, err := configuration.Prepare(t.Context(), plugin.ResourceServices{}, plugin.RuntimeServices{Devices: service}, old)
		if err != nil {
			t.Fatal(err)
		}
		next := prepared[0].Instance
		wantReuse := i == 1 || i == 3
		if (next == previous) != wantReuse {
			t.Fatalf("step %d reuse = %v, want %v", i, next == previous, wantReuse)
		}
		if previous != nil {
			previous.Release()
		}
		previous = next
	}
	previous.Release()
	if len(received) != 4 || received[1] != firstService || received[2] != secondService {
		t.Fatalf("factory device services = %v", received)
	}
	if sameService([]int{1}, []int{1}) {
		t.Fatal("uncomparable services reused")
	}
}

func TestPreparationReusesOnlyTheSameInterfaceSource(t *testing.T) {
	var built []*interfaceSourcePlugin
	definition := plugin.Definition{Configure: func(plugin.Spec) (plugin.Configured, error) {
		return plugin.Configured{
			Build: func(context.Context, plugin.RuntimeServices) (plugin.Plugin, error) {
				p := new(interfaceSourcePlugin)
				built = append(built, p)
				return p, nil
			},
		}, nil
	}}
	configuration, err := Configure(map[string]plugin.Definition{"fixture": definition}, []plugin.Spec{{ID: "a", Type: "fixture"}})
	if err != nil {
		t.Fatal(err)
	}
	services := plugin.RuntimeServices{Interfaces: &testInterfaceMonitor{id: 1}}
	first, err := configuration.Prepare(t.Context(), plugin.ResourceServices{}, services, nil)
	if err != nil {
		t.Fatal(err)
	}
	same, err := configuration.Prepare(t.Context(), plugin.ResourceServices{}, services, []*Instance{first[0].Instance})
	if err != nil {
		t.Fatal(err)
	}
	if first[0].Instance != same[0].Instance {
		t.Fatal("same source reconstructed plugin")
	}
	services.Interfaces = &testInterfaceMonitor{id: 2}
	changed, err := configuration.Prepare(t.Context(), plugin.ResourceServices{}, services, []*Instance{first[0].Instance})
	if err != nil {
		t.Fatal(err)
	}
	if changed[0].Instance == first[0].Instance || len(built) != 2 {
		t.Fatal("plugin kept a subscription to a different source")
	}
	first[0].Release()
	if built[0].closed {
		t.Fatal("shared plugin closed before old host drained")
	}
	same[0].Release()
	changed[0].Release()
	if !built[0].closed || !built[1].closed {
		t.Fatal("last owner did not close plugins")
	}
}

func TestResourcesExposePlanBeforeReusableInstanceBuild(t *testing.T) {
	loadCtx, cancelLoad := context.WithCancel(t.Context())
	defer cancelLoad()
	liveCtx := t.Context()
	var loads atomic.Int32
	var order []string
	var contexts []context.Context
	var committed []string
	baseDir := t.TempDir()
	services := plugin.RuntimeServices{BaseDir: baseDir, SharedStates: new(StatePool)}
	definition := plugin.Definition{
		Configure: func(spec plugin.Spec) (plugin.Configured, error) {
			return plugin.Configured{
				Config: spec.ID,
				Prepare: func(ctx context.Context, _ plugin.ResourceServices) (plugin.Prepared, error) {
					loads.Add(1)
					loaded := spec.ID
					return plugin.Prepared{
						Key:  loaded,
						Plan: plugin.Plan{RequiredOutbounds: []string{loaded}},
						Build: func(ctx context.Context, local plugin.RuntimeServices) (plugin.Plugin, error) {
							order = append(order, loaded)
							contexts = append(contexts, ctx)
							wantDataDir := filepath.Join(baseDir, "plugins", spec.ID)
							if local.BaseDir != baseDir || local.DataDir != wantDataDir || local.Storage == nil || local.Metrics == nil || local.SharedStates == nil {
								t.Errorf("factory did not receive live services: %+v", local)
							}
							return new(interfaceSourcePlugin), nil
						},
						Commit: func(plugin.Plugin) {
							committed = append(committed, loaded)
						},
					}, nil
				},
			}, nil
		},
	}
	configuration, err := Configure(map[string]plugin.Definition{"fixture": definition}, []plugin.Spec{{ID: "first", Type: "fixture"}, {ID: "last", Type: "fixture"}})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := configuration.LoadResources(loadCtx, plugin.ResourceServices{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"first", "last"}
	if len(order) != 0 || !slices.Equal(prepared.Plan().RequiredOutbounds, want) {
		t.Fatalf("resource preparation ran factories or lost static order: %v %+v", order, prepared.Plan())
	}
	cancelLoad()
	first, err := prepared.BuildInstances(liveCtx, services, nil)
	if err != nil {
		t.Fatal(err)
	}
	previous := make([]*Instance, len(first))
	for i, instance := range first {
		previous[i] = instance.Instance
		t.Cleanup(func() { _ = instance.Release() })
		if !reflect.DeepEqual(instance.Plan, plugin.Plan{RequiredOutbounds: want[i : i+1]}) {
			t.Fatal("instance did not receive the static declaration")
		}
		instance.CommitResources()
	}
	for _, prior := range [][]*Instance{previous, nil} {
		next, err := prepared.BuildInstances(liveCtx, services, prior)
		if err != nil {
			t.Fatal(err)
		}
		for i, instance := range next {
			t.Cleanup(func() { _ = instance.Release() })
			if (instance.Instance == previous[i]) != (prior != nil) {
				t.Fatal("prepared inputs changed instance reuse")
			}
			instance.CommitResources()
		}
	}
	if loads.Load() != 2 || !slices.Equal(order, []string{"first", "last", "first", "last"}) {
		t.Fatalf("reusable build reloaded resources or changed factory order: loads=%d order=%v", loads.Load(), order)
	}
	if len(committed) != 6 {
		t.Fatalf("commit count = %d, want 6", len(committed))
	}
	for _, ctx := range contexts {
		if ctx != liveCtx || ctx.Err() != nil {
			t.Fatal("factory retained the resource loading context")
		}
	}
}

func TestConfigureRejectsInvalidModes(t *testing.T) {
	noopBuild := func(context.Context, plugin.RuntimeServices) (plugin.Plugin, error) {
		return new(interfaceSourcePlugin), nil
	}
	noopPrepare := func(context.Context, plugin.ResourceServices) (plugin.Prepared, error) {
		return plugin.Prepared{Build: noopBuild}, nil
	}
	for _, tc := range []struct {
		name string
		cfg  plugin.Configured
	}{
		{"neither", plugin.Configured{}},
		{"both", plugin.Configured{Build: noopBuild, Prepare: noopPrepare}},
		{"resource mode with static plan", plugin.Configured{Prepare: noopPrepare, Plan: plugin.Plan{RequiredOutbounds: []string{"proxy"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			def := plugin.Definition{Configure: func(plugin.Spec) (plugin.Configured, error) { return tc.cfg, nil }}
			if _, err := Configure(map[string]plugin.Definition{"fixture": def}, []plugin.Spec{{ID: "bad", Type: "fixture"}}); err == nil {
				t.Fatal("Configure accepted invalid mode")
			}
		})
	}
}

func TestResourceFailureRejectsBeforeFactories(t *testing.T) {
	failure := errors.New("bad resource")
	for _, test := range []struct {
		name    string
		prepare func(context.Context, plugin.ResourceServices) (plugin.Prepared, error)
		message string
	}{
		{"nil build", func(context.Context, plugin.ResourceServices) (plugin.Prepared, error) {
			return plugin.Prepared{}, nil
		}, "nil Build"},
		{"resource error", func(context.Context, plugin.ResourceServices) (plugin.Prepared, error) {
			return plugin.Prepared{}, failure
		}, failure.Error()},
	} {
		t.Run(test.name, func(t *testing.T) {
			valid := plugin.Definition{Configure: func(plugin.Spec) (plugin.Configured, error) {
				return plugin.Configured{
					Build: func(context.Context, plugin.RuntimeServices) (plugin.Plugin, error) {
						t.Fatal("factory ran before all resources and declarations were validated")
						return nil, nil
					},
				}, nil
			}}
			invalid := plugin.Definition{Configure: func(plugin.Spec) (plugin.Configured, error) {
				return plugin.Configured{Prepare: test.prepare}, nil
			}}
			configuration, err := Configure(map[string]plugin.Definition{"valid": valid, "invalid": invalid}, []plugin.Spec{{ID: "first", Type: "valid"}, {ID: "bad", Type: "invalid"}})
			if err != nil {
				t.Fatal(err)
			}
			instances, err := configuration.Prepare(t.Context(), plugin.ResourceServices{}, plugin.RuntimeServices{}, nil)
			if len(instances) != 0 || err == nil || !strings.Contains(err.Error(), "plugins.bad") || !strings.Contains(err.Error(), test.message) {
				t.Fatalf("Prepare = %v, %v", instances, err)
			}
		})
	}
}

type blockingWorker struct {
	started chan struct{}
	stopped chan struct{}
}

func (w *blockingWorker) Run(ctx context.Context) error {
	close(w.started)
	<-ctx.Done()
	close(w.stopped)
	return ctx.Err()
}

func TestInstanceActivateParentContextAndReuse(t *testing.T) {
	w := &blockingWorker{started: make(chan struct{}), stopped: make(chan struct{})}
	inst := Adopt("w", "fixture", w, plugin.Plan{})
	defer inst.Release()

	parent1, cancel1 := context.WithCancel(t.Context())
	parent2, cancel2 := context.WithCancel(t.Context())
	defer cancel2()

	_, release1, err := inst.Activate(parent1)
	if err != nil {
		t.Fatal(err)
	}
	<-w.started
	_, release2, err := inst.Activate(parent2)
	if err != nil {
		t.Fatal(err)
	}
	defer release2()
	// Canceling parent1 while parent2 is active must keep the worker alive.
	cancel1()
	release1()
	select {
	case <-w.stopped:
		t.Fatal("worker stopped while second active owner remained")
	default:
	}
	// Canceling the last active parent stops the worker.
	cancel2()
	<-w.stopped
}

func TestInstanceActivateDrainForHandoffAndCallbackCleanup(t *testing.T) {
	for _, cancelOldBeforeRelease := range []bool{false, true} {
		t.Run(map[bool]string{false: "retire_before_cancel", true: "cancel_before_retire"}[cancelOldBeforeRelease], func(t *testing.T) {
			w := &blockingWorker{started: make(chan struct{}), stopped: make(chan struct{})}
			inst := Adopt("w", "fixture", w, plugin.Plan{})
			defer inst.Release()

			parent1, cancel1 := context.WithCancel(t.Context())
			defer cancel1()
			_, release1, err := inst.Activate(parent1)
			if err != nil {
				t.Fatal(err)
			}
			<-w.started

			// Simulate DrainFor: temporary background activation while retiring old host.
			_, releaseTemp, err := inst.Activate(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if cancelOldBeforeRelease {
				cancel1()
			}
			release1()
			release1() // Idempotent.

			// New host activates with its own cancelable parent, then DrainFor releases.
			parent2, cancel2 := context.WithCancel(t.Context())
			_, release2, err := inst.Activate(parent2)
			if err != nil {
				t.Fatal(err)
			}
			defer release2()
			releaseTemp()
			releaseTemp() // Idempotent.

			if !cancelOldBeforeRelease {
				cancel1()
			}
			select {
			case <-w.stopped:
				t.Fatal("worker stopped while new host parent was still live")
			case <-time.After(20 * time.Millisecond):
			}

			inst.mu.Lock()
			stops := len(inst.parentStops)
			inst.mu.Unlock()
			if stops != 1 {
				t.Fatalf("retained parent cancel callbacks = %d, want 1", stops)
			}

			// Canceling parent2 must stop the worker immediately without calling release2.
			cancel2()
			select {
			case <-w.stopped:
			case <-time.After(time.Second):
				t.Fatal("worker leaked after all active parent contexts were canceled")
			}

			inst.mu.Lock()
			stops = len(inst.parentStops)
			inst.mu.Unlock()
			if stops != 0 {
				t.Fatalf("parent cancel callbacks after final cancel = %d, want 0", stops)
			}
		})
	}

	t.Run("repeated_host_switches_do_not_leak_callbacks", func(t *testing.T) {
		w := &blockingWorker{started: make(chan struct{}), stopped: make(chan struct{})}
		inst := Adopt("w", "fixture", w, plugin.Plan{})
		defer inst.Release()

		currentParent, currentCancel := context.WithCancel(t.Context())
		_, currentRelease, err := inst.Activate(currentParent)
		if err != nil {
			t.Fatal(err)
		}
		<-w.started

		for range 32 {
			_, releaseTemp, err := inst.Activate(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			currentRelease()
			currentCancel()

			nextParent, nextCancel := context.WithCancel(t.Context())
			_, nextRelease, err := inst.Activate(nextParent)
			if err != nil {
				t.Fatal(err)
			}
			releaseTemp()
			currentParent, currentCancel, currentRelease = nextParent, nextCancel, nextRelease

			inst.mu.Lock()
			stops := len(inst.parentStops)
			inst.mu.Unlock()
			if stops != 1 {
				t.Fatalf("retained parent cancel callbacks after switch = %d, want 1", stops)
			}
		}
		defer currentRelease()

		select {
		case <-w.stopped:
			t.Fatal("worker stopped prematurely during host switches")
		default:
		}
		currentCancel()
		select {
		case <-w.stopped:
		case <-time.After(time.Second):
			t.Fatal("worker leaked after final parent context canceled")
		}
	})
}
