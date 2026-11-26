// SPDX-License-Identifier: AGPL-3.0-only

package pluginhost

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/daeuniverse/dae/component/plugin"
)

type interfaceSourcePlugin struct{ closed bool }

func (p *interfaceSourcePlugin) Close() error { p.closed = true; return nil }

type testDeviceService struct{ id int }

func (*testDeviceService) Identify(context.Context, netip.Addr, [6]byte) [6]byte { return [6]byte{} }
func (*testDeviceService) MITMEnabled(context.Context) ([][6]byte, error)        { return nil, nil }

type testInterfaceMonitor struct{ id int }

func (*testInterfaceMonitor) NewScope() plugin.InterfaceScope { return nil }

type testGeoIPService struct{ id int }

func (*testGeoIPService) LookupCountry(context.Context, netip.Addr) string       { return "" }
func (*testGeoIPService) LookupASN(context.Context, netip.Addr) (uint32, string) { return 0, "" }

func TestPreparationReusesOnlyTheSameGeoIPService(t *testing.T) {
	var received []plugin.GeoIPService
	definition := plugin.Definition{Configure: func(plugin.Spec) (plugin.Configured, error) {
		return plugin.Configured{
			Build: func(_ context.Context, services plugin.RuntimeServices) (plugin.Plugin, error) {
				received = append(received, services.GeoIP)
				return new(interfaceSourcePlugin), nil
			},
		}, nil
	}}
	configuration, err := Configure(map[string]plugin.Definition{"fixture": definition}, []plugin.Spec{{ID: "a", Type: "fixture"}})
	if err != nil {
		t.Fatal(err)
	}
	firstService, secondService := &testGeoIPService{id: 1}, &testGeoIPService{id: 2}
	var previous *Instance
	for i, service := range []plugin.GeoIPService{nil, nil, firstService, firstService, secondService, nil} {
		var old []*Instance
		if previous != nil {
			old = []*Instance{previous}
		}
		prepared, err := configuration.Prepare(t.Context(), plugin.ResourceServices{}, plugin.RuntimeServices{GeoIP: service}, old)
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
		t.Fatalf("factory geoip services = %v", received)
	}
}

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

func newWorkerInstance() (*Instance, *blockingWorker) {
	w := &blockingWorker{started: make(chan struct{}), stopped: make(chan struct{})}
	return Adopt("w", "fixture", w, plugin.Plan{}), w
}

func activateWorker(t *testing.T, inst *Instance, parent context.Context) func() {
	t.Helper()
	_, release, err := inst.Activate(parent)
	if err != nil {
		t.Fatal(err)
	}
	return release
}

// Wait for cancellation callbacks before checking both ownership and worker lifetime.
func (w *blockingWorker) checkOwners(t *testing.T, inst *Instance, want int) {
	t.Helper()
	synctest.Wait()
	if got := len(inst.parentStops); got != want {
		t.Errorf("live parents = %d, want %d", got, want)
	}
	select {
	case <-w.stopped:
		if want != 0 {
			t.Fatal("worker stopped with live parents")
		}
	default:
		if want == 0 {
			t.Fatal("worker still running after last parent canceled")
		}
	}
}

func TestInstanceActivateParentContextAndReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inst, w := newWorkerInstance()
		defer inst.Release()
		parent1, cancel1 := context.WithCancel(t.Context())
		parent2, cancel2 := context.WithCancel(t.Context())
		defer cancel2()

		release1 := activateWorker(t, inst, parent1)
		<-w.started
		release2 := activateWorker(t, inst, parent2)
		defer release2()
		cancel1()
		release1()
		w.checkOwners(t, inst, 1)

		cancel2()
		w.checkOwners(t, inst, 0)
		if _, _, err := inst.Activate(t.Context()); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("reactivating a stopped worker: %v", err)
		}
	})
}

func TestInstanceActivationsWithSameParent(t *testing.T) {
	inst, w := newWorkerInstance()
	parent := t.Context()
	first := activateWorker(t, inst, parent)
	second := activateWorker(t, inst, parent)
	first()
	// The second activation still owns the worker after the first releases.
	third := activateWorker(t, inst, parent)
	if err := inst.Release(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.stopped:
	default:
		t.Fatal("last reference released before worker stopped")
	}
	second()
	third()
}

func TestInstanceActivateDrainForHandoffAndCallbackCleanup(t *testing.T) {
	for name, cancelOldFirst := range map[string]bool{"retire_before_cancel": false, "cancel_before_retire": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				inst, w := newWorkerInstance()
				defer inst.Release()
				old, cancelOld := context.WithCancel(t.Context())
				releaseOld := activateWorker(t, inst, old)
				<-w.started

				// DrainFor owns a temporary activation between old and new hosts.
				releaseTemp := activateWorker(t, inst, context.Background())
				if cancelOldFirst {
					cancelOld()
					w.checkOwners(t, inst, 1)
				}
				releaseOld()
				releaseOld() // Idempotent.

				next, cancelNext := context.WithCancel(t.Context())
				releaseNext := activateWorker(t, inst, next)
				defer releaseNext()
				releaseTemp()
				releaseTemp() // Idempotent.
				cancelOld()
				w.checkOwners(t, inst, 1)
				cancelNext()
				w.checkOwners(t, inst, 0)
			})
		})
	}
	t.Run("repeated_host_switches_do_not_leak_callbacks", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			inst, w := newWorkerInstance()
			defer inst.Release()
			parent, cancel := context.WithCancel(t.Context())
			release := activateWorker(t, inst, parent)
			<-w.started
			for range 32 {
				releaseTemp := activateWorker(t, inst, context.Background())
				release()
				cancel()
				parent, cancel = context.WithCancel(t.Context())
				release = activateWorker(t, inst, parent)
				releaseTemp()
				w.checkOwners(t, inst, 1)
			}
			defer release()
			cancel()
			w.checkOwners(t, inst, 0)
		})
	})
}
