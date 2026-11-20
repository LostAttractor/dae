// SPDX-License-Identifier: AGPL-3.0-only

package pluginhost

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
)

func TestPrepareParallelResourcesPreserveFactoryOrderAndContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan struct{}, 8)
	release := make(chan struct{})
	var factories []string
	var factoryContexts []context.Context
	definition := plugin.Definition{
		Configure: func(spec plugin.Spec) (plugin.Configured, error) {
			return plugin.Configured{
				Prepare: func(ctx context.Context, services plugin.ResourceServices) (plugin.Prepared, error) {
					started <- struct{}{}
					select {
					case <-release:
					case <-ctx.Done():
						return plugin.Prepared{}, ctx.Err()
					}
					if services.Logger.Data["plugin_instance"] != spec.ID {
						return plugin.Prepared{}, fmt.Errorf("wrong instance logger")
					}
					loaded := spec.ID
					return plugin.Prepared{
						Build: func(ctx context.Context, _ plugin.RuntimeServices) (plugin.Plugin, error) {
							factories = append(factories, loaded)
							factoryContexts = append(factoryContexts, ctx)
							return new(interfaceSourcePlugin), nil
						},
					}, nil
				},
			}, nil
		},
	}
	specs := make([]plugin.Spec, 8)
	var want []string
	for i := range specs {
		specs[i] = plugin.Spec{ID: fmt.Sprint(i), Type: "fixture"}
		want = append(want, specs[i].ID)
	}
	configuration, err := Configure(map[string]plugin.Definition{"fixture": definition}, specs)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		instances, err := configuration.Prepare(ctx, plugin.ResourceServices{}, plugin.RuntimeServices{}, nil)
		for _, instance := range instances {
			err = errors.Join(err, instance.Release())
		}
		done <- err
	}()
	for range maxConcurrentResourceLoads {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("resource loads did not overlap")
		}
	}
	select {
	case <-started:
		t.Fatal("resource concurrency limit exceeded")
	default:
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if !slices.Equal(factories, want) {
		t.Fatalf("factory order = %v", factories)
	}
	for _, factoryCtx := range factoryContexts {
		if factoryCtx.Err() != nil {
			t.Fatal("successful preparation canceled factory context")
		}
	}
}

func TestPrepareResourceFailureCancelsAndJoinsLoads(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered := make(chan struct{})
	exited := make(chan struct{})
	failure := errors.New("resource failure")
	configuration := &Configuration{instances: []configuredPlugin{
		{spec: plugin.Spec{ID: "waiting"}, configured: plugin.Configured{Prepare: func(ctx context.Context, _ plugin.ResourceServices) (plugin.Prepared, error) {
			close(entered)
			<-ctx.Done()
			close(exited)
			return plugin.Prepared{}, ctx.Err()
		}}},
		{spec: plugin.Spec{ID: "failure"}, configured: plugin.Configured{Prepare: func(ctx context.Context, _ plugin.ResourceServices) (plugin.Prepared, error) {
			select {
			case <-entered:
			case <-ctx.Done():
				return plugin.Prepared{}, ctx.Err()
			}
			return plugin.Prepared{}, failure
		}}},
	}}
	instances, err := configuration.Prepare(ctx, plugin.ResourceServices{}, plugin.RuntimeServices{}, nil)
	if !errors.Is(err, failure) || len(instances) != 0 {
		t.Fatalf("Prepare = %v, %v", instances, err)
	}
	select {
	case <-exited:
	default:
		t.Fatal("Prepare returned before canceled load exited")
	}
}

func TestPrepareFactoryFailureReleasesCandidateReferences(t *testing.T) {
	shared := new(interfaceSourcePlugin)
	existing := Adopt("shared", "fixture", shared, plugin.Plan{})
	fresh := new(interfaceSourcePlugin)
	failure := errors.New("factory failed")
	configuration := &Configuration{instances: []configuredPlugin{
		{spec: plugin.Spec{ID: "shared", Type: "fixture"}, configured: plugin.Configured{Build: func(context.Context, plugin.RuntimeServices) (plugin.Plugin, error) { return nil, nil }}},
		{spec: plugin.Spec{ID: "new"}, configured: plugin.Configured{Build: func(context.Context, plugin.RuntimeServices) (plugin.Plugin, error) { return fresh, nil }}},
		{spec: plugin.Spec{ID: "failure"}, configured: plugin.Configured{Build: func(context.Context, plugin.RuntimeServices) (plugin.Plugin, error) { return nil, failure }}},
	}}
	existing.input.config = configuration.instances[0].spec.Config
	instances, err := configuration.Prepare(t.Context(), plugin.ResourceServices{}, plugin.RuntimeServices{}, []*Instance{existing})
	if !errors.Is(err, failure) || len(instances) != 0 {
		t.Fatalf("Prepare = %v, %v", instances, err)
	}
	if shared.closed || !fresh.closed {
		t.Fatal("rollback released the wrong owners")
	}
	if err := existing.Release(); err != nil || !shared.closed {
		t.Fatal("candidate leaked shared reference")
	}
}

func TestLoadResourcesCancellationJoinsBeforeReturning(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered, exited := make(chan struct{}), make(chan struct{})
	configuration := &Configuration{instances: []configuredPlugin{{
		spec: plugin.Spec{ID: "waiting"},
		configured: plugin.Configured{Prepare: func(ctx context.Context, _ plugin.ResourceServices) (plugin.Prepared, error) {
			close(entered)
			<-ctx.Done()
			defer close(exited)
			return plugin.Prepared{}, ctx.Err()
		}},
	}}}
	done := make(chan error, 1)
	go func() {
		_, err := configuration.LoadResources(ctx, plugin.ResourceServices{})
		done <- err
	}()
	<-entered
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("LoadResources = %v", err)
	}
	select {
	case <-exited:
	default:
		t.Fatal("LoadResources returned before its canceled load exited")
	}
}
