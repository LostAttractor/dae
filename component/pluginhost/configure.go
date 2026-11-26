// SPDX-License-Identifier: AGPL-3.0-only

package pluginhost

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"reflect"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/membuffer"
	"github.com/prometheus/client_golang/prometheus"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
)

const maxConcurrentResourceLoads = 4

type Configuration struct{ instances []configuredPlugin }

type configuredPlugin struct {
	spec       plugin.Spec
	configured plugin.Configured
}

type instanceInput struct {
	interfaces   plugin.InterfaceMonitor
	config       any
	resources    string
	baseDir      string
	dataDir      string
	httpClient   *http.Client
	bodyMemory   *membuffer.Budget
	sharedStates plugin.SharedStates
	devices      plugin.DeviceService
	geoIP        plugin.GeoIPService
}

func sameService(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return reflect.ValueOf(a).Comparable() && reflect.ValueOf(b).Comparable() && a == b
}

// PreparedInstance owns a reference and optional candidate-local commit hook.
// Sharing a runtime does not publish the candidate's latest check prematurely.
type PreparedInstance struct {
	*Instance
	commit func(plugin.Plugin)
}

func (p PreparedInstance) CommitResources() {
	if p.commit != nil && p.Instance != nil {
		p.commit(p.Plugin)
	}
}

func (p PreparedInstance) CommitFunc() func(plugin.Plugin) {
	return p.commit
}

// Configure validates every enabled instance before any external I/O.
func Configure(definitions map[string]plugin.Definition, specs []plugin.Spec) (*Configuration, error) {
	var errs []error
	for _, spec := range specs {
		if definitions[spec.Type].Configure == nil {
			errs = append(errs, fmt.Errorf("plugins.%s: plugin type %q is not compiled into this binary", spec.ID, spec.Type))
		}
	}
	if len(errs) != 0 {
		return nil, errors.Join(errs...)
	}
	configuration := &Configuration{}
	for _, spec := range specs {
		definition := definitions[spec.Type]
		configured, err := definition.Configure(spec)
		if err == nil {
			err = validateConfigured(configured)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("plugins.%s: %w", spec.ID, err))
			continue
		}
		configuration.instances = append(configuration.instances, configuredPlugin{spec: spec, configured: configured})
	}
	if len(errs) != 0 {
		return nil, errors.Join(errs...)
	}
	return configuration, nil
}

func validateConfigured(c plugin.Configured) error {
	hasStatic := c.Build != nil
	hasPrepare := c.Prepare != nil
	switch {
	case hasStatic && hasPrepare:
		return errors.New("Configured must set either Build (static mode) or Prepare (resource mode), not both")
	case !hasStatic && !hasPrepare:
		return errors.New("Configured must set either Build (static mode) or Prepare (resource mode)")
	case hasPrepare && !c.Plan.IsZero():
		return errors.New("Configured in resource mode must leave Plan empty and declare it from Prepare")
	default:
		return nil
	}
}

// Preflight checks local runtime dependencies without preparing plugin resources.
func (c *Configuration) Preflight(ctx context.Context) error {
	if c == nil {
		return nil
	}
	for _, entry := range c.instances {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.configured.Preflight != nil {
			if err := entry.configured.Preflight(ctx); err != nil {
				return fmt.Errorf("plugins.%s preflight: %w", entry.spec.ID, err)
			}
		}
	}
	return nil
}

// PreparedResources contains immutable, process-local inputs, not runtime state
// or loading contexts. It can build multiple candidates with their own services.
type PreparedResources struct {
	configuration *Configuration
	prepared      []plugin.Prepared
}

// Plan returns the complete static declaration without constructing instances.
func (p *PreparedResources) Plan() plugin.Plan {
	if p == nil {
		return plugin.Plan{}
	}
	plans := make([]plugin.Plan, len(p.prepared))
	for i, item := range p.prepared {
		plans[i] = item.Plan
	}
	return plugin.MergePlans(plans...)
}

func resourceServices(services plugin.ResourceServices, spec plugin.Spec) plugin.ResourceServices {
	if services.Logger == nil {
		services.Logger = log.NewEntry(log.StandardLogger())
	}
	services.Logger = services.Logger.WithField("plugin_instance", spec.ID)
	return services
}

func runtimeServices(services plugin.RuntimeServices, spec plugin.Spec) (plugin.RuntimeServices, error) {
	if services.Logger == nil {
		services.Logger = log.NewEntry(log.StandardLogger())
	}
	services.Logger = services.Logger.WithField("plugin_instance", spec.ID)
	if services.BaseDir != "" {
		if !plugin.ValidID(spec.ID) {
			return plugin.RuntimeServices{}, fmt.Errorf("plugins.%s: invalid plugin ID", spec.ID)
		}
		absBase, err := filepath.Abs(services.BaseDir)
		if err != nil {
			return plugin.RuntimeServices{}, fmt.Errorf("plugins.%s base dir: %w", spec.ID, err)
		}
		services.DataDir = filepath.Join(absBase, "plugins", spec.ID)
	}
	var err error
	services.SharedStates, err = scopeStates(services.SharedStates, services.BaseDir, spec)
	if err != nil {
		return plugin.RuntimeServices{}, fmt.Errorf("plugins.%s shared states: %w", spec.ID, err)
	}
	return services, nil
}

// LoadResources refreshes and validates all static declarations concurrently.
// Static plugins require no I/O; resource-loading plugins run Prepare concurrently.
// No runtime Build runs; failed loads cancel and join all admitted resource work.
func (c *Configuration) LoadResources(ctx context.Context, services plugin.ResourceServices) (*PreparedResources, error) {
	if c == nil {
		return &PreparedResources{}, nil
	}
	prepared := &PreparedResources{configuration: c, prepared: make([]plugin.Prepared, len(c.instances))}
	group, loadCtx := errgroup.WithContext(ctx)
	group.SetLimit(maxConcurrentResourceLoads)
	for i, entry := range c.instances {
		if entry.configured.Prepare == nil {
			prepared.prepared[i] = plugin.Prepared{
				Plan:  entry.configured.Plan,
				Build: entry.configured.Build,
			}
			continue
		}
		group.Go(func() error {
			if err := loadCtx.Err(); err != nil {
				return err
			}
			local := resourceServices(services, entry.spec)
			item, err := entry.configured.Prepare(loadCtx, local)
			if err != nil {
				return fmt.Errorf("plugins.%s resources: %w", entry.spec.ID, err)
			}
			if item.Build == nil {
				return fmt.Errorf("plugins.%s: Prepare returned a nil Build function", entry.spec.ID)
			}
			prepared.prepared[i] = item
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return prepared, nil
}

// Prepare composes resource loading and instance construction for ordinary reload.
func (c *Configuration) Prepare(ctx context.Context, res plugin.ResourceServices, rt plugin.RuntimeServices, previous []*Instance) ([]PreparedInstance, error) {
	prepared, err := c.LoadResources(ctx, res)
	if err != nil {
		return nil, err
	}
	return prepared.BuildInstances(ctx, rt, previous)
}

func configEqual(configured plugin.Configured, prev, next any) bool {
	if configured.Equal != nil {
		return configured.Equal(prev)
	}
	return reflect.DeepEqual(prev, next)
}

// BuildInstances borrows unchanged instances or builds in declaration order using
// the caller's live context and runtime services, never the resource group's context.
// The caller owns one reference per result; errors release candidate references.
func (p *PreparedResources) BuildInstances(ctx context.Context, services plugin.RuntimeServices, previous []*Instance) (instances []PreparedInstance, err error) {
	defer func() {
		if err != nil {
			for _, instance := range instances {
				err = errors.Join(err, instance.Release())
			}
			instances = nil
		}
	}()
	if p == nil || p.configuration == nil {
		return nil, nil
	}
	old := make(map[string]*Instance, len(previous))
	for _, instance := range previous {
		old[instance.ID] = instance
	}
	for i, entry := range p.configuration.instances {
		if err = ctx.Err(); err != nil {
			return instances, err
		}
		spec := entry.spec
		prepared := p.prepared[i]
		local, localErr := runtimeServices(services, spec)
		if localErr != nil {
			return instances, localErr
		}
		cfgValue := entry.configured.Config
		if cfgValue == nil && entry.configured.Equal == nil {
			cfgValue = spec.Config
		}
		input := instanceInput{
			interfaces:   services.Interfaces,
			config:       cfgValue,
			resources:    prepared.Key,
			baseDir:      services.BaseDir,
			dataDir:      local.DataDir,
			httpClient:   services.HTTPClient,
			bodyMemory:   services.BodyMemory,
			sharedStates: services.SharedStates,
			devices:      services.Devices,
			geoIP:        services.GeoIP,
		}
		if existing := old[spec.ID]; existing != nil && existing.Type == spec.Type &&
			sameService(existing.input.interfaces, input.interfaces) &&
			existing.input.bodyMemory == input.bodyMemory &&
			existing.input.httpClient == input.httpClient &&
			sameService(existing.input.sharedStates, input.sharedStates) &&
			sameService(existing.input.devices, input.devices) &&
			sameService(existing.input.geoIP, input.geoIP) &&
			existing.input.baseDir == input.baseDir &&
			existing.input.dataDir == input.dataDir &&
			existing.input.resources == input.resources &&
			configEqual(entry.configured, existing.input.config, input.config) &&
			existing.Retain() {
			instances = append(instances, PreparedInstance{Instance: existing, commit: prepared.Commit})
			continue
		}
		local.Storage, err = newPluginStorage(local.BaseDir, spec)
		if err != nil {
			return instances, fmt.Errorf("plugins.%s storage: %w", spec.ID, err)
		}
		registry := prometheus.NewRegistry()
		local.Metrics = prometheus.WrapRegistererWithPrefix("dae_plugin_", prometheus.WrapRegistererWith(prometheus.Labels{
			"plugin_type": spec.Type, "plugin_instance": spec.ID,
		}, registry))
		implementation, buildErr := prepared.Build(ctx, local)
		if buildErr != nil {
			return instances, fmt.Errorf("plugins.%s: %w", spec.ID, buildErr)
		}
		if implementation == nil {
			return instances, fmt.Errorf("plugins.%s: Build returned a nil plugin", spec.ID)
		}
		instance := Adopt(spec.ID, spec.Type, implementation, prepared.Plan)
		instance.input, instance.Metrics, instance.logger = input, registry, local.Logger
		instances = append(instances, PreparedInstance{Instance: instance, commit: prepared.Commit})
	}
	return instances, nil
}
