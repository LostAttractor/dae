// SPDX-License-Identifier: AGPL-3.0-only

// Package mitm hosts HTTP and DNS execution for plugin instances. The host owns
// protocol connections; instances contribute immutable plans and middleware.
package mitm

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common/keylog"
	localca "github.com/daeuniverse/dae/component/ca"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/component/pluginhost"
	"github.com/daeuniverse/dae/pkg/membuffer"
	"github.com/prometheus/client_golang/prometheus"
	logrus "github.com/sirupsen/logrus"
)

type DialContext func(context.Context, string, string) (net.Conn, error)

func resolveBodyMemory(options Options, services plugin.RuntimeServices, previous *Host) *membuffer.Budget {
	if options.BodyMemory != nil {
		return options.BodyMemory
	}
	if services.BodyMemory != nil {
		return services.BodyMemory
	}
	if previous != nil && previous.options.BodyMemory != nil {
		return previous.options.BodyMemory
	}
	return NewBodyMemoryBudget()
}

// Load prepares plugin instances independently of the protocol host. The prior
// host is read-only during preparation; unchanged instances retain their state.
func Load(ctx context.Context, configuration *pluginhost.Configuration, options Options, res plugin.ResourceServices, rt plugin.RuntimeServices, previous *Host) (*Host, error) {
	options.BodyMemory = resolveBodyMemory(options, rt, previous)
	rt.BodyMemory = options.BodyMemory
	prepared, err := configuration.LoadResources(ctx, res)
	if err != nil {
		return nil, err
	}
	return Build(ctx, prepared, options, rt, previous)
}

// Build constructs the host from already-loaded resources. Static validation
// precedes factories; the prior host remains read-only until publication.
func Build(ctx context.Context, prepared *pluginhost.PreparedResources, options Options, services plugin.RuntimeServices, previous *Host) (*Host, error) {
	options.BodyMemory = resolveBodyMemory(options, services, previous)
	var diagnosticPlan plugin.Plan
	if options.Diagnostic != nil {
		diagnosticPlan = options.Diagnostic.Plan
	}
	if _, err := PreparePlan(options, diagnosticPlan, prepared.Plan()); err != nil {
		return nil, err
	}
	services.BodyMemory = options.BodyMemory
	instances, err := prepared.BuildInstances(ctx, services, previous.Instances())
	if err != nil {
		return nil, err
	}
	if len(instances) == 0 && options.Diagnostic == nil && options.Inspect == nil && (options.DisableHTTP || options.Authority == nil) {
		return nil, nil
	}
	local := make([]Instance, 0, len(instances))
	for _, instance := range instances {
		local = append(local, Instance{
			ID: instance.ID, Type: instance.Type, Plugin: instance.Plugin, Plan: instance.Plan,
			owner: instance.Instance, commit: instance.CommitFunc(), commitPending: true,
		})
	}
	if options.Diagnostic != nil {
		diagnostic := options.Diagnostic
		if !diagnostic.Retain() {
			for _, instance := range instances {
				_ = instance.Release()
			}
			return nil, net.ErrClosed
		}
		local = append([]Instance{{ID: diagnostic.ID, Type: diagnostic.Type, Plugin: diagnostic.Plugin, Plan: diagnostic.Plan, owner: diagnostic}}, local...)
	}
	host, err := New(options, local...)
	if err != nil {
		for _, instance := range local {
			err = errors.Join(err, instance.owner.Release())
		}
	} else if host.SameInstances(previous) {
		host.dnsChain = previous.dnsChain
	}
	return host, err
}

type Instance struct {
	ID, Type      string
	Plugin        plugin.Plugin
	Plan          plugin.Plan
	plan          plugin.Plan
	owner         *pluginhost.Instance
	commit        func(plugin.Plugin)
	commitPending bool
}

// CommitResources publishes only metadata of an accepted preparation. The
// daemon also calls this for an unchanged runtime, which needs no new workers.
func (h *Host) CommitResources() {
	if h == nil {
		return
	}
	for i := range h.instances {
		instance := &h.instances[i]
		if instance.commitPending {
			if instance.commit != nil {
				instance.commit(instance.Plugin)
			}
			instance.commit, instance.commitPending = nil, false
		}
	}
}

// PrepareSuccessor retains accepted instances and certificate state for suspend,
// which changes interception without refreshing external configuration inputs.
func (h *Host) PrepareSuccessor() (*Host, error) {
	if h == nil {
		return nil, nil
	}
	instances := slices.Clone(h.instances)
	for n, instance := range instances {
		if !instance.owner.Retain() {
			for _, retained := range instances[:n] {
				_ = retained.owner.Release()
			}
			return nil, net.ErrClosed
		}
	}
	next, err := New(h.options, instances...)
	if err != nil {
		for _, instance := range instances {
			err = errors.Join(err, instance.owner.Release())
		}
	} else {
		next.dnsChain = h.dnsChain
		if ins := h.inspect.Load(); ins != nil {
			next.SetInspect(*ins)
		}
		if obs := h.Observer(); obs != nil {
			next.SetObserver(obs)
		}
	}
	return next, err
}

type Options struct {
	// Load retains its own reference to this optional diagnostic instance.
	Diagnostic        *pluginhost.Instance
	DisableHTTP       bool
	BufferMemoryLimit int64
	BodyMemory        *membuffer.Budget
	Authority         *localca.Authority
	UpstreamTLSConfig *tls.Config
	Logger            *logrus.Entry
	DrainTimeout      time.Duration
	// Metrics is the process-level gatherer receiving this host on Start.
	Metrics *Metrics
	// KeyLog optionally captures NSS TLS secrets for MITM downstream and upstream handshakes.
	KeyLog *keylog.Manager
	// Observer optionally receives structured L7 HTTP/WebSocket/gRPC exchange events.
	Observer FlowObserver
	// Inspect optionally initializes selective L7 inspection independent of plugins.
	Inspect *InspectConfig
}

type Host struct {
	options          Options
	instances        []Instance
	plan             plugin.Plan
	dnsChain         uint64
	dnsCaches        []*Instance
	diagnosticScopes []plugin.HTTPScope
	inspect          atomic.Pointer[InspectConfig]
	observer         atomic.Pointer[observerHolder]
	inspectBudget    *membuffer.Budget
	mu               sync.Mutex
	started          bool
	closed           bool
	workersStopped   bool
	workerReleases   []func()
	requests         sync.WaitGroup
	connections      map[io.Closer]func(context.Context) error
	forceContext     context.Context
	forceCancel      context.CancelFunc
	closeDone        chan struct{}
	closeErr         error
	memoryLimit      *membuffer.Limit
	metrics          *prometheus.Registry
	startedAt        *prometheus.GaugeVec
	httpStages       httpStages
}

// Each label lookup hashes and locks the vector, so stages are resolved once.
type httpStages struct {
	request, responseReady, upstream prometheus.Observer
	snapshot                         func(time.Duration)
}

func (h *Host) Instances() []*pluginhost.Instance {
	if h == nil {
		return nil
	}
	instances := make([]*pluginhost.Instance, 0, len(h.instances))
	for _, instance := range h.instances {
		instances = append(instances, instance.owner)
	}
	return instances
}

// SameInstances compares runtime identities, not merely plugin declarations.
func (h *Host) SameInstances(other *Host) bool {
	if h == nil || other == nil {
		return h == other
	}
	if len(h.instances) != len(other.instances) {
		return false
	}
	for i := range h.instances {
		if h.instances[i].owner != other.instances[i].owner {
			return false
		}
	}
	return true
}

func (h *Host) SameRuntime(other *Host) bool {
	if h == nil || other == nil {
		return h == other
	}
	if !h.SameInstances(other) {
		return false
	}
	if h.options.DisableHTTP != other.options.DisableHTTP || h.options.BufferMemoryLimit != other.options.BufferMemoryLimit {
		return false
	}
	if h.options.KeyLog != other.options.KeyLog || h.Observer() != other.Observer() {
		return false
	}
	if !inspectConfigEqual(h.inspect.Load(), other.inspect.Load()) {
		return false
	}
	first, second := h.Authority(), other.Authority()
	if first == nil || second == nil {
		return first == second
	}
	return first.Fingerprint() == second.Fingerprint()
}

// PreparePlan aggregates declarations, filters HTTP interception and validates
// host requirements without instances. Include any diagnostic plan explicitly.
func PreparePlan(options Options, plans ...plugin.Plan) (plugin.Plan, error) {
	if options.BufferMemoryLimit < 0 {
		return plugin.Plan{}, errors.New("mitm: buffer memory limit must be positive")
	}
	plan := plugin.MergePlans(plans...)
	if options.DisableHTTP {
		plan.HTTP = nil
	}
	if len(plan.HTTP) > 0 && options.Authority == nil {
		return plugin.Plan{}, errors.New("mitm: HTTPS scopes require a certificate authority")
	}
	return plan, nil
}

// New takes ownership of the instances and their plans on success. Plans remain read-only
// for the lifetime of the host; construction is the only mutation phase.
func New(options Options, instances ...Instance) (*Host, error) {
	if options.BufferMemoryLimit < 0 {
		return nil, errors.New("mitm: buffer memory limit must be positive")
	}
	if options.BufferMemoryLimit == 0 {
		options.BufferMemoryLimit = DefaultBufferMemoryLimit
	}
	if options.BodyMemory == nil {
		options.BodyMemory = membuffer.NewBudget(options.BufferMemoryLimit)
	}
	if options.Logger == nil {
		options.Logger = logrus.NewEntry(logrus.StandardLogger())
	}
	options.Logger = options.Logger.WithField("component", "mitm")
	if options.DrainTimeout <= 0 {
		options.DrainTimeout = 5 * time.Second
	}
	h := &Host{
		options:       options,
		instances:     instances,
		inspectBudget: newInspectorBudget(options.BufferMemoryLimit),
		connections:   make(map[io.Closer]func(context.Context) error),
		closeDone:     make(chan struct{}),
		dnsChain:      dnsSerial.Add(1),
	}
	if options.Inspect != nil {
		h.SetInspect(*options.Inspect)
	} else {
		h.SetInspect(DefaultInspectConfig())
	}
	if options.Observer != nil {
		h.SetObserver(options.Observer)
	}
	if options.Diagnostic != nil {
		h.diagnosticScopes = options.Diagnostic.Plan.HTTP
	}
	plans := make([]plugin.Plan, len(h.instances))
	firstResolver := ""
	for i := range h.instances {
		instance := &h.instances[i]
		if instance.owner == nil {
			instance.owner = pluginhost.Adopt(instance.ID, instance.Type, instance.Plugin, instance.Plan)
		}
		instance.plan = instance.owner.Plan
		if options.DisableHTTP {
			instance.plan.HTTP = nil
		}
		if _, ok := instance.Plugin.(plugin.DNSUpstreamCache); ok {
			h.dnsCaches = append(h.dnsCaches, instance)
		}
		if _, ok := instance.Plugin.(plugin.DNSResolver); ok {
			if firstResolver != "" {
				return nil, fmt.Errorf("mitm: multiple DNSResolver plugins configured (%q and %q)", firstResolver, instance.ID)
			}
			firstResolver = instance.ID
		}
		plans[i] = instance.plan
	}
	var err error
	h.plan, err = PreparePlan(options, plans...)
	if err != nil {
		return nil, err
	}
	registry := prometheus.NewRegistry()
	h.metrics = registry
	h.startedAt = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "dae_plugin_instance_start_time_seconds",
		Help: "Activation time of the current plugin instance as Unix seconds. Instance counters reset on reconstruction.",
	}, []string{"plugin_type", "plugin_instance"})
	stages := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "dae_mitm_http_stage_duration_seconds",
		Help: "HTTP wall-clock intervals, including failed operations. Stages overlap and must not be added or interpreted as CPU time.",
	}, []string{"stage"})
	registry.MustRegister(h.startedAt, stages)
	snapshot := stages.WithLabelValues("snapshot")
	h.httpStages = httpStages{
		request: stages.WithLabelValues("request"), responseReady: stages.WithLabelValues("response_ready"),
		upstream: stages.WithLabelValues("upstream"),
		snapshot: func(duration time.Duration) { snapshot.Observe(duration.Seconds()) },
	}
	for i := range h.instances {
		instance := &h.instances[i]
		if instance.owner.Metrics != nil {
			if err := registry.Register(instance.owner.Metrics); err != nil {
				return nil, fmt.Errorf("plugin metrics: %w", err)
			}
		}
	}
	h.forceContext, h.forceCancel = context.WithCancel(context.Background())
	return h, nil
}

func (h *Host) Authority() *localca.Authority { return h.options.Authority }

// Plan returns the read-only construction result.
func (h *Host) Plan() plugin.Plan { return h.plan }

type HTTPMode uint8

const (
	HTTPBypass HTTPMode = iota
	HTTPInspect
	HTTPRequest
)

// Match classifies a host/port. A request-transforming scope takes precedence
// when several plugins match; exclusions remain scope-local.
func (h *Host) Match(host string, port uint16) HTTPMode {
	if h == nil {
		return HTTPBypass
	}
	mode := h.matchHTTPPlugins(host, port)
	if mode == HTTPBypass && !h.options.DisableHTTP {
		if ins := h.inspect.Load(); ins != nil && ins.Enabled && ins.Scope.Match(host, port) {
			return HTTPInspect
		}
	}
	return mode
}

func (h *Host) matchHTTPPlugins(host string, port uint16) HTTPMode {
	mode := HTTPBypass
	for _, scope := range h.plan.HTTP {
		if !scope.Match(host, port) {
			continue
		}
		if !scope.PreserveRoute {
			return HTTPRequest
		}
		mode = HTTPInspect
	}
	return mode
}

func (h *Host) Start(parent context.Context) error {
	if parent == nil {
		parent = context.Background()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return net.ErrClosed
	}
	if h.started {
		return nil
	}
	if err := parent.Err(); err != nil {
		return err
	}
	h.memoryLimit = h.options.bodyMemory().UseLimit(h.options.BufferMemoryLimit)
	releases := make([]func(), 0, len(h.instances))
	for _, instance := range h.instances {
		started, release, err := instance.owner.Activate(parent)
		if err != nil {
			for _, release := range releases {
				release()
			}
			h.memoryLimit.Close()
			h.memoryLimit = nil
			return err
		}
		releases = append(releases, release)
		h.startedAt.WithLabelValues(instance.Type, instance.ID).Set(float64(started.UnixNano()) / 1e9)
	}
	h.workerReleases = releases
	h.started = true
	h.CommitResources()
	h.options.Metrics.publish(h.metrics)
	return nil
}

// StopWorkers retires this host's worker ownership without interrupting its
// protocol requests. Shared instances remain active through their successor.
func (h *Host) StopWorkers() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopWorkersLocked()
}

func (h *Host) stopWorkersLocked() {
	if !h.started || h.workersStopped {
		return
	}
	h.workersStopped = true
	releases := h.workerReleases
	h.workerReleases = nil
	for _, release := range releases {
		release()
	}
}

type httpChain struct {
	handle plugin.Handler
	scoped bool
}

func (h *Host) chain(flow plugin.Flow, terminal plugin.Handler) httpChain {
	var scoped bool
	instances := h.instances
	for i := len(instances) - 1; i >= 0; i-- {
		instance := instances[i]
		matches := false
		matchedScope := ""
		for _, scope := range instance.plan.HTTP {
			if rule, allowed := scope.Scope.Decide(flow.Host, flow.Port); allowed {
				matches = true
				matchedScope = scope.Scope[rule].Host
				break
			}
		}
		if !matches {
			continue
		}
		scoped = true
		next := terminal
		httpPlugin, ok := instance.Plugin.(plugin.HTTPPlugin)
		if !ok {
			continue
		}
		instID, instType, scopeLabel := instance.ID, instance.Type, matchedScope
		wrapped := httpPlugin.Wrap(flow, func(e *plugin.Exchange) (*plugin.Response, error) {
			if e == nil || e.Request == nil || e.Request.Head == nil {
				return nil, errors.New("mitm: plugin supplied no request")
			}
			request := e.Request.Head
			// A plugin's read budget ends when it hands the request downstream,
			// before another plugin buffers it or the transport streams it.
			_ = e.Request.SetReadDeadline(time.Time{})
			var (
				collector *pluginTraceCollector
				step      *activePluginStep
			)
			if h.observer.Load() != nil {
				if collector = pluginTraceFromContext(request.Context()); collector != nil {
					step = collector.currentStep(instID)
					collector.markBeforeNext(step, e.Request)
				}
			}
			response, err := next(e)
			response, err = bindPluginResponse(response, request, err)
			if collector != nil {
				collector.markAfterNext(step, response)
			}
			return response, err
		})
		terminal = func(e *plugin.Exchange) (response *plugin.Response, err error) {
			if h.observer.Load() == nil {
				return wrapped(e)
			}
			var collector *pluginTraceCollector
			if e.Request != nil && e.Request.Head != nil {
				collector = pluginTraceFromContext(e.Request.Head.Context())
			}
			if collector == nil {
				return wrapped(e)
			}
			step := collector.beginStep(instID, instType, scopeLabel, snapshotRequest(e.Request))
			defer func() {
				if r := recover(); r != nil {
					collector.endStep(step, e.Request, response, pluginPanicError(r))
					panic(r)
				}
				collector.endStep(step, e.Request, response, err)
			}()
			return wrapped(e)
		}
	}
	return httpChain{handle: terminal, scoped: scoped}
}

func bindPluginResponse(response *plugin.Response, request *http.Request, err error) (*plugin.Response, error) {
	if response != nil {
		if bindErr := response.BindRequest(request); bindErr != nil {
			_ = response.Close()
			return nil, cmp.Or(err, bindErr)
		}
	}
	return response, err
}
