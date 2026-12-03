// SPDX-License-Identifier: AGPL-3.0-only

// Package plugin defines protocol-independent plugin lifecycle and optional capabilities.
package plugin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"

	"github.com/daeuniverse/dae/client/plugincli"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/daeuniverse/dae/pkg/membuffer"
	"github.com/prometheus/client_golang/prometheus"
	logrus "github.com/sirupsen/logrus"
)

// SourceOrigin comes only from verified ingress, never inferred from a MAC, IP or PID.
type SourceOrigin uint8

const (
	SourceUnknown SourceOrigin = iota
	SourceLocal
	SourceLAN
)

// Flow retains the original captured Source/Destination tuple. Host/Port identify
// the incoming authority admitted before middleware; H2/H3 fronting can select a
// different business host on the same connection. It is not proof of TLS identity.
type Flow struct {
	Host                string
	Port                uint16
	Source, Destination netip.AddrPort
	// SourceMAC is the original kernel ingress identity, or zero for callers
	// without LAN metadata. It is independent of per-destination IP selection.
	SourceMAC    [6]byte
	SourceOrigin SourceOrigin
}

// Exchange belongs to one synchronous invocation. Background work must copy
// the required data instead of retaining the request, body or response writer.
type Exchange struct {
	Request *Request
	Client  *http.Client
}

type Handler func(*Exchange) (*Response, error)

// DestinationRewrite changes the destination before flow controls and routing,
// keeping the original port unless Port is nonzero. Applies to direct and proxy.
// Filter uses ordinary routing predicates; To contains at least one target IP.
type DestinationRewrite struct {
	Filter  []*config_parser.Function
	To      []netip.Addr
	Port    uint16
	Sources []config_parser.RuleSource
}

// DestinationRewrites is ordered: the first matching predicate wins.
// The rewritten target is routed without recursively evaluating destination rules.
type DestinationRewrites []DestinationRewrite

// Plan is immutable after preparation; the host takes ownership without copying it.
type Plan struct {
	// RequiredOutbounds keeps auxiliary-request policies loaded without adding routing or capture rules.
	RequiredOutbounds   []string
	DNS                 []DNSScope
	HTTP                []HTTPScope
	Destinations        DestinationRewrites
	EarlyRoutes, Routes []*config_parser.RoutingRule
}

// IsZero reports whether p declares no host effects.
func (p Plan) IsZero() bool {
	return len(p.RequiredOutbounds) == 0 && len(p.DNS) == 0 && len(p.HTTP) == 0 &&
		len(p.Destinations) == 0 && len(p.EarlyRoutes) == 0 && len(p.Routes) == 0
}

// MergePlans preserves declaration order without modifying its read-only inputs.
func MergePlans(plans ...Plan) Plan {
	var merged Plan
	for _, plan := range plans {
		merged.RequiredOutbounds = append(merged.RequiredOutbounds, plan.RequiredOutbounds...)
		merged.DNS = append(merged.DNS, plan.DNS...)
		merged.HTTP = append(merged.HTTP, plan.HTTP...)
		merged.Destinations = append(merged.Destinations, plan.Destinations...)
		merged.EarlyRoutes = append(merged.EarlyRoutes, plan.EarlyRoutes...)
		merged.Routes = append(merged.Routes, plan.Routes...)
	}
	return merged
}

// HTTPScope couples an interception scope with its routing effect. Requests
// are processed before routing unless the plugin declares that it preserves
// the target and cannot answer locally. Effects cannot expand the scope.
type HTTPScope struct {
	Scope
	PreserveRoute bool
}

// Plugin is a live runtime plugin instance. Capabilities (HTTPPlugin, DNSPlugin,
// DNSUpstreamCache, DNSObserver, DNSResolver, DNSAddressPolicy, Worker, Reporter,
// ActionHandler, HTTPExplainer, DNSExplainer, DNSCacheExplainer, io.Closer) are
// discovered by interface assertion.
type Plugin any

// HTTPPlugin is optional. DNS-only and routing-only plugins need no HTTP handler.
type HTTPPlugin interface {
	Wrap(Flow, Handler) Handler
}

// Worker runs once after activation; errors are logged. It must honor ctx
// cancellation and join its goroutines before returning.
type Worker interface {
	Run(ctx context.Context) error
}

type Spec struct {
	ID, Type string
	Config   *config_parser.Section
}

// Definition is the compile-time entry point exported as `var Plugin plugin.Definition`.
// Commands is optional and must not initialize runtime resources or perform I/O.
type Definition struct {
	// Configure parses and validates Spec.Config without I/O, workers or
	// mutations to Spec.Config.
	Configure func(Spec) (Configured, error)
	// Commands optionally registers CLI subcommands mounted under `dae plugins <type>`.
	Commands plugincli.CommandBuilder
}

// Configured holds validated, immutable plugin configuration (no I/O or live handles).
// A Configured value must select exactly one mode:
//   - Static mode: Build != nil and Prepare == nil (Plan declares all static effects).
//   - Resource mode: Prepare != nil, Build == nil, and Plan.IsZero() (Prepared declares Plan and Build).
type Configured struct {
	// Config holds the parsed, defaulted configuration used for reload-reuse comparison.
	Config any
	// Equal optionally compares Config against a previous generation's Config.
	// When nil, the host compares Config with reflect.DeepEqual.
	Equal func(other any) bool
	// Preflight optionally checks local runtime dependencies after all configuration
	// is valid, before kernel setup or resource loading.
	Preflight func(ctx context.Context) error
	// Plan declares static host effects in static mode (must be zero in resource mode).
	Plan Plan
	// Build constructs a live instance in static mode (must be nil in resource mode).
	Build func(ctx context.Context, services RuntimeServices) (Plugin, error)
	// Prepare loads and validates external inputs in resource mode (must be nil in static mode).
	Prepare func(ctx context.Context, services ResourceServices) (Prepared, error)
}

// Prepared holds validated, immutable external inputs (no workers, open handles,
// or retained preparation contexts).
type Prepared struct {
	// Key identifies all validated external inputs affecting the instance or Plan.
	Key string
	// Plan declares all static effects before Build runs.
	Plan Plan
	// Build constructs a live instance from the prepared inputs captured by this closure.
	Build func(ctx context.Context, services RuntimeServices) (Plugin, error)
	// Commit optionally publishes candidate-local metadata to target after the
	// candidate is accepted, including when Key is unchanged and target is reused.
	// It must be safe alongside requests/reports and perform no I/O.
	Commit func(target Plugin)
}

// ResourceServices is supplied during Configured.Prepare only.
// Callers must not retain HTTPClient or the preparation context after Prepare returns.
type ResourceServices struct {
	BaseDir          string
	ResourceCacheDir string
	Logger           *logrus.Entry
	HTTPClient       *http.Client
}

// NetworkLink is a host-independent summary of a network interface.
type NetworkLink struct {
	Index        int
	Name         string
	MasterIndex  int
	Flags        net.Flags
	HardwareAddr net.HardwareAddr
}

// InterfaceMonitor is a borrowed host event source. Plugins own NewScope results
// and close those scopes, never the monitor itself.
type InterfaceMonitor interface {
	NewScope() InterfaceScope
}

// InterfaceScope owns one plugin instance's interface subscriptions.
// Closing it unregisters callbacks and joins in-flight deliveries.
type InterfaceScope interface {
	NameByIndex(index int) string
	MatchingLinks(patterns []string) []NetworkLink
	RegisterSync(name string, initial func(NetworkLink) error, added, removed func(NetworkLink)) error
	RegisterWithPatternSync(pattern string, initial func(NetworkLink) error, added, removed func(NetworkLink)) error
	SetChangeCallback(func())
	SetResetCallback(func())
	Close() error
}

// SharedStates leases reload-independent state within one base directory, plugin
// type and instance. Keys must identify compatible state, including its storage
// path when configurable. The builder only allocates memory: it must not perform
// I/O or start workers. Restore persisted state lazily after activation instead.
//
// Each successful Acquire returns an idempotent release. Plugins must release
// every lease, including on factory failure, and must not call the state's Close
// directly. The last release closes the state; a failed Close must leave it usable
// for another lease and a later Close retry. Acquiring the same key waits for a
// pending build or Close, honoring ctx cancellation; unrelated keys do not wait.
// The host rejects new leases at shutdown and closes remaining states after all
// plugins have stopped. Standalone factories may use private state instead.
type SharedStates interface {
	Acquire(context.Context, string, func() (io.Closer, error)) (io.Closer, func() error, error)
}

// AcquireSharedState acquires a typed reload-independent state from states.
// When states is nil (e.g., standalone tests), it builds a private instance and
// returns its Close method as the release function.
func AcquireSharedState[T io.Closer](ctx context.Context, states SharedStates, key string, build func() (T, error)) (T, func() error, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, nil, err
	}
	if states == nil {
		value, err := build()
		if err != nil {
			return zero, nil, err
		}
		return value, value.Close, nil
	}
	raw, release, err := states.Acquire(ctx, key, func() (io.Closer, error) {
		return build()
	})
	if err != nil {
		return zero, nil, err
	}
	typed, ok := raw.(T)
	if !ok {
		return zero, nil, errors.Join(fmt.Errorf("plugin: shared state %q has type %T, want %T", key, raw, zero), release())
	}
	return typed, release, nil
}

// DeviceService provides host-verified identities and MITM-enabled devices across reloads.
// Identify returns a zero MAC for unverified direct clients; MITMEnabled returns a detached, deduplicated snapshot.
type DeviceService interface {
	Identify(context.Context, netip.Addr, [6]byte) [6]byte
	MITMEnabled(context.Context) ([][6]byte, error)
}

// GeoIPService provides concurrency-safe runtime IP geolocation and ASN lookups.
// A canceled context stops the caller from waiting for database initialization.
type GeoIPService interface {
	LookupCountry(ctx context.Context, addr netip.Addr) string
	LookupASN(ctx context.Context, addr netip.Addr) (uint32, string)
}

// RuntimeServices is provided by the host when constructing a live plugin instance.
// Logger is non-nil and includes plugin_instance. HTTPClient is the daemon's
// long-lived routed client for background Worker runs.
type RuntimeServices struct {
	BaseDir string
	// DataDir is a host-validated per-instance directory under BaseDir for
	// plugins managing custom disk files outside the 8 MiB Storage limit.
	// Empty when BaseDir is empty. Not created eagerly by the host.
	DataDir      string
	Logger       *logrus.Entry
	HTTPClient   *http.Client
	BodyMemory   *membuffer.Budget
	Storage      Storage
	SharedStates SharedStates
	Interfaces   InterfaceMonitor
	Devices      DeviceService
	GeoIP        GeoIPService
	Metrics      prometheus.Registerer
	// TLSKeyLog optionally returns an NSS TLS keylog writer for the named
	// leg (for example, "dns_upstream"). Returns nil when unavailable.
	TLSKeyLog func(leg string) io.Writer
}

// Reporter returns a JSON-serializable status snapshot, excluding configuration
// credentials. Explicit script output may be included as documented by the plugin.
type Reporter interface{ Report() any }
