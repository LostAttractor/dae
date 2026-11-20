// SPDX-License-Identifier: AGPL-3.0-only

package plugin

import (
	"context"
	"sync"

	"github.com/daeuniverse/dae/api"
	dns "github.com/miekg/dns"
)

// HTTPExplainer is an optional pure capability explaining HTTP middleware
// behavior without performing network I/O, invoking scripts, or mutating state.
type HTTPExplainer interface {
	ExplainHTTP(ctx context.Context, req HTTPExplainRequest) HTTPExplanation
}

// DNSExplainer is an optional pure capability explaining DNS middleware
// behavior without performing network I/O, invoking scripts, or mutating state.
type DNSExplainer interface {
	ExplainDNS(ctx context.Context, req DNSExplainRequest) DNSExplanation
}

// DNSCacheExplainer is an optional pure capability explaining raw upstream DNS
// cache lookup without mutating LRU state or counters.
type DNSCacheExplainer interface {
	ExplainDNSCache(ctx context.Context, req DNSCacheExplainRequest) DNSCacheExplanation
}

type HTTPExplainRequest struct {
	Flow    api.DiagnosticFlow
	Context api.DiagnosticContext
	Samples *DiagnosticSamples
}

type HTTPExplanation struct {
	Steps    []api.ExplainStep
	Complete bool
	Terminal bool
	// HTTP carries a private copy of declarative HTTP transformations.
	HTTP *api.DiagnosticHTTP
}

type DNSExplainRequest struct {
	Query   DNSRequest
	Flow    api.DiagnosticFlow
	DNS     *api.DiagnosticDNS
	Context api.DiagnosticContext
	Samples *DiagnosticSamples
}

type DNSExplanation struct {
	Steps    []api.ExplainStep
	Complete bool
	Terminal bool
	// Response carries a local terminal DNS reply (private copy) when Terminal is true,
	// or a declarative query rewrite when Terminal is false.
	Response *dns.Msg
	// NextQuery optionally overrides the query reaching subsequent DNS middleware
	// and the raw upstream boundary.
	NextQuery *DNSRequest
	// Dials are possible first transport attempts owned by this middleware.
	// Multiple entries remain candidates, never an invented race winner.
	Dials []DiagnosticDial
}

type DNSCacheExplainRequest struct {
	Query   DNSRequest
	Context api.DiagnosticContext
	Samples *DiagnosticSamples
}

type DNSCacheExplanation struct {
	Steps    []api.ExplainStep
	Complete bool
	// CacheHit describes a raw upstream answer, not a final policy response.
	CacheHit bool
}

type DiagnosticDial struct {
	Protocol string
	Endpoint string // Full DNS resolver identity when known, including HTTP path/query.
	Target   api.DiagnosticTarget
}

// DiagnosticSamples pins non-mutating observations for one explanation and its
// comparisons. Keys must be comparable and include the plugin instance.
type DiagnosticSamples struct {
	mu     sync.Mutex
	values map[any]any
}

// NewDiagnosticSamples creates a sample cache for one diagnostic session.
func NewDiagnosticSamples() *DiagnosticSamples {
	return &DiagnosticSamples{values: make(map[any]any)}
}

// Sample reads and memoizes one immutable observation by key. A nil receiver
// still calls read once for standalone invocations.
func (s *DiagnosticSamples) Sample[T any](key any, read func() T) T {
	if s == nil {
		return read()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values == nil {
		s.values = make(map[any]any)
	}
	if value, ok := s.values[key]; ok {
		return value.(T)
	}
	value := read()
	s.values[key] = value
	return value
}
