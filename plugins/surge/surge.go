// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/daeuniverse/dae/pkg/membuffer"
	"github.com/daeuniverse/dae/plugins/surge/internal/jq"
	log "github.com/sirupsen/logrus"
)

type EngineOptions struct {
	InstanceID   string
	Modules      []*Module
	HTTPPolicies []string
	HTTPClient   *http.Client

	// BodyMemory is supplied by the host, shared across instances and reloads.
	BodyMemory           *membuffer.Budget
	Runtime              *Runtime
	Devices              plugin.DeviceService
	IsolateLAN           bool
	MaxBodySize          int64
	MaxConcurrentScripts int
	ScriptTimeout        time.Duration
	Logger               *log.Entry
}

type connHeaderRewrite struct {
	module string
	index  int
	rule   *HeaderRewrite
}

type connBodyRewrite struct {
	module string
	index  int
	rule   *BodyRewrite
}

type connScript struct {
	module *Module
	script *Script
}

type connRules struct {
	reqBodies  []connBodyRewrite
	respBodies []connBodyRewrite
}

const (
	hasReqHeaders uint8 = 1 << iota
	hasRespHeaders
	hasURLRewrites
	hasMapLocals
	hasReqBodies
	hasRespBodies
	hasReqScripts
	hasRespScripts
)

type moduleRuleIndex struct {
	module      *Module
	reqHeaders  []connHeaderRewrite
	respHeaders []connHeaderRewrite
	bodyRules   connRules
	reqScripts  []connScript
	respScripts []connScript
	flags       uint8
}

var (
	emptyConnRules   connRules
	emptyModuleRules = []*moduleRuleIndex{}
)

func buildModuleRuleIndex(m *Module) *moduleRuleIndex {
	idx := &moduleRuleIndex{module: m}
	for i := range m.HeaderRewrites {
		rule := &m.HeaderRewrites[i]
		entry := connHeaderRewrite{module: m.Name, index: i + 1, rule: rule}
		if rule.Type == "http-request" {
			idx.reqHeaders = append(idx.reqHeaders, entry)
		} else if rule.Type == "http-response" {
			idx.respHeaders = append(idx.respHeaders, entry)
		}
	}
	for i := range m.BodyRewrites {
		rule := &m.BodyRewrites[i]
		entry := connBodyRewrite{module: m.Name, index: i + 1, rule: rule}
		if rule.Type == "http-request" {
			idx.bodyRules.reqBodies = append(idx.bodyRules.reqBodies, entry)
		} else if rule.Type == "http-response" {
			idx.bodyRules.respBodies = append(idx.bodyRules.respBodies, entry)
		}
	}
	for i := range m.Scripts {
		s := &m.Scripts[i]
		if s.Type == "http-request" {
			idx.reqScripts = append(idx.reqScripts, connScript{module: m, script: s})
		} else if s.Type == "http-response" {
			idx.respScripts = append(idx.respScripts, connScript{module: m, script: s})
		}
	}
	if len(idx.reqHeaders) != 0 {
		idx.flags |= hasReqHeaders
	}
	if len(idx.respHeaders) != 0 {
		idx.flags |= hasRespHeaders
	}
	if len(idx.bodyRules.reqBodies) != 0 {
		idx.flags |= hasReqBodies
	}
	if len(idx.bodyRules.respBodies) != 0 {
		idx.flags |= hasRespBodies
	}
	if len(idx.reqScripts) != 0 {
		idx.flags |= hasReqScripts
	}
	if len(idx.respScripts) != 0 {
		idx.flags |= hasRespScripts
	}
	return idx
}

func buildModuleRuleIndexes(modules []*Module) []*moduleRuleIndex {
	if len(modules) == 0 {
		return nil
	}
	indexes := make([]*moduleRuleIndex, len(modules))
	for i, m := range modules {
		indexes[i] = buildModuleRuleIndex(m)
	}
	return indexes
}

func moduleRuleFlags(indexes []*moduleRuleIndex) uint8 {
	var flags uint8
	for _, idx := range indexes {
		flags |= idx.flags
		if len(idx.module.URLRewrites) != 0 {
			flags |= hasURLRewrites
		}
		if len(idx.module.MapLocals) != 0 {
			flags |= hasMapLocals
		}
	}
	return flags
}

func (e *Engine) activeModuleRules() ([]*moduleRuleIndex, uint8) {
	if e.conn != nil {
		return e.conn, e.connFlags
	}
	indexes := buildModuleRuleIndexes(e.options.Modules)
	return indexes, moduleRuleFlags(indexes)
}

func (e *Engine) activeConnRules() *connRules {
	if e.conn != nil {
		var single *moduleRuleIndex
		count := 0
		for _, idx := range e.conn {
			if len(idx.bodyRules.reqBodies) != 0 || len(idx.bodyRules.respBodies) != 0 {
				single = idx
				count++
			}
		}
		if count == 0 {
			return &emptyConnRules
		}
		if count == 1 {
			return &single.bodyRules
		}
		combined := &connRules{}
		for _, idx := range e.conn {
			combined.reqBodies = append(combined.reqBodies, idx.bodyRules.reqBodies...)
			combined.respBodies = append(combined.respBodies, idx.bodyRules.respBodies...)
		}
		return combined
	}
	if len(e.options.Modules) == 0 {
		return &emptyConnRules
	}
	r := &connRules{}
	for _, m := range e.options.Modules {
		for i := range m.BodyRewrites {
			rule := &m.BodyRewrites[i]
			entry := connBodyRewrite{module: m.Name, index: i + 1, rule: rule}
			if rule.Type == "http-request" {
				r.reqBodies = append(r.reqBodies, entry)
			} else if rule.Type == "http-response" {
				r.respBodies = append(r.respBodies, entry)
			}
		}
	}
	return r
}

// Engine applies module rules to intercepted traffic and runs background script tasks.
// Client selection and outbound routing are supplied by the host.
// Engines must be initialized with NewEngine.
type Engine struct {
	options        EngineOptions
	slots          chan struct{}
	releaseSlot    func()
	moduleRules    []*moduleRuleIndex
	conn           []*moduleRuleIndex
	connFlags      uint8
	dnsIndex       *dnsHostIndex
	metrics        *engineMetrics
	tasks          *taskRunner
	dnsCache       *dnsScriptCache
	resourceStatus *atomic.Pointer[resourceStatus]
	releaseJQ      func() error
}

func NewEngine(o EngineOptions) (*Engine, error) {
	return newEngine(context.Background(), o)
}

func prepareModuleScopes(modules []*Module) ([]*Module, error) {
	prepared := slices.Clone(modules)
	for i, module := range modules {
		if module.regexRules() > maxModuleRegexRules {
			return nil, fmt.Errorf("surge: module exceeds %d regular expression rules", maxModuleRegexRules)
		}
		if module.scope != nil {
			continue
		}
		scope, err := moduleScope(module.Hostnames)
		if err != nil {
			return nil, err
		}
		copy := *module
		copy.scope = &scope
		prepared[i] = &copy
	}
	return prepared, nil
}

func newEngine(ctx context.Context, o EngineOptions) (_ *Engine, err error) {
	o.Modules, err = prepareModuleScopes(o.Modules)
	if err != nil {
		return nil, err
	}
	for _, module := range o.Modules {
		if len(module.Scripts)+len(module.TaskScripts) != 0 && o.Runtime == nil {
			return nil, errors.New("surge: scripts require a JavaScript runtime")
		}
	}
	if o.MaxBodySize <= 0 || o.MaxConcurrentScripts <= 0 || o.ScriptTimeout <= 0 {
		return nil, errors.New("surge: positive body, concurrency and timeout limits are required")
	}
	if o.BodyMemory == nil {
		return nil, errors.New("surge: body memory budget is required")
	}
	e := &Engine{options: o, slots: make(chan struct{}, o.MaxConcurrentScripts), dnsCache: newDNSScriptCache()}
	e.releaseSlot = func() { <-e.slots }
	defer func() {
		if err != nil && e.releaseJQ != nil {
			err = errors.Join(err, e.releaseJQ())
		}
	}()
	for _, module := range o.Modules {
		if slices.ContainsFunc(module.BodyRewrites, func(rule BodyRewrite) bool { return rule.expression != "" }) {
			pool, release, err := jq.Acquire()
			if err != nil {
				return nil, err
			}
			e.releaseJQ = release
			e.options.Modules, err = prepareBodyRewrites(ctx, o.Modules, pool)
			if err != nil {
				return nil, err
			}
			break
		}
	}
	e.moduleRules = buildModuleRuleIndexes(e.options.Modules)
	e.dnsIndex = buildDNSHostIndex(e.options.Modules)
	e.resourceStatus = new(atomic.Pointer[resourceStatus])
	e.commitResources(e.options.Modules)
	e.tasks, err = newTaskRunner(e)
	if err != nil {
		return nil, err
	}
	e.metrics = newEngineMetrics(e)
	return e, nil
}

// Close releases the runtime after the host has drained scripts and workers.
func (e *Engine) Close() error {
	var err error
	if e.releaseJQ != nil {
		err = e.releaseJQ()
	}
	return errors.Join(err, e.options.Runtime.Close())
}

func prepareBodyRewrites(parent context.Context, modules []*Module, pool *jq.Pool) ([]*Module, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	prepared := make([]*Module, 0, len(modules))
	for _, module := range modules {
		copy := *module
		copy.BodyRewrites = nil
		copy.Warnings = slices.Clone(module.Warnings)
		for _, rule := range module.BodyRewrites {
			if rule.expression != "" {
				if err := pool.Validate(ctx, rule.expression); err != nil {
					if !errors.Is(err, jq.ErrExpression) {
						return nil, err
					}
					copy.Warnings = append(copy.Warnings, fmt.Sprintf("invalid Body Rewrite jq expression for %q is ignored: %v", rule.Pattern, err))
					continue
				}
				rule.jq = pool
			}
			copy.BodyRewrites = append(copy.BodyRewrites, rule)
		}
		prepared = append(prepared, &copy)
	}
	return prepared, nil
}

// forConnection fixes HTTP processing to modules that allow the intercepted
// destination. Rewrites cannot activate a different module by changing URL or
// Host. The connection shares the engine's runtime, concurrency limit, and
// prebuilt immutable per-module rule indices.
func (e *Engine) forConnection(host string, port uint16) *Engine {
	scoped := *e
	source := e.moduleRules
	if len(source) != len(e.options.Modules) {
		source = buildModuleRuleIndexes(e.options.Modules)
	}
	n := len(source)
	if n == 0 {
		scoped.options.Modules = nil
		scoped.conn = emptyModuleRules
		scoped.connFlags = 0
		return &scoped
	}
	var (
		first, last = -1, -1
		contiguous  = true
		flags       uint8
		matchedMods []*Module
		matchedIdx  []*moduleRuleIndex
	)
	for i, idx := range source {
		m := idx.module
		if !m.matchConnection(host, port) {
			continue
		}
		flags |= idx.flags
		if len(m.URLRewrites) != 0 {
			flags |= hasURLRewrites
		}
		if len(m.MapLocals) != 0 {
			flags |= hasMapLocals
		}
		if first < 0 {
			first, last = i, i
		} else if contiguous && i == last+1 {
			last = i
		} else {
			if contiguous {
				contiguous = false
				matchedMods = make([]*Module, 0, n)
				matchedMods = append(matchedMods, e.options.Modules[first:last+1]...)
				matchedIdx = make([]*moduleRuleIndex, 0, n)
				matchedIdx = append(matchedIdx, source[first:last+1]...)
			}
			matchedMods = append(matchedMods, m)
			matchedIdx = append(matchedIdx, idx)
		}
	}
	if first < 0 {
		scoped.options.Modules = nil
		scoped.conn = emptyModuleRules
	} else if contiguous {
		scoped.options.Modules = e.options.Modules[first : last+1 : last+1]
		scoped.conn = source[first : last+1 : last+1]
	} else {
		scoped.options.Modules = matchedMods
		scoped.conn = matchedIdx
	}
	scoped.connFlags = flags
	return &scoped
}

func modulePlan(httpPolicies []string, modules []*Module) plugin.Plan {
	plan := plugin.Plan{RequiredOutbounds: httpPolicies}
	for _, module := range modules {
		if len(module.DNSHosts) != 0 {
			plan.DNS = append(plan.DNS, plugin.DNSScope{})
		}
		if len(module.Hostnames) > 0 {
			scope := *module.scope
			// Scripts may issue requests or replace URLs; rewrites and Map Local
			// may finish the request without any upstream connection at all.
			plan.HTTP = append(plan.HTTP, plugin.HTTPScope{
				Scope: scope, PreserveRoute: len(module.Scripts) == 0 && len(module.URLRewrites) == 0 && len(module.MapLocals) == 0,
			})
		}
		plan.Destinations = append(plan.Destinations, module.Hosts...)
		for _, rule := range module.Rules {
			policy := "block"
			if rule.Policy == "DIRECT" {
				policy = "direct"
			}
			for _, clause := range rule.RoutingClauses() {
				fns := make([]*config_parser.Function, 0, len(clause))
				for _, predicate := range clause {
					key, value := predicate.DomainParameter()
					fns = append(fns, &config_parser.Function{Name: "domain", Not: predicate.Not, Params: []*config_parser.Param{{Key: key, Val: value}}})
				}
				r := plugin.FunctionRule(policy, fns...)
				r.Sources = []config_parser.RuleSource{{File: module.source, Expression: module.Name + ": " + r.String(false, false, true)}}
				if rule.PreMatching {
					plan.EarlyRoutes = append(plan.EarlyRoutes, r)
				} else {
					plan.Routes = append(plan.Routes, r)
				}
			}
		}
	}
	return plan
}

func (e *Engine) Wrap(flow plugin.Flow, next plugin.Handler) plugin.Handler {
	e = e.forConnection(flow.Host, flow.Port)
	return func(exchange *plugin.Exchange) (response *plugin.Response, err error) {
		request := exchange.Request
		r := request.Head
		ctx := r.Context()
		if _, ok := ctx.Value(scriptScopeKey{}).(func(context.Context) ScriptScope); !ok {
			// Resolve once using the first isolated script's execution deadline.
			var once sync.Once
			var scope ScriptScope
			identify := func(ctx context.Context) ScriptScope {
				once.Do(func() {
					scope = e.identifyScope(ctx, flow.SourceOrigin, flow.Source.Addr(), flow.SourceMAC)
				})
				return scope
			}
			request.WithContext(context.WithValue(ctx, scriptScopeKey{}, identify))
		}
		e.traceRequest(r, "request_begin", "protocol", r.Proto)
		response, err = e.processRequest(exchange)
		if err != nil {
			e.logRequest(r, "Surge request rewrite failed", err)
		}
		if err == nil && response != nil {
			e.traceRequest(r, "response_local", "status", response.Head.StatusCode)
			return response, nil
		}
		if err == nil {
			e.traceRequest(r, "request_forward")
			response, err = next(exchange)
			if err == nil {
				e.traceRequest(r, "upstream_response", "status", response.Head.StatusCode)
				err = e.processResponse(request, exchange.Client, response)
				if err != nil {
					e.logRequest(r, "Surge response rewrite failed", err)
				}
				if err != nil {
					_ = response.Close()
					response = nil
				}
			}
		}
		if errors.Is(err, errScriptAbort) {
			err = plugin.ErrAbort
		} else if errors.Is(err, membuffer.ErrTooLarge) {
			err = &plugin.HTTPError{Status: http.StatusRequestEntityTooLarge, Err: err}
		}
		if err != nil {
			e.traceRequest(r, "request_failed", "reason", traceErrorReason(err))
		}
		return response, err
	}
}
