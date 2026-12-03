// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"fmt"
	"slices"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

// A shared fragment has one physical capture program and one exact target
// program. Policies reference it in their own order; neither implies global scope.
type destinationFragment struct {
	rules          routing.DestinationRewrites
	owner, section string
}

type resolvedFlowBlock struct {
	capture, controls resolvedRoutingBlock
	destinations      []*destinationFragment
}

func (b *resolvedFlowBlock) append(other resolvedFlowBlock, sources []api.DiagnosticSource) error {
	if err := b.capture.appendUse(other.capture, sources); err != nil {
		return err
	}
	if err := b.controls.appendUse(other.controls, sources); err != nil {
		return err
	}
	b.destinations = append(b.destinations, other.destinations...)
	return nil
}

// Only system bypass and plugin declarations are implicitly shared. Handwritten
// rules enter through resolveFlowStatements for the selected policy.
type sharedRoutingPrograms struct {
	bypass, request, http, inspect, early, late routingSpan
	destinations                                resolvedFlowBlock
}

func (c *routingCompiler) compileShared(p *preparedRules) error {
	b := c.builder
	start := uint32(len(b.rules))
	b.compileAPIBypass(p)
	c.shared.bypass = routingSpan{Start: start, End: uint32(len(b.rules)), Phase: routingPhaseIngress, Global: true}
	var err error
	c.shared.destinations, err = c.compileDestinations(p.destinations, "destination", "", true)
	if err != nil {
		return err
	}
	if p.capture != nil {
		c.shared.request, err = c.compileHTTPCapture(p.capture.requestRouting, captureHTTP|captureHTTPRequest, routingPhaseIngress)
		if err != nil {
			return err
		}
		c.shared.http, err = c.compileHTTPCapture(p.capture.http, captureHTTP, routingPhaseFlow)
		if err != nil {
			return err
		}
		if p.capture.inspect {
			c.shared.inspect = c.compileInspectCapture()
		}
	}
	c.shared.early, err = c.compileRuleBatch(p.earlyRoutes, "plugin_early")
	if err != nil {
		return err
	}
	c.shared.early.Global = true
	c.shared.late, err = c.compileRuleBatch(p.lateRoutes, "plugin_late")
	c.shared.late.Global = true
	return err
}

// Inspect admits only candidates in its own destination/port table before checking client policy.
func (c *routingCompiler) compileInspectCapture() routingSpan {
	c.builder.inspectCapture = true
	start := uint32(len(c.builder.rules))
	c.builder.rules = append(c.builder.rules,
		bpfMatchSet{Type: uint8(consts.MatchType_HTTPInspect), Action: uint8(consts.MatchActionAnd)},
		bpfMatchSet{Type: uint8(consts.MatchType_HTTPClient), Action: uint8(consts.MatchActionCapture), Flags: captureHTTP << matchCaptureShift},
	)
	rule := &config_parser.RoutingRule{
		Outbound: config_parser.Function{Name: "capture", Params: []*config_parser.Param{{Val: "http_inspect"}}},
	}
	c.builder.rememberRule(start, rule, "flow_control", "")
	return routingSpan{Start: start, End: uint32(len(c.builder.rules)), Phase: routingPhaseFlow, Global: true}
}

func (c *routingCompiler) compileHTTPCapture(scopes []plugin.Scope, flags uint8, phase routingPhase) (routingSpan, error) {
	start := uint32(len(c.builder.rules))
	predicates := mitmCapturePredicates(scopes)
	if len(predicates) == 0 {
		return routingSpan{}, nil
	}
	// Each block checks client admission before any scope predicates. The relative
	// jump remains valid when profiles share or reorder physical fragments.
	c.builder.rules = append(c.builder.rules, bpfMatchSet{Type: uint8(consts.MatchType_HTTPClient)})
	name := "http"
	if flags&captureHTTPRequest != 0 {
		name = "http_request"
	}
	for _, predicate := range predicates {
		rule := &config_parser.RoutingRule{AndFunctions: predicate, Outbound: config_parser.Function{Name: "capture", Params: []*config_parser.Param{{Val: name}}}}
		if err := c.builder.applyFlowEffect(rule, consts.MatchActionCapture, flags, "flow_control", ""); err != nil {
			return routingSpan{}, fmt.Errorf("HTTP capture: %w", err)
		}
	}
	end := uint32(len(c.builder.rules))
	c.builder.setConditionalJump(start, int(end-start-1))
	return routingSpan{Start: start, End: end, Phase: phase, Global: true}, nil
}

func (b *RoutingMatcherBuilder) applyFlowEffect(rule *config_parser.RoutingRule, action consts.MatchAction, flags uint8, owner, section string) error {
	start := uint32(len(b.rules))
	if err := b.rulesBuilder.ApplyPredicate(rule.AndFunctions, &routing.Outbound{Name: "direct"}); err != nil {
		return err
	}
	tail := &b.rules[len(b.rules)-1]
	tail.Action = uint8(action)
	tail.Flags |= flags << matchCaptureShift
	b.rememberRule(start, rule, owner, section)
	return nil
}

func (c *routingCompiler) compileDestinations(rules routing.DestinationRewrites, owner, section string, global bool) (resolvedFlowBlock, error) {
	var block resolvedFlowBlock
	if len(rules) == 0 {
		return block, nil
	}
	start := uint32(len(c.builder.rules))
	for _, rule := range rules {
		if err := c.builder.applyFlowEffect(destinationDiagnosticRule(rule), consts.MatchActionCapture, captureDestination, owner, section); err != nil {
			return block, fmt.Errorf("destination capture: %w", err)
		}
	}
	if err := block.capture.appendSpan(routingSpan{Start: start, End: uint32(len(c.builder.rules)), Phase: routingPhaseIngress, Global: global}); err != nil {
		return block, err
	}
	fragment := &destinationFragment{rules: rules, owner: owner, section: section}
	block.destinations = []*destinationFragment{fragment}
	return block, nil
}

func (c *routingCompiler) compileFlowBatch(rules []*config_parser.RoutingRule, owner string) (resolvedFlowBlock, error) {
	plan, err := (config.Rules{Rules: rules}).Plan()
	if err != nil {
		return resolvedFlowBlock{}, err
	}
	block, err := c.compileDestinations(plan.Destinations, owner, "rules", false)
	if err != nil {
		return block, err
	}
	start := uint32(len(c.builder.rules))
	for _, rule := range plan.Controls {
		metadata := &config_parser.RoutingRule{AndFunctions: rule.Filter, Outbound: config_parser.Function{Name: diagnosticAction(uint8(rule.Action))}, Sources: rule.Sources}
		if err := c.builder.applyFlowEffect(metadata, rule.Action, 0, owner, "rules"); err != nil {
			return block, err
		}
	}
	if len(c.builder.rules) > consts.MaxMatchSetLen {
		return block, fmt.Errorf("too many physical routing match sets: %d > %d", len(c.builder.rules), consts.MaxMatchSetLen)
	}
	err = block.controls.appendSpan(routingSpan{Start: start, End: uint32(len(c.builder.rules)), Phase: routingPhaseFlow})
	return block, err
}

func (c *routingCompiler) flowProgram() ruleSetCompiler[resolvedFlowBlock] {
	return ruleSetCompiler[resolvedFlowBlock]{
		kind: "flow", cache: c.flows, compile: c.compileFlowBatch,
		condition: c.conditionalFlowBlock, append: (*resolvedFlowBlock).append,
	}
}

func (c *routingCompiler) resolveFlowSet(name string, condition []*config_parser.Function) (resolvedFlowBlock, error) {
	return c.resolveRuleSet(c.flowProgram(), name, condition)
}

func (c *routingCompiler) resolveFlowStatements(name string, statements []config.RoutingStatement) (resolvedFlowBlock, error) {
	return c.resolveBlockStatements(c.flowProgram(), name, statements)
}

// Exact destination programs are appended after the entire kernel pool. Shared
// fragments compile once; each profile receives its ordered predicate references.
func (c *routingCompiler) finish() error {
	b := c.builder
	b.routing.end = len(b.rules)
	b.kernelLpmLen = len(b.simulatedLpmTries)
	compiled := make(map[*destinationFragment][]destinationPredicate)
	for i := range b.profiles {
		profile := &b.profiles[i]
		for _, fragment := range c.profileDestinations[profile.ID] {
			predicates, ok := compiled[fragment]
			if !ok {
				var err error
				predicates, err = b.addDestinationPredicates(fragment.rules, fragment.owner, fragment.section)
				if err != nil {
					return err
				}
				compiled[fragment] = predicates
			}
			profile.Destination.predicates = append(profile.Destination.predicates, predicates...)
		}
	}
	return b.validate()
}

// DNAT capture and controls execute in different phases and need independent
// entry conditions. Exact destination selection is a separate userspace program
// that retains the full filter against the original target.
func (c *routingCompiler) conditionalFlowBlock(body resolvedFlowBlock, condition []*config_parser.Function, name string) (resolvedFlowBlock, error) {
	var block resolvedFlowBlock
	var err error
	block.capture, err = c.builder.conditionalBlock(body.capture, condition, name)
	if err != nil {
		return block, err
	}
	block.controls, err = c.builder.conditionalBlock(body.controls, condition, name)
	if err != nil {
		return block, err
	}
	for _, fragment := range body.destinations {
		conditioned := *fragment
		conditioned.rules = slices.Clone(fragment.rules)
		for i := range conditioned.rules {
			conditioned.rules[i].Filter = slices.Concat(condition, conditioned.rules[i].Filter)
		}
		block.destinations = append(block.destinations, &conditioned)
	}
	return block, nil
}
