// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"fmt"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

// Metadata is a side table: instruction layouts, jumps and kernel map values
// remain independent of source text and diagnostic requests.
type routingRuleMetadata struct {
	start, end uint32
	expression string
	sources    []api.DiagnosticSource
	owner      string
	section    string
}

// Conditional calls can share a physical jump, but not their source locations.
// Keys are logical instruction positions within one block or profile.
type routingUseSites map[uint32][]api.DiagnosticSource

func (sites routingUseSites) sourcesAt(pc uint32, rule routingRuleMetadata) []api.DiagnosticSource {
	if sources, ok := sites[pc]; ok {
		return sources
	}
	return rule.sources
}

type routingMatchMetadata struct {
	expression string
	function   string
	client     string
}

const maxDiagnosticDisplayParams = 8

func (b *RoutingMatcherBuilder) rememberMatch(index int, f *config_parser.Function) {
	if b.matchMetadata == nil {
		b.matchMetadata = make(map[uint32]routingMatchMetadata)
	}
	text := f.DisplayString(false, true, false, maxDiagnosticDisplayParams)
	meta := routingMatchMetadata{expression: text, function: f.Name}
	if f.Name == "client" && len(f.Params) == 1 {
		meta.client = f.Params[0].Val
	}
	b.matchMetadata[uint32(index)] = meta
}

func (b *RoutingMatcherBuilder) rememberRule(start uint32, rule *config_parser.RoutingRule, owner, section string) {
	if b.ruleMetadata == nil {
		b.ruleMetadata = make(map[uint32]routingRuleMetadata)
	}
	meta := routingRuleMetadata{start: start, end: uint32(len(b.rules)), owner: owner, section: section, sources: diagnosticSources(rule.Sources)}
	meta.expression = rule.DisplayString(false, true, maxDiagnosticDisplayParams)
	b.ruleMetadata[start] = meta
}

func diagnosticSources(sources []config_parser.RuleSource) []api.DiagnosticSource {
	var result []api.DiagnosticSource
	for _, source := range sources {
		result = append(result, api.DiagnosticSource{File: source.File, Line: source.Line, Column: source.Column, Expression: source.Expression})
	}
	return result
}

func (b *RoutingMatcherBuilder) rememberInactive(other *RoutingMatcherBuilder, owner string, blocks ...resolvedRoutingBlock) {
	// List a shared declaration once per owner, but keep distinct use sites.
	type declaration struct {
		instruction uint32
		site        *api.DiagnosticSource
	}
	seen := make(map[declaration]bool)
	for _, block := range blocks {
		var base uint32
		for _, span := range block.spans {
			for i := span.Start; i < span.End; i++ {
				metadata, ok := other.ruleMetadata[i]
				if !ok {
					continue
				}
				key := declaration{instruction: i}
				if site := block.useSites[base+i-span.Start]; len(site) != 0 {
					key.site = &site[0]
					metadata.sources = site
				}
				if !seen[key] {
					seen[key] = true
					metadata.owner = owner
					b.inactiveRules = append(b.inactiveRules, metadata)
				}
			}
			base += span.End - span.Start
		}
	}
}

func (m *RoutingMatcher) inactiveSteps(profile uint32, names map[uint8]string) []api.ExplainStep {
	var steps []api.ExplainStep
	for _, metadata := range m.inactiveRules {
		policy, _ := strings.CutPrefix(metadata.owner, "policy/")
		if policy == metadata.owner {
			policy = ""
		}
		steps = append(steps, api.ExplainStep{ID: fmt.Sprintf("inactive/%d", len(steps)), Parent: metadata.owner, Policy: policy, Section: metadata.section, Stage: "configuration", Expression: metadata.expression, Sources: metadata.sources, Status: "inactive", Match: "unknown", Reason: "not_bound_to_active_policy"})
	}
	for _, other := range m.profileInfo {
		if other.ID == profile {
			continue
		}
		var base uint32
		for _, span := range other.Spans {
			spanBase := base
			base += span.End - span.Start
			if span.Global {
				continue
			}
			for i := span.Start; i < span.End; i++ {
				metadata, exists := m.ruleMetadata[i]
				if !exists {
					continue
				}
				step := api.ExplainStep{ID: fmt.Sprintf("inactive/%d", len(steps)), Parent: profileName(other), Policy: profileName(other), Section: metadata.section, Stage: "configuration", Expression: metadata.expression, Sources: other.useSites.sourcesAt(spanBase+i-span.Start, metadata), Status: "inactive", Match: "unknown", Reason: "different_ingress_policy"}
				if metadata.end > i {
					step.Outbound = names[m.matches[metadata.end-1].Outbound]
				}
				steps = append(steps, step)
			}
		}
	}
	return steps
}
