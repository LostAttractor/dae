// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/consts"
)

type routingExecution struct {
	steps []routingTraceStep // indexed by logical position, even for shared bytecode
	last  uint32
}

type routingTraceStep struct {
	visited, evaluated, noalive bool
}

// Capture mutable instruction/interface bindings and dynamic tries together.
// Published tries and source metadata are immutable; membership replaces tries.
func (m *RoutingMatcher) diagnosticSnapshot() *RoutingMatcher {
	copy := *m
	copy.routingState = m.routingState.snapshot()
	return &copy
}

func diagnosticAction(action uint8) string {
	switch consts.MatchAction(action) {
	case consts.MatchActionRoute:
		return "route"
	case consts.MatchActionMust:
		return "must"
	case consts.MatchActionBump:
		return "bump"
	case consts.MatchActionCapture:
		return "capture"
	case consts.MatchActionFlowEnd:
		return "flow_end"
	case consts.MatchActionConditionalJump:
		return "use"
	case consts.MatchActionMatch:
		return "destination"
	case consts.MatchActionMiss:
		return "destination_miss"
	}
	return "logical"
}

func diagnosticMatch(value predicateResult) string {
	switch value {
	case predicateMatch:
		return "match"
	case predicateUnknown:
		return "ambiguous"
	default:
		return "miss"
	}
}

func captureNames(flags uint8) []string {
	var names []string
	for _, bit := range []struct {
		mask uint8
		name string
	}{{captureHTTP, "http"}, {captureDestination, "destination"}, {captureHTTPRequest, "http_request"}, {captureDNS, "dns"}} {
		if flags&bit.mask != 0 {
			names = append(names, bit.name)
		}
	}
	return names
}

func profileName(profile routingProfile) string {
	if profile.Name == "" {
		return "default"
	}
	return profile.Name
}

func (m *RoutingMatcher) diagnosticProfile(id uint32) routingProfile {
	for _, profile := range m.profileInfo {
		if profile.ID == id || id == 0 && profile.ID == m.defaultProfileID {
			return profile
		}
	}
	return routingProfile{}
}

func (m *RoutingMatcher) diagnosticPolicy(input routingInput) string {
	return profileName(m.diagnosticProfile(input.profileID))
}

// Policy selection is independent of destination predicates and rule order.
// Without ingress context, the evaluator's provisional default is not evidence
// that another active policy is inapplicable.
func (m *RoutingMatcher) annotatePolicyMatches(steps []api.ExplainStep, profileID uint32, known bool) {
	selected := m.diagnosticPolicy(routingInput{profileID: profileID})
	for i := range steps {
		step := &steps[i]
		if step.Policy == "" {
			continue
		}
		step.PolicyMatch = "unknown"
		if step.Reason == "not_bound_to_active_policy" || known && step.Policy != selected {
			step.PolicyMatch = "miss"
		} else if known {
			step.PolicyMatch = "match"
		} else if step.Reason == "different_ingress_policy" {
			step.Status, step.Reason = "unknown", "missing_policy_context"
		}
	}
}

// unknownFields is diagnostic uncertainty, distinct from the kernel's MAYBE
// (shared-IP ambiguity). A known empty domain bitmap is a definite kernel miss.
func diagnosticField(kind consts.MatchType, input routingInput) (field, actual string) {
	switch kind {
	case consts.MatchType_HTTPClient:
		return "mitm_client_identity", "HTTP client admission"
	case consts.MatchType_HTTPInspect:
		return "mitm_inspect", "MITM inspect gate"
	case consts.MatchType_SourceIpSet:
		return "source_ip", input.src.Addr().String()
	case consts.MatchType_IpSet, consts.MatchType_IpVersion:
		return "destination.ip", input.dst.Addr().String()
	case consts.MatchType_Port:
		return "destination.port", strconv.Itoa(int(input.dst.Port()))
	case consts.MatchType_SourcePort:
		return "source_port", strconv.Itoa(int(input.src.Port()))
	case consts.MatchType_Mac:
		return "mac", net.HardwareAddr(input.mac[:]).String()
	case consts.MatchType_ProcessName:
		return "process_name", strings.TrimRight(string(input.processName[:]), "\x00")
	case consts.MatchType_APIIngress:
		return "ifindex", strconv.FormatUint(uint64(input.ifindex), 10)
	case consts.MatchType_IfIndex:
		return "ifindex", fmt.Sprintf("ifindex=%d physical_ifindex=%d", input.ifindex, input.physinif)
	case consts.MatchType_Dscp:
		return "dscp", strconv.Itoa(int(input.dscp))
	case consts.MatchType_DomainSet:
		if input.kernel {
			return "domain_mapping", "current kernel DNS-IP evidence"
		}
		return "hostname", input.domain
	case consts.MatchType_L4Proto:
		return "protocol", fmt.Sprint(input.l4proto)
	}
	return "", "always"
}

type diagnosticClause struct {
	condition api.ExplainCondition
	value     predicateResult
	unknown   bool
	missing   []string
}

func (m *RoutingMatcher) explainClause(predicates *routingPredicates, start, end uint32, trace []routingTraceStep, missing map[string]bool) (diagnosticClause, error) {
	clause := diagnosticClause{condition: api.ExplainCondition{Status: "supplementary"}}
	var actual []string
	for i := start; i <= end; i++ {
		match := &m.matches[i]
		metadata := m.matchMetadata[i]
		kind := consts.MatchType(match.Type)
		field, value := diagnosticField(kind, predicates.input)
		fieldUnknown := missing[field]
		if kind == consts.MatchType_IfIndex {
			index := binary.LittleEndian.Uint32(match.Value[:])
			knownHit := index != 0 && (!missing["ifindex"] && predicates.input.ifindex == index || !missing["physical_ifindex"] && predicates.input.physinif == index)
			fieldUnknown = (missing["ifindex"] || missing["physical_ifindex"]) && index != 0 && !knownHit
			if fieldUnknown && !missing["ifindex"] {
				field = "physical_ifindex"
			}
		}
		if i == start {
			clause.condition.Expression = metadata.expression
			clause.condition.Expected = metadata.expression
		}
		var result predicateResult
		if !fieldUnknown {
			var err error
			result, err = predicates.match(m, match)
			if err != nil {
				return clause, err
			}
			if kind == consts.MatchType_HTTPInspect && result == predicateMatch && predicates.input.kernelUDP() {
				field, fieldUnknown = "quic", true
			}
		}
		if fieldUnknown {
			clause.unknown = true
			clause.missing = append(clause.missing, field)
			actual = append(actual, field+" is unknown")
			continue
		}
		clause.value = max(clause.value, result)
		if kind == consts.MatchType_DomainSet && predicates.input.kernel {
			mapped := strings.Join(predicates.input.diagnosticDomains, ", ")
			if predicates.input.domainBitmap == nil {
				if mapped != "" {
					value = mapped + " (not resident in kernel domain map)"
				} else {
					value = "no resident domain-IP mapping"
				}
			} else if mapped != "" {
				value = mapped + " (DNS-IP mapping): " + diagnosticMatch(result)
			} else {
				value += ": " + diagnosticMatch(result)
			}
		}
		actual = append(actual, value)
	}
	if clause.value == predicateMatch {
		clause.unknown = false // A known OR hit decides the entire clause.
		clause.missing = nil
	}
	if m.matches[end].Flags&matchFlagNot != 0 {
		clause.value = predicateMatch - clause.value
	}
	clause.condition.Match = diagnosticMatch(clause.value)
	clause.condition.Reason = "predicate_" + clause.condition.Match
	if clause.unknown {
		clause.condition.Match, clause.condition.Reason = "unknown", "missing_context"
	}
	for _, step := range trace {
		if step.evaluated {
			clause.condition.Status = "evaluated"
			break
		}
		if step.visited {
			clause.condition.Status = "short_circuit"
		}
	}
	slices.Sort(actual)
	clause.condition.Actual = strings.Join(slices.Compact(actual), "; ")
	if clause.condition.Expression == "" {
		clause.condition.Expression, clause.condition.Expected = "fallback", "always"
		if m.matches[end].Type == uint8(consts.MatchType_HTTPClient) {
			clause.condition.Expression, clause.condition.Expected = "mitm.enabled", "allowed"
		} else if m.matches[end].Type == uint8(consts.MatchType_HTTPInspect) {
			clause.condition.Expression, clause.condition.Expected = "mitm.inspect", "enabled"
		}
	}
	return clause, nil
}

// Diagnostic scopes retain source context independently of runtime bytecode.
// The accumulated state lets nested blocks explain missing context and skips.
type diagnosticBlock struct {
	end                                   uint32
	knownMiss, ambiguous, unknown, denied bool
	reason                                string
	stepID                                string
	missing                               []string
	conditions                            []api.ExplainCondition
}

// explainSpans executes the production interpreter, then supplements its
// short-circuited predicates with independent analysis on the same snapshot.
// Supplemental results never feed back into the production decision.
func (m *RoutingMatcher) explainSpans(ctx context.Context, spans []routingSpan, input routingInput, missing map[string]bool, names map[uint8]string, stage string) (routingEvaluation, []api.ExplainStep, []string, string, error) {
	execution := new(routingExecution)
	evaluationInput := input
	evaluationInput.trace = execution
	evaluationInput.skipUDPInspect = input.kernelUDP()
	result, err := m.evaluateSpans(spans, evaluationInput)
	if err != nil {
		return result, nil, nil, "", err
	}
	predicates := routingPredicates{input: input, ipVersion: consts.IpVersionFromAddr(input.dst.Addr())}
	steps := make([]api.ExplainStep, 0)
	var required []string
	uncertain := false
	selectedID := ""
	occurrence := 0
	var blocks []diagnosticBlock
	var base uint32
	profile := m.diagnosticProfile(input.profileID)
	policy := profileName(profile)
	for _, span := range spans {
		spanBase := base
		base += span.End - span.Start
		if input.stage == routeAfterTarget && span.Phase == routingPhaseIngress {
			continue
		}
		start := span.Start
		for start < span.End {
			if err := ctx.Err(); err != nil {
				return result, nil, nil, "", err
			}
			position := spanBase + start - span.Start
			for len(blocks) != 0 && position >= blocks[len(blocks)-1].end {
				blocks = blocks[:len(blocks)-1]
			}
			var parent diagnosticBlock
			if len(blocks) != 0 {
				parent = blocks[len(blocks)-1]
			}
			end := start
			for end < span.End && (m.matches[end].Action == uint8(consts.MatchActionOr) || m.matches[end].Action == uint8(consts.MatchActionAnd)) {
				end++
			}
			if end >= span.End {
				return result, nil, nil, "", fmt.Errorf("unterminated diagnostic rule")
			}
			metadata := m.ruleMetadata[start]
			tail := m.matches[end]
			if tail.Action == uint8(consts.MatchActionConditionalJump) {
				metadata.sources = profile.useSites.sourcesAt(position, metadata)
			}
			tailPosition := position + (end - start)
			if tail.Action == uint8(consts.MatchActionMiss) {
				start = end + 1
				continue
			}
			origin := ""
			switch {
			case metadata.owner == "api_bypass" || metadata.owner == "flow_control" || tail.Action == uint8(consts.MatchActionFlowEnd):
				origin = "internal"
			case span.Global && (metadata.owner == "destination" || metadata.owner == "plugin_early" || metadata.owner == "plugin_late"):
				origin = "plugin"
			}
			step := api.ExplainStep{ID: fmt.Sprintf("%s/%d/%d", stage, occurrence, start), Parent: policy, Policy: policy, Section: metadata.section, Origin: origin, Stage: stage,
				Expression: metadata.expression, Sources: metadata.sources, Action: diagnosticAction(tail.Action), Status: "not_reached", Match: "match", Reason: "earlier_terminal_rule"}
			occurrence++
			if parent.stepID != "" {
				step.Parent = parent.stepID
			} else if metadata.owner != "" && metadata.owner != step.Parent {
				step.Parent += "/" + metadata.owner
			}
			if tail.Action == uint8(consts.MatchActionRoute) {
				step.Outbound, step.Mark = names[tail.Outbound], tail.Mark
			}
			if step.Expression == "" {
				step.Expression = step.Action
			}
			if parent.denied && !parent.unknown {
				step.Status, step.Match, step.Reason = "skipped", "unknown", parent.reason
				if tail.Action == uint8(consts.MatchActionConditionalJump) {
					httpAdmission := tail.Type == uint8(consts.MatchType_HTTPClient)
					blockStepID := parent.stepID
					if !httpAdmission {
						steps = append(steps, step)
						blockStepID = step.ID
					}
					blocks = append(blocks, diagnosticBlock{
						end: tailPosition + tail.Mark, denied: true, reason: parent.reason, stepID: blockStepID,
					})
				} else if tail.Action != uint8(consts.MatchActionFlowEnd) {
					steps = append(steps, step)
				}
				start = end + 1
				continue
			}
			ruleTrace := execution.steps[position : tailPosition+1]
			// Jumps from outside the rule can only enter at its first instruction.
			visited := ruleTrace[0].visited
			ruleMissing := slices.Clone(parent.missing)
			if parent.stepID == "" {
				step.Conditions = slices.Clone(parent.conditions)
			}
			knownMiss, ambiguous, unknown := parent.knownMiss, parent.ambiguous, parent.unknown
			for clauseStart := start; clauseStart <= end; {
				clauseEnd := clauseStart
				for clauseEnd < end && m.matches[clauseEnd].Action == uint8(consts.MatchActionOr) {
					clauseEnd++
				}
				clause, err := m.explainClause(&predicates, clauseStart, clauseEnd, ruleTrace[clauseStart-start:clauseEnd-start+1], missing)
				if err != nil {
					return result, nil, nil, "", err
				}
				if knownMiss && clause.condition.Status == "supplementary" {
					clause.condition.Status = "short_circuit"
				}
				step.Conditions = append(step.Conditions, clause.condition)
				unknown = unknown || clause.unknown
				knownMiss = knownMiss || !clause.unknown && clause.value == predicateMiss
				ambiguous = ambiguous || clause.value == predicateUnknown
				ruleMissing = append(ruleMissing, clause.missing...)
				clauseStart = clauseEnd + 1
			}
			switch {
			case knownMiss:
				step.Match = "miss"
			case unknown:
				step.Match = "unknown"
			case ambiguous:
				step.Match = "ambiguous"
			}
			if visited {
				step.Status, step.Reason = "evaluated", "predicate_"+step.Match
				if execution.steps[tailPosition].noalive {
					step.Status, step.Reason = "skipped", "outbound_unavailable"
				} else if tail.Action != uint8(consts.MatchActionConditionalJump) && execution.last == tailPosition && step.Match != "miss" {
					step.Status, step.Reason = "selected", "terminal_decision"
					if step.Match == "ambiguous" {
						step.Reason = "ambiguous_handoff"
					}
					selectedID = step.ID
				}
			}
			if tail.Action == uint8(consts.MatchActionConditionalJump) {
				reason := "condition_not_matched"
				httpAdmission := tail.Type == uint8(consts.MatchType_HTTPClient)
				if httpAdmission {
					reason = "client_not_allowed"
				}
				blockStepID := parent.stepID
				var blockConditions []api.ExplainCondition
				if httpAdmission {
					blockConditions = step.Conditions
				} else {
					blockStepID = step.ID
					steps = append(steps, step)
				}
				blocks = append(blocks, diagnosticBlock{
					end: tailPosition + tail.Mark, knownMiss: knownMiss, ambiguous: ambiguous, unknown: unknown,
					denied: parent.denied || visited && (knownMiss || unknown), reason: reason, stepID: blockStepID,
					missing: ruleMissing, conditions: blockConditions,
				})
				start = end + 1
				continue
			}
			if (visited || parent.denied || uncertain) && !knownMiss && unknown {
				if tail.Flags&matchFlagSkipNoalive != 0 && m.outboundUsable != nil && !m.outboundUsable(tail.Outbound, input.l4proto, predicates.ipVersion) {
					step.Status, step.Reason = "skipped", "outbound_unavailable"
				} else {
					required = append(required, ruleMissing...)
					uncertain = true
				}
			}
			if uncertain {
				step.Status, step.Reason = "conditional", "missing_context"
			}
			if tail.Action == uint8(consts.MatchActionFlowEnd) {
				if step.Status != "selected" {
					start = end + 1
					continue
				}
				step.Expression = "flow rules -> userspace handoff"
				step.Reason = "flow_control_handoff"
			}
			steps = append(steps, step)
			start = end + 1
		}
	}
	slices.Sort(required)
	return result, steps, slices.Compact(required), selectedID, nil
}

func cloneMissing(missing map[string]bool) map[string]bool { return maps.Clone(missing) }

// Interface predicates encode dynamic ifindices. This lookup uses their exact
// published values; it never guesses a physical ingress from an IP route.
func (m *RoutingMatcher) profileForInterface(index uint32) uint32 {
	for _, profile := range m.profileInfo {
		for _, name := range profile.InterfaceNames {
			iface, err := net.InterfaceByName(name)
			if err == nil && uint32(iface.Index) == index {
				return profile.ID
			}
		}
	}
	return m.defaultProfileID
}

func diagnosticAddress(text string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("expected an unzoned IP address: %q", text)
	}
	return ip.Unmap(), nil
}

func (m *RoutingMatcher) clientAt(index uint32) string {
	if meta := m.matchMetadata[index]; meta.client != "" {
		return meta.client
	}
	return ""
}

func (m *RoutingMatcher) clientSlot(index uint32) int {
	return int(binary.LittleEndian.Uint32(m.matches[index].Value[:]))
}
