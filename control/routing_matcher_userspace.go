/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/network"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/component/routing/domain_matcher"
	"github.com/daeuniverse/dae/internal/routingabi"
	"github.com/daeuniverse/dae/pkg/trie"
)

type RoutingMatcher struct {
	*routingState
	ifmgr                *network.InterfaceScope
	interfaceRulePatches []routingInterfaceRulePatch
	defaultProfileID     uint32
	profiles             map[uint32][]routingSpan
	destinations         map[uint32]DestinationProgram
	domainMatcher        routing.DomainMatcher // All domain matchSets use one DomainMatcher.
	domainSets           []routing.DomainSet   // Immutable inputs for reuse during preparation.

	// outboundUsable reports whether an outbound group can serve the given
	// network type; it backs skip_while_noalive rule evaluation. It may be
	// nil (e.g. in tests), in which case every group is considered usable.
	httpClientAllowed func(netip.Addr, [6]byte) bool
	outboundUsable    func(outbound uint8, l4proto consts.L4ProtoType, ipVersion consts.IpVersionType) bool
	ruleMetadata      map[uint32]routingRuleMetadata
	matchMetadata     map[uint32]routingMatchMetadata
	profileInfo       []routingProfile
	inactiveRules     []routingRuleMetadata
}

func (m *RoutingMatcher) hasInterfacePredicates() bool {
	return m != nil && len(m.interfaceRulePatches) != 0
}

// match executes the same bytecode as kern/routing.h. Captures preserve userspace routing decisions.
func (m *RoutingMatcher) match(p routingInput) (consts.OutboundIndex, uint32, bool, error) {
	result, err := m.matchDetail(p)
	return result.outbound, result.mark, result.must, err
}

func (m *RoutingMatcher) matchDetail(p routingInput) (routingEvaluation, error) {
	m.rulesMu.RLock()
	defer m.rulesMu.RUnlock()
	if p.profileID == 0 {
		p.profileID = m.defaultProfileID
	}
	spans, ok := m.profiles[p.profileID]
	if !ok {
		return routingEvaluation{ruleID: routingabi.ROUTE_RULE_NONE}, fmt.Errorf("unknown routing profile %d", p.profileID)
	}
	return m.evaluateSpans(spans, p)
}

type routingEvaluation struct {
	outbound     consts.OutboundIndex
	mark         uint32
	must         bool
	captureFlags uint8
	matched      bool // DestinationProgram predicate result.
	ruleID       uint16
}

func (e routingEvaluation) sameDecision(other routingEvaluation) bool {
	return e.outbound == other.outbound && e.mark == other.mark && e.must == other.must &&
		e.captureFlags == other.captureFlags && e.matched == other.matched
}

func (m *RoutingMatcher) matchDomainBitmap(domain string) []uint32 {
	if m.domainMatcher == nil {
		return nil
	}
	return m.domainMatcher.MatchDomainBitmap(domain)
}

func (b *RoutingMatcherBuilder) BuildUserspace() (matcher *RoutingMatcher, err error) {
	return b.buildUserspace(nil)
}

func (b *RoutingMatcherBuilder) validatePredicates() error {
	for _, set := range b.simulatedDomainSet {
		if err := domain_matcher.ValidateSet(set.Domains, set.Key); err != nil {
			return err
		}
	}
	return nil
}

func (b *RoutingMatcherBuilder) buildUserspace(previous *RoutingMatcher) (matcher *RoutingMatcher, err error) {
	// Build domainMatcher
	var domainMatcher routing.DomainMatcher
	if previous != nil && slices.EqualFunc(previous.domainSets, b.simulatedDomainSet, func(a, z routing.DomainSet) bool {
		return a.Key == z.Key && a.RuleIndex == z.RuleIndex && slices.Equal(a.Domains, z.Domains)
	}) {
		domainMatcher = previous.domainMatcher
	} else {
		built := domain_matcher.NewAhocorasickSlimtrie(consts.MaxMatchSetLen)
		for _, domains := range b.simulatedDomainSet {
			built.AddSet(domains.RuleIndex, domains.Domains, domains.Key)
		}
		if err := built.Build(); err != nil {
			return nil, err
		}
		domainMatcher = built
	}
	// Build Ip matcher.
	lpmMatcher := make([]*trie.Trie, len(b.simulatedLpmTries))
	if previous != nil {
		previous.reuseStaticTries(lpmMatcher, b.simulatedLpmTries, b.clientSetSlots, b.apiSetSlot, b.apiIngressSlot)
	}
	for i, prefixes := range b.simulatedLpmTries {
		if lpmMatcher[i] != nil {
			continue
		}
		t, err := trie.NewTrieFromPrefixes(prefixes)
		if err != nil {
			return nil, err
		}
		lpmMatcher[i] = t
	}
	domainSets := slices.Clone(b.simulatedDomainSet)
	for i := range domainSets {
		domainSets[i].Domains = slices.Clone(domainSets[i].Domains)
	}

	profileInfo := slices.Clone(b.profiles)
	for i := range profileInfo {
		p := &profileInfo[i]
		p.InterfaceNames = slices.Clone(p.InterfaceNames)
		p.Spans = slices.Clone(p.Spans)
		p.useSites = maps.Clone(p.useSites)
		for pc, sources := range p.useSites {
			p.useSites[pc] = slices.Clone(sources)
		}
		p.Destination.predicates = slices.Clone(p.Destination.predicates)
		for j := range p.Destination.predicates {
			p.Destination.predicates[j].targets = slices.Clone(p.Destination.predicates[j].targets)
		}
	}
	prefixes := slices.Clone(b.simulatedLpmTries)
	for i := range prefixes {
		prefixes[i] = slices.Clone(prefixes[i])
	}
	metadata := maps.Clone(b.ruleMetadata)
	for i, value := range metadata {
		value.sources = slices.Clone(value.sources)
		metadata[i] = value
	}
	inactive := slices.Clone(b.inactiveRules)
	for i := range inactive {
		inactive[i].sources = slices.Clone(inactive[i].sources)
	}
	profiles := make(map[uint32][]routingSpan, len(b.profiles))
	destinations := make(map[uint32]DestinationProgram, len(b.profiles))
	for _, profile := range profileInfo {
		profiles[profile.ID] = profile.Spans
		destinations[profile.ID] = profile.Destination
	}

	return &RoutingMatcher{
		routingState: &routingState{bpf: b.bpf, matches: slices.Clone(b.rules), lpmMatcher: lpmMatcher,
			simulatedLpmTries: prefixes, clientSetSlots: maps.Clone(b.clientSetSlots), apiSetSlot: b.apiSetSlot, apiIngressSlot: b.apiIngressSlot,
			inspectCapture: b.inspectCapture, kernelLpmLen: b.kernelLpmLen, routing: b.routing},
		ifmgr: b.ifmgr, interfaceRulePatches: slices.Clone(b.interfaceRulePatches),
		defaultProfileID: b.defaultProfileID,
		destinations:     destinations,
		profiles:         profiles,
		domainMatcher:    domainMatcher,
		domainSets:       domainSets,
		ruleMetadata:     metadata,
		matchMetadata:    maps.Clone(b.matchMetadata),
		profileInfo:      profileInfo,
		inactiveRules:    inactive,
	}, nil
}

// Caller holds rulesMu. Conditional jumps may skip shared fragments; the cursor uses
// the same logical instruction positions as the kernel profile.
func (m *RoutingMatcher) evaluateSpans(spans []routingSpan, p routingInput) (routingEvaluation, error) {
	if !p.src.IsValid() || !p.dst.IsValid() {
		return routingEvaluation{}, fmt.Errorf("invalid routing address")
	}
	predicates := routingPredicates{input: p, ipVersion: consts.IpVersionFromAddr(p.dst.Addr())}
	simulateKernel := p.kernel && p.stage != routeAfterTarget
	var subrule, must predicateResult
	var ruleUnknown, flowBump bool
	var uncertainUntil uint32
	var captureFlags uint8
	ruleStart := uint32(routingabi.ROUTE_RULE_NONE)
	cursor := newRoutingCursor(spans)
	if p.trace != nil {
		p.trace.steps = make([]routingTraceStep, cursor.length)
	}
	for cursor.span < len(spans) {
		spanIndex, i := cursor.span, cursor.instruction
		if p.stage == routeAfterTarget && spans[spanIndex].Phase == routingPhaseIngress {
			cursor.advance(spans[spanIndex].End - i)
			continue
		}
		if ruleStart == uint32(routingabi.ROUTE_RULE_NONE) {
			ruleStart = i
		}
		evaluate := subrule != predicateMatch
		if p.trace != nil {
			p.trace.steps[cursor.position] = routingTraceStep{visited: true, evaluated: evaluate}
			p.trace.last = cursor.position
		}
		match := &m.matches[i]
		action := consts.MatchAction(match.Action)
		distance := uint32(1)
		var clause predicateResult

		if evaluate {
			result, err := predicates.match(m, match)
			if err != nil {
				return routingEvaluation{}, err
			}
			subrule = max(subrule, result)
		}
		if action == consts.MatchActionOr {
			if subrule == predicateMatch {
				distance = match.Mark
			}
			goto advance
		}
		clause, subrule = subrule, predicateMiss
		if match.Flags&matchFlagNot != 0 {
			clause = predicateMatch - clause
		}
		if clause == predicateMiss {
			if action == consts.MatchActionAnd || action == consts.MatchActionConditionalJump {
				distance = match.Mark
			}
			goto nextRule
		}
		ruleUnknown = ruleUnknown || clause == predicateUnknown
		if action == consts.MatchActionAnd {
			goto advance
		}
		if action == consts.MatchActionConditionalJump {
			if match.Mark == 0 || match.Mark > cursor.length-cursor.position {
				return routingEvaluation{}, fmt.Errorf("invalid conditional routing jump at %d: %d", i, match.Mark)
			}
			if ruleUnknown {
				uncertainUntil = max(uncertainUntil, cursor.position+match.Mark)
			}
			goto nextRule
		}
		ruleUnknown = ruleUnknown || cursor.position < uncertainUntil
		switch action {
		case consts.MatchActionMust:
			if !ruleUnknown {
				must = predicateMatch
			} else {
				must = max(must, predicateUnknown)
			}
		case consts.MatchActionBump:
			flowBump = true
		case consts.MatchActionCapture:
			flags := (match.Flags >> matchCaptureShift) & 7
			captureFlags |= flags
			if simulateKernel && captureFlags&(captureDestination|captureHTTPRequest) != 0 {
				return routingEvaluation{outbound: consts.OutboundControlPlaneRouting, must: must == predicateMatch, captureFlags: captureFlags, ruleID: routingabi.ROUTE_RULE_NONE}, nil
			}
		case consts.MatchActionFlowEnd:
			if (simulateKernel && flowBump) || must == predicateUnknown {
				return routingEvaluation{outbound: consts.OutboundControlPlaneRouting, must: must == predicateMatch, captureFlags: captureFlags, ruleID: routingabi.ROUTE_RULE_NONE}, nil
			}
		case consts.MatchActionMatch:
			return routingEvaluation{matched: true, ruleID: uint16(ruleStart)}, nil
		case consts.MatchActionMiss:
			return routingEvaluation{ruleID: routingabi.ROUTE_RULE_NONE}, nil
		case consts.MatchActionRoute:
			if match.Flags&matchFlagSkipNoalive != 0 && m.outboundUsable != nil && !m.outboundUsable(match.Outbound, p.l4proto, predicates.ipVersion) {
				if p.trace != nil {
					p.trace.steps[cursor.position].noalive = true
				}
				goto nextRule
			}
			if ruleUnknown {
				return routingEvaluation{outbound: consts.OutboundControlPlaneRouting, must: must == predicateMatch, captureFlags: captureFlags, ruleID: routingabi.ROUTE_RULE_NONE}, nil
			}
			forced := must == predicateMatch
			if simulateKernel && !forced && p.dst.Port() == 53 && match.Flags&matchFlagBypass == 0 {
				captureFlags |= captureDNS
			}
			return routingEvaluation{outbound: consts.OutboundIndex(match.Outbound), mark: match.Mark, must: forced, captureFlags: captureFlags, ruleID: uint16(ruleStart)}, nil
		default:
			return routingEvaluation{}, fmt.Errorf("unknown match action: %d", action)
		}
	nextRule:
		ruleUnknown = false
		ruleStart = uint32(routingabi.ROUTE_RULE_NONE)
	advance:
		if distance == 0 || !cursor.advance(distance) {
			return routingEvaluation{}, fmt.Errorf("invalid routing jump at %d: %d", i, distance)
		}
	}
	return routingEvaluation{}, fmt.Errorf("no match set hit")
}

// Match evaluates the default policy for a byte-oriented packet description.
// Control-plane routing uses routingInput to retain the kernel-selected profile.
func (m *RoutingMatcher) Match(source, dest []byte, sport, dport uint16, _ consts.IpVersionType, proto consts.L4ProtoType, domain string, pname [16]byte, ifindex uint32, dscp uint8, mac []byte, bitmaps ...[]uint32) (consts.OutboundIndex, uint32, bool, error) {
	if len(source) != 16 || len(dest) != 16 || len(mac) != 16 {
		return 0, 0, false, fmt.Errorf("routing addresses must have 16 bytes")
	}
	p := routingInput{
		src:     netip.AddrPortFrom(netip.AddrFrom16([16]byte(source)).Unmap(), sport),
		dst:     netip.AddrPortFrom(netip.AddrFrom16([16]byte(dest)).Unmap(), dport),
		l4proto: proto, domain: domain, processName: pname, ifindex: ifindex, dscp: dscp, mac: [6]byte(mac[10:]),
	}
	if len(bitmaps) > 0 {
		p.domainBitmap = bitmaps[0]
	}
	if len(bitmaps) > 1 {
		p.domainBumpBitmap = bitmaps[1]
		p.kernel = true
	}
	return m.match(p)
}
