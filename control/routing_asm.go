// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"unsafe"

	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/internal/routingabi"
	"golang.org/x/sys/unix"
)

const (
	routeRulesExit      = "route_rules_exit"
	routeParamsDaddr    = int16(unsafe.Offsetof(bpfRouteParams{}.Daddr))
	routeParamsProfile  = int16(unsafe.Offsetof(bpfRouteParams{}.ProfileId))
	routeUncertainUntil = int16(unsafe.Offsetof(bpfRouteState{}.UncertainUntil))
	routeRuleUncertain  = int16(unsafe.Offsetof(bpfRouteState{}.RuleUncertain))
)

// R6 and R7 retain params and state across calls. R8 retains the domain
// snapshot. In R9, bit 0 is clause MAYBE and bit 1 is accumulated rule MAYBE.
type routeAsmEmitter struct {
	insns   asm.Instructions
	pending []string
	aliases map[string]string

	hasRuleMetadata bool
	domainTerminals []routeDomainTerminal
	terminalLabels  map[routeDomainTerminal]string
}

func (e *routeAsmEmitter) bind(label string) {
	e.pending = append(e.pending, label)
}

func (e *routeAsmEmitter) emit(insns ...asm.Instruction) {
	if len(insns) == 0 {
		return
	}
	// Empty blocks share their successor's instruction without adding a jump.
	if len(e.pending) != 0 {
		for _, alias := range e.pending[1:] {
			e.aliases[alias] = e.pending[0]
		}
		insns[0] = insns[0].WithSymbol(e.pending[0])
		e.pending = e.pending[:0]
	}
	e.insns = append(e.insns, insns...)
}

func compileRouteRules(m *RoutingMatcher) (asm.Instructions, error) {
	if m == nil || m.routingState == nil || m.routing.end <= 0 || m.routing.end > len(m.matches) || len(m.profileInfo) == 0 {
		return nil, fmt.Errorf("invalid routing program")
	}
	matches := m.matches[:m.routing.end]
	bodies, targets, err := planRouteProfiles(matches, m.profileInfo)
	if err != nil {
		return nil, err
	}
	const invalid = "route_rules_invalid"
	e := routeAsmEmitter{aliases: make(map[string]string), hasRuleMetadata: len(m.ruleMetadata) != 0}
	e.bind("route_rules")
	e.emit(
		asm.JEq.Imm(asm.R1, 0, invalid),
		asm.JEq.Imm(asm.R2, 0, invalid),
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.Mov.Reg(asm.R7, asm.R2),
	)
	if len(targets) == 1 && targets[0].profile == m.defaultProfileID {
		e.emit(asm.StoreImm(asm.R6, routeParamsProfile, int64(m.defaultProfileID), asm.Word))
	} else {
		e.emit(asm.Call.Label("route_select_profile"))
		e.dispatch(targets)
	}
	for _, body := range bodies {
		if err := e.profile(matches, body); err != nil {
			return nil, fmt.Errorf("generate routing policy %q: %w", body.profile.Name, err)
		}
	}
	for _, terminal := range e.domainTerminals {
		e.bind(e.terminalLabels[terminal])
		e.emit(asm.StoreImm(asm.R7, routeRuleUncertain, terminal.uncertain, asm.Byte))
		if err := e.action(terminal.match, 0, terminal.ruleID, false, false, false); err != nil {
			return nil, err
		}
	}
	e.bind(routeRulesExit)
	e.emit(asm.Mov.Imm(asm.R0, 0), asm.Return())
	e.bind(invalid)
	e.emit(asm.Mov.Imm(asm.R0, -int32(unix.EFAULT)), asm.Return())
	for i, ins := range e.insns {
		if label, ok := e.aliases[ins.Reference()]; ok {
			e.insns[i] = ins.WithReference(label)
		}
	}
	return e.insns, nil
}

func (e *routeAsmEmitter) dispatch(targets []routeProfileTarget) {
	slices.SortFunc(targets, func(a, b routeProfileTarget) int { return cmp.Compare(a.profile, b.profile) })
	var emit func([]routeProfileTarget)
	emit = func(targets []routeProfileTarget) {
		if len(targets) <= 4 {
			for _, target := range targets {
				e.emit(asm.JEq.Imm32(asm.R0, int32(target.profile), target.label))
			}
			e.emit(asm.Ja.Label(routeRulesExit))
			return
		}
		mid := len(targets) / 2
		right := "route_dispatch_" + strconv.Itoa(len(e.insns))
		e.emit(asm.JGE.Imm32(asm.R0, int32(targets[mid].profile), right))
		emit(targets[:mid])
		e.bind(right)
		emit(targets[mid:])
	}
	emit(targets)
}

func (e *routeAsmEmitter) profile(matches []bpfMatchSet, body routeProfileBody) error {
	steps, profile := body.steps, body.profile
	matchAt := func(pc int) bpfMatchSet { return matches[steps[pc]] }
	pcLabel := func(pc int) string { return routeRulePC(profile.ID, pc) }
	type conditionalEdge struct{ from, to int }
	var conditionalEdges []conditionalEdge
	ruleStarts := map[int]bool{0: true}
	blockEnds := make(map[int]bool)
	snapshot, lastDomain, ruleStart := len(steps), -1, 0
	clauseStart := 0
	for pc, physical := range steps {
		match := matches[physical]
		if consts.MatchType(match.Type) == consts.MatchType_DomainSet {
			snapshot = min(snapshot, ruleStart)
			lastDomain = pc
		}
		action := consts.MatchAction(match.Action)
		if action == consts.MatchActionOr {
			continue
		}
		for i := clauseStart; i < pc; i++ {
			if matchAt(i).Mark != uint32(pc-i) {
				return fmt.Errorf("invalid OR jump at match set %d: %d", steps[i], matchAt(i).Mark)
			}
		}
		clauseStart = pc + 1
		switch action {
		case consts.MatchActionAnd:
			continue
		case consts.MatchActionConditionalJump:
			if match.Mark <= 1 || match.Mark > uint32(len(steps)-pc) {
				return fmt.Errorf("invalid conditional jump at position %d: %d", pc, match.Mark)
			}
			end := pc + int(match.Mark)
			conditionalEdges = append(conditionalEdges, conditionalEdge{ruleStart, end})
			blockEnds[end] = true
		}
		ruleStart = pc + 1
		ruleStarts[ruleStart] = true
	}
	if ruleStart != len(steps) {
		return fmt.Errorf("missing rule tail at position %d", ruleStart)
	}
	// One lookup serves every domain predicate. A condition that skips this
	// lookup may reach a later domain predicate, so hoist it to that condition.
	for i := len(conditionalEdges) - 1; i >= 0; i-- {
		edge := conditionalEdges[i]
		if !ruleStarts[edge.to] {
			return fmt.Errorf("conditional jump to middle of rule at position %d", edge.to)
		}
		if edge.from < snapshot && snapshot < edge.to && edge.to <= lastDomain {
			snapshot = edge.from
		}
	}
	e.bind(pcLabel(0) + "_entry")
	var scopeEnd int
	var uncertainMayRemain bool
	var domainGroups []routeDomainGroup
	var domainRunEnd int
	for start := 0; start < len(steps); {
		if len(e.insns) > routeRulesInstructionLimit {
			return fmt.Errorf("generated routing rules exceed %d instructions", routeRulesInstructionLimit)
		}
		if start >= scopeEnd && start != snapshot {
			n, err := e.portRoutes(matches, steps, start, pcLabel, blockEnds, uncertainMayRemain)
			if err != nil {
				return err
			}
			if n != 0 {
				start += n
				continue
			}
		}
		end := start
		var ruleDomain bool
		for ; end < len(steps); end++ {
			match := matchAt(end)
			ruleDomain = ruleDomain || consts.MatchType(match.Type) == consts.MatchType_DomainSet
			if action := consts.MatchAction(match.Action); action != consts.MatchActionOr && action != consts.MatchActionAnd {
				break
			}
		}
		terminal := matchAt(end)
		action := consts.MatchAction(terminal.Action)
		next, fail := end+1, end+1
		if action == consts.MatchActionConditionalJump {
			fail = end + int(terminal.Mark)
		}
		e.bind(pcLabel(start))
		if start == snapshot {
			e.emit(
				asm.LoadMapPtr(asm.R1, 0).WithReference("domain_routing_map"),
				asm.Mov.Reg(asm.R2, asm.R6),
				asm.Add.Imm(asm.R2, int32(routeParamsDaddr)),
				asm.FnMapLookupElem.Call(),
				asm.Mov.Reg(asm.R8, asm.R0),
			)
		}
		if start >= domainRunEnd && ruleDomain {
			domainGroups = planDomainGroups(matches, steps, start, blockEnds)
			if len(domainGroups) != 0 {
				domainRunEnd = domainGroups[len(domainGroups)-1].end
				e.emit(asm.JEq.Imm(asm.R8, 0, pcLabel(domainRunEnd)))
			}
		}
		if len(domainGroups) != 0 && domainGroups[0].start == start {
			group := domainGroups[0]
			domainGroups = domainGroups[1:]
			if len(group.rules) > 1 {
				e.domainGroup(group, pcLabel(group.end), start < scopeEnd)
				start = group.end
				continue
			}
		}
		if ruleDomain {
			e.emit(asm.Mov.Imm32(asm.R9, 0))
		}
		for clauseStart := start; clauseStart <= end; {
			tail := clauseStart
			for consts.MatchAction(matchAt(tail).Action) == consts.MatchActionOr {
				tail++
			}
			if err := e.clause(matches, steps[clauseStart:tail+1], pcLabel(clauseStart), pcLabel(fail), fail-tail, start < domainRunEnd); err != nil {
				return err
			}
			clauseStart = tail + 1
		}
		withinScope := end < scopeEnd
		switch {
		case action == consts.MatchActionConditionalJump:
			if ruleDomain {
				e.emit(
					asm.JEq.Imm32(asm.R9, 0, pcLabel(next)),
					asm.LoadMem(asm.R0, asm.R7, routeUncertainUntil, asm.Word),
					asm.JGE.Imm32(asm.R0, int32(fail), pcLabel(next)),
					asm.StoreImm(asm.R7, routeUncertainUntil, int64(fail), asm.Word),
				)
				scopeEnd = max(scopeEnd, fail)
			}
		case start == len(steps)-1 && len(body.fallbacks) > 1:
			if err := e.fallback(body.fallbacks, end, pcLabel(start), withinScope, uncertainMayRemain); err != nil {
				return err
			}
		default:
			if err := e.action(terminal, end, steps[start], ruleDomain, withinScope, uncertainMayRemain); err != nil {
				return err
			}
		}
		if (ruleDomain || withinScope) && (action == consts.MatchActionMust || action == consts.MatchActionRoute && terminal.Flags&matchFlagSkipNoalive != 0) {
			uncertainMayRemain = true
		}
		start = next
	}
	e.bind(pcLabel(len(steps)))
	e.emit(asm.Ja.Label(routeRulesExit))
	return nil
}

func (e *routeAsmEmitter) fallback(choices []routeFallbackChoice, pos int, label string, withinScope, resetUncertainty bool) error {
	type fallbackKey struct {
		match  bpfMatchSet
		ruleID uint32
	}
	var actions []fallbackKey
	indexes := make(map[fallbackKey]int)
	targets := make([]routeProfileTarget, 0, len(choices))
	actionLabel := func(i int) string { return label + "_fallback" + strconv.Itoa(i) }
	for _, choice := range choices {
		match := choice.match
		match.Value = [16]byte{}
		ruleID := uint32(routingabi.ROUTE_RULE_NONE)
		if e.hasRuleMetadata {
			ruleID = choice.ruleID
		}
		key := fallbackKey{match: match, ruleID: ruleID}
		i, found := indexes[key]
		if !found {
			i = len(actions)
			indexes[key] = i
			actions = append(actions, key)
		}
		targets = append(targets, routeProfileTarget{choice.profile, actionLabel(i)})
	}
	if len(actions) > 1 {
		e.emit(asm.LoadMem(asm.R0, asm.R6, routeParamsProfile, asm.Word))
		e.dispatch(targets)
	}
	for i, key := range actions {
		e.bind(actionLabel(i))
		if err := e.action(key.match, pos, key.ruleID, false, withinScope, resetUncertainty); err != nil {
			return err
		}
	}
	return nil
}

func (e *routeAsmEmitter) action(match bpfMatchSet, pos int, ruleID uint32, ruleDomain, withinScope, resetUncertainty bool) error {
	action := consts.MatchAction(match.Action)
	switch action {
	case consts.MatchActionRoute, consts.MatchActionMust:
		switch {
		case withinScope:
			store := "route_uncertainty_" + strconv.Itoa(len(e.insns))
			e.emit(
				asm.Mov.Imm32(asm.R0, 1),
				asm.LoadMem(asm.R1, asm.R7, routeUncertainUntil, asm.Word),
				asm.JGT.Imm32(asm.R1, int32(pos), store),
			)
			if ruleDomain {
				e.emit(asm.Mov.Reg32(asm.R0, asm.R9), asm.RSh.Imm32(asm.R0, 1))
			} else {
				e.emit(asm.Mov.Imm32(asm.R0, 0))
			}
			e.bind(store)
			e.emit(asm.StoreMem(asm.R7, routeRuleUncertain, asm.R0, asm.Byte))
		case ruleDomain:
			e.emit(asm.RSh.Imm32(asm.R9, 1), asm.StoreMem(asm.R7, routeRuleUncertain, asm.R9, asm.Byte))
		case resetUncertainty:
			e.emit(asm.StoreImm(asm.R7, routeRuleUncertain, 0, asm.Byte))
		}
	case consts.MatchActionBump, consts.MatchActionCapture, consts.MatchActionFlowEnd:
	default:
		return fmt.Errorf("unsupported routing action %d at position %d", action, pos)
	}
	args := uint32(match.Action) | uint32(match.Flags)<<routingabi.ROUTE_ACTION_FLAGS_SHIFT | uint32(match.Outbound)<<routingabi.ROUTE_ACTION_OUTBOUND_SHIFT
	e.emit(
		asm.Mov.Reg(asm.R1, asm.R7),
		asm.Mov.Reg(asm.R2, asm.R6),
		asm.Mov.Imm32(asm.R3, int32(args)),
		asm.Mov.Imm32(asm.R4, int32(match.Mark)),
		asm.Mov.Imm32(asm.R5, int32(ruleID)),
		asm.Call.Label("route_apply"),
	)
	switch {
	case action == consts.MatchActionRoute && match.Flags&matchFlagSkipNoalive == 0:
		e.emit(asm.Mov.Imm(asm.R0, 0), asm.Return())
	case action != consts.MatchActionMust && action != consts.MatchActionBump:
		e.emit(asm.JEq.Imm32(asm.R0, routingabi.ROUTE_STOP, routeRulesExit))
	}
	return nil
}
