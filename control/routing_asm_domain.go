// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"strconv"

	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/internal/routingabi"
)

type routeDomainGroup struct {
	start, end int
	word, mask uint32
	rules      []routeDomainRule
}

type routeDomainRule struct {
	match  bpfMatchSet
	mask   uint32
	ruleID uint32
}

type routeDomainTerminal struct {
	match     bpfMatchSet
	ruleID    uint32
	uncertain int64
}

// A missing snapshot cannot match a positive domain-only rule. Group adjacent
// rules in the same bitmap word so a single test can also reject all of them.
func planDomainGroups(matches []bpfMatchSet, steps []uint32, start int, blockEnds map[int]bool) []routeDomainGroup {
	var groups []routeDomainGroup
	rules := 0
	for pc := start; pc < len(steps); {
		if pc != start && blockEnds[pc] {
			break
		}
		end, word, mask := domainTerminalRule(matches, steps, pc)
		if end == pc {
			break
		}
		if last := len(groups) - 1; last < 0 || mask == 0 || groups[last].mask == 0 || groups[last].word != word {
			groups = append(groups, routeDomainGroup{start: pc, word: word})
		}
		group := &groups[len(groups)-1]
		group.end = end
		group.mask |= mask
		group.rules = append(group.rules, routeDomainRule{matches[steps[end-1]], mask, steps[pc]})
		rules++
		pc = end
	}
	if rules < 2 {
		return nil
	}
	return groups
}

func domainTerminalRule(matches []bpfMatchSet, steps []uint32, start int) (int, uint32, uint32) {
	var word, mask uint32
	sameWord := true
	for pc := start; pc < len(steps); pc++ {
		match := matches[steps[pc]]
		if consts.MatchType(match.Type) != consts.MatchType_DomainSet {
			break
		}
		offset, bit, err := routeDomainBit(match, steps[pc])
		if err != nil {
			break
		}
		if pc == start {
			word = offset
		}
		sameWord = sameWord && word == offset
		mask |= bit
		switch {
		case consts.MatchAction(match.Action) == consts.MatchActionOr:
			continue
		case consts.MatchAction(match.Action) == consts.MatchActionRoute && match.Flags&(matchFlagNot|matchFlagSkipNoalive) == 0:
			if !sameWord {
				mask = 0
			}
			return pc + 1, word, mask
		}
		break
	}
	return start, 0, 0
}

func (e *routeAsmEmitter) domainTerminalLabel(match bpfMatchSet, ruleID uint32, uncertain int64) string {
	match.Value = [16]byte{}
	key := routeDomainTerminal{match: match, ruleID: ruleID, uncertain: uncertain}
	if e.terminalLabels == nil {
		e.terminalLabels = make(map[routeDomainTerminal]string)
	}
	if label, ok := e.terminalLabels[key]; ok {
		return label
	}
	label := "route_rules_domain_terminal_" + strconv.Itoa(len(e.domainTerminals))
	e.domainTerminals = append(e.domainTerminals, key)
	e.terminalLabels[key] = label
	return label
}

func (e *routeAsmEmitter) domainGroup(group routeDomainGroup, next string, withinScope bool) {
	offset := int16(group.word * 4)
	// Misses retain R2 (HIT) and R3 (HIT or MAYBE) until the next group.
	e.emit(
		asm.LoadMem(asm.R2, asm.R8, routeDomainRouting+offset, asm.Word),
		asm.LoadMem(asm.R3, asm.R8, routeDomainBump+offset, asm.Word),
		asm.Or.Reg32(asm.R3, asm.R2),
	)
	if group.mask != ^uint32(0) {
		e.emit(asm.And.Imm32(asm.R3, int32(group.mask)))
	}
	e.emit(asm.JEq.Imm32(asm.R3, 0, next))
	// An uncertain terminal without skip_noalive hands off through route_apply
	// before consuming its mark, outbound or bypass flag.
	handoff := e.domainTerminalLabel(bpfMatchSet{Action: uint8(consts.MatchActionRoute)}, routingabi.ROUTE_RULE_NONE, 1)
	if withinScope {
		// Every possible scope end is a group boundary.
		e.emit(asm.LoadMem(asm.R0, asm.R7, routeUncertainUntil, asm.Word), asm.JGT.Imm32(asm.R0, int32(group.start), handoff))
	}
	for _, rule := range group.rules {
		e.emit(
			asm.JSet.Imm32(asm.R2, int32(rule.mask), e.domainTerminalLabel(rule.match, rule.ruleID, 0)),
			asm.JSet.Imm32(asm.R3, int32(rule.mask), handoff),
		)
	}
}
