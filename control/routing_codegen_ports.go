// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"fmt"
	"math/bits"
	"slices"
	"strconv"

	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/internal/routingabi"
)

type portDecision struct {
	from int
	arm  int // -1 continues at the next rule
}

type portArm struct {
	match  bpfMatchSet
	ruleID uint32
}

// Partition the port space by rule endpoints. Select the first matching rule
// in each interval at compile time, including when input ranges overlap.
func portDecisions(rules []bpfMatchSet) ([]portDecision, []bpfMatchSet, error) {
	spans, arms, err := portDecisionsWithIDs(rules, nil)
	if err != nil {
		return nil, nil, err
	}
	actions := make([]bpfMatchSet, len(arms))
	for i, arm := range arms {
		actions[i] = arm.match
	}
	return spans, actions, nil
}

func portDecisionsWithIDs(rules []bpfMatchSet, ruleIDs []uint32) ([]portDecision, []portArm, error) {
	type interval struct{ lo, hi int }
	intervals := make([]interval, len(rules))
	bounds := []int{0, 65536}
	for i, rule := range rules {
		lo, hi := ParsePortRange(rule.Value[:])
		if lo > hi {
			return nil, nil, fmt.Errorf("invalid port range %d-%d", lo, hi)
		}
		intervals[i] = interval{int(lo), int(hi)}
		bounds = append(bounds, int(lo), int(hi)+1)
	}
	slices.Sort(bounds)
	bounds = slices.Compact(bounds)
	selected := make([]int, len(bounds))
	next := make([]int, len(bounds))
	for i := range next {
		next[i] = i
	}
	// Skip already claimed intervals; heavily overlapping ranges must not
	// make configuration loading quadratic. 65536 is the unclaimed sentinel.
	unclaimed := func(i int) int {
		for i != next[i] {
			next[i] = next[next[i]]
			i = next[i]
		}
		return i
	}
	var actions []portArm
	arms := make(map[portArm]int)
	for i, r := range intervals {
		pos, _ := slices.BinarySearch(bounds, r.lo)
		pos = unclaimed(pos)
		if bounds[pos] > r.hi {
			continue
		}
		action := rules[i]
		action.Value = [16]byte{}
		ruleID := uint32(routingabi.ROUTE_RULE_NONE)
		if i < len(ruleIDs) {
			ruleID = ruleIDs[i]
		}
		key := portArm{match: action, ruleID: ruleID}
		arm, ok := arms[key]
		if !ok {
			arm = len(actions)
			arms[key] = arm
			actions = append(actions, key)
		}
		for bounds[pos] <= r.hi {
			selected[pos] = arm + 1
			next[pos] = unclaimed(pos + 1)
			pos = next[pos]
		}
	}
	var spans []portDecision
	for i, port := range bounds[:len(bounds)-1] {
		arm := selected[i] - 1
		if len(spans) == 0 || spans[len(spans)-1].arm != arm {
			spans = append(spans, portDecision{port, arm})
		}
	}
	return spans, actions, nil
}

// Only fuse consecutive, unconditional-on-health route decisions on the same
// field. A logical clause, a control action or a dynamic skip ends the run.
func (e *routeAsmEmitter) portRoutes(matches []bpfMatchSet, steps []uint32, start int, pcLabel func(int) string, blockEnds map[int]bool, resetUncertainty bool) (int, error) {
	kind := consts.MatchType(matches[steps[start]].Type)
	if kind != consts.MatchType_Port && kind != consts.MatchType_SourcePort {
		return 0, nil
	}
	var rules []bpfMatchSet
	var ruleIDs []uint32
	for i, physical := range steps[start:] {
		if i != 0 && blockEnds[start+i] {
			break // A conditional can enter here without executing the preceding ports.
		}
		r := matches[physical]
		if consts.MatchType(r.Type) != kind || consts.MatchAction(r.Action) != consts.MatchActionRoute || r.Flags&(matchFlagSkipNoalive|matchFlagNot) != 0 {
			break
		}
		rules = append(rules, r)
		if e.hasRuleMetadata {
			ruleIDs = append(ruleIDs, physical)
		}
	}
	// Loading once and splitting into a tree pays for itself on longer runs.
	if len(rules) < 4 {
		return 0, nil
	}
	spans, actions, err := portDecisionsWithIDs(rules, ruleIDs)
	if err != nil {
		return 0, err
	}
	prefix, miss := pcLabel(start), pcLabel(start+len(rules))
	armLabel := func(i int) string {
		if i == -1 {
			return miss
		}
		return prefix + "_port_arm" + strconv.Itoa(i)
	}
	e.bind(prefix)
	offset := routeParamsDport
	if kind == consts.MatchType_SourcePort {
		offset = routeParamsSport
	}
	e.emit(asm.LoadMem(asm.R0, asm.R6, offset, asm.Half), asm.HostTo(asm.BE, asm.R0, asm.Half))
	var dispatch func([]portDecision, int)
	dispatch = func(spans []portDecision, end int) {
		if len(spans) == 1 {
			e.emit(asm.Ja.Label(armLabel(spans[0].arm)))
			return
		}
		if mask := portDecisionBitmap(spans, end); mask != 0 {
			// Rotate so the low five bits of the port address the bitmap directly.
			mask = bits.RotateLeft32(mask, spans[0].from)
			e.emit(
				asm.And.Imm32(asm.R0, 31),
				asm.Mov.Imm32(asm.R1, int32(mask)),
				asm.RSh.Reg32(asm.R1, asm.R0),
				asm.JSet.Imm32(asm.R1, 1, armLabel(spans[1].arm)),
				asm.Ja.Label(armLabel(spans[0].arm)),
			)
			return
		}
		mid := len(spans) / 2
		split := spans[mid].from
		right := prefix + "_port_ge" + strconv.Itoa(split)
		e.emit(asm.JGE.Imm32(asm.R0, int32(split), right))
		dispatch(spans[:mid], split)
		e.bind(right)
		dispatch(spans[mid:], end)
	}
	dispatch(spans, 65536)
	for i, arm := range actions {
		e.bind(armLabel(i))
		if err := e.action(arm.match, start, arm.ruleID, false, false, resetUncertainty); err != nil {
			return 0, err
		}
	}
	return len(rules), nil
}

// Replace comparisons only when the whole subtree fits a single immediate.
func portDecisionBitmap(spans []portDecision, end int) uint32 {
	if len(spans) < 9 || end-spans[0].from > 32 {
		return 0
	}
	base, clearArm, setArm := spans[0].from, spans[0].arm, spans[1].arm
	var mask uint32
	for i, span := range spans {
		if span.arm == clearArm {
			continue
		}
		if span.arm != setArm {
			return 0
		}
		next := end
		if i+1 < len(spans) {
			next = spans[i+1].from
		}
		mask |= ((uint32(1) << (next - span.from)) - 1) << (span.from - base)
	}
	return mask
}
