// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/common/consts"
)

func TestCompileRoutePolicyLogicalPositions(t *testing.T) {
	matches := []bpfMatchSet{
		{Type: uint8(consts.MatchType_Port), Value: encodePortRange([2]uint16{1, 2}), Action: uint8(consts.MatchActionOr), Mark: 1},
		{Type: uint8(consts.MatchType_Port), Value: encodePortRange([2]uint16{4, 4}), Outbound: uint8(consts.OutboundBlock), Mark: 37},
		{Type: uint8(consts.MatchType_L4Proto), Value: [16]byte{byte(consts.L4ProtoType_TCP)}, Action: uint8(consts.MatchActionAnd), Mark: 4},
		{Type: uint8(consts.MatchType_DomainSet), Action: uint8(consts.MatchActionConditionalJump), Mark: 3},
		{Type: uint8(consts.MatchType_Fallback)},
	}
	spans := []routingSpan{{Start: 2, End: 4}, {Start: 0, End: 2}, {Start: 4, End: 5}}
	m := &RoutingMatcher{
		routingState: &routingState{matches: matches, routing: RoutingProgram{end: len(matches)}},
		profileInfo: []routingProfile{
			{ID: 1, Spans: spans},
			{ID: 2, Spans: []routingSpan{{Start: 4, End: 5}}},
			{ID: 99, Spans: slices.Clone(spans)},
		},
	}
	insns, err := compileRouteRules(m)
	if err != nil {
		t.Fatal(err)
	}
	if countRouteReferences(insns, "domain_routing_map") != 1 || countRouteReferences(insns, "route_apply") != 3 {
		t.Fatalf("expected one domain snapshot and three unique route terminals:\n%s", insns)
	}
	entry := routeRulePC(1, 0) + "_entry"
	for _, id := range []int32{1, 99} {
		if !slices.ContainsFunc(insns, func(ins asm.Instruction) bool {
			return ins.Reference() == entry && ins.OpCode.JumpOp() == asm.JEq && ins.Constant == int64(id)
		}) {
			t.Fatalf("profile %d did not dispatch to shared policy %s:\n%s", id, entry, insns)
		}
	}
	for _, want := range []asm.Instruction{
		asm.StoreImm(asm.R7, routeUncertainUntil, 4, asm.Word),
		asm.JGT.Imm32(asm.R1, 3, ""),
	} {
		if !hasRouteInstruction(insns, want) {
			t.Fatalf("missing %v in generated policy:\n%s", want, insns)
		}
	}
	if countRouteReferences(insns, routeRulePC(1, 4)) < 2 {
		t.Fatalf("both conditional predicates must skip to logical position 4 on a miss:\n%s", insns)
	}
	matches[2].Mark = 1
	if _, err := compileRouteRules(m); err == nil || !strings.Contains(err.Error(), "invalid AND jump") {
		t.Fatalf("expected a rejected invalid AND jump, got %v", err)
	}
	matches[3].Mark = 2
	if _, err := compileRouteRules(m); err == nil || !strings.Contains(err.Error(), "middle of rule") {
		t.Fatalf("expected a rejected jump into a rule, got %v", err)
	}
}

func TestCompileRoutePolicySinksDomainSnapshot(t *testing.T) {
	for _, test := range []struct {
		name string
		last consts.MatchType
		pc   int
	}{
		{"bypass all domain rules", consts.MatchType_Fallback, 2},
		{"skip to a later domain rule", consts.MatchType_DomainSet, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			matches := []bpfMatchSet{
				{Type: uint8(consts.MatchType_Port), Value: encodePortRange([2]uint16{22, 22})},
				{Type: uint8(consts.MatchType_Port), Value: encodePortRange([2]uint16{443, 443}), Action: uint8(consts.MatchActionConditionalJump), Mark: 2},
				{Type: uint8(consts.MatchType_DomainSet), Outbound: uint8(consts.OutboundUserDefinedMin), Flags: matchFlagNot | matchFlagSkipNoalive},
				{Type: uint8(test.last)},
				{Type: uint8(consts.MatchType_Fallback)},
			}
			m := &RoutingMatcher{
				routingState: &routingState{matches: matches, routing: RoutingProgram{end: len(matches)}},
				profileInfo:  []routingProfile{{ID: 1, Spans: []routingSpan{{End: uint32(len(matches))}}}},
			}
			m.defaultProfileID = 1
			insns, err := compileRouteRules(m)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := slices.IndexFunc(insns, func(ins asm.Instruction) bool { return ins.Reference() == "domain_routing_map" })
			if countRouteReferences(insns, "domain_routing_map") != 1 || insns[snapshot].Symbol() != routeRulePC(1, test.pc) {
				t.Fatalf("expected one lookup at routing PC %d:\n%s", test.pc, insns)
			}
			if slices.IndexFunc(insns, func(ins asm.Instruction) bool { return ins.Reference() == "route_apply" }) >= snapshot {
				t.Fatal("early direct rule must run before the domain lookup")
			}
			if countRouteReferences(insns, routeRulePC(1, 3)) == 0 {
				t.Fatal("condition must be able to jump to the rule after its body")
			}
			if !hasRouteInstruction(insns, asm.Mov.Imm32(asm.R9, 2)) ||
				!hasRouteInstruction(insns, asm.StoreImm(asm.R7, routeRuleUncertain, 0, asm.Byte)) {
				t.Fatal("negated domain MAYBE must retain rule uncertainty; a definite fallback must clear it")
			}
		})
	}
}

func countRouteReferences(insns asm.Instructions, ref string) int {
	count := 0
	for _, ins := range insns {
		if ins.Reference() == ref {
			count++
		}
	}
	return count
}

func hasRouteInstruction(insns asm.Instructions, want asm.Instruction) bool {
	want.Metadata = asm.Metadata{}
	return slices.ContainsFunc(insns, func(ins asm.Instruction) bool {
		ins.Metadata = asm.Metadata{}
		return ins == want
	})
}
