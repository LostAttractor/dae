// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/common/consts"
)

func domainOrRouting(t *testing.T) *RoutingMatcher {
	t.Helper()
	if consts.MaxMatchSetLen < 64 {
		t.Skip("cross-word domain clauses require at least 64 match sets")
	}
	predicate := func(id uint32, action consts.MatchAction, jump uint32) bpfMatchSet {
		m := bpfMatchSet{Type: uint8(consts.MatchType_DomainSet), Action: uint8(action), Mark: jump}
		binary.LittleEndian.PutUint32(m.Value[:], id)
		return m
	}
	matches := []bpfMatchSet{{Type: uint8(consts.MatchType_Fallback)}}
	var profiles []routingProfile
	for _, policy := range []struct {
		id         uint32
		not, prior bool
	}{
		{id: 1},
		{id: 2, not: true},
		{id: 3, prior: true},
	} {
		first := uint32(len(matches))
		if policy.prior {
			matches = append(matches, predicate(1, consts.MatchActionAnd, 4))
		}
		terminal := predicate(63, consts.MatchActionRoute, 0)
		terminal.Outbound = uint8(consts.OutboundBlock)
		if policy.not {
			terminal.Flags = matchFlagNot
		}
		matches = append(matches, predicate(0, consts.MatchActionOr, 2), predicate(31, consts.MatchActionOr, 1), terminal)
		profiles = append(profiles, routingProfile{ID: policy.id, Spans: []routingSpan{
			{Start: first, End: uint32(len(matches))}, {End: 1},
		}})
	}
	return &RoutingMatcher{defaultProfileID: 1, profileInfo: profiles,
		routingState: &routingState{matches: matches, routing: RoutingProgram{end: len(matches)}},
	}
}

func TestCompileRouteRulesMergesDomainORWords(t *testing.T) {
	m := domainOrRouting(t)
	m.profileInfo = m.profileInfo[:1]
	insns, err := compileRouteRules(m)
	if err != nil {
		t.Fatal(err)
	}
	var guards, bitmapLoads, mergedMasks, singleMasks int
	for _, ins := range insns {
		switch {
		case ins.OpCode.JumpOp() == asm.JEq && ins.Dst == asm.R8 && ins.Constant == 0:
			guards++
		case ins.OpCode == asm.LoadMemOp(asm.Word) && ins.Src == asm.R8:
			bitmapLoads++
		case ins.OpCode.JumpOp() == asm.JSet && uint32(ins.Constant) == 0x80000001:
			mergedMasks++
		case ins.OpCode.JumpOp() == asm.JSet && uint32(ins.Constant) == 0x80000000:
			singleMasks++
		}
	}
	if guards != 1 || bitmapLoads != 4 || mergedMasks != 2 || singleMasks != 2 {
		t.Fatalf("want one guard and two combined words in each bitmap:\n%s", insns)
	}
	m.matches[1].Mark = 1
	if _, err := compileRouteRules(m); err == nil || !strings.Contains(err.Error(), "invalid OR jump") {
		t.Fatalf("invalid OR jump accepted: %v", err)
	}
	m.matches[1].Mark = 2
	binary.LittleEndian.PutUint32(m.matches[3].Value[:], consts.MaxMatchSetLen)
	if _, err := compileRouteRules(m); err == nil || !strings.Contains(err.Error(), "invalid domain ID") {
		t.Fatalf("invalid domain ID accepted: %v", err)
	}
}

func TestCompiledDomainORBitmapKernel(t *testing.T) {
	m := domainOrRouting(t)
	collection := compiledKernelGeneration(t, m, nil, 1)
	const direct, block, redirect = ^uint32(0), 2, 7
	dst := netip.MustParseAddrPort("198.51.100.5:443")
	domains := collection.Maps["domain_routing_map"]
	program := collection.Programs["lan_ingress_l2"]
	for i, tc := range []struct {
		name        string
		profile     uint32
		hits, bumps []uint32
		want        uint32
	}{
		{"missing snapshot", 1, nil, nil, direct},
		{"high bit hit", 1, []uint32{31}, nil, block},
		{"later hit dominates earlier maybe", 1, []uint32{63}, []uint32{31}, block},
		{"second word maybe", 1, nil, []uint32{63}, redirect},
		{"negated missing snapshot", 2, nil, nil, block},
		{"negated hit dominates earlier maybe", 2, []uint32{63}, []uint32{31}, direct},
		{"negated maybe", 2, nil, []uint32{63}, redirect},
		{"previous clause maybe survives hit", 3, []uint32{63}, []uint32{1}, redirect},
		{"previous clause maybe cannot override miss", 3, nil, []uint32{1}, direct},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := collection.Variables["default_routing_profile"].Set(tc.profile); err != nil {
				t.Fatal(err)
			}
			key := dst.Addr().As16()
			if len(tc.hits)+len(tc.bumps) == 0 {
				if err := domains.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
					t.Fatal(err)
				}
			} else {
				var entry bpfDomainRouting
				for _, id := range tc.hits {
					entry.Routing[id/32] |= 1 << (id % 32)
					entry.Bump[id/32] |= 1 << (id % 32)
				}
				for _, id := range tc.bumps {
					entry.Bump[id/32] |= 1 << (id % 32)
				}
				if err := domains.Update(key, entry, ebpf.UpdateAny); err != nil {
					t.Fatal(err)
				}
			}
			src := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 21000+uint16(i))
			packet, _ := routingKernelPacket(src, dst, consts.L4ProtoType_TCP)
			got, err := program.Run(&ebpf.RunOptions{Data: packet, Context: make([]byte, 256)})
			if err != nil || got != tc.want {
				t.Fatalf("verdict=%d err=%v; want %d", got, err, tc.want)
			}
		})
	}
}

func domainPrefilterRouting() *RoutingMatcher {
	domain := func(id byte) bpfMatchSet {
		return bpfMatchSet{Type: uint8(consts.MatchType_DomainSet), Value: [16]byte{id}, Outbound: uint8(consts.OutboundBlock)}
	}
	first := domain(31)
	first.Action, first.Mark = uint8(consts.MatchActionOr), 1
	guard := domain(4)
	guard.Action, guard.Mark = uint8(consts.MatchActionOr), 1
	secondGroupA, secondGroupB := domain(2), domain(3)
	secondGroupA.Outbound, secondGroupA.Mark = uint8(consts.OutboundDirect), 72
	secondGroupB.Outbound, secondGroupB.Mark = uint8(consts.OutboundDirect), 73
	matches := []bpfMatchSet{
		guard,
		{Type: uint8(consts.MatchType_Port), Value: encodePortRange([2]uint16{443, 443}), Action: uint8(consts.MatchActionConditionalJump), Mark: 4},
		first, domain(0),
		domain(1),
		secondGroupA, secondGroupB,
		{Type: uint8(consts.MatchType_Fallback)},
	}
	return &RoutingMatcher{
		defaultProfileID: 1,
		profileInfo:      []routingProfile{{ID: 1, Spans: []routingSpan{{End: uint32(len(matches))}}}},
		routingState:     &routingState{matches: matches, routing: RoutingProgram{end: len(matches)}},
	}
}

func TestCompileRouteRulesGuardsDomainRun(t *testing.T) {
	m := domainPrefilterRouting()
	insns, err := compileRouteRules(m)
	if err != nil {
		t.Fatal(err)
	}
	// The mixed guard reads one bit. The two groups on either side of its
	// jump target each need their own null check and pair of word loads.
	var guards, loads int
	for _, ins := range insns {
		if ins.OpCode == asm.LoadMemOp(asm.Word) && ins.Src == asm.R8 {
			loads++
		}
		if ins.OpCode.JumpOp() == asm.JEq && ins.Dst == asm.R8 && ins.Constant == 0 {
			guards++
		}
	}
	firstMask := uint32(1<<31 | 0b0011)
	if guards != 3 || loads != 6 || !hasRouteInstruction(insns, asm.And.Imm32(asm.R3, int32(firstMask))) ||
		!hasRouteInstruction(insns, asm.And.Imm32(asm.R3, 0b1100)) {
		t.Fatalf("expected independent prefilters on both sides of a jump target:\n%s", insns)
	}
	m.matches[2].Mark = 2
	if _, err := compileRouteRules(m); err == nil || !strings.Contains(err.Error(), "invalid OR jump") {
		t.Fatalf("invalid grouped OR jump accepted: %v", err)
	}
}

func TestCompiledDomainPrefilterKernel(t *testing.T) {
	m := domainPrefilterRouting()
	collection := compiledKernelGeneration(t, m, nil, 1)
	const direct, block, redirect = ^uint32(0), 2, 7
	dest := netip.MustParseAddr("198.51.100.5")
	domains := collection.Maps["domain_routing_map"]
	program := collection.Programs["lan_ingress_l2"]
	for i, tc := range []struct {
		name       string
		port       uint16
		hits, bump uint32
		present    bool
		want, mark uint32
	}{
		{"missing bitmap", 443, 0, 0, false, direct, 0},
		{"unrelated hits", 443, 1 << 7, 1 << 7, true, direct, 0},
		{"second rule hits", 443, 1 << 1, 1 << 1, true, block, 0},
		{"routing bit alone hits", 443, 1 << 31, 0, true, block, 0},
		{"hit dominates maybe in one rule", 443, 1, 1 << 31, true, block, 0},
		{"earlier maybe wins", 443, 1 << 1, 0b11, true, redirect, 0},
		{"skip first run", 80, 1 << 1, 1 << 1, true, direct, 0},
		{"uncertain guard defers hit", 80, 1 << 1, 1 << 4, true, redirect, 0},
		{"uncertain guard expires at group boundary", 80, 1 << 2, 1 << 4, true, direct, 72},
		{"first mark wins", 80, 0b1100, 0, true, direct, 72},
		{"last mark wins alone", 80, 1 << 3, 0, true, direct, 73},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.present {
				var entry bpfDomainRouting
				entry.Routing[0], entry.Bump[0] = tc.hits, tc.bump
				if err := domains.Update(dest.As16(), entry, ebpf.UpdateAny); err != nil {
					t.Fatal(err)
				}
			}
			src := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 21000+uint16(i))
			packet, _ := routingKernelPacket(src, netip.AddrPortFrom(dest, tc.port), consts.L4ProtoType_TCP)
			out := make([]byte, 256)
			got, err := program.Run(&ebpf.RunOptions{Data: packet, Context: make([]byte, len(out)), ContextOut: out})
			if mark := binary.NativeEndian.Uint32(out[8:12]); err != nil || got != tc.want || tc.want == direct && mark != tc.mark {
				t.Fatalf("verdict=%d mark=%d err=%v; want verdict=%d mark=%d", got, mark, err, tc.want, tc.mark)
			}
		})
	}
}
