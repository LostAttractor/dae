// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/common/consts"
)

func TestRoutingCodegenPortPriority(t *testing.T) {
	rules := []bpfMatchSet{
		{Value: encodePortRange([2]uint16{100, 110}), Mark: 1},
		{Value: encodePortRange([2]uint16{5, 105}), Mark: 2},
		{Value: encodePortRange([2]uint16{104, 104}), Mark: 3}, // shadowed
		{Value: encodePortRange([2]uint16{111, 120}), Mark: 1},
		{Value: encodePortRange([2]uint16{65535, 65535}), Mark: 4},
	}
	spans, arms, err := portDecisions(rules)
	if err != nil {
		t.Fatal(err)
	}
	for port, pos := 0, 0; port <= 65535; port++ {
		if pos+1 < len(spans) && port == spans[pos+1].from {
			pos++
		}
		var got, want uint32
		if arm := spans[pos].arm; arm >= 0 {
			got = arms[arm].Mark
		}
		for _, rule := range rules {
			lo, hi := ParsePortRange(rule.Value[:])
			if port >= int(lo) && port <= int(hi) {
				want = rule.Mark
				break
			}
		}
		if got != want {
			t.Fatalf("port %d: mark %d, want %d", port, got, want)
		}
	}
}

func TestPortDecisionBitmap(t *testing.T) {
	const base, end = 65504, 65536
	spans := []portDecision{{base, -1}, {base + 1, 2}, {base + 4, -1}, {base + 5, 2}, {base + 7, -1},
		{base + 9, 2}, {base + 17, -1}, {base + 22, 2}, {base + 23, -1}, {base + 25, 2}}
	mask := portDecisionBitmap(spans, end)
	for p, i := base, 0; p < end; p++ {
		if i+1 < len(spans) && p == spans[i+1].from {
			i++
		}
		if got, want := (mask>>(p-base))&1 != 0, spans[i].arm == 2; got != want {
			t.Fatalf("port %d: bit=%t, want %t (mask %#x)", p, got, want, mask)
		}
	}
	if mask := portDecisionBitmap(spans, end+1); mask != 0 {
		t.Fatalf("nonlocal interval produced a bitmap: %#x", mask)
	}
	spans[4].arm = 3
	if mask := portDecisionBitmap(spans, end); mask != 0 {
		t.Fatalf("three arms produced a bitmap: %#x", mask)
	}
}

func portBitmapFixture(spacing int) *RoutingMatcher {
	const base = 4000
	makeRule := func(lo, hi uint16, mark uint32) bpfMatchSet {
		return bpfMatchSet{Type: uint8(consts.MatchType_Port), Value: encodePortRange([2]uint16{lo, hi}), Mark: mark}
	}
	rules := []bpfMatchSet{makeRule(base+5, base+7, 92)}
	for i := range min(64, consts.MaxMatchSetLen-2) {
		port := uint16(base + spacing*i)
		rules = append(rules, makeRule(port, port, uint32(91+i%2)))
	}
	rules = append(rules, bpfMatchSet{Type: uint8(consts.MatchType_Fallback), Mark: 93})
	return &RoutingMatcher{routingState: &routingState{matches: rules, routing: RoutingProgram{end: len(rules)}},
		defaultProfileID: 1, profileInfo: []routingProfile{{ID: 1, Spans: []routingSpan{{End: uint32(len(rules))}}}}}
}

func TestRoutingCodegenPortDispatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		spaced int
		bitmap bool
	}{
		{"sparse", 257, false},
		{"dense", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			instructions, err := compileRouteRules(portBitmapFixture(tc.spaced))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(instructions, func(ins asm.Instruction) bool {
				return ins.OpCode.JumpOp() == asm.JGE
			}) {
				t.Fatal("missing interval tree")
			}
			if got := slices.ContainsFunc(instructions, func(ins asm.Instruction) bool {
				return ins.OpCode.ALUOp() == asm.RSh
			}); got != tc.bitmap {
				t.Fatalf("emitted a bitmap shift: %t, want %t", got, tc.bitmap)
			}
		})
	}
}

func TestRoutingCodegenPortBitmapKernel(t *testing.T) {
	m := portBitmapFixture(1)
	c := compiledKernelGeneration(t, m, nil, 1)
	program := c.Programs["lan_ingress_l2"]
	src := netip.MustParseAddrPort("192.0.2.31:40000")
	dstIP := netip.MustParseAddr("198.51.100.34")
	const base = 4000
	for p := base - 1; p <= base+len(m.matches)-2; p++ {
		want := m.matches[len(m.matches)-1].Mark
		for _, rule := range m.matches[:len(m.matches)-1] {
			lo, hi := ParsePortRange(rule.Value[:])
			if int(lo) <= p && p <= int(hi) {
				want = rule.Mark
				break
			}
		}
		dst := netip.AddrPortFrom(dstIP, uint16(p))
		frame, _ := routingKernelPacket(src, dst, consts.L4ProtoType_TCP)
		out := make([]byte, 256)
		verdict, err := program.Run(&ebpf.RunOptions{Data: frame, Context: make([]byte, len(out)), ContextOut: out})
		if mark := binary.NativeEndian.Uint32(out[8:12]); err != nil || verdict != ^uint32(0) || mark != want {
			t.Fatalf("port %d: verdict=%d mark=%d err=%v; want direct mark %d", p, verdict, mark, err, want)
		}
	}
}

func TestRoutingCodegenPortBlocksKernel(t *testing.T) {
	rules := []bpfMatchSet{{
		Type: uint8(consts.MatchType_SourcePort), Value: encodePortRange([2]uint16{40000, 40000}),
		Action: uint8(consts.MatchActionConditionalJump), Mark: 5,
	}}
	for i := range 8 {
		port := uint16(2000 + i%4)
		rules = append(rules, bpfMatchSet{Type: uint8(consts.MatchType_Port),
			Value: encodePortRange([2]uint16{port, port}), Mark: uint32(100 + i)})
	}
	rules = append(rules, bpfMatchSet{Type: uint8(consts.MatchType_Fallback)})
	m := &RoutingMatcher{routingState: &routingState{matches: rules, routing: RoutingProgram{end: len(rules)}},
		defaultProfileID: 1, profileInfo: []routingProfile{{ID: 1, Spans: []routingSpan{{End: uint32(len(rules))}}}}}
	c := compiledKernelGeneration(t, m, nil, 1)
	for i, srcPort := range []uint16{40000, 40001} {
		src := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.31"), srcPort)
		for j := range 4 {
			dst := netip.AddrPortFrom(netip.MustParseAddr("198.51.100.34"), uint16(2000+j))
			frame, _ := routingKernelPacket(src, dst, consts.L4ProtoType_TCP)
			out := make([]byte, 256)
			verdict, err := c.Programs["lan_ingress_l2"].Run(&ebpf.RunOptions{Data: frame, Context: make([]byte, 256), ContextOut: out})
			mark := binary.NativeEndian.Uint32(out[8:12])
			if err != nil || verdict != ^uint32(0) || mark != uint32(100+4*i+j) {
				t.Fatalf("%v -> %v: verdict=%d mark=%d err=%v", src, dst, verdict, mark, err)
			}
		}
	}
}
