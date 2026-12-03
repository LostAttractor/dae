// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
)

func TestRoutePredicateLowering(t *testing.T) {
	for _, tc := range []struct {
		kind         consts.MatchType
		lookup, call string
	}{
		{kind: consts.MatchType_Fallback}, {kind: consts.MatchType_Port}, {kind: consts.MatchType_SourcePort},
		{kind: consts.MatchType_L4Proto}, {kind: consts.MatchType_IpVersion}, {kind: consts.MatchType_Dscp}, {kind: consts.MatchType_ProcessName},
		{kind: consts.MatchType_IfIndex, lookup: "routing_map"},
		{kind: consts.MatchType_APIIngress, call: "route_api_ingress"}, {kind: consts.MatchType_HTTPClient, call: "route_http_client"},
		{kind: consts.MatchType_HTTPInspect, call: "route_http_inspect_gate"},
		{kind: consts.MatchType_IpSet, call: "route_match_lpm"}, {kind: consts.MatchType_SourceIpSet, call: "route_match_lpm"}, {kind: consts.MatchType_Mac, call: "route_match_lpm"},
	} {
		e := routeAsmEmitter{aliases: make(map[string]string)}
		if err := e.predicate(bpfMatchSet{Type: uint8(tc.kind)}, 11, "rule", "hit", true); err != nil {
			t.Fatal(err)
		}
		var lookup, call string
		for _, ins := range e.insns {
			if ins.IsLoadFromMap() {
				lookup = ins.Reference()
			}
			if ins.IsFunctionCall() {
				call = ins.Reference()
			}
		}
		if lookup != tc.lookup || call != tc.call {
			t.Errorf("%v: map %q, call %q; want %q, %q", tc.kind, lookup, call, tc.lookup, tc.call)
		}
	}
}

func TestRoutePredicateRejectsInvalidOperands(t *testing.T) {
	for _, match := range []bpfMatchSet{
		{Type: uint8(consts.MatchType_IfIndex)},
		{Type: uint8(consts.MatchType_Port), Value: encodePortRange([2]uint16{10, 1})},
		{Type: uint8(consts.MatchType_QType)},
	} {
		if err := new(routeAsmEmitter).predicate(match, consts.MaxMatchSetLen, "rule", "hit", true); err == nil {
			t.Fatalf("type %d accepted invalid operands", match.Type)
		}
	}
}

func TestRoutePredicateKernelParity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root is required for isolated BPF verifier tests")
	}
	const physical = 11
	comm := [16]byte{'a', 's', 'h'}
	padded := comm
	padded[15] = 'x'
	pname := func(name [16]byte) (words [4]uint32) {
		for i := range words {
			words[i] = binary.NativeEndian.Uint32(name[i*4:])
		}
		return words
	}
	type sample struct {
		params  bpfRouteParams
		binding uint32
		hit     bool
	}
	for _, test := range []struct {
		name    string
		kind    consts.MatchType
		value   [16]byte
		samples []sample
	}{
		{"destination port", consts.MatchType_Port, encodePortRange([2]uint16{443, 443}), []sample{
			{params: bpfRouteParams{Dport: common.Htons(443)}, hit: true},
			{params: bpfRouteParams{Sport: common.Htons(443), Dport: common.Htons(444)}},
		}},
		{"source port range", consts.MatchType_SourcePort, encodePortRange([2]uint16{40000, 50000}), []sample{
			{params: bpfRouteParams{Sport: common.Htons(39999)}},
			{params: bpfRouteParams{Sport: common.Htons(40000)}, hit: true},
			{params: bpfRouteParams{Sport: common.Htons(50000)}, hit: true},
			{params: bpfRouteParams{Sport: common.Htons(50001), Dport: common.Htons(40000)}},
		}},
		{"DSCP", consts.MatchType_Dscp, [16]byte{42}, []sample{
			{params: bpfRouteParams{Dscp: 42}, hit: true},
			{params: bpfRouteParams{Dscp: 43}},
		}},
		{"process name padding", consts.MatchType_ProcessName, comm, []sample{
			{params: bpfRouteParams{HasPname: true, Pname: pname(comm)}, hit: true},
			{params: bpfRouteParams{HasPname: true, Pname: pname(padded)}},
			{params: bpfRouteParams{Pname: pname(comm)}},
		}},
		{"interface hotplug", consts.MatchType_IfIndex, [16]byte{}, []sample{
			{params: bpfRouteParams{Ifindex: 17}},
			{binding: 17, params: bpfRouteParams{Ifindex: 17}, hit: true},
			{binding: 17, params: bpfRouteParams{Ifindex: 18, Physinif: 17}, hit: true},
			{binding: 19, params: bpfRouteParams{Ifindex: 18, Physinif: 17}},
			{params: bpfRouteParams{Ifindex: 19}},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := &routingState{
				matches: make([]bpfMatchSet, physical+2),
				routing: RoutingProgram{end: physical + 2},
			}
			size := int32(unsafe.Sizeof(bpfRouteParams{}))
			e := routeAsmEmitter{aliases: make(map[string]string)}
			e.emit(asm.Mov.Reg(asm.R6, asm.R10), asm.Add.Imm(asm.R6, -size-8),
				asm.Mov.Imm(asm.R2, 0), asm.Mov.Reg(asm.R3, asm.R6), asm.Mov.Imm(asm.R4, size),
				asm.FnSkbLoadBytes.Call(), asm.JNE.Imm(asm.R0, 0, "error"))
			if err := e.predicate(bpfMatchSet{Type: uint8(test.kind), Value: test.value}, physical, "rule", "hit", true); err != nil {
				t.Fatal(err)
			}
			e.emit(asm.Mov.Imm(asm.R0, 0), asm.Return())
			e.emit(asm.Mov.Imm(asm.R0, 1).WithSymbol("hit"), asm.Return())
			e.emit(asm.Mov.Imm(asm.R0, 255).WithSymbol("error"), asm.Return())
			base, err := loadBPFSpec()
			if err != nil {
				t.Fatal(err)
			}
			const name = "test_predicate"
			spec := &ebpf.CollectionSpec{
				Maps:     map[string]*ebpf.MapSpec{"routing_map": base.Maps["routing_map"]},
				Programs: map[string]*ebpf.ProgramSpec{name: {Name: name, Type: ebpf.SchedCLS, License: "GPL", Instructions: e.insns}},
			}
			for _, m := range spec.Maps {
				m.Pinning = ebpf.PinNone
			}
			collection, err := ebpf.NewCollection(spec)
			if err != nil {
				t.Fatalf("load predicate: %+v", err)
			}
			t.Cleanup(collection.Close)
			program := collection.Programs["test_predicate"]
			if program == nil {
				t.Fatal("missing test predicate")
			}
			state.bpf = &BPFState{bpfObjects: &bpfObjects{bpfMaps: bpfMaps{RoutingMap: collection.Maps["routing_map"]}}}
			for i, sample := range test.samples {
				if test.kind == consts.MatchType_IfIndex {
					if err := state.updateIfindex(physical, sample.binding, true); err != nil {
						t.Fatal(err)
					}
				}
				var packet bytes.Buffer
				if err := binary.Write(&packet, binary.NativeEndian, sample.params); err != nil {
					t.Fatal(err)
				}
				var want uint32
				if sample.hit {
					want = 1
				}
				got, _, err := program.Test(packet.Bytes())
				if err != nil || got != want {
					t.Fatalf("sample %d: got %d, %v; want %d", i, got, err, want)
				}
			}
		})
	}
}

func TestRoutingCodegenScalarBranchesKernel(t *testing.T) {
	m, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", `
!dport(2000,2002-2004) && l4proto(tcp) && ipversion(4) -> direct(mark:91)
dport(2000,2002-2004) && dscp(7) -> direct(mark:92)
!ipversion(4) -> direct(mark:93)`))
	collection := compiledKernelGeneration(t, m, nil, 1)
	program := collection.Programs["lan_ingress_l2"]
	for i, sample := range []struct {
		port uint16
		dscp byte
		v6   bool
		want uint32
	}{
		{1999, 0, false, 91},
		{2000, 0, false, 0},
		{2000, 7, false, 92},
		{2001, 7, false, 91},
		{2002, 7, false, 92},
		{2004, 7, false, 92},
		{2005, 7, false, 91},
		{2005, 0, true, 93},
	} {
		source, destination := "192.0.2.33", "198.51.100.21"
		if sample.v6 {
			source, destination = "2001:db8::33", "2001:db8::21"
		}
		src := netip.AddrPortFrom(netip.MustParseAddr(source), uint16(41000+i))
		dst := netip.AddrPortFrom(netip.MustParseAddr(destination), sample.port)
		frame, _ := routingKernelPacket(src, dst, consts.L4ProtoType_TCP)
		if !sample.v6 {
			frame[15] = sample.dscp << 2
		}
		out := make([]byte, 256)
		verdict, err := program.Run(&ebpf.RunOptions{Data: frame, Context: make([]byte, len(out)), ContextOut: out})
		if mark := binary.NativeEndian.Uint32(out[8:12]); err != nil || verdict != ^uint32(0) || mark != sample.want {
			t.Fatalf("%v -> %v DSCP %d: verdict=%d mark=%d, want direct mark %d, err=%v", src, dst, sample.dscp, verdict, mark, sample.want, err)
		}
	}
}
