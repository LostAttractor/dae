// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
)

func TestRoutingCodegenClearsSkippedDomainUncertaintyKernel(t *testing.T) {
	prepared := prepareFlowRulesForTest(t, "", `
domain(full: shared.example) -> proxy(mark:37, skip_while_noalive)
dport(2000) -> direct(mark:91)
dport(2001) -> direct(mark:92)
dport(2002) -> direct(mark:93)
dport(2003) -> direct(mark:94)
domain(full: other.example) -> direct(mark:96)
domain(full: selected.example) -> direct(mark:95)`)
	m, _ := routingMatcherForTest(t, prepared)
	insns, err := compileRouteRules(m)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(insns, func(ins asm.Instruction) bool { return strings.Contains(ins.Reference(), "_port_") }) {
		t.Fatal("fixture did not produce a fused port tree")
	}
	if !slices.ContainsFunc(insns, func(ins asm.Instruction) bool {
		return ins.OpCode.JumpOp() == asm.JSet && strings.HasPrefix(ins.Reference(), "route_rules_domain_terminal_")
	}) {
		t.Fatal("fixture did not produce a shared domain terminal")
	}
	for _, backend := range []string{"interpreter", "codegen"} {
		t.Run(backend, func(t *testing.T) {
			var collection *ebpf.Collection
			if backend == "codegen" {
				collection = compiledKernelGeneration(t, m, nil, 1)
			} else {
				var state *BPFState
				collection, state = routingKernelFixture(t, nil, 1, nil)
				m.bpf = state
				if err := m.BuildKernspace(); err != nil {
					t.Fatal(err)
				}
			}
			source, destination := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.2")
			var snapshot bpfDomainRouting
			copy(snapshot.Bump[:], m.domainMatcher.MatchDomainBitmap("shared.example"))
			copy(snapshot.Routing[:], m.domainMatcher.MatchDomainBitmap("selected.example"))
			if err := collection.Maps["domain_routing_map"].Update(destination.As16(), snapshot, ebpf.UpdateAny); err != nil {
				t.Fatal(err)
			}
			program := collection.Programs["lan_ingress_l2"]
			// Ports 2000 through 2003 hit the port tree. Port 2004 reaches
			// the cached domain group after the same ambiguous proxy skip.
			for i := range 5 {
				src := netip.AddrPortFrom(source, uint16(41000+i))
				dst := netip.AddrPortFrom(destination, uint16(2000+i))
				frame, _ := routingKernelPacket(src, dst, consts.L4ProtoType_TCP)
				out := make([]byte, 256)
				verdict, err := program.Run(&ebpf.RunOptions{Data: frame, Context: make([]byte, len(out)), ContextOut: out})
				if mark := binary.NativeEndian.Uint32(out[8:12]); err != nil || verdict != ^uint32(0) || mark != uint32(91+i) {
					t.Fatalf("unavailable proxy, port %d: verdict=%d mark=%d err=%v", dst.Port(), verdict, mark, err)
				}
			}
			// Bringing the proxy up exposes the ambiguous first rule, proving
			// the previous traffic did pass through its unavailable branch.
			connectivity := bpfOutboundConnectivityQuery{Outbound: uint8(consts.OutboundUserDefinedMin), Ipversion: 4, L4proto: 6}
			if err := collection.Maps["outbound_connectivity_map"].Update(connectivity, bpfOutboundConnectivity{State: outboundConnectivityAlive}, ebpf.UpdateAny); err != nil {
				t.Fatal(err)
			}
			src, dst := netip.AddrPortFrom(source, 41005), netip.AddrPortFrom(destination, 2000)
			frame, proto := routingKernelPacket(src, dst, consts.L4ProtoType_TCP)
			verdict, err := program.Run(&ebpf.RunOptions{Data: frame, Context: make([]byte, 256)})
			if err != nil || verdict != 7 {
				t.Fatalf("available proxy: ambiguous rule must hand off, verdict=%d err=%v", verdict, err)
			}
			key := bpfTuplesKey{Sport: common.Htons(src.Port()), Dport: common.Htons(dst.Port()), L4proto: proto}
			key.Sip.U6Addr8, key.Dip.U6Addr8 = src.Addr().As16(), dst.Addr().As16()
			var result bpfRoutingResult
			if err := lookupKernelHandoff(collection.Maps["routing_tuples_map"], key, &result); err != nil ||
				result.Outbound != uint8(consts.OutboundControlPlaneRouting) || result.Mark != 0 {
				t.Fatalf("available proxy: ambiguous rule committed its route: %+v, %v", result, err)
			}
		})
	}
}
