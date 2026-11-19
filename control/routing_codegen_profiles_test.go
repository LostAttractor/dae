// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common/consts"
)

func sharedRoutingBody() (m *RoutingMatcher, prefix, profiles int) {
	capacity := min(1024, consts.MaxMatchSetLen)
	profiles = min(maxRoutingInterfaces+1, capacity/2)
	prefix = capacity - profiles
	matches := make([]bpfMatchSet, capacity)
	for i := range prefix {
		matches[i] = bpfMatchSet{
			Type: uint8(consts.MatchType_Dscp), Value: [16]byte{63},
			Outbound: uint8(consts.OutboundBlock),
		}
	}
	info := make([]routingProfile, profiles)
	for i := range info {
		slot := uint32(prefix + i)
		matches[slot] = bpfMatchSet{Type: uint8(consts.MatchType_Fallback), Mark: uint32(1000 + min(i, profiles-2))}
		info[i] = routingProfile{ID: uint32(i + 1), Spans: []routingSpan{{End: uint32(prefix)}, {Start: slot, End: slot + 1}}}
	}
	return &RoutingMatcher{
		defaultProfileID: 1, profileInfo: info,
		routingState: &routingState{matches: matches, routing: RoutingProgram{end: len(matches)}},
	}, prefix, profiles
}

func TestCompileRouteRulesSharesProfileBody(t *testing.T) {
	m, prefix, profiles := sharedRoutingBody()
	insns, err := compileRouteRules(m)
	if err != nil {
		t.Fatal(err)
	}
	// The final profiles deliberately select identical fallback actions.
	if calls := countRouteReferences(insns, "route_apply"); calls != prefix+profiles-1 {
		t.Fatalf("emitted %d terminal calls, want %d", calls, prefix+profiles-1)
	}
}

func TestCompileRouteRulesSharedProfileKernel(t *testing.T) {
	m, _, profiles := sharedRoutingBody()
	collection := compiledKernelGeneration(t, m, nil, 1)
	program := collection.Programs["lan_ingress_l2"]
	for _, index := range []int{0, profiles / 2, profiles - 2, profiles - 1} {
		if err := collection.Variables["default_routing_profile"].Set(uint32(index + 1)); err != nil {
			t.Fatal(err)
		}
		src := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 20000+uint16(index))
		dst := netip.MustParseAddrPort("198.51.100.2:443")
		packet, _ := routingKernelPacket(src, dst, consts.L4ProtoType_TCP)
		out := make([]byte, 256)
		ret, err := program.Run(&ebpf.RunOptions{Data: packet, Context: make([]byte, len(out)), ContextOut: out})
		if want := uint32(1000 + min(index, profiles-2)); err != nil ||
			ret != ^uint32(0) || binary.NativeEndian.Uint32(out[8:12]) != want {
			t.Fatalf("profile %d: verdict %d mark %d, err %v; want direct mark %d",
				index+1, ret, binary.NativeEndian.Uint32(out[8:12]), err, want)
		}
	}
}
