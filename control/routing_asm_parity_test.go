// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common/consts"
)

func TestRoutingASMMixedGuardKernelParity(t *testing.T) {
	var matches []bpfMatchSet
	var profiles []routingProfile
	for _, flags := range []uint8{0, matchFlagNot} {
		start := uint32(len(matches))
		matches = append(matches,
			bpfMatchSet{Type: uint8(consts.MatchType_DomainSet), Action: uint8(consts.MatchActionAnd), Mark: 4},
			bpfMatchSet{Type: uint8(consts.MatchType_DomainSet), Value: [16]byte{1}, Action: uint8(consts.MatchActionOr), Mark: 1},
			bpfMatchSet{Type: uint8(consts.MatchType_Port), Value: encodePortRange([2]uint16{443, 443}), Action: uint8(consts.MatchActionConditionalJump), Mark: 2, Flags: flags},
			bpfMatchSet{Type: uint8(consts.MatchType_Fallback), Mark: 91},
			bpfMatchSet{Type: uint8(consts.MatchType_Fallback), Mark: 92},
		)
		profiles = append(profiles, routingProfile{
			ID:    uint32(len(profiles) + 1),
			Spans: []routingSpan{{Start: start, End: uint32(len(matches))}},
		})
	}
	for _, backend := range []string{"reference", "generated"} {
		t.Run(backend, func(t *testing.T) {
			m := &RoutingMatcher{
				defaultProfileID: 1, profileInfo: profiles,
				routingState: &routingState{matches: matches, routing: RoutingProgram{end: len(matches)}},
			}
			var collection *ebpf.Collection
			if backend == "generated" {
				collection = compiledKernelGeneration(t, m, nil, 1)
			} else {
				collection, m.bpf = routingKernelFixture(t, nil, 1, nil)
				if err := m.BuildKernspace(); err != nil {
					t.Fatal(err)
				}
			}
			program := collection.Programs["lan_ingress_l2"]
			for i, tc := range []struct {
				name                       string
				profile, hits, bumps, mark uint32
				port                       uint16
			}{
				{"port hit overrides domain maybe", 1, 1, 3, 91, 443},
				{"port hit preserves prior clause maybe", 1, 0, 3, 0, 443},
				{"domain maybe survives port miss", 1, 1, 3, 0, 444},
				{"guard miss bypasses guarded rule", 1, 1, 1, 92, 444},
				{"port hit negates to miss", 2, 1, 3, 92, 443},
				{"domain maybe survives negation", 2, 1, 3, 0, 444},
				{"complete miss negates to hit", 2, 1, 1, 91, 444},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if err := collection.Variables["default_routing_profile"].Set(tc.profile); err != nil {
						t.Fatal(err)
					}
					src := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 21000+uint16(i))
					dst := netip.AddrPortFrom(netip.MustParseAddr("198.51.100.5"), tc.port)
					var evidence bpfDomainRouting
					evidence.Routing[0], evidence.Bump[0] = tc.hits, tc.bumps
					if err := collection.Maps["domain_routing_map"].Update(dst.Addr().As16(), evidence, ebpf.UpdateAny); err != nil {
						t.Fatal(err)
					}
					packet, _ := routingKernelPacket(src, dst, consts.L4ProtoType_TCP)
					out := make([]byte, 256)
					got, err := program.Run(&ebpf.RunOptions{Data: packet, Context: make([]byte, len(out)), ContextOut: out})
					want := ^uint32(0)
					if tc.mark == 0 {
						want = 7 // Ambiguous guard hands off instead of committing a mark.
					}
					if err != nil || got != want || tc.mark != 0 && binary.NativeEndian.Uint32(out[8:12]) != tc.mark {
						t.Fatalf("verdict=%d mark=%d err=%v; want verdict=%d rule mark=%d", got, binary.NativeEndian.Uint32(out[8:12]), err, want, tc.mark)
					}
				})
			}
		})
	}
}
