// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/internal/routingabi"
)

func routingBenchmarkFragment(packet []byte) []byte {
	// IPv4 fragment payloads except the last must be multiples of eight.
	packet = append(packet, 0, 0, 0, 0)
	binary.BigEndian.PutUint16(packet[16:18], uint16(len(packet)-14))
	binary.BigEndian.PutUint16(packet[20:22], 0x2000)
	return packet
}

func BenchmarkKernelRoutingCodegen(b *testing.B) {
	benchmarkKernelRoutingCodegen(b, false)
}

func BenchmarkKernelRoutingCodegenDomainOR(b *testing.B) {
	benchmarkKernelRoutingCodegen(b, true)
}

func benchmarkKernelRoutingCodegen(b *testing.B, domainOR bool) {
	const firstPort, selectedMark = 2000, 37
	// Four entries include the fallback: the three scalar rules stay unfused.
	for _, count := range []int{4, 16, 128, 1024} {
		for _, backend := range []struct {
			name     string
			compiled bool
		}{{"interpreter", false}, {"codegen", true}} {
			b.Run(fmt.Sprintf("rules=%d/%s", count, backend.name), func(b *testing.B) {
				if count > consts.MaxMatchSetLen {
					b.Skip("routing capacity is smaller than fixture")
				}
				matches := make([]bpfMatchSet, count)
				for i := range count - 1 {
					port := uint16(firstPort + i)
					outbound := consts.OutboundBlock
					if i%2 != 0 {
						outbound = consts.OutboundDirect
					}
					matches[i] = bpfMatchSet{
						Value: encodePortRange([2]uint16{port, port}), Type: uint8(consts.MatchType_Port),
						Action: uint8(consts.MatchActionRoute), Outbound: uint8(outbound),
					}
					if domainOR {
						match := &matches[i]
						match.Type = uint8(consts.MatchType_DomainSet)
						binary.LittleEndian.PutUint32(match.Value[:], uint32(i))
						tail := min(i/4*4+3, count-2)
						if i < tail {
							match.Action, match.Mark = uint8(consts.MatchActionOr), uint32(tail-i)
						} else if i/4%2 == 0 || i == count-2 {
							match.Outbound = uint8(consts.OutboundDirect)
							match.Mark = selectedMark
						} else {
							match.Outbound = uint8(consts.OutboundBlock)
						}
					} else if outbound == consts.OutboundBlock {
						// Keep port hits distinguishable from the blocking fallback.
						matches[i].Mark = selectedMark
					}
				}
				matches[count-1] = bpfMatchSet{
					Type: uint8(consts.MatchType_Fallback), Action: uint8(consts.MatchActionRoute), Outbound: uint8(consts.OutboundBlock),
				}
				const profileID = 1
				matcher := &RoutingMatcher{
					routingState:     &routingState{matches: matches, routing: RoutingProgram{end: count}},
					defaultProfileID: profileID,
					profileInfo:      []routingProfile{{ID: profileID, Spans: []routingSpan{{End: uint32(count)}}}},
				}
				collection, state := routingKernelFixture(b, nil, 1, func(spec *ebpf.CollectionSpec) {
					if backend.compiled {
						if err := matcher.specializeRouting(b.Context(), spec); err != nil {
							b.Fatal(err)
						}
					}
				})
				state.compiledRouting = backend.compiled
				matcher.bpf = state
				if err := matcher.BuildKernspace(); err != nil {
					b.Fatal(err)
				}
				program := collection.Programs["tproxy_wan_egress_l2"]
				info, err := program.Info()
				if err != nil {
					b.Fatal(err)
				}
				source := netip.MustParseAddrPort("192.0.2.1:42000")
				dest := netip.MustParseAddr("198.51.100.1")
				type trial struct {
					name     string
					dest     netip.AddrPort
					outbound consts.OutboundIndex
					mark     uint32
					fragment bool
				}
				trials := []trial{
					{name: "first", dest: netip.AddrPortFrom(dest, firstPort), outbound: consts.OutboundBlock, mark: selectedMark},
					{name: "last", dest: netip.AddrPortFrom(dest, uint16(firstPort+count-2)), outbound: consts.OutboundBlock, mark: selectedMark},
					{name: "miss", dest: netip.AddrPortFrom(dest, 443), outbound: consts.OutboundBlock},
				}
				if domainOR {
					known := netip.MustParseAddrPort("198.51.100.3:443")
					domains := collection.Maps["domain_routing_map"]
					if err := domains.Update(known.Addr().As16(), bpfDomainRouting{}, ebpf.UpdateAny); err != nil {
						b.Fatal(err)
					}
					trials = []trial{{name: "miss-unknown", dest: netip.AddrPortFrom(dest, 443), outbound: consts.OutboundBlock}, {name: "miss-known", dest: known, outbound: consts.OutboundBlock}}
					for i, pos := range []struct {
						name string
						bit  int
					}{{"first", 0}, {"middle", (count / 2) &^ 7}, {"last", count - 2}} {
						if count < 32 {
							break
						}
						// These three positions all select direct. Give them nonzero
						// marks so their fragments reach routing but cannot be sent.
						for j, name := range []string{"hit", "maybe"} {
							var entry bpfDomainRouting
							bit := uint32(1) << (pos.bit % 32)
							outbound, mark := consts.OutboundDirect, uint32(selectedMark)
							entry.Bump[pos.bit/32] = bit
							if name == "hit" {
								entry.Routing[pos.bit/32] = bit
							} else {
								outbound, mark = consts.OutboundControlPlaneRouting, 0
							}
							ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(4 + i*2 + j)})
							if err := domains.Update(ip.As16(), entry, ebpf.UpdateAny); err != nil {
								b.Fatal(err)
							}
							trials = append(trials, trial{name: name + "-" + pos.name, dest: netip.AddrPortFrom(ip, 443), outbound: outbound, mark: mark, fragment: true})
						}
					}
				}
				scratchMap := collection.Maps["ingress_scratch_map"]
				for _, trial := range trials {
					b.Run(trial.name, func(b *testing.B) {
						packet, proto := routingKernelPacket(source, trial.dest, consts.L4ProtoType_TCP)
						if trial.fragment {
							packet = routingBenchmarkFragment(packet)
						}
						// The per-CPU update zero-pads the supplied slice.
						if err := scratchMap.Update(uint32(0), []bpfIngressScratch(nil), ebpf.UpdateAny); err != nil {
							b.Fatal(err)
						}
						var total time.Duration
						for b.Loop() {
							verdict, duration, err := program.Benchmark(packet, 1000, b.ResetTimer)
							if err != nil || verdict != 2 {
								b.Fatalf("expected kernel block: verdict=%d err=%v", verdict, err)
							}
							total += duration
						}
						b.ReportMetric(0, "ns/op")
						b.ReportMetric(float64(total.Nanoseconds())/float64(b.N), "bpf-ns/op")
						if n, ok := info.VerifiedInstructions(); ok {
							b.ReportMetric(float64(n), "verified-insns")
						}
						if n, err := info.JitedSize(); err == nil {
							b.ReportMetric(float64(n), "jit-bytes")
						}
						key := bpfTuplesKey{Sport: common.Htons(source.Port()), Dport: common.Htons(trial.dest.Port()), L4proto: proto}
						key.Sip.U6Addr8, key.Dip.U6Addr8 = source.Addr().As16(), trial.dest.Addr().As16()
						// A drop can also occur before routing. Read the decision from
						// the timed tuple, including marks that a first fragment drops.
						var scratch []bpfIngressScratch
						if err := scratchMap.Lookup(uint32(0), &scratch); err != nil {
							b.Fatal(err)
						}
						want := int64(trial.outbound) | int64(trial.mark)<<routingabi.ROUTE_RESULT_MARK_SHIFT
						routed := false
						for _, cpu := range scratch {
							if cpu.Tuples.Five == key {
								routed = true
								if cpu.State.Result != want {
									b.Fatalf("timed route result %#x, want %#x", cpu.State.Result, want)
								}
							}
						}
						if !routed {
							b.Fatal("timed tuple did not reach routing")
						}
						var flow bpfTcpFlowState
						if err := collection.Maps["tcp_flow_map"].Lookup(key, &flow); !errors.Is(err, ebpf.ErrKeyNotExist) {
							b.Fatalf("benchmark cached a routing decision: %+v, %v", flow, err)
						}
						var handoff bpfRoutingHandoff
						if err := collection.Maps["routing_tuples_map"].Lookup(key, &handoff); !errors.Is(err, ebpf.ErrKeyNotExist) {
							b.Fatalf("benchmark published a proxy handoff: %+v, %v", handoff, err)
						}
					})
				}
			})
		}
	}
}
