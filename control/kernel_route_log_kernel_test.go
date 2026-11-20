// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/internal/routingabi"
	"github.com/daeuniverse/dae/pkg/dnscache"
	"github.com/daeuniverse/dae/pkg/logger"
	log "github.com/sirupsen/logrus"
)

func TestKernelRouteLogDatapath(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
	}{{"disabled", false}, {"enabled", true}} {
		t.Run(tc.name, func(t *testing.T) {
			const generation = 17
			matcher, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", `
dport(18443) -> direct(mark:91)
dport(18444) -> block
dport(18445) -> proxy(mark:17)`))
			collection, bpf := routingKernelFixture(t, nil, generation, func(spec *ebpf.CollectionSpec) {
				if err := matcher.specializeRouting(t.Context(), spec); err != nil {
					t.Fatal(err)
				}
				spec.Maps["route_debug_events"].MaxEntries = uint32(os.Getpagesize())
				if err := spec.Variables["route_debug_enabled"].Set(kernelRouteLogValue(tc.enabled)); err != nil {
					t.Fatal(err)
				}
			})
			matcher.bpf = bpf
			bpf.compiledRouting = true
			if err := matcher.BuildKernspace(); err != nil {
				t.Fatal(err)
			}
			wan, lan := collection.Programs["tproxy_wan_egress_l2"], collection.Programs["lan_ingress_l2"]
			for _, program := range []*ebpf.Program{lan, wan} {
				info, err := program.Info()
				if err != nil {
					t.Fatal(err)
				}
				insns, err := info.Instructions()
				if err != nil {
					t.Logf("cannot inspect translated BPF: %v", err)
					continue
				}
				var hasDebug, hasMetadata bool
				for _, insn := range insns {
					if fn := btf.FuncMetadata(&insn); fn != nil {
						hasMetadata = true
						hasDebug = hasDebug || fn.Name == "record_route_debug"
					}
				}
				if hasMetadata {
					t.Logf("%s: translated BPF has route logger: %v", info.Name, hasDebug)
					if hasDebug != tc.enabled {
						t.Errorf("%s: translated logger reachable=%v (enabled=%v)", info.Name, hasDebug, tc.enabled)
					}
				}
			}
			key := bpfOutboundConnectivityQuery{Outbound: uint8(consts.OutboundUserDefinedMin), L4proto: 6, Ipversion: 4}
			if err := collection.Maps["outbound_connectivity_map"].Update(key, bpfOutboundConnectivity{
				State: routingabi.OUTBOUND_CONNECTIVITY_NOALIVE_DIRECT,
			}, ebpf.UpdateAny); err != nil {
				t.Fatal(err)
			}
			src4 := netip.MustParseAddrPort("192.0.2.1:53000")
			dst4 := netip.MustParseAddr("198.51.100.2")
			direct, _ := routingKernelPacket(src4, netip.AddrPortFrom(dst4, 18443), consts.L4ProtoType_TCP)
			directUDP, _ := routingKernelPacket(src4, netip.AddrPortFrom(dst4, 18443), consts.L4ProtoType_UDP)
			fallback, _ := routingKernelPacket(src4, netip.AddrPortFrom(dst4, 18445), consts.L4ProtoType_TCP)
			block, _ := routingKernelPacket(netip.MustParseAddrPort("[2001:db8::1]:53000"),
				netip.MustParseAddrPort("[2001:db8::2]:18444"), consts.L4ProtoType_TCP)
			run := func(program *ebpf.Program, packet []byte, repeat, verdict, mark uint32) {
				t.Helper()
				out := make([]byte, 256)
				got, err := program.Run(&ebpf.RunOptions{
					Data: packet, Context: make([]byte, len(out)), ContextOut: out, Repeat: repeat,
				})
				if err != nil || got != verdict || binary.NativeEndian.Uint32(out[8:12]) != mark {
					t.Fatalf("verdict/mark=%d/%d, want %d/%d (%v)",
						got, binary.NativeEndian.Uint32(out[8:12]), verdict, mark, err)
				}
			}
			drain := func() []kernelRouteEvent {
				t.Helper()
				var events []kernelRouteEvent
				var badRecord bool
				var readErr error
				stream, err := startKernelEvents(collection.Maps["route_debug_events"], time.Second, kernelEventSink{
					sample: func(raw []byte) {
						if event, ok := decodeKernelRouteEvent(raw); ok {
							events = append(events, event)
						} else {
							badRecord = true
						}
					},
					exit: func(err error) { readErr = err },
				})
				if err != nil {
					t.Fatal(err)
				}
				stream.stop(true)
				if badRecord || readErr != nil {
					t.Fatalf("ring returned invalid data (malformed=%v, err=%v)", badRecord, readErr)
				}
				return events
			}
			run(lan, direct, 1, ^uint32(0), 91)
			direct[len(direct)-7] = 0x10 // ACK on the already-routed TCP flow.
			run(lan, direct, 1, ^uint32(0), 91)
			run(wan, block, 1, 2, 0)
			run(lan, fallback, 1, ^uint32(0), 17)
			run(lan, directUDP, 1, ^uint32(0), 91)
			run(lan, directUDP, 1, ^uint32(0), 91) // Cache hit, not another decision.
			events := drain()
			if !tc.enabled {
				if len(events) != 0 {
					t.Fatalf("disabled route logging emitted %d events", len(events))
				}
				return
			}
			if len(events) != 4 {
				t.Fatalf("expected TCP direct/block/fallback and UDP direct events, without ACK or cache duplicates; got %+v", events)
			}
			ports := []uint16{18443, 18444, 18445, 18443}
			for i, e := range events {
				if e.Generation != generation || e.Profile != matcher.defaultProfileID ||
					binary.BigEndian.Uint16(e.Dport[:]) != ports[i] {
					t.Errorf("unexpected event provenance: %+v", e)
				}
			}
			if events[0].Mark != 91 || events[0].Outbound != uint8(consts.OutboundDirect) ||
				events[1].Outbound != uint8(consts.OutboundBlock) || events[1].Flags != kernelRouteWAN|kernelRouteIPv6 ||
				events[2].Reason != 1 || events[2].Mark != 17 || events[2].OriginalOutbound != key.Outbound ||
				events[3].L4Proto != uint8(consts.L4ProtoType_UDP) || events[3].Mark != 91 ||
				events[3].Outbound != uint8(consts.OutboundDirect) {
				t.Fatalf("unexpected verdict details: %+v", events)
			}
			budgetMap := collection.Maps["route_debug_budget"]
			var budgets []bpfRouteDebugWindow
			run(wan, block, 256, 2, 0)
			if err := budgetMap.Lookup(uint32(0), &budgets); err != nil {
				t.Fatal(err)
			}
			var limited uint64
			for _, budget := range budgets {
				limited += budget.Limited
			}
			if limited == 0 {
				t.Fatal("SYN flood did not exercise event rate limiting")
			}
			drain()
			// Reset the limiter to exercise the full-ring path independently.
			clear(budgets)
			for range os.Getpagesize()/kernelRouteEventSize + 1 {
				if err := budgetMap.Update(uint32(0), budgets, ebpf.UpdateAny); err != nil {
					t.Fatal(err)
				}
				run(wan, block, 1, 2, 0)
			}
			lost, err := readKernelEventLosses(collection.Maps["route_debug_losses"])
			if err != nil || lost == 0 || len(drain()) == 0 {
				t.Fatalf("expected queued events and overflow losses, got %d losses (%v)", lost, err)
			}

			// The real consumer publishes the queued decision and loss summary at info.
			if err := budgetMap.Update(uint32(0), budgets, ebpf.UpdateAny); err != nil {
				t.Fatal(err)
			}
			run(wan, block, 1, 2, 0)
			bpf.routingGeneration = generation
			run(lan, block, 1, 2, 0)
			bpf.RouteDebugEvents = collection.Maps["route_debug_events"]
			bpf.RouteDebugBudget = budgetMap
			bpf.RouteDebugLosses = collection.Maps["route_debug_losses"]
			registry := newRoutingDomainRegistry()
			registry.Upsert("blocked.example.", netip.MustParseAddr("2001:db8::2"), nil, 60, time.Now())
			plane := &ControlPlane{
				ctx:            t.Context(),
				core:           &controlPlaneCore{bpf: bpf, domainRegistry: registry},
				routingMatcher: matcher,
				kernelRouteLog: KernelRouteLogEnabled("info"),
			}
			plane.SetRouteLogNames(true, []string{"lan"})
			t.Cleanup(func() { plane.SetRouteLogNames(false, nil) })
			plane.logNames.Load().lan.cache.Put(netip.MustParseAddr("2001:db8::1"), dnscache.Record[string]{Value: "laptop.lan.", Expires: time.Now().Add(time.Minute)}, 0)
			standard := log.StandardLogger()
			level, output, formatter := standard.GetLevel(), standard.Out, standard.Formatter
			var records bytes.Buffer
			standard.SetLevel(log.InfoLevel)
			standard.SetOutput(&records)
			standard.SetFormatter(logger.NewTextFormatter(true))
			t.Cleanup(func() {
				standard.SetLevel(level)
				standard.SetOutput(output)
				standard.SetFormatter(formatter)
			})
			plane.startKernelRouteLog()
			if bpf.routeLog == nil {
				t.Fatal("kernel route log not started at info")
			}
			bpf.routeLog.stop(true)
			if bytes.Count(records.Bytes(), []byte("source_ip=")) != 1 {
				t.Fatalf("expected only the LAN route to show the cached name: %s", &records)
			}
			for _, want := range []string{"level=info msg=route datapath=kernel network=tcp6 action=block ",
				"source=laptop:53000 destination=blocked.example:18444 source_ip=[2001:db8::1]:53000 destination_ip=[2001:db8::2]:18444 destination_name_source=dns",
				"source=[2001:db8::1]:53000 destination=blocked.example:18444 destination_ip=[2001:db8::2]:18444 destination_name_source=dns",
				"level=info msg=kernel route log losses ", "ring_full="} {
				if !bytes.Contains(records.Bytes(), []byte(want)) {
					t.Errorf("missing %q from logs: %s", want, &records)
				}
			}
		})
	}
}
