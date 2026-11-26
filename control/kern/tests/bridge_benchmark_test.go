//go:build linux && dae_bpf_tests

// SPDX-License-Identifier: AGPL-3.0-only

package tests

import (
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/internal/bridgeorigin"
	"golang.org/x/sys/unix"
)

// Measure the uninstrumented LAN classifier, not test_bridge_ingress (which
// reads metadata a second time to observe it). TEST_RUN cannot create bridge
// metadata. bpf-ns/pkt measures only master TCX. The trace and exit metrics
// include all receive events while attached. Go's ns/op covers a batch.
func BenchmarkBridgePhysinif(b *testing.B) {
	for _, scenario := range []struct {
		name   string
		source string
		proto  uint8
		flags  uint8
	}{
		{"SYN/no-metadata", "", unix.IPPROTO_TCP, 2},
		{"SYN/trace", "trace", unix.IPPROTO_TCP, 2},
		{"SYN/netfilter", "netfilter", unix.IPPROTO_TCP, 2},
		{"TCP/established", "trace", unix.IPPROTO_TCP, 16},
		{"UDP/cache-hit", "trace", unix.IPPROTO_UDP, 0},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			withTestBridge(b, func(f *bridgeFixture) {
				// Suppress unrelated IPv6 address-discovery packets during timing.
				if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/disable_ipv6", []byte("1"), 0); err != nil {
					b.Fatal(err)
				}
				setBridgeNetfilter(b, scenario.source == "netfilter")
				obj, err := loadTestObjects(b, "LanIngressL2")
				if err != nil {
					b.Fatal(err)
				}
				installRoutingFlow(b, obj, []bpftestMatchSet{{Type: uint8(consts.MatchType_Fallback)}})
				program := obj.LanIngressL2
				attached, err := link.AttachTCX(link.TCXOptions{Interface: f.bridge.Index, Program: program, Attach: ebpf.AttachTCXIngress})
				if err != nil {
					b.Fatal(err)
				}
				defer attached.Close()
				stats, err := ebpf.EnableStats(unix.BPF_STATS_RUN_TIME)
				if err != nil {
					b.Fatal(err)
				}
				defer stats.Close()
				var observerPrograms []*ebpf.Program
				if scenario.source == "trace" {
					observer, err := bridgeorigin.Attach(obj.BridgeRxMap)
					if err != nil {
						b.Fatal(err)
					}
					defer observer.Close()
					for _, event := range []link.Link{observer.Receive, observer.Exit, observer.ListExit} {
						info, err := event.Info()
						if err != nil {
							b.Fatal(err)
						}
						program, err := ebpf.NewProgramFromID(info.Program)
						if err != nil {
							b.Fatal(err)
						}
						defer program.Close()
						observerPrograms = append(observerPrograms, program)
					}
				}
				packet := bridgePacket(netip.MustParseAddrPort("192.0.2.2:40000"), netip.MustParseAddrPort("192.0.2.1:443"), scenario.proto, f.bridge.HardwareAddr, scenario.flags)
				destination := &unix.SockaddrLinklayer{Ifindex: f.peers[0].Attrs().Index, Protocol: nativeUint16(unix.ETH_P_ALL)}
				const batch = 1024
				send := func() {
					for range batch {
						if err := unix.Sendto(f.fd, packet, 0, destination); err != nil {
							b.Fatal(err)
						}
					}
				}
				send() // Warm instruction/data caches and the UDP source decision.
				statsOf := func(programs ...*ebpf.Program) ebpf.ProgramStats {
					var total ebpf.ProgramStats
					for _, prog := range programs {
						stat, err := prog.Stats()
						if err != nil {
							b.Fatal(err)
						}
						total.Runtime += stat.Runtime
						total.RunCount += stat.RunCount
					}
					return total
				}
				var rxBefore, exitBefore ebpf.ProgramStats
				if len(observerPrograms) != 0 {
					rxBefore, exitBefore = statsOf(observerPrograms[0]), statsOf(observerPrograms[1:]...)
				}
				var elapsed time.Duration
				var packets uint64
				for b.Loop() {
					before := statsOf(program)
					send()
					after := statsOf(program)
					if count := after.RunCount - before.RunCount; count != batch {
						b.Fatalf("received %d classifier runs, want %d; timing contaminated or packets still queued", count, batch)
					}
					elapsed += after.Runtime - before.Runtime
					packets += batch
				}
				b.ReportMetric(float64(elapsed.Nanoseconds())/float64(packets), "bpf-ns/pkt")
				if len(observerPrograms) != 0 {
					report := func(before, after ebpf.ProgramStats, unit string) {
						runs := after.RunCount - before.RunCount
						if runs < packets {
							b.Fatalf("only %d %s events for %d packets", runs, unit, packets)
						}
						b.ReportMetric(float64((after.Runtime-before.Runtime).Nanoseconds())/float64(runs), unit)
					}
					report(rxBefore, statsOf(observerPrograms[0]), "trace-ns/run")
					report(exitBefore, statsOf(observerPrograms[1:]...), "exit-ns/run")
				}
			})
		})
	}
}
