// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/internal/routingabi"
	"golang.org/x/sys/unix"
)

func TestKernelDirectTraffic(t *testing.T) {
	collection, state := routingKernelFixture(t, nil, 1, func(spec *ebpf.CollectionSpec) {
		full, err := loadBpf()
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"lan_egress_l2", "tproxy_wan_ingress_l2"} {
			spec.Programs[name] = full.Programs[name]
		}
	})
	matcher, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", ""))
	matcher.bpf = state
	if err := matcher.BuildKernspace(); err != nil {
		t.Fatal(err)
	}
	runtime := &Runtime{current: &ControlPlane{}, shared: collection.Maps}
	const next = ^uint32(0)
	run := func(t *testing.T, name string, packet []byte, cb0, want uint32) {
		t.Helper()
		ctx := make([]byte, 256)
		binary.NativeEndian.PutUint32(ctx[48:52], cb0)
		if verdict, err := collection.Programs[name].Run(&ebpf.RunOptions{Data: packet, Context: ctx}); err != nil || verdict != want {
			t.Fatalf("%s: verdict=%d, want %d, err=%v", name, verdict, want, err)
		}
	}
	var want [common.NetworkTypeCount]api.TrafficCounters
	check := func(t *testing.T) {
		t.Helper()
		if got, err := runtime.KernelDirectTraffic(); err != nil || got == nil || *got != want {
			t.Fatalf("kernel counters = %v, want %v, err=%v", got, want, err)
		}
	}
	for _, test := range []struct {
		network             common.NetworkIndex
		proto               consts.L4ProtoType
		source, destination string
		upload, download    string
		other               string
	}{
		{common.NetworkTCP4, consts.L4ProtoType_TCP, "192.0.2.1:40001", "198.51.100.1:443", "lan_ingress_l2", "lan_egress_l2", "tproxy_wan_ingress_l2"},
		{common.NetworkUDP4, consts.L4ProtoType_UDP, "192.0.2.1:40002", "198.51.100.1:443", "lan_ingress_l2", "lan_egress_l2", "tproxy_wan_ingress_l2"},
		{common.NetworkTCP6, consts.L4ProtoType_TCP, "[2001:db8::1]:40003", "[2001:db8::2]:443", "tproxy_wan_egress_l2", "tproxy_wan_ingress_l2", "lan_egress_l2"},
		{common.NetworkUDP6, consts.L4ProtoType_UDP, "[2001:db8::1]:40004", "[2001:db8::2]:443", "tproxy_wan_egress_l2", "tproxy_wan_ingress_l2", "lan_egress_l2"},
	} {
		t.Run(test.network.String(), func(t *testing.T) {
			src, dst := netip.MustParseAddrPort(test.source), netip.MustParseAddrPort(test.destination)
			payload := 12 // routingKernelPacket includes 12 UDP payload bytes.
			upload, _ := routingKernelPacket(src, dst, test.proto)
			download, _ := routingKernelPacket(dst, src, test.proto)
			if test.proto == consts.L4ProtoType_TCP {
				run(t, test.upload, upload, 0, next) // SYN has no payload.
				for _, packet := range []*[]byte{&upload, &download} {
					(*packet)[len(*packet)-7] = 0x18 // PSH/ACK.
					*packet = append(*packet, make([]byte, payload)...)
					if src.Addr().Is4() {
						binary.BigEndian.PutUint16((*packet)[16:18], uint16(len(*packet)-14))
					} else {
						binary.BigEndian.PutUint16((*packet)[18:20], uint16(len(*packet)-54))
					}
				}
			}
			for range 2 {
				run(t, test.upload, upload, 0, next)
			}
			run(t, test.other, download, 0, next)
			run(t, test.download, download, 0, next)
			want[test.network] = api.TrafficCounters{UploadBytes: uint64(2 * payload), DownloadBytes: uint64(payload)}
			check(t)
		})
	}
	client, resolver := netip.MustParseAddrPort("192.0.2.1:40005"), netip.MustParseAddrPort("198.51.100.53:53")
	query, _ := routingKernelPacket(client, resolver, consts.L4ProtoType_UDP)
	reply, _ := routingKernelPacket(resolver, client, consts.L4ProtoType_UDP)
	run(t, "lan_ingress_l2", query, 0, 7) // Captured DNS is not kernel direct.
	run(t, "lan_egress_l2", reply, 0xdae0dae0, next)
	check(t)

	t.Run("observed inbound UDP", func(t *testing.T) {
		peer := netip.MustParseAddrPort("198.51.100.3:40006")
		service := netip.MustParseAddrPort("192.0.2.1:8443")
		request, proto := routingKernelPacket(peer, service, consts.L4ProtoType_UDP)
		reply, _ := routingKernelPacket(service, peer, consts.L4ProtoType_UDP)
		key := tuplesKey(service, peer, proto)
		var mono unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
			t.Fatal(err)
		}
		pending := bpfInboundPendingMeta{SeenSec: uint32(mono.Nano() / int64(time.Second)), WanIfindex: 99}
		if err := collection.Maps["udp_inbound_pending_map"].Put(key, pending); err != nil {
			t.Fatal(err)
		}
		for _, flags := range []uint32{routingabi.OBSERVE_FLOW_EVENTS, 0} {
			if err := collection.Variables["observe_flags"].Set(flags); err != nil {
				t.Fatal(err)
			}
			run(t, "lan_ingress_l2", reply, 0, next)
			run(t, "lan_egress_l2", request, 0, next)
			check(t)
			var flow bpfUdpConnState
			if err := collection.Maps["udp_conn_state_map"].Lookup(key, &flow); err != nil || flow.FlowId == 0 || flow.UploadBytes != 12 || flow.DownloadBytes != 12 {
				t.Fatalf("inbound UDP accounting with observe_flags=%d: %+v, err=%v", flags, flow, err)
			}
		}
	})
}
