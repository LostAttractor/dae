// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/internal/routingabi"
)

func TestKernelFlowAccountingSession(t *testing.T) {
	collection, state := routingKernelFixture(t, nil, 17, nil)
	matcher, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", ""))
	matcher.bpf = state
	if err := matcher.BuildKernspace(); err != nil {
		t.Fatal(err)
	}
	reader, err := ringbuf.NewReader(collection.Maps["flow_events"])
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	set := func(variable string, value any) {
		t.Helper()
		if err := collection.Variables[variable].Set(value); err != nil {
			t.Fatal(err)
		}
	}
	run := func(packet []byte) {
		t.Helper()
		if verdict, _, err := collection.Programs["lan_ingress_l2"].Test(packet); err != nil || verdict != ^uint32(0) {
			t.Fatalf("direct verdict=%d err=%v", verdict, err)
		}
	}
	for _, proto := range []consts.L4ProtoType{consts.L4ProtoType_TCP, consts.L4ProtoType_UDP} {
		src, dst := netip.MustParseAddrPort("192.0.2.1:53200"), netip.MustParseAddrPort("198.51.100.2:8443")
		packet, l4 := routingKernelPacket(src, dst, proto)
		key := tuplesKey(src, dst, l4)
		set("observe_flow_since_ns", uint64(0))
		set("observe_flags", ObserveFlagFlowEvents)
		run(packet)
		if reader.AvailableBytes() == 0 {
			t.Fatal("missing OPEN")
		}
		if _, err := reader.Read(); err != nil {
			t.Fatal(err)
		}
		totals := func() (uint64, uint64) {
			t.Helper()
			if proto == consts.L4ProtoType_TCP {
				var flow bpfTcpFlowState
				if err := collection.Maps["tcp_flow_map"].Lookup(key, &flow); err != nil {
					t.Fatal(err)
				}
				return flow.StartNs, flow.UploadBytes
			}
			var flow bpfUdpConnState
			if err := collection.Maps["udp_conn_state_map"].Lookup(key, &flow); err != nil {
				t.Fatal(err)
			}
			return flow.StartNs, flow.UploadBytes
		}
		if proto == consts.L4ProtoType_TCP {
			packet[len(packet)-7] = 0x18
			packet = append(packet, 42)
			binary.BigEndian.PutUint16(packet[16:], uint16(len(packet)-14))
		}
		start, before := totals()
		set("observe_flags", uint32(routingabi.OBSERVE_DRAIN_FLOWS))
		run(packet)
		_, drained := totals()
		if drained <= before {
			t.Fatalf("protocol %d failed to drain a current flow: %d -> %d", l4, before, drained)
		}
		set("observe_flags", ObserveFlagRouteLog)
		run(packet)
		set("observe_flow_since_ns", start+1)
		set("observe_flags", ObserveFlagFlowEvents)
		run(packet)
		if _, after := totals(); after != drained {
			t.Fatalf("protocol %d counted an ended session: %d -> %d", l4, drained, after)
		}
		if proto == consts.L4ProtoType_TCP {
			packet[len(packet)-8] = 0x14 // RST, with the one appended payload byte
			run(packet)
		}
		if reader.AvailableBytes() != 0 {
			t.Fatalf("protocol %d emitted a stale lifecycle event", l4)
		}
	}
}

// Direct routes survive an unavailable telemetry reader. A tuple only acquires
// a flow ID when its OPEN has a place in the ring.
func TestKernelFlowAdmissionWithFullRing(t *testing.T) {
	page := os.Getpagesize()
	collection, state := routingKernelFixture(t, nil, 17, func(spec *ebpf.CollectionSpec) {
		spec.Maps["flow_events"].MaxEntries = uint32(page)
	})
	matcher, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", ""))
	matcher.bpf = state
	if err := matcher.BuildKernspace(); err != nil {
		t.Fatal(err)
	}
	if err := collection.Variables["observe_flags"].Set(ObserveFlagFlowEvents); err != nil {
		t.Fatal(err)
	}
	reader, err := ringbuf.NewReader(collection.Maps["flow_events"])
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddrPort("198.51.100.2:8443")
	run := func(packet []byte) {
		t.Helper()
		if verdict, _, err := collection.Programs["lan_ingress_l2"].Test(packet); err != nil || verdict != ^uint32(0) {
			t.Fatalf("direct verdict=%d err=%v", verdict, err)
		}
	}
	for port := range page/kernelFlowEventSize + 1 {
		packet, _ := routingKernelPacket(netip.AddrPortFrom(src, uint16(10000+port)), dst, consts.L4ProtoType_TCP)
		run(packet)
	}
	if reader.AvailableBytes() < page-kernelFlowEventSize-8 {
		t.Fatalf("ring did not fill: %d bytes", reader.AvailableBytes())
	}
	client := netip.AddrPortFrom(src, 50001)
	tcp, tcpProto := routingKernelPacket(client, dst, consts.L4ProtoType_TCP)
	udp, udpProto := routingKernelPacket(client, dst, consts.L4ProtoType_UDP)
	run(tcp)
	run(udp)
	var stream bpfTcpFlowState
	var datagram bpfUdpConnState
	if err := collection.Maps["tcp_flow_map"].Lookup(tuplesKey(client, dst, tcpProto), &stream); err != nil || stream.FlowId != 0 {
		t.Fatalf("unpublished TCP flow ID %d, err=%v", stream.FlowId, err)
	}
	if err := collection.Maps["udp_conn_state_map"].Lookup(tuplesKey(client, dst, udpProto), &datagram); err != nil || datagram.FlowId != 0 {
		t.Fatalf("unpublished UDP flow ID %d, err=%v", datagram.FlowId, err)
	}
	for reader.AvailableBytes() > 0 {
		if _, err := reader.Read(); err != nil {
			t.Fatal(err)
		}
	}
	tcp[len(tcp)-7] = 0x14
	run(tcp)
	if reader.AvailableBytes() != 0 {
		t.Fatal("unexpected close for a TCP flow without an OPEN")
	}
	run(udp)
	if reader.AvailableBytes() == 0 {
		t.Fatal("UDP admission did not recover after the reader drained the ring")
	}
	rec, err := reader.Read()
	if err != nil {
		t.Fatal(err)
	}
	open, ok := decodeKernelFlowEvent(rec.RawSample)
	if !ok || open.EventType != FlowEventOpen || open.FlowID == 0 {
		t.Fatalf("invalid recovered UDP OPEN: %+v", open)
	}
	state.TcpFlowMap = collection.Maps["tcp_flow_map"]
	state.UdpConnStateMap = collection.Maps["udp_conn_state_map"]
	control := ControlPlane{core: &controlPlaneCore{bpf: state}}
	snapshot, err := control.lookupKernelFlow(kernelFlowLookup{key: tuplesKey(client, dst, udpProto), id: open.FlowID})
	if err != nil || !snapshot.active || snapshot.uploadBytes != 12 {
		t.Fatalf("new UDP accounting lifetime: %+v, err=%v", snapshot, err)
	}
}
