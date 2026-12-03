// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/plugin"
	dns "github.com/miekg/dns"
)

func BenchmarkKernelRouteFields(b *testing.B) {
	event := KernelFlowEvent{
		Src: netip.MustParseAddr("192.0.2.1").As16(), Dst: netip.MustParseAddr("198.51.100.2").As16(),
		Sport: [2]byte{0xc0, 0x00}, Dport: [2]byte{0x01, 0xbb}, L4Proto: uint8(consts.L4ProtoType_TCP),
		Ifindex: 3, Generation: 42, MAC: [6]byte{2, 0, 0, 0, 0, 1}, RuleID: RouteRuleNone,
	}
	b.ReportAllocs()
	c := &ControlPlane{core: &controlPlaneCore{}}
	for b.Loop() {
		event.fields(c, "lan0", "default", nil, "")
	}
}

func TestKernelRouteLogFields(t *testing.T) {
	var raw [kernelFlowEventSize]byte
	src := netip.MustParseAddr("192.0.2.1").As16()
	dst := netip.MustParseAddr("198.51.100.2").As16()
	binary.NativeEndian.PutUint64(raw[0:8], (uint64(1)<<63)|77)
	binary.NativeEndian.PutUint64(raw[8:16], 123456789)
	binary.NativeEndian.PutUint32(raw[36:40], 29)
	binary.NativeEndian.PutUint32(raw[40:44], 5)
	binary.NativeEndian.PutUint32(raw[48:52], 7)
	binary.NativeEndian.PutUint32(raw[52:56], 9)
	binary.NativeEndian.PutUint32(raw[56:60], 11)
	binary.NativeEndian.PutUint32(raw[60:64], 4321)
	copy(raw[64:80], src[:])
	copy(raw[80:96], dst[:])
	binary.BigEndian.PutUint16(raw[112:114], 53000)
	binary.BigEndian.PutUint16(raw[114:116], 443)
	binary.NativeEndian.PutUint16(raw[118:120], 12)
	copy(raw[126:142], "curl")
	copy(raw[142:150], []byte{FlowEventBlock, uint8(consts.L4ProtoType_TCP), 46, FlowEventFlagWAN | FlowEventFlagFallback, 1, 2, 1, FlowCloseNone})

	event, ok := decodeKernelFlowEvent(raw[:])
	if !ok {
		t.Fatal("valid event rejected")
	}
	if event.PID != 4321 || event.Physinif != 9 || event.EgressIfindex != 11 || event.RuleID != 12 || event.ProcessName() != "curl" {
		t.Fatalf("unexpected decoded metadata: %+v", event)
	}
	registry := newRoutingDomainRegistry()
	query := dnsTestRequest(t, "service.example.", 1)
	reply := new(dns.Msg).SetReply(query.MessageCopy())
	reply.Answer = []dns.RR{testARecord("service.example.", "198.51.100.2")}
	observeDNSRegistry(registry, func(string) []uint32 { return nil }, query, &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(reply)})
	c := &ControlPlane{core: &controlPlaneCore{domainRegistry: registry}}
	fields := event.fields(c, "wan0", "work", []string{"direct", "block", "proxy"}, "")
	for k, want := range map[string]any{
		"generation": uint32(29), "profile": "work", "profile_id": uint32(5), "datapath": "kernel",
		"source": "192.0.2.1:53000", "destination": "service.example:443", "direction": "wan_egress",
		"network": "tcp4", "dscp": uint8(46), "interface": "wan0", "action": "block", "outbound": "block",
		"destination_ip": "198.51.100.2:443", "destination_name_source": "dns",
		"original_outbound": "proxy", "fallback": true, "reason": "no_connectivity", "mark": uint32(0),
		"pid": uint32(4321), "pname": "curl", "rule_id": uint16(12),
	} {
		if got := fields[k]; got != want {
			t.Errorf("%s = %#v, want %#v", k, got, want)
		}
	}
	if _, ok := fields["ifindex"]; ok {
		t.Fatal("kernel route log exposed the numeric interface index")
	}
	if _, ok := decodeKernelFlowEvent(raw[1:]); ok {
		t.Fatal("truncated event accepted")
	}
	raw[148] = 255
	if _, ok := decodeKernelFlowEvent(raw[:]); ok {
		t.Fatal("unknown event reason accepted")
	}
	// Verify inbound DNAT decoding.
	raw[148] = 0
	natDst := netip.MustParseAddr("198.51.100.99").As16()
	copy(raw[96:112], natDst[:])
	binary.BigEndian.PutUint16(raw[116:118], 8443)
	raw[145] = FlowEventFlagInbound | FlowEventFlagDNAT
	inb, ok := decodeKernelFlowEvent(raw[:])
	if !ok || !inb.IsInbound() || !inb.IsDNAT() || inb.NATDestAddrPort().String() != "198.51.100.99:8443" {
		t.Fatalf("unexpected inbound DNAT event: ok=%v event=%+v nat=%v", ok, inb, inb.NATDestAddrPort())
	}
}

func TestKernelRouteDNSHintOmissions(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::2")
	now := time.Now()
	registry := newRoutingDomainRegistry()
	check := func(scenario string, registry *DomainRegistry) {
		t.Helper()
		if got := registry.dnsHint(ip); got != "" {
			t.Fatalf("%s: unexpected hint %q", scenario, got)
		}
	}
	check("no registry", nil)
	check("unobserved", registry)
	registry.Upsert("expired.example.", ip, nil, 60, now.Add(-time.Hour))
	check("expired before GC", registry)
	registry.Upsert("one.example.", ip, nil, 60, now)
	registry.mu.Lock()
	check("registry busy", registry)
	registry.mu.Unlock()
	registry.Upsert("two.example.", ip, nil, 60, now)
	check("shared address", registry)

	registry = newRoutingDomainRegistry()
	registry.Upsert("one.example.", ip, nil, 60, now)
	registry.memoryLimit = registry.memoryUsed
	registry.Upsert("omitted.example.", ip, nil, 60, now)
	check("incomplete coverage", registry)
}
