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
	event := kernelRouteEvent{
		Src: netip.MustParseAddr("192.0.2.1").As16(), Dst: netip.MustParseAddr("198.51.100.2").As16(),
		Sport: [2]byte{0xc0, 0x00}, Dport: [2]byte{0x01, 0xbb}, L4Proto: uint8(consts.L4ProtoType_TCP),
		Ifindex: 3, Generation: 42, MAC: [6]byte{2, 0, 0, 0, 0, 1},
	}
	b.ReportAllocs()
	c := &ControlPlane{core: &controlPlaneCore{}}
	for b.Loop() {
		event.fields(c, "lan0", "default", nil)
	}
}

func TestKernelRouteLogFields(t *testing.T) {
	var raw [kernelRouteEventSize]byte
	src := netip.MustParseAddr("192.0.2.1").As16()
	dst := netip.MustParseAddr("198.51.100.2").As16()
	copy(raw[:16], src[:])
	copy(raw[16:32], dst[:])
	binary.BigEndian.PutUint16(raw[32:34], 53000)
	binary.BigEndian.PutUint16(raw[34:36], 443)
	binary.NativeEndian.PutUint32(raw[36:40], 29)
	binary.NativeEndian.PutUint32(raw[40:44], 5)
	binary.NativeEndian.PutUint32(raw[48:52], 7)
	copy(raw[58:64], []byte{uint8(consts.L4ProtoType_TCP), 46, kernelRouteWAN, 1, 2, 1})
	event, ok := decodeKernelRouteEvent(raw[:])
	if !ok {
		t.Fatal("valid event rejected")
	}
	registry := newRoutingDomainRegistry()
	query := dnsTestRequest(t, "service.example.", 1)
	reply := new(dns.Msg).SetReply(query.MessageCopy())
	reply.Answer = []dns.RR{testARecord("service.example.", "198.51.100.2")}
	observeDNSRegistry(registry, func(string) []uint32 { return nil }, query, &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(reply)})
	c := &ControlPlane{core: &controlPlaneCore{domainRegistry: registry}}
	fields := event.fields(c, "wan0", "work", []string{"direct", "block", "proxy"})
	for k, want := range map[string]any{
		"generation": uint32(29), "profile": "work", "profile_id": uint32(5), "datapath": "kernel",
		"source": "192.0.2.1:53000", "destination": "service.example:443", "direction": "wan_egress",
		"network": "tcp4", "dscp": uint8(46), "interface": "wan0", "action": "block", "outbound": "block",
		"destination_ip": "198.51.100.2:443", "destination_name_source": "dns",
		"original_outbound": "proxy", "fallback": true, "reason": "no_connectivity", "mark": uint32(0),
	} {
		if got := fields[k]; got != want {
			t.Errorf("%s = %#v, want %#v", k, got, want)
		}
	}
	if _, ok := fields["ifindex"]; ok {
		t.Fatal("kernel route log exposed the numeric interface index")
	}
	if _, ok := decodeKernelRouteEvent(raw[1:]); ok {
		t.Fatal("truncated event accepted")
	}
	raw[63] = 255
	if _, ok := decodeKernelRouteEvent(raw[:]); ok {
		t.Fatal("unknown event reason accepted")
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
