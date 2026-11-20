// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
)

func BenchmarkKernelRouteFields(b *testing.B) {
	event := kernelRouteEvent{
		Src: netip.MustParseAddr("192.0.2.1").As16(), Dst: netip.MustParseAddr("198.51.100.2").As16(),
		Sport: [2]byte{0xc0, 0x00}, Dport: [2]byte{0x01, 0xbb}, L4Proto: uint8(consts.L4ProtoType_TCP),
		Ifindex: 3, Generation: 42, MAC: [6]byte{2, 0, 0, 0, 0, 1},
	}
	b.ReportAllocs()
	for b.Loop() {
		event.fields("lan0", "default", nil)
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
	copy(raw[58:64], []byte{uint8(consts.L4ProtoType_TCP), 46, kernelRouteWAN, 1, 2, 1})
	event, ok := decodeKernelRouteEvent(raw[:])
	if !ok {
		t.Fatal("valid event rejected")
	}
	fields := event.fields("wan0", "work", []string{"direct", "block", "proxy"})
	for k, want := range map[string]any{
		"generation": uint32(29), "profile": "work", "profile_id": uint32(5), "datapath": "kernel",
		"source": "192.0.2.1:53000", "destination": "198.51.100.2:443", "direction": "wan_egress",
		"network": "tcp4", "dscp": uint8(46), "interface": "wan0", "action": "block", "outbound": "block",
		"original_outbound": "proxy", "fallback": true, "reason": "no_connectivity", "mark": uint32(0),
	} {
		if got := fields[k]; got != want {
			t.Errorf("%s = %#v, want %#v", k, got, want)
		}
	}
	if _, ok := decodeKernelRouteEvent(raw[1:]); ok {
		t.Fatal("truncated event accepted")
	}
	raw[63] = 255
	if _, ok := decodeKernelRouteEvent(raw[:]); ok {
		t.Fatal("unknown event reason accepted")
	}
}
