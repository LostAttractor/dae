// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common/consts"
)

func TestKernelFlowEventBinaryParity(t *testing.T) {
	if got := unsafe.Sizeof(KernelFlowEvent{}); got != kernelFlowEventSize {
		t.Fatalf("KernelFlowEvent size = %d, want %d", got, kernelFlowEventSize)
	}
	if got := unsafe.Sizeof(bpfKernelFlowEvent{}); got != kernelFlowEventSize {
		t.Fatalf("bpfKernelFlowEvent size = %d, want %d", got, kernelFlowEventSize)
	}
	src := netip.MustParseAddr("192.0.2.10").As16()
	dst := netip.MustParseAddr("198.51.100.20").As16()
	natDst := netip.MustParseAddr("203.0.113.5").As16()
	var pname [16]byte
	copy(pname[:], "curl")
	var sport, dport, natDport [2]byte
	binary.BigEndian.PutUint16(sport[:], 51234)
	binary.BigEndian.PutUint16(dport[:], 443)
	binary.BigEndian.PutUint16(natDport[:], 8443)
	in := bpfKernelFlowEvent{
		FlowId:           (uint64(1) << 63) | 99,
		TimestampNs:      9876543210,
		UploadBytes:      1024,
		DownloadBytes:    4096,
		DurationMs:       250,
		Generation:       7,
		Profile:          2,
		Mark:             0x55,
		Ifindex:          3,
		Physinif:         4,
		EgressIfindex:    5,
		Pid:              12345,
		Saddr:            src,
		Daddr:            dst,
		NatDaddr:         natDst,
		Sport:            binary.NativeEndian.Uint16(sport[:]),
		Dport:            binary.NativeEndian.Uint16(dport[:]),
		NatDport:         binary.NativeEndian.Uint16(natDport[:]),
		RuleId:           19,
		Mac:              [6]uint8{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		Pname:            pname,
		EventType:        FlowEventClose,
		L4protoType:      uint8(consts.L4ProtoType_TCP),
		Dscp:             18,
		Flags:            FlowEventFlagWAN | FlowEventFlagFallback | FlowEventFlagInbound | FlowEventFlagDNAT,
		Outbound:         uint8(consts.OutboundDirect),
		OriginalOutbound: uint8(consts.OutboundUserDefinedMin),
		Reason:           1,
		CloseReason:      FlowCloseFIN,
	}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, in); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	ev, ok := decodeKernelFlowEvent(raw)
	if !ok {
		t.Fatal("valid 160-byte kernel flow event rejected")
	}
	if ev.FlowID != in.FlowId || ev.TimestampNS != in.TimestampNs ||
		ev.UploadBytes != in.UploadBytes || ev.DownloadBytes != in.DownloadBytes ||
		ev.DurationMS != in.DurationMs || ev.Generation != in.Generation ||
		ev.Profile != in.Profile || ev.Mark != in.Mark ||
		ev.Ifindex != in.Ifindex || ev.Physinif != in.Physinif ||
		ev.EgressIfindex != in.EgressIfindex || ev.PID != in.Pid ||
		ev.RuleID != in.RuleId || ev.EventType != FlowEventClose ||
		ev.CloseReason != FlowCloseFIN || ev.ProcessName() != "curl" ||
		ev.SourceAddrPort() != netip.MustParseAddrPort("192.0.2.10:51234") ||
		ev.DestAddrPort() != netip.MustParseAddrPort("198.51.100.20:443") ||
		ev.NATDestAddrPort() != netip.MustParseAddrPort("203.0.113.5:8443") ||
		!ev.IsWAN() || !ev.IsInbound() || !ev.IsDNAT() || ev.IsIPv6() {
		t.Fatalf("decoded event mismatch: %+v", ev)
	}

	// Reject malformed event types, close reasons, flags, and lengths.
	for _, mutate := range []struct {
		name string
		fn   func([]byte) []byte
	}{
		{"short", func(b []byte) []byte { return b[:kernelFlowEventSize-1] }},
		{"bad_event_type", func(b []byte) []byte { b[142] = 9; return b }},
		{"bad_flags", func(b []byte) []byte { b[145] = 0x80; return b }},
		{"bad_outbound", func(b []byte) []byte { b[146] = 9; return b }},
		{"bad_reason", func(b []byte) []byte { b[148] = 9; return b }},
		{"bad_close_reason", func(b []byte) []byte { b[149] = 9; return b }},
	} {
		sample := append([]byte(nil), raw...)
		if _, ok := decodeKernelFlowEvent(mutate.fn(sample)); ok {
			t.Errorf("%s: invalid flow event accepted", mutate.name)
		}
	}
}

func TestKernelRouteLogThrottle(t *testing.T) {
	var throttle kernelRouteLogThrottle
	base := time.Unix(1700000000, 0)
	for i := range kernelRouteLogRatePerSec {
		if !throttle.allow(base.Add(time.Duration(i) * time.Millisecond)) {
			t.Fatalf("event %d within 16/s budget was throttled", i)
		}
	}
	if throttle.allow(base.Add(500 * time.Millisecond)) {
		t.Fatal("17th event in the same second should be throttled")
	}
	if !throttle.allow(base.Add(time.Second)) {
		t.Fatal("next second should reset text log throttle")
	}
}

func TestSetFlowEventSinkDoesNotStartReaderWhenDisabled(t *testing.T) {
	b := &BPFState{bpfObjects: &bpfObjects{}}
	plane := &ControlPlane{
		core: &controlPlaneCore{bpf: b},
	}
	plane.SetFlowEventSink(func(KernelFlowEvent, string) {})
	if b.routeLog != nil {
		t.Fatal("SetFlowEventSink started routeLog reader while ObserveFlags == 0")
	}
	// Closing BPFState concurrently with SetObserveFlags must not panic or race.
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := plane.SetObserveFlags(ObserveFlagFlowEvents); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("SetObserveFlags after Close = %v, want net.ErrClosed", err)
	}
	if b.routeLog != nil || plane.ObserveFlags() != 0 {
		t.Fatal("SetObserveFlags changed a closed plane")
	}
}
