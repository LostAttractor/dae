// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/plugin"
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

func TestRuleIDUserspaceAndASMParity(t *testing.T) {
	rulesText := `
dport(8081) -> direct(mark:11)
dport(8082) -> proxy(mark:12)
dport(8083) -> direct(mark:13)
dport(8084) -> block
domain(full:alpha.example) -> direct(mark:21)
domain(full:beta.example) -> proxy(mark:22)
l4proto(tcp) && dport(9000) -> direct(mark:31)
`
	m, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", rulesText))
	plane := &ControlPlane{routingMatcher: m}
	src := netip.MustParseAddrPort("192.0.2.1:50000")
	dstIP := netip.MustParseAddr("198.51.100.1")

	cases := []struct {
		name     string
		port     uint16
		domain   string
		wantOut  consts.OutboundIndex
		wantMark uint32
		wantExpr string
	}{
		{"port_run_1", 8081, "", consts.OutboundDirect, 11, "8081"},
		{"port_run_2", 8082, "", consts.OutboundUserDefinedMin, 12, "8082"},
		{"port_run_3", 8083, "", consts.OutboundDirect, 13, "8083"},
		{"port_run_4", 8084, "", consts.OutboundBlock, 0, "8084"},
		{"domain_1", 443, "alpha.example", consts.OutboundDirect, 21, "alpha.example"},
		{"domain_2", 443, "beta.example", consts.OutboundUserDefinedMin, 22, "beta.example"},
		{"multi_clause", 9000, "", consts.OutboundDirect, 31, "9000"},
		{"fallback", 9999, "", consts.OutboundDirect, 0, "direct"},
	}

	seenRuleIDs := make(map[uint16]bool)
	for _, tc := range cases {
		eval, err := m.matchDetail(routingInput{
			src: src, dst: netip.AddrPortFrom(dstIP, tc.port),
			l4proto: consts.L4ProtoType_TCP, domain: tc.domain,
		})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if eval.outbound != tc.wantOut || eval.mark != tc.wantMark {
			t.Fatalf("%s: got outbound=%v mark=%d, want %v/%d", tc.name, eval.outbound, eval.mark, tc.wantOut, tc.wantMark)
		}
		if eval.ruleID == RouteRuleNone {
			t.Fatalf("%s: missing rule_id", tc.name)
		}
		expr, _, _, _, ok := plane.RuleMetadata(eval.ruleID)
		if !ok {
			t.Fatalf("%s: RuleMetadata(%d) not found", tc.name, eval.ruleID)
		}
		if !bytes.Contains([]byte(expr), []byte(tc.wantExpr)) {
			t.Fatalf("%s: RuleMetadata(%d) expr=%q, want substring %q", tc.name, eval.ruleID, expr, tc.wantExpr)
		}
		seenRuleIDs[eval.ruleID] = true
	}

	// Verify generated ASM passes every distinct rule_id via R5 to route_apply.
	insns, err := compileRouteRules(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := linkRouteBranches(insns); err != nil {
		t.Fatal(err)
	}
	emittedR5 := make(map[uint16]bool)
	for i := 1; i < len(insns); i++ {
		if insns[i].IsFunctionCall() && insns[i].Reference() == "route_apply" {
			prev := insns[i-1]
			if prev.Dst != asm.R5 {
				t.Fatalf("instruction before route_apply does not load R5: %v", prev)
			}
			emittedR5[uint16(prev.Constant)] = true
		}
	}
	for id := range seenRuleIDs {
		if !emittedR5[id] {
			t.Errorf("ASM route_apply never emitted R5=%d (emitted=%v)", id, emittedR5)
		}
	}
}

func TestDynamicInspectCapturePreservesRouting(t *testing.T) {
	prepared := prepareFlowRulesForTest(t, "", `
dport(443) -> direct(mark:41)
dport(8443) -> proxy(mark:42)
`)
	prepared.enableInspectCapture()
	m, _ := routingMatcherForTest(t, prepared)
	if !m.inspectCapture {
		t.Fatal("inspect capture predicate was not compiled")
	}
	insns, err := compileRouteRules(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := linkRouteBranches(insns); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(insns, func(ins asm.Instruction) bool {
		return ins.IsFunctionCall() && ins.Reference() == "route_http_inspect_gate"
	}) {
		t.Fatal("compiled routing has no inspect gate")
	}
	g, routing := newTestRegistry(2, time.Hour)
	now := time.Now()
	routeIP := netip.MustParseAddr("192.0.2.1")
	inspectIP := netip.MustParseAddr("192.0.2.2")
	literalIP := netip.MustParseAddr("192.0.2.3")
	g.Upsert("route.example.", routeIP, testBitmap(0), 120, now)
	otherRouteIP := netip.MustParseAddr("192.0.2.4")
	g.Upsert("another-route.example.", otherRouteIP, testBitmap(0), 120, now)
	g.Upsert("inspect.example.", inspectIP, nil, 240, now.Add(time.Second))
	g.memoryLimit = g.memoryUsed
	plane := &ControlPlane{
		core: &controlPlaneCore{domainRegistry: g}, routingState: m.routingState,
	}
	eval := func(ip netip.Addr, port uint16, allowed bool) routingEvaluation {
		t.Helper()
		m.httpClientAllowed = func(netip.Addr, [6]byte) bool { return allowed }
		got, err := m.matchDetail(routingInput{
			src: netip.MustParseAddrPort("192.0.2.10:50000"),
			dst: netip.AddrPortFrom(ip, port), l4proto: consts.L4ProtoType_TCP, kernel: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := eval(inspectIP, 443, true); got.captureFlags != 0 || got.outbound != consts.OutboundDirect || got.mark != 41 {
		t.Fatalf("disabled inspect changed routing: %+v", got)
	}
	if err := plane.ApplyInspectCapture(InspectCaptureConfig{
		Enabled: true,
		Scope: plugin.Scope{
			{Host: "inspect.example", Ports: []uint16{443}},
			{Host: literalIP.String(), Ports: []uint16{8443}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if !routing.has(routeIP) || !routing.has(otherRouteIP) || routing.has(inspectIP) || g.memoryUsed != g.memoryLimit {
		t.Fatal("inspect changed main DNS routing projection or its memory budget")
	}
	for _, tc := range []struct {
		name             string
		ip               netip.Addr
		port             uint16
		allowed, capture bool
	}{
		{"dns match", inspectIP, 443, true, true},
		{"literal match", literalIP, 8443, true, true},
		{"wrong port for dns", inspectIP, 8443, true, false},
		{"wrong port for literal", literalIP, 443, true, false},
		{"denied client", inspectIP, 443, false, false},
		{"unrelated ip", routeIP, 443, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := eval(tc.ip, tc.port, tc.allowed)
			if (got.captureFlags&captureHTTP != 0) != tc.capture {
				t.Fatalf("wrong capture result: %+v", got)
			}
			if tc.port == 443 && (got.outbound != consts.OutboundDirect || got.mark != 41) ||
				tc.port == 8443 && (got.outbound != consts.OutboundUserDefinedMin || got.mark != 42) {
				t.Fatalf("inspect changed routing: %+v", got)
			}
		})
	}
	g.Sweep(now.Add(2 * time.Hour))
	if got := eval(inspectIP, 443, true); got.captureFlags != 0 {
		t.Fatalf("expired DNS evidence still captured: %+v", got)
	}
	if err := plane.ApplyInspectCapture(InspectCaptureConfig{}); err != nil {
		t.Fatal(err)
	}
	if plane.InspectCaptureEnabled() || eval(literalIP, 8443, true).captureFlags != 0 {
		t.Fatal("disabled inspect still captures")
	}
}

func TestInspectBackfillsTargetAfterExpiry(t *testing.T) {
	g, _ := newTestRegistry(1, time.Second)
	now := time.Now()
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	g.Upsert("a.example.", a, nil, 2, now)
	cfg := InspectCaptureConfig{Enabled: true, Scope: plugin.Scope{{Host: "*.example", Ports: []uint16{443}}}}
	p, err := compileInspectProjection(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.setInspectProjection(p, nil); err != nil {
		t.Fatal(err)
	}
	g.Upsert("b.example.", b, nil, 30, now.Add(time.Second))
	if len(p.waiting) != 1 || g.matchesInspect(netip.AddrPortFrom(b, 443), "", true) {
		t.Fatal("excess candidate did not wait")
	}
	same, err := compileInspectProjection(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.setInspectProjection(same, nil); err != nil || g.inspect != p {
		t.Fatalf("identical request replaced projection: %v", err)
	}
	g.Sweep(now.Add(3 * time.Second))
	if len(p.waiting) != 0 || !g.matchesInspect(netip.AddrPortFrom(b, 443), "", true) {
		t.Fatal("eligible candidate did not fill the released slot")
	}
}

func TestInspectWildcardUsesOrderedKnownHosts(t *testing.T) {
	g, _ := newTestRegistry(4, time.Hour)
	now := time.Now()
	excluded := netip.MustParseAddrPort("192.0.2.1:443")
	shared := netip.MustParseAddrPort("192.0.2.2:443")
	unknown := netip.MustParseAddrPort("192.0.2.3:443")
	g.Upsert("excluded.example.", excluded.Addr(), nil, 60, now)
	g.Upsert("excluded.example.", shared.Addr(), nil, 60, now)
	g.Upsert("allowed.example.", shared.Addr(), nil, 60, now)
	p, err := compileInspectProjection(InspectCaptureConfig{Enabled: true, Scope: plugin.Scope{
		{Host: "excluded.example", Ports: []uint16{443}, Exclude: true},
		{Host: "*", Ports: []uint16{443, 8443}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.setInspectProjection(p, nil); err != nil {
		t.Fatal(err)
	}
	if g.matchesInspect(excluded, "", true) || g.matchesInspect(unknown, "", true) {
		t.Fatal("a domain exemption must not open the wildcard to an excluded or unknown IP")
	}
	if !g.matchesInspect(shared, "", true) || g.matchesInspect(shared, "excluded.example", false) {
		t.Fatal("shared IP must admit a candidate and honor the exact host exemption")
	}
	if !g.matchesInspect(netip.AddrPortFrom(unknown.Addr(), 8443), "", true) {
		t.Fatal("the unqualified 8443 wildcard should admit unknown IPs")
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
