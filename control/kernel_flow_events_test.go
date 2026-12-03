// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/api"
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

func TestConvertKernelFlowEventDirectionAndInterfaces(t *testing.T) {
	plane := &ControlPlane{core: &controlPlaneCore{}}
	now := time.Now()
	var sport, dport, natDport [2]byte
	binary.BigEndian.PutUint16(sport[:], 54321)
	binary.BigEndian.PutUint16(dport[:], 8443)
	binary.BigEndian.PutUint16(natDport[:], 443)

	// 1. Outbound LAN -> WAN with bridge physinif and FIB-resolved egress_ifindex.
	lanOut := plane.convertKernelFlowEvent(KernelFlowEvent{
		FlowID:        (1 << 63) | 1,
		Ifindex:       10,
		Physinif:      12,
		EgressIfindex: 2,
		Src:           netip.MustParseAddr("192.168.1.50").As16(),
		Dst:           netip.MustParseAddr("198.51.100.2").As16(),
		Sport:         sport,
		Dport:         dport,
		L4Proto:       uint8(consts.L4ProtoType_TCP),
		MAC:           [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}, nil, nil, now).Flow
	if lanOut.Direction != "outbound" || lanOut.Origin != "lan" ||
		lanOut.IngressIfIndex != 10 || lanOut.BridgePortIfIndex != 12 || lanOut.EgressIfIndex != 2 {
		t.Fatalf("outbound LAN->WAN mismatch: %+v", lanOut)
	}

	// 2. Outbound Local -> WAN (ifindex == 0, egress_ifindex == 2).
	localOut := plane.convertKernelFlowEvent(KernelFlowEvent{
		FlowID:        (1 << 63) | 2,
		EgressIfindex: 2,
		Flags:         FlowEventFlagWAN,
		PID:           777,
		Pname:         [16]byte{'c', 'u', 'r', 'l'},
		Src:           netip.MustParseAddr("198.51.100.1").As16(),
		Dst:           netip.MustParseAddr("203.0.113.10").As16(),
		Sport:         sport,
		Dport:         natDport,
		L4Proto:       uint8(consts.L4ProtoType_TCP),
	}, nil, nil, now).Flow
	if localOut.Direction != "outbound" || localOut.Origin != "local" ||
		localOut.IngressIfIndex != 0 || localOut.EgressIfIndex != 2 || localOut.IfIndex != 2 {
		t.Fatalf("outbound Local->WAN mismatch: %+v", localOut)
	}

	// 3. Inbound WAN -> Local (established SYN-ACK from local sshd/httpsd).
	wanLocal := plane.convertKernelFlowEvent(KernelFlowEvent{
		FlowID:  (1 << 63) | 3,
		Ifindex: 2,
		Flags:   FlowEventFlagInbound | FlowEventFlagWAN,
		PID:     999,
		Pname:   [16]byte{'s', 's', 'h', 'd'},
		Src:     netip.MustParseAddr("203.0.113.55").As16(),
		Dst:     netip.MustParseAddr("198.51.100.1").As16(),
		Sport:   sport,
		Dport:   natDport,
		L4Proto: uint8(consts.L4ProtoType_TCP),
	}, nil, nil, now).Flow
	if wanLocal.Direction != "inbound" || wanLocal.Origin != "wan" ||
		wanLocal.IngressIfIndex != 2 || wanLocal.EgressIfIndex != 0 ||
		wanLocal.PID != 999 || wanLocal.ProcessName != "sshd" {
		t.Fatalf("inbound WAN->Local mismatch: %+v", wanLocal)
	}
	if lk := kernelFlowLookupFor(&wanLocal); !lk.inbound {
		t.Fatalf("expected inbound lookup flag for WAN->Local flow: %+v", lk)
	}

	// 4. Inbound WAN -> LAN DNAT (pre-DNAT WAN VIP:443 -> LAN host:8443).
	wanLAN := plane.convertKernelFlowEvent(KernelFlowEvent{
		FlowID:        (1 << 63) | 4,
		Ifindex:       2,
		EgressIfindex: 10,
		Physinif:      12,
		Flags:         FlowEventFlagInbound | FlowEventFlagDNAT,
		Src:           netip.MustParseAddr("203.0.113.56").As16(),
		Dst:           netip.MustParseAddr("192.168.1.50").As16(),
		NATDst:        netip.MustParseAddr("198.51.100.1").As16(),
		Sport:         sport,
		Dport:         dport,
		NATDport:      natDport,
		L4Proto:       uint8(consts.L4ProtoType_TCP),
		MAC:           [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}, nil, nil, now).Flow
	if wanLAN.Direction != "inbound" || wanLAN.Origin != "wan" ||
		wanLAN.IngressIfIndex != 2 || wanLAN.EgressIfIndex != 10 ||
		wanLAN.BridgePortIfIndex != 12 ||
		wanLAN.NATDestIP != "198.51.100.1" || wanLAN.NATDestPort != 443 {
		t.Fatalf("inbound WAN->LAN DNAT mismatch: %+v", wanLAN)
	}

	// 5. kernelLinks.attachedInterfaceRoles separates LAN and WAN ifindexes.
	k := &kernelLinks{
		hostTCXLinks: []hostTCXLink{
			{linkIndex: 10, role: hostTCXLanIngress},
			{linkIndex: 10, role: hostTCXLanEgress},
			{linkIndex: 2, role: hostTCXWanIngress},
			{linkIndex: 2, role: hostTCXWanEgress},
		},
	}
	lan, wan := k.attachedInterfaceRoles()
	if _, ok := lan[10]; !ok || len(lan) != 1 {
		t.Fatalf("unexpected LAN roles: %+v", lan)
	}
	if _, ok := wan[2]; !ok || len(wan) != 1 {
		t.Fatalf("unexpected WAN roles: %+v", wan)
	}
}

func TestRuntimeCloseWithActiveObserveHubSucceeds(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	coreCtx, coreCancel := context.WithCancel(t.Context())
	b := &BPFState{bpfObjects: &bpfObjects{}}
	plane := &ControlPlane{
		core:     &controlPlaneCore{bpf: b, closed: coreCtx, close: coreCancel},
		dnsRelay: &dnsRelay{cancel: func() {}},
		ctx:      ctx,
		cancel:   cancel,
	}
	plane.core.addCleanup(b.Close)

	r := NewRuntime()
	r.planes[1] = plane
	r.current = plane

	hub := NewObserveHub(ObserveHubOptions{})
	hub.kernelEventsCfg.Store(true)
	r.observeHub.Store(hub)

	var disabledBeforeBPFClose bool
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation:                1,
		KernelFlowEventsSupported: true,
		SetKernelFlowEvents: func(enabled bool, _ *time.Time) error {
			b.routeLogMu.Lock()
			closed := b.routeLogClosed
			b.routeLogMu.Unlock()
			if closed {
				return net.ErrClosed
			}
			if !enabled {
				disabledBeforeBPFClose = true
			}
			return nil
		},
	})

	subCtx, subCancel := context.WithCancel(t.Context())
	defer subCancel()
	if _, err := hub.Subscribe(subCtx, api.ObserveStreamRequest{Channels: []string{"flows"}}, ""); err != nil {
		t.Fatal(err)
	}
	if !hub.KernelObserveActive() {
		t.Fatal("expected active kernel observation with live subscriber")
	}

	// Regression: live replace calls Runtime.Close() while a Moon SSE client is
	// still subscribed; Close() must disable telemetry before closing BPFState,
	// and a subsequent GoOffline() must not inherit net.ErrClosed.
	if err := r.Close(); err != nil {
		t.Fatalf("Runtime.Close() with active ObserveHub = %v, want nil", err)
	}
	if !disabledBeforeBPFClose {
		t.Fatal("ObserveHub did not disable kernel flow telemetry before BPFState closed")
	}
	if err := r.GoOffline(); err != nil {
		t.Fatalf("Runtime.GoOffline() after Close() = %v, want nil", err)
	}
}

func TestObserveHubCloseAfterBPFStateCloseIgnoresErrClosed(t *testing.T) {
	b := &BPFState{bpfObjects: &bpfObjects{}}
	plane := &ControlPlane{
		core: &controlPlaneCore{bpf: b},
	}
	hub := NewObserveHub(ObserveHubOptions{})
	hub.kernelEventsCfg.Store(true)
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation:                1,
		KernelFlowEventsSupported: true,
		SetKernelFlowEvents: func(enabled bool, _ *time.Time) error {
			if enabled {
				return nil
			}
			return plane.SetObserveFlags(0)
		},
	})

	subCtx, subCancel := context.WithCancel(t.Context())
	defer subCancel()
	if _, err := hub.Subscribe(subCtx, api.ObserveStreamRequest{Channels: []string{"flows"}}, ""); err != nil {
		t.Fatal(err)
	}
	if !hub.KernelObserveActive() {
		t.Fatal("expected active kernel observation before BPFState close")
	}

	// Simulate BPFState closing before ObserveHub teardown (race with shutdown).
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := hub.Close(); err != nil {
		t.Fatalf("ObserveHub.Close() after BPFState.Close() = %v, want nil", err)
	}
}
