// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/component/sniffing"
	"golang.org/x/crypto/hkdf"
)

func TestKernelDynamicInspectMatchesHostPort(t *testing.T) {
	prepared := prepareFlowRulesForTest(t, "", "l4proto(tcp) -> direct(mark:37)")
	prepared.enableInspectCapture()
	m, _ := routingMatcherForTest(t, prepared)
	collection := compiledKernelGeneration(t, m, nil, 0)
	g, _ := newTestRegistry(int(collection.Maps["domain_routing_map"].MaxEntries()), time.Hour)
	t.Cleanup(func() { _ = g.Close() })
	p, err := compileInspectProjection(InspectCaptureConfig{Enabled: true, Scope: plugin.Scope{
		{Host: "198.51.100.1", Ports: []uint16{443}},
		{Host: "198.51.100.2", Ports: []uint16{8443}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.setInspectProjection(p, collection.Maps["inspect_targets_map"]); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		dst      string
		captured bool
	}{
		{"198.51.100.1:443", true},
		{"198.51.100.2:8443", true},
		{"198.51.100.1:8443", false},
		{"198.51.100.2:443", false},
	} {
		src := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(46000+i))
		packet, _ := routingKernelPacket(src, netip.MustParseAddrPort(tc.dst), consts.L4ProtoType_TCP)
		out := make([]byte, 256)
		verdict, err := collection.Programs["lan_ingress_l2"].Run(&ebpf.RunOptions{Data: packet, Context: make([]byte, 256), ContextOut: out})
		want := ^uint32(0)
		if tc.captured {
			want = 7
		}
		if err != nil || verdict != want || !tc.captured && binary.NativeEndian.Uint32(out[8:12]) != 37 {
			t.Fatalf("%s: verdict=%d want=%d, mark=%d, error=%v", tc.dst, verdict, want, binary.NativeEndian.Uint32(out[8:12]), err)
		}
	}
}

func TestKernelDynamicInspectPrefiltersNonQUICUDP(t *testing.T) {
	prepared := prepareFlowRulesForTest(t, "", "l4proto(udp) -> direct(mark:37)")
	prepared.enableInspectCapture()
	m, _ := routingMatcherForTest(t, prepared)
	collection := compiledKernelGeneration(t, m, nil, 0)
	g, _ := newTestRegistry(int(collection.Maps["domain_routing_map"].MaxEntries()), time.Hour)
	t.Cleanup(func() { _ = g.Close() })
	p, err := compileInspectProjection(InspectCaptureConfig{Enabled: true, Scope: plugin.Scope{
		{Host: "198.51.100.1", Ports: []uint16{443}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.setInspectProjection(p, collection.Maps["inspect_targets_map"]); err != nil {
		t.Fatal(err)
	}

	buildUDPPayload := func(srcPort uint16, payload []byte) []byte {
		src := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), srcPort)
		dst := netip.MustParseAddrPort("198.51.100.1:443")
		base, _ := routingKernelPacket(src, dst, consts.L4ProtoType_UDP)
		const ipOff = 14
		const udpOff = ipOff + 20
		pkt := append(base[:udpOff+8], payload...)
		binary.BigEndian.PutUint16(pkt[ipOff+2:], uint16(len(pkt)-ipOff))
		binary.BigEndian.PutUint16(pkt[udpOff+4:], uint16(len(pkt)-udpOff))
		return pkt
	}

	quicV1 := make([]byte, 40)
	quicV1[0], quicV1[4], quicV1[5] = 0xc0, 0x01, 8
	quicV2 := make([]byte, 40)
	quicV2[0], quicV2[1], quicV2[2], quicV2[3], quicV2[4], quicV2[5] = 0xd0, 0x6b, 0x33, 0x43, 0xcf, 8
	greasedV1 := buildTestGreasedQUICInitialForKernel(t, 0x00000001, []byte("rfc9287-new-token"), "greased-v1.example")
	greasedV2 := buildTestGreasedQUICInitialForKernel(t, 0x6b3343cf, []byte("rfc9287-new-token-v2"), "greased-v2.example")

	// End-to-end verification: the exact greased packets accepted by the kernel
	// pre-filter must also yield their SNI and h3 ALPN via Go SniffUdp.
	for _, want := range []struct {
		name   string
		pkt    []byte
		domain string
	}{
		{"greased-v1", greasedV1, "greased-v1.example"},
		{"greased-v2", greasedV2, "greased-v2.example"},
	} {
		sniffer := sniffing.NewPacketSniffer(want.pkt)
		domain, isQuic, err := sniffer.SniffUdp()
		isH3 := sniffer.IsHTTP3()
		_ = sniffer.Close()
		if err != nil || !isQuic || domain != want.domain || !isH3 {
			t.Fatalf("%s Go SniffUdp: domain=%q isQuic=%v h3=%v err=%v", want.name, domain, isQuic, isH3, err)
		}
	}

	// Negative bit6=0 cases that must stay in the eBPF fast path (not captured).
	greasedZeroToken := buildTestGreasedQUICInitialForKernel(t, 0x00000001, nil, "no-token.example")
	greasedBadVersion := make([]byte, 64)
	greasedBadVersion[0] = 0x83
	binary.BigEndian.PutUint32(greasedBadVersion[1:5], 0x12345678)
	greasedBadVersion[5] = 8
	greasedBadVersion[15] = 4  // non-zero token
	greasedBadVersion[20] = 24 // valid-looking length
	greased0RTT := make([]byte, 64)
	greased0RTT[0] = 0x90 // v1 0-RTT with bit6=0
	binary.BigEndian.PutUint32(greased0RTT[1:5], 0x00000001)
	greased0RTT[5] = 8
	greasedBadLen := make([]byte, 40)
	greasedBadLen[0] = 0x83
	binary.BigEndian.PutUint32(greasedBadLen[1:5], 0x00000001)
	greasedBadLen[5] = 8
	greasedBadLen[15] = 4  // non-zero token
	greasedBadLen[20] = 60 // exceeds datagram
	greasedTinyLen := make([]byte, 40)
	greasedTinyLen[0] = 0x83
	binary.BigEndian.PutUint32(greasedTinyLen[1:5], 0x00000001)
	greasedTinyLen[5] = 8
	greasedTinyLen[15] = 4
	greasedTinyLen[20] = 12 // < 20 min Initial payload
	stunBinding := make([]byte, 40)
	stunBinding[0], stunBinding[1] = 0x00, 0x01
	binary.BigEndian.PutUint32(stunBinding[4:8], 0x2112a442)
	randomBit6Zero := make([]byte, 64)
	for i := range randomBit6Zero {
		randomBit6Zero[i] = byte(0x80 | ((i * 37) & 0x3f))
	}
	wireGuard := make([]byte, 40)
	wireGuard[0] = 0x01 // WireGuard handshake initiation

	for i, tc := range []struct {
		name     string
		payload  []byte
		captured bool
	}{
		{"quic-v1-initial", quicV1, true},
		{"quic-v2-initial", quicV2, true},
		{"quic-v1-greased-token-initial", greasedV1, true},
		{"quic-v2-greased-token-initial", greasedV2, true},
		{"quic-v1-greased-zero-token", greasedZeroToken, false},
		{"quic-greased-bad-version", greasedBadVersion, false},
		{"quic-greased-0rtt", greased0RTT, false},
		{"quic-greased-truncated-len", greasedBadLen, false},
		{"quic-greased-tiny-len", greasedTinyLen, false},
		{"stun-binding", stunBinding, false},
		{"random-bit6-zero", randomBit6Zero, false},
		{"wireguard-udp-443", wireGuard, false},
		{"short-non-quic", []byte("hello"), false},
	} {
		pkt := buildUDPPayload(uint16(47000+i), tc.payload)
		out := make([]byte, 256)
		verdict, err := collection.Programs["lan_ingress_l2"].Run(&ebpf.RunOptions{Data: pkt, Context: make([]byte, 256), ContextOut: out})
		want := ^uint32(0)
		if tc.captured {
			want = 7
		}
		if err != nil || verdict != want || !tc.captured && binary.NativeEndian.Uint32(out[8:12]) != 37 {
			t.Fatalf("%s: verdict=%d want=%d, mark=%d, error=%v", tc.name, verdict, want, binary.NativeEndian.Uint32(out[8:12]), err)
		}
	}
}

func TestGreasedQUICInitialKernelFixtureSniffs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ver    uint32
		token  []byte
		sni    string
		wantOK bool
	}{
		{"v1-greased-with-token", 0x00000001, []byte("rfc9287-new-token"), "greased-v1.example", true},
		{"v2-greased-with-token", 0x6b3343cf, []byte("rfc9287-new-token-v2"), "greased-v2.example", true},
		{"v1-greased-zero-token", 0x00000001, nil, "no-token.example", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := buildTestGreasedQUICInitialForKernel(t, tc.ver, tc.token, tc.sni)
			if pkt[0]&0x40 != 0 {
				t.Fatalf("expected greased Fixed Bit == 0, got 0x%02x", pkt[0])
			}
			sniffer := sniffing.NewPacketSniffer(pkt)
			defer sniffer.Close()
			domain, isQuic, err := sniffer.SniffUdp()
			if tc.wantOK {
				if err != nil || !isQuic || domain != tc.sni || !sniffer.IsHTTP3() {
					t.Fatalf("SniffUdp: domain=%q isQuic=%v h3=%v err=%v", domain, isQuic, sniffer.IsHTTP3(), err)
				}
			} else if isQuic || domain != "" || err == nil {
				t.Fatalf("expected rejection, got domain=%q isQuic=%v err=%v", domain, isQuic, err)
			}
		})
	}
}

func buildTestGreasedQUICInitialForKernel(t *testing.T, rawVersion uint32, token []byte, sni string) []byte {
	t.Helper()
	var (
		firstByte byte
		salt      []byte
		keyLabel  string
		ivLabel   string
		hpLabel   string
	)
	switch rawVersion {
	case 0x00000001:
		firstByte = 0x83 // Long Header, Fixed Bit = 0 (greased), v1 Initial (0), 4-byte PN
		salt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case 0x6b3343cf:
		firstByte = 0x93 // Long Header, Fixed Bit = 0 (greased), v2 Initial (1), 4-byte PN
		salt = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		t.Fatalf("unsupported QUIC version 0x%x", rawVersion)
	}
	dcid := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}

	// Build minimal TLS 1.3 ClientHello with SNI + ALPN "h3".
	var ext []byte
	sniExt := append([]byte{0, byte(3 + len(sni)), 0, 0, byte(len(sni))}, sni...)
	binary.BigEndian.PutUint16(sniExt[0:2], uint16(3+len(sni)))
	binary.BigEndian.PutUint16(sniExt[3:5], uint16(len(sni)))
	ext = binary.BigEndian.AppendUint16(ext, 0)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sniExt)))
	ext = append(ext, sniExt...)
	alpnExt := []byte{0, 3, 2, 'h', '3'}
	ext = binary.BigEndian.AppendUint16(ext, 16)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(alpnExt)))
	ext = append(ext, alpnExt...)

	body := make([]byte, 0, 64+len(ext))
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	hello := make([]byte, 4+len(body))
	hello[0] = 1
	hello[1], hello[2], hello[3] = byte(len(body)>>16), byte(len(body)>>8), byte(len(body))
	copy(hello[4:], body)

	appendVarint := func(b []byte, v uint64) []byte {
		if v < 64 {
			return append(b, byte(v))
		}
		return binary.BigEndian.AppendUint16(b, uint16(v)|0x4000)
	}
	payload := appendVarint([]byte{0x06, 0x00}, uint64(len(hello))) // CRYPTO frame at offset 0
	payload = append(payload, hello...)

	header := []byte{firstByte}
	header = binary.BigEndian.AppendUint32(header, rawVersion)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, 0) // SCID len
	header = appendVarint(header, uint64(len(token)))
	header = append(header, token...)
	header = appendVarint(header, uint64(4+len(payload)+16))
	pnOffset := len(header)
	header = binary.BigEndian.AppendUint32(header, 1)

	hkdfExpandLabel := func(secret []byte, label string, length int) []byte {
		fullLabel := "tls13 " + label
		info := make([]byte, 0, 4+len(fullLabel))
		info = binary.BigEndian.AppendUint16(info, uint16(length))
		info = append(info, byte(len(fullLabel)))
		info = append(info, fullLabel...)
		info = append(info, 0)
		out := make([]byte, length)
		if _, err := io.ReadFull(hkdf.Expand(sha256.New, secret, info), out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	initialSecret := hkdf.Extract(sha256.New, dcid, salt)
	clientSecret := hkdfExpandLabel(initialSecret, "client in", 32)
	key := hkdfExpandLabel(clientSecret, keyLabel, 16)
	iv := hkdfExpandLabel(clientSecret, ivLabel, 12)
	hp := hkdfExpandLabel(clientSecret, hpLabel, 16)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	iv[len(iv)-1] ^= 1
	ciphertext := aead.Seal(nil, iv, payload, header)
	pkt := append(append([]byte(nil), header...), ciphertext...)

	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		t.Fatal(err)
	}
	var mask [aes.BlockSize]byte
	hpBlock.Encrypt(mask[:], ciphertext[:aes.BlockSize])
	pkt[0] ^= mask[0] & 0x0f
	for i := range 4 {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt
}

func TestReloadKernelPreservesEstablishedTCP(t *testing.T) {
	prepared := prepareFlowRulesForTest(t, "dport(8443) -> must", "dport(8443) -> direct(mark:37)")
	prepared.enableMITMPlan(plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: plugin.Scope{{Host: "198.51.100.1", Ports: []uint16{443}}, {Host: "service.example", Ports: []uint16{443}}}, PreserveRoute: true}}})
	prepared.bypassAPI(443, []net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.1"), Mask: net.CIDRMask(24, 32)}})
	builder, _ := routingMatcherForTest(t, prepared)
	collection := compiledKernelGeneration(t, builder, nil, 0)
	type flow struct {
		name          string
		syn, ack      []byte
		verdict, mark uint32
	}
	var flows []flow
	for i, test := range []struct {
		name, destination string
		capture           bool
		mark              uint32
	}{
		{"captured target", "198.51.100.1:443", true, 0},
		{"SSH", "10.0.0.1:22", false, 0},
		{"unrelated HTTPS", "198.51.100.2:443", false, 0},
		{"missing DNS mapping", "198.51.100.3:443", false, 0},
		{"API bypass", "10.0.0.1:443", false, 0},
		{"must and mark", "198.51.100.1:8443", false, 37},
		{"IPv6 direct", "[2001:db8::1]:443", false, 0},
	} {
		dst := netip.MustParseAddrPort(test.destination)
		src := netip.MustParseAddr("192.0.2.1")
		if dst.Addr().Is6() {
			src = netip.MustParseAddr("2001:db8::2")
		}
		syn, _ := routingKernelPacket(netip.AddrPortFrom(src, uint16(42000+i)), dst, consts.L4ProtoType_TCP)
		ack := append([]byte(nil), syn...)
		ack[len(ack)-7] = 0x10
		verdict := ^uint32(0)
		if test.capture {
			verdict = 7
		}
		flows = append(flows, flow{test.name, syn, ack, verdict, test.mark})
	}
	run := func(t *testing.T, collection *ebpf.Collection, packet []byte, verdict, mark uint32) {
		t.Helper()
		for _, name := range []string{"lan_ingress_l2", "tproxy_wan_egress_l2"} {
			output := make([]byte, 256)
			status, err := collection.Programs[name].Run(&ebpf.RunOptions{Data: packet, Context: make([]byte, 256), ContextOut: output})
			if err != nil || status != verdict || binary.NativeEndian.Uint32(output[8:12]) != mark {
				t.Fatalf("%s: verdict=%d mark=%d err=%v; want %d/%d", name, status, binary.NativeEndian.Uint32(output[8:12]), err, verdict, mark)
			}
		}
	}
	for _, f := range flows {
		t.Run("establish/"+f.name, func(t *testing.T) { run(t, collection, f.syn, f.verdict, f.mark) })
	}
	// Publish an intentionally incompatible new policy while attachments remain
	// active. Established flows must not consult either old or partial new rules.
	replacement, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", "l4proto(tcp) -> block"))
	next := compiledKernelGeneration(t, replacement, map[string]*ebpf.Map{
		"tcp_flow_map":       collection.Maps["tcp_flow_map"],
		"routing_tuples_map": collection.Maps["routing_tuples_map"],
	}, 1)
	for _, f := range flows {
		t.Run("prepared/"+f.name, func(t *testing.T) {
			run(t, collection, f.ack, f.verdict, f.mark)
			run(t, collection, f.syn, f.verdict, f.mark)
		})
	}
	for _, f := range flows {
		t.Run("committed/"+f.name, func(t *testing.T) {
			run(t, next, f.ack, f.verdict, f.mark)
			if f.verdict == 7 {
				// An identical initial sequence is still the old setup, even
				// though a new connection to that destination is now blocked.
				run(t, next, f.syn, f.verdict, f.mark)
				var key bpfTuplesKey
				var handoff bpfRoutingHandoff
				it := next.Maps["routing_tuples_map"].Iterate()
				if !it.Next(&key, &handoff) || handoff.Result.Generation != 0 {
					t.Fatalf("SYN retransmit changed generation: %+v, %v", handoff, it.Err())
				}
				if err := next.Maps["routing_tuples_map"].Delete(key); err != nil {
					t.Fatal(err)
				}
				// After accept consumes the setup, only dae's socket owns the
				// flow; this fixture has none, so its packets are native.
				run(t, next, f.ack, ^uint32(0), 0)
			}
			freshSYN := append([]byte(nil), f.syn...)
			freshSYN[len(freshSYN)-13]++ // a new initial sequence, not a SYN retransmit
			run(t, next, freshSYN, 2, 0)
		})
	}
}

func TestReloadKernelRejectsStaleUDPCache(t *testing.T) {
	builder, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", ""))
	collection := compiledKernelGeneration(t, builder, nil, 0)
	packet, _ := routingKernelPacket(netip.MustParseAddrPort("192.0.2.1:43000"), netip.MustParseAddrPort("198.51.100.1:443"), consts.L4ProtoType_UDP)
	run := func(collection *ebpf.Collection, want uint32) {
		t.Helper()
		status, err := collection.Programs["lan_ingress_l2"].Run(&ebpf.RunOptions{Data: packet, Context: make([]byte, 256)})
		if err != nil || status != want {
			t.Fatalf("UDP verdict=%d err=%v, want %d", status, err, want)
		}
	}
	run(collection, ^uint32(0))
	replacement, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", "l4proto(udp) -> block"))
	next := compiledKernelGeneration(t, replacement, map[string]*ebpf.Map{"udp_routing_cache_map": collection.Maps["udp_routing_cache_map"]}, 1)
	run(collection, ^uint32(0)) // Candidate preparation leaves the old generation usable.
	run(next, 2)                // No explicit cache sweep: a late old-generation insertion is stale too.
}
