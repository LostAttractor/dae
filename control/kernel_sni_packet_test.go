// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/daeuniverse/dae/common/consts"
)

// One complete TLS record with a single ServerName extension and no application data.
func directTestHello(host string) []byte {
	p := make([]byte, 61)
	p[0], p[1], p[2], p[5], p[9], p[10] = 22, 3, 1, 1, 3, 3
	p[45], p[46], p[47], p[48] = 2, 0x13, 1, 1 // One cipher and null compression.
	p = append(p, host...)
	binary.BigEndian.PutUint16(p[3:], uint16(len(p)-5))
	binary.BigEndian.PutUint16(p[7:], uint16(len(p)-9))
	binary.BigEndian.PutUint16(p[50:], uint16(len(p)-52))
	binary.BigEndian.PutUint16(p[54:], uint16(len(p)-56))
	binary.BigEndian.PutUint16(p[56:], uint16(len(p)-58))
	binary.BigEndian.PutUint16(p[59:], uint16(len(host)))
	return p
}

func TestKernelDirectSNIPacketBoundaries(t *testing.T) {
	const generation = 17
	collection, state := routingKernelFixture(t, nil, generation, func(spec *ebpf.CollectionSpec) {
		spec.Maps["flow_events"].MaxEntries = uint32(os.Getpagesize())
	})
	matcher, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", ""))
	matcher.bpf = state
	if err := matcher.BuildKernspace(); err != nil {
		t.Fatal(err)
	}
	if err := collection.Variables["observe_flags"].Set(uint32(ObserveFlagFlowEvents | ObserveFlagRouteLog)); err != nil {
		t.Fatal(err)
	}
	if err := collection.Variables["observe_rate_limit"].Set(uint32(1 << 20)); err != nil {
		t.Fatal(err)
	}
	reader, err := ringbuf.NewReader(collection.Maps["flow_events"])
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	const host = "edge.example.test"
	hello := directTestHello(host)
	application := []byte("private application data")
	trailing := append(bytes.Clone(hello), application...)
	badExt := bytes.Clone(hello)
	badExt[55]++
	type segment struct {
		offset int
		data   []byte
	}
	for i, tc := range []struct {
		name        string
		port        uint16
		synData     []byte
		segments    []segment
		want, armed bool
	}{
		{"later-record", 443, nil, []segment{{0, trailing}, {0, hello}}, true, true},
		{"split-length-and-name", 443, nil, []segment{{0, hello[:1]}, {1, hello[1:8]}, {8, hello[8:64]}, {64, hello[64:]}}, true, true},
		{"retransmit", 443, nil, []segment{{0, hello[:6]}, {0, hello[:6]}, {6, hello[6:]}}, true, true},
		{"too-many-segments", 443, nil, []segment{{0, hello[:1]}, {1, hello[1:2]}, {2, hello[2:3]}, {3, hello[3:4]}, {4, hello[4:]}}, false, true},
		{"gap", 443, nil, []segment{{0, hello[:6]}, {7, hello[7:]}, {6, hello[6:]}}, false, true},
		{"overlap", 443, nil, []segment{{0, hello[:8]}, {6, hello[6:]}}, false, true},
		{"non-tls-then-hello", 443, nil, []segment{{0, application}, {len(application), hello}}, false, true},
		{"bad-extension", 443, nil, []segment{{0, badExt}}, false, true},
		{"bad-name", 443, nil, []segment{{0, directTestHello("bad.\nexample")}}, false, true},
		{"ip-literal", 443, nil, []segment{{0, directTestHello("192.0.2.18")}}, false, true},
		{"other-port", 8443, nil, []segment{{0, hello}}, false, false},
		{"fast-open", 443, hello[:10], []segment{{10, hello[10:]}}, false, false},
		{"partial-rst", 443, nil, []segment{{0, hello[:20]}}, false, true},
		{"partial-fin", 443, nil, []segment{{0, hello[:20]}}, false, true},
		{"partial-timeout", 443, nil, []segment{{0, hello[:20]}}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(53000+i))
			dst := netip.AddrPortFrom(netip.MustParseAddr("198.51.100.2"), tc.port)
			syn, _ := routingKernelPacket(src, dst, consts.L4ProtoType_TCP)
			const isn = 0xfffffff0 // Split messages also cross the 32-bit sequence boundary.
			run := func(seq uint32, flags byte, data []byte) {
				t.Helper()
				packet := append(bytes.Clone(syn), data...)
				packet[len(syn)-7] = flags
				binary.BigEndian.PutUint32(packet[len(syn)-16:], seq)
				binary.BigEndian.PutUint16(packet[16:], uint16(len(packet)-14))
				if verdict, _, err := collection.Programs["lan_ingress_l2"].Test(packet); err != nil || verdict != ^uint32(0) {
					t.Fatalf("direct verdict=%d: %v", verdict, err)
				}
			}
			run(isn, 2, tc.synData)
			reader.SetDeadline(time.Now().Add(time.Second))
			record, err := reader.Read()
			if err != nil {
				t.Fatal(err)
			}
			open, ok := decodeKernelFlowEvent(record.RawSample)
			if !ok || open.EventType != FlowEventOpen || open.FlowID == 0 || open.UploadBytes != 0 {
				t.Fatalf("unexpected OPEN: %+v", open)
			}
			var admission bpfSniAdmission
			if err := collection.Maps["sni_admissions"].Lookup(open.FlowID, &admission); (err == nil) != tc.armed {
				t.Fatalf("armed=%t, lookup error=%v", tc.armed, err)
			}
			for _, s := range tc.segments {
				run(isn+1+uint32(s.offset), 0x18, s.data)
			}
			switch tc.name {
			case "partial-rst", "partial-fin", "partial-timeout":
				var partial bpfSniPrefix
				if err := collection.Maps["sni_partials"].Lookup(open.FlowID, &partial); err != nil || partial.Used != 20 {
					t.Fatalf("unexpected partial prefix: %v", err)
				}
				if !bytes.Equal(partial.Data[20:], make([]byte, len(partial.Data)-20)) {
					t.Fatal("partial prefix retained bytes outside its own handshake")
				}
				switch tc.name {
				case "partial-rst":
					run(5, 0x14, nil)
					if rec, err := reader.Read(); err != nil || len(rec.RawSample) != kernelFlowEventSize {
						t.Fatalf("missing RST close: %v", err)
					}
				case "partial-fin":
					run(5, 0x11, nil)
				case "partial-timeout":
					admission.OpenedNs = 1
					if err := collection.Maps["sni_admissions"].Update(open.FlowID, &admission, ebpf.UpdateExist); err != nil {
						t.Fatal(err)
					}
					samples := &BPFState{bpfObjects: &bpfObjects{}}
					samples.SniAdmissions = collection.Maps["sni_admissions"]
					samples.SniPartials = collection.Maps["sni_partials"]
					if err := samples.expireDirectSNISamples(0); err != nil {
						t.Fatal(err)
					}
				}
				if err := collection.Maps["sni_partials"].Lookup(open.FlowID, &partial); !errors.Is(err, ebpf.ErrKeyNotExist) {
					t.Fatalf("closed or expired partial remains: %v", err)
				}
				if err := collection.Maps["sni_admissions"].Lookup(open.FlowID, &admission); !errors.Is(err, ebpf.ErrKeyNotExist) {
					t.Fatalf("closed or expired admission remains: %v", err)
				}
			}
			if tc.name == "non-tls-then-hello" {
				var scratch []bpfSniPrefix
				if err := collection.Maps["sni_scratch"].Lookup(uint32(0), &scratch); err != nil {
					t.Fatal(err)
				}
				for _, cpu := range scratch {
					if bytes.Contains(cpu.Data[:], application[:9]) {
						t.Fatal("non-TLS application data entered the sampling map")
					}
				}
			}
			if tc.want {
				record, err = reader.Read()
				if err != nil {
					t.Fatal(err)
				}
				cookie, gen, name, live := decodeKernelSNI(record.RawSample)
				if cookie != open.FlowID || gen != generation || name != host || !live ||
					!bytes.Equal(record.RawSample[16+len(host):], make([]byte, 256-len(host))) {
					t.Fatalf("invalid SNI record: cookie=%d gen=%d name=%q live=%v", cookie, gen, name, live)
				}
			}
			if err := reader.Flush(); err != nil {
				t.Fatal(err)
			}
			if extra, err := reader.Read(); err != ringbuf.ErrFlushed {
				t.Fatalf("expected drained ring, got %x, %v", extra.RawSample, err)
			}
		})
	}
	t.Run("silent-admission-timeout", func(t *testing.T) {
		samples := &BPFState{bpfObjects: &bpfObjects{}}
		samples.SniAdmissions = collection.Maps["sni_admissions"]
		samples.SniPartials = collection.Maps["sni_partials"]
		const stale, recent = uint64(1), uint64(2)
		if err := samples.SniAdmissions.Put(stale, bpfSniAdmission{}); err != nil {
			t.Fatal(err)
		}
		if err := samples.SniAdmissions.Put(recent, bpfSniAdmission{OpenedNs: 1 << 62}); err != nil {
			t.Fatal(err)
		}
		defer samples.SniAdmissions.Delete(recent)
		if err := samples.expireDirectSNISamples(0); err != nil {
			t.Fatal(err)
		}
		var admission bpfSniAdmission
		if err := samples.SniAdmissions.Lookup(stale, &admission); !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatalf("expired admission without a partial remains: %v", err)
		}
		if err := samples.SniAdmissions.Lookup(recent, &admission); err != nil {
			t.Fatalf("recent admission lost: %v", err)
		}
	})
	t.Run("clear-full-admissions", func(t *testing.T) {
		samples := &BPFState{bpfObjects: &bpfObjects{}}
		samples.SniAdmissions = collection.Maps["sni_admissions"]
		samples.SniPartials = collection.Maps["sni_partials"]
		for i := range samples.SniAdmissions.MaxEntries() {
			if err := samples.SniAdmissions.Put(uint64(i)+1, bpfSniAdmission{}); err != nil {
				t.Fatal(err)
			}
		}
		if err := samples.SniPartials.Put(uint64(1), bpfSniPrefix{Used: 20}); err != nil {
			t.Fatal(err)
		}
		if err := samples.clearDirectSNISamples(); err != nil {
			t.Fatal(err)
		}
		for _, m := range []*ebpf.Map{samples.SniAdmissions, samples.SniPartials} {
			if err := m.NextKey(nil, new(uint64)); !errors.Is(err, ebpf.ErrKeyNotExist) {
				t.Fatalf("map %v was not emptied: %v", m, err)
			}
		}
	})
	t.Run("udp-443", func(t *testing.T) {
		src := netip.MustParseAddrPort("192.0.2.1:54001")
		dst := netip.MustParseAddrPort("198.51.100.2:443")
		frame, _ := routingKernelPacket(src, dst, consts.L4ProtoType_UDP)
		const ip = 14
		const udp = ip + 20
		packet := append(frame[:udp+8], hello...)
		binary.BigEndian.PutUint16(packet[ip+2:], uint16(len(packet)-ip))
		binary.BigEndian.PutUint16(packet[udp+4:], uint16(len(packet)-udp))
		if verdict, _, err := collection.Programs["tproxy_wan_egress_l2"].Test(packet); err != nil || verdict != ^uint32(0) {
			t.Fatalf("direct verdict=%d: %v", verdict, err)
		}
		reader.SetDeadline(time.Now().Add(time.Second))
		rec, err := reader.Read()
		if err != nil {
			t.Fatal(err)
		}
		ev, ok := decodeKernelFlowEvent(rec.RawSample)
		if !ok || ev.EventType != FlowEventOpen || ev.L4Proto != uint8(consts.L4ProtoType_UDP) ||
			ev.UploadBytes != 0 || reader.AvailableBytes() != 0 {
			t.Fatalf("expected only a UDP route OPEN: %+v", ev)
		}
		it := collection.Maps["sni_admissions"].Iterate()
		var cookie uint64
		var admission bpfSniAdmission
		if it.Next(&cookie, &admission) || it.Err() != nil {
			t.Fatalf("unexpected SNI admission after UDP/443: cookie=%d err=%v", cookie, it.Err())
		}
	})
	t.Run("ring-full-open", func(t *testing.T) {
		src := netip.MustParseAddrPort("192.0.2.1:54000")
		dst := netip.MustParseAddr("198.51.100.2")
		fill, _ := routingKernelPacket(src, netip.AddrPortFrom(dst, 8443), consts.L4ProtoType_TCP)
		run := func(p []byte) {
			t.Helper()
			if verdict, _, err := collection.Programs["lan_ingress_l2"].Test(p); err != nil || verdict != ^uint32(0) {
				t.Fatalf("direct verdict=%d: %v", verdict, err)
			}
		}
		for i := range reader.BufferSize() / (kernelFlowEventSize + 8) {
			binary.BigEndian.PutUint32(fill[len(fill)-16:], uint32(i))
			run(fill)
		}
		syn, _ := routingKernelPacket(src, netip.AddrPortFrom(dst, 443), consts.L4ProtoType_TCP)
		run(syn)
		if err := reader.Flush(); err != nil {
			t.Fatal(err)
		}
		for {
			rec, err := reader.Read()
			if err == ringbuf.ErrFlushed {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			ev, ok := decodeKernelFlowEvent(rec.RawSample)
			if !ok || binary.BigEndian.Uint16(ev.Dport[:]) != 8443 {
				t.Fatal("TLS OPEN was unexpectedly admitted")
			}
		}
		data := append(bytes.Clone(syn), hello...)
		data[len(syn)-7] = 0x18
		binary.BigEndian.PutUint32(data[len(syn)-16:], 1)
		binary.BigEndian.PutUint16(data[16:], uint16(len(data)-14))
		run(data)
		if reader.AvailableBytes() != 0 {
			t.Fatal("SNI published without a successful OPEN")
		}
	})
}
