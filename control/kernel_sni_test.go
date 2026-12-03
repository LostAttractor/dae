// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
)

func TestKernelSNIRecord(t *testing.T) {
	in := bpfKernelSniEvent{Cookie: 12345, Generation: 42, EventType: FlowEventSNI, Telemetry: 1}
	in.NameLen = uint16(copy(in.Hostname[:], "WWW.Example.com"))
	raw, err := binary.Append(nil, binary.NativeEndian, in)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string) {
		copy(raw[16:], name)
		binary.NativeEndian.PutUint16(raw[12:14], uint16(len(name)))
	}
	if id, gen, name, obs := decodeKernelSNI(raw); id != 12345 || gen != 42 || !obs || name != "www.example.com" {
		t.Fatalf("decoded %d, %d, %q, %v", id, gen, name, obs)
	}
	for _, invalid := range []string{"", "a..b", "-x.example", "bad-.example", "name\n.example", "192.0.2.1", strings.Repeat("a", 64) + ".test", strings.Repeat("a", 254)} {
		put(invalid)
		if id, _, _, _ := decodeKernelSNI(raw); id != 0 {
			t.Errorf("accepted %q", invalid)
		}
	}
	put("www.example.com")
	for _, v := range [][]byte{raw[:15], raw[:kernelSNIEventSize-1]} {
		if id, _, _, _ := decodeKernelSNI(v); id != 0 {
			t.Fatal("accepted short record")
		}
	}
	raw[15] = 2
	if id, _, _, _ := decodeKernelSNI(raw); id != 0 {
		t.Fatal("accepted unknown flags")
	}
}

func TestKernelRouteLogWaitsOnlyForAdmittedTLS(t *testing.T) {
	ev := KernelFlowEvent{EventType: FlowEventOpen, Outbound: uint8(consts.OutboundDirect), L4Proto: uint8(consts.L4ProtoType_TCP), Dport: [2]byte{1, 187}}
	now := time.Now()
	var emitted []string
	q := kernelRouteLogQueue{emit: func(e KernelFlowEvent, name string) { emitted = append(emitted, name) }}
	ev.FlowID = 1
	q.add(ev, now)
	ev.FlowID = 2
	q.add(ev, now)
	q.name(2, "second.example", now)
	q.name(2, "duplicate.example", now)
	q.name(3, "unrelated.example", now)
	if !q.flushDue(now).Equal(now.Add(kernelRouteNameWait)) {
		t.Fatalf("wrong fallback deadline %s", q.flushDue(now))
	}
	q.name(1, "late.example", now.Add(kernelRouteNameWait))
	ev.FlowID = 0
	q.add(ev, now)
	if !q.flushDue(now).IsZero() {
		t.Fatal("ineligible OPEN delayed")
	}
	ev.FlowID = 4
	q.add(ev, now)
	q.drain()
	if !slices.Equal(emitted, []string{"second.example", "", "", ""}) {
		t.Fatalf("expected one line per OPEN, got %v", emitted)
	}
	c := &ControlPlane{core: &controlPlaneCore{}}
	ev.Dst = netip.MustParseAddr("192.0.2.1").As16()
	fields := ev.fields(c, "lan", "main", nil, "second.example")
	if fields["destination"] != "second.example:443" || fields["destination_ip"] != "192.0.2.1:443" || fields["destination_name_source"] != "sni" {
		t.Fatalf("bad TLS metadata: %v", fields)
	}
}
