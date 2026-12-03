// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>

package control

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/internal/kernel"
	"golang.org/x/sys/unix"
)

func TestCachedBPFSpecIsIndependent(t *testing.T) {
	first, err := loadBPFSpec()
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadBPFSpec()
	if err != nil {
		t.Fatal(err)
	}
	want := second.Maps["routing_tuples_map"].MaxEntries
	first.Maps["routing_tuples_map"].MaxEntries = 1
	if err := first.Variables["PARAM"].Set(bpfDaeParam{ControlPlanePid: 123}); err != nil {
		t.Fatal(err)
	}
	var param bpfDaeParam
	if err := second.Variables["PARAM"].Get(&param); err != nil {
		t.Fatal(err)
	}
	if second.Maps["routing_tuples_map"].MaxEntries != want || param.ControlPlanePid == 123 {
		t.Fatal("map or constant mutation escaped the private collection")
	}
}

func BenchmarkBPFSpec(b *testing.B) {
	for _, test := range []struct {
		name string
		load func() (*ebpf.CollectionSpec, error)
	}{{"parse", loadBpf}, {"copy", loadBPFSpec}} {
		b.Run(test.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := test.load(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// The caller supplies expectations after building with make capacity overrides.
func TestConfiguredBPFMapCapacities(t *testing.T) {
	raw := os.Getenv("DAE_TEST_MAP_CAPACITIES")
	if raw == "" {
		t.Skip("set DAE_TEST_MAP_CAPACITIES after an override build")
	}
	var expected map[string]uint32
	if err := json.Unmarshal([]byte(raw), &expected); err != nil {
		t.Fatal(err)
	}
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range expected {
		m := spec.Maps[name]
		if m == nil || m.MaxEntries != want {
			t.Fatalf("%s: spec=%+v, want capacity=%d", name, m, want)
		}
	}
}

func TestLPMTemplatesDoNotCreateStandaloneMaps(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"unused_lpm_type", "unused_http_clients", "test_lpm", "test_http_clients"} {
		if spec.Maps[name] != nil {
			t.Errorf("production collection contains standalone template map %s", name)
		}
	}
	for name, sizes := range map[string][2]uint32{
		"lpm_array_map": {20, 4}, "http_clients_map": {24, 8},
	} {
		outer := spec.Maps[name]
		if outer == nil || outer.Type != ebpf.ArrayOfMaps || outer.InnerMap == nil {
			t.Fatalf("%s lost its inner map template: %+v", name, outer)
		}
		inner := outer.InnerMap
		if inner.Type != ebpf.LPMTrie || inner.KeySize != sizes[0] || inner.ValueSize != sizes[1] || inner.Flags != unix.BPF_F_NO_PREALLOC || inner.MaxEntries == 0 {
			t.Fatalf("%s has an invalid inner map template: %+v", name, inner)
		}
	}
}

func TestRoutingTupleMapLayout(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	var result bpfRoutingResult
	if size := unsafe.Sizeof(result); size != 48 || spec.Maps["routing_tuples_map"].ValueSize != 72 || spec.Maps["tcp_flow_map"].ValueSize != 64 || unsafe.Sizeof(bpfTcpFlowState{}) != 64 {
		t.Fatalf("routing layouts: result=%d handoff=%d flow=%d", size, spec.Maps["routing_tuples_map"].ValueSize, spec.Maps["tcp_flow_map"].ValueSize)
	}
	if spec.Maps["udp_routing_scratch_map"] != nil {
		t.Fatal("UDP insertion must reuse ingress scratch, not a standalone map")
	}
	if unsafe.Offsetof(result.SourceOrigin) != 31 {
		t.Fatalf("source_origin offset = %d, want 31", unsafe.Offsetof(result.SourceOrigin))
	}
	cache := spec.Maps["udp_routing_cache_map"]
	var value bpfUdpRoutingCacheValue
	if cache.KeySize != uint32(unsafe.Sizeof(bpfUdpRoutingCacheKey{})) || cache.ValueSize != uint32(unsafe.Sizeof(value)) || unsafe.Offsetof(value.CachedUntil) != 48 || unsafe.Sizeof(value) != 80 || unsafe.Sizeof(value.Result) != 48 {
		t.Fatalf("UDP cache layout: key=%d value=%d cached_until=%d", cache.KeySize, cache.ValueSize, unsafe.Offsetof(value.CachedUntil))
	}
	binding := spec.Maps["udp_bindings_map"]
	if binding.KeySize != cache.KeySize || binding.ValueSize != 16 || unsafe.Sizeof(bpfUdpBinding{}) != 16 {
		t.Fatalf("UDP binding layout: key=%d value=%d", binding.KeySize, binding.ValueSize)
	}
	if spec.Maps["udp_conn_state_map"].ValueSize != 72 || unsafe.Sizeof(bpfUdpConnState{}) != 72 {
		t.Fatalf("UDP conn state layout: map=%d go=%d", spec.Maps["udp_conn_state_map"].ValueSize, unsafe.Sizeof(bpfUdpConnState{}))
	}
	inspect := spec.Maps["inspect_targets_map"].InnerMap
	if inspect == nil || inspect.ValueSize != uint32(unsafe.Sizeof(bpfInspectConfig{})) || inspect.KeySize != uint32(unsafe.Sizeof(inspectTargetKey{})) {
		t.Fatalf("inspect target map layout: %+v", inspect)
	}
	if unsafe.Sizeof(bpfKernelFlowEvent{}) != 160 || unsafe.Sizeof(KernelFlowEvent{}) != 160 {
		t.Fatalf("kernel flow event layout: bpf=%d go=%d", unsafe.Sizeof(bpfKernelFlowEvent{}), unsafe.Sizeof(KernelFlowEvent{}))
	}
	if spec.Maps["inbound_tcp_flow_map"].ValueSize != 64 || unsafe.Sizeof(bpfInboundTcpFlowState{}) != 64 {
		t.Fatalf("inbound TCP flow layout: map=%d go=%d", spec.Maps["inbound_tcp_flow_map"].ValueSize, unsafe.Sizeof(bpfInboundTcpFlowState{}))
	}
	if size := unsafe.Sizeof(bpfInboundTcpPending{}); size != 88 || spec.Maps["inbound_tcp_pending_map"].ValueSize != uint32(size) {
		t.Fatalf("inbound TCP pending layout: map=%d go=%d", spec.Maps["inbound_tcp_pending_map"].ValueSize, size)
	}
	if size := unsafe.Sizeof(bpfInboundPendingMeta{}); size != 40 || spec.Maps["udp_inbound_pending_map"].ValueSize != uint32(size) {
		t.Fatalf("inbound UDP pending layout: map=%d go=%d", spec.Maps["udp_inbound_pending_map"].ValueSize, size)
	}
	if spec.Maps["flow_event_budget"].MaxEntries != 2 {
		t.Fatalf("flow_event_budget max_entries=%d, want 2", spec.Maps["flow_event_budget"].MaxEntries)
	}
	// Validate every member against compiled C BTF, including tail padding.
	// Equal sizeof alone would miss reordered fields or generated padding bytes.
	for name, typ := range map[string]reflect.Type{
		"routing_result":          reflect.TypeFor[bpfRoutingResult](),
		"routing_handoff":         reflect.TypeFor[bpfRoutingHandoff](),
		"tcp_flow_state":          reflect.TypeFor[bpfTcpFlowState](),
		"udp_conn_state":          reflect.TypeFor[bpfUdpConnState](),
		"udp_routing_cache_value": reflect.TypeFor[bpfUdpRoutingCacheValue](),
		"udp_routing_scratch":     reflect.TypeFor[bpfUdpRoutingScratch](),
		"udp_binding":             reflect.TypeFor[bpfUdpBinding](),
		"inspect_config":          reflect.TypeFor[bpfInspectConfig](),
		"kernel_flow_event":       reflect.TypeFor[bpfKernelFlowEvent](),
		"inbound_pending_meta":    reflect.TypeFor[bpfInboundPendingMeta](),
		"inbound_tcp_flow_state":  reflect.TypeFor[bpfInboundTcpFlowState](),
		"inbound_probe_key":       reflect.TypeFor[bpfInboundProbeKey](),
		"inbound_probe_value":     reflect.TypeFor[bpfInboundProbeValue](),
	} {
		t.Run(name, func(t *testing.T) {
			var layout *btf.Struct
			if err := spec.Types.TypeByName(name, &layout); err != nil {
				t.Fatal(err)
			}
			var offset uintptr
			member := 0
			for i := range typ.NumField() {
				field := typ.Field(i)
				if field.Type.Size() == 0 {
					continue // structs.HostLayout
				}
				if field.Name == "_" || member >= len(layout.Members) {
					t.Fatalf("unexpected Go field/padding: %+v", field)
				}
				c := layout.Members[member]
				size, err := btf.Sizeof(c.Type)
				if err != nil || c.BitfieldSize != 0 || !strings.EqualFold(field.Name, strings.ReplaceAll(c.Name, "_", "")) ||
					field.Type.Size() != uintptr(size) || field.Offset != offset || uintptr(c.Offset) != offset*8 {
					t.Fatalf("member %s: Go=%+v C=%+v size=%d err=%v, want contiguous offset %d", field.Name, field, c, size, err, offset)
				}
				offset += field.Type.Size()
				member++
			}
			if member != len(layout.Members) || offset != typ.Size() || offset != uintptr(layout.Size) {
				t.Fatalf("tail padding or missing member: fields=%d/%d bytes=%d Go=%d C=%d", member, len(layout.Members), offset, typ.Size(), layout.Size)
			}
			t.Logf("C/Go size=%d bytes, no alignment holes", offset)
		})
	}
}

func TestRoutingResultSourceOrigin(t *testing.T) {
	for value := range 256 {
		want := plugin.SourceUnknown
		switch value {
		case 1:
			want = plugin.SourceLocal
		case 2:
			want = plugin.SourceLAN
		}
		for _, mac := range [][6]byte{{}, {2, 0, 0, 0, 0, 1}} {
			for _, pid := range []uint32{0, uint32(os.Getpid())} {
				result := routingResult{Pid: pid, SourceOrigin: uint8(value), Mac: mac}
				if got := result.sourceOrigin(); got != want {
					t.Fatalf("source_origin=%d mac=%v pid=%d: got %v, want %v", value, mac, pid, got, want)
				}
			}
		}
	}
}

func TestDomainRoutingMapSpec(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	m := spec.Maps["domain_routing_map"]
	if m == nil {
		t.Fatal("domain_routing_map is missing")
	}
	if m.Type != ebpf.Hash {
		t.Fatalf("domain_routing_map type = %v, want hash", m.Type)
	}
	if m.Flags != unix.BPF_F_NO_PREALLOC {
		t.Fatalf("domain_routing_map flags = %#x, want BPF_F_NO_PREALLOC", m.Flags)
	}
	if m.MaxEntries == 0 {
		t.Fatal("domain_routing_map capacity must be positive")
	}
	if m.KeySize != 16 || m.ValueSize != uint32(unsafe.Sizeof(bpfDomainRouting{})) {
		t.Fatalf("domain_routing_map layout = key %d, value %d; want 16, %d", m.KeySize, m.ValueSize, unsafe.Sizeof(bpfDomainRouting{}))
	}
}

func TestTCPFlowMapLayoutsAreIncompatible(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading eBPF maps requires privileges")
	}
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	current := spec.Maps["tcp_flow_map"]
	current.MaxEntries, current.Pinning = 4, ebpf.PinNone
	for _, size := range []uint32{24, 32} {
		legacy := current.Copy()
		legacy.ValueSize, legacy.Value = size, nil
		for _, layouts := range [][2]*ebpf.MapSpec{{legacy, current}, {current, legacy}} {
			m, err := ebpf.NewMap(layouts[0])
			if err != nil {
				t.Fatal(err)
			}
			err = layouts[1].Compatible(m)
			m.Close()
			if !errors.Is(err, ebpf.ErrMapIncompatible) {
				t.Fatalf("%d-byte layout accepted a %d-byte map: %v", layouts[1].ValueSize, layouts[0].ValueSize, err)
			}
		}
	}

}

// Exercise the actual map metadata check, using pins isolated from dae state.
func TestRemoveIncompatiblePinnedMaps(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("pinning eBPF maps requires privileges")
	}
	pinPath, err := os.MkdirTemp("/sys/fs/bpf", "dae-routing-map-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(pinPath); err != nil {
			t.Error(err)
		}
	})
	tests := []struct {
		name    string
		oldType ebpf.MapType
		next    *ebpf.MapSpec
		keep    bool
	}{
		{"compatible", ebpf.Array, &ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1}, true},
		{"value_size", ebpf.Array, &ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1}, false},
		{"key_size", ebpf.Hash, &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 8, ValueSize: 4, MaxEntries: 1}, false},
		{"capacity", ebpf.Array, &ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 2}, false},
		{"type", ebpf.Array, &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1}, false},
		{"flags", ebpf.Hash, &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1, Flags: unix.BPF_F_NO_PREALLOC}, false},
		{"unrelated", ebpf.Array, nil, true},
	}
	spec := &ebpf.CollectionSpec{Maps: make(map[string]*ebpf.MapSpec)}
	ids := make(map[string]ebpf.MapID)
	const contents = uint32(0x12345678)
	for _, test := range tests {
		name := test.name
		mapSpec := &ebpf.MapSpec{Name: name, Type: test.oldType, KeySize: 4, ValueSize: 4, MaxEntries: 1}
		m, err := ebpf.NewMap(mapSpec)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close() })
		if err := m.Pin(filepath.Join(pinPath, name)); err != nil {
			t.Fatal(err)
		}
		if err := m.Update(uint32(0), contents, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		info, err := m.Info()
		if err != nil {
			t.Fatal(err)
		}
		id, ok := info.ID()
		if !ok {
			t.Fatal("kernel did not provide a map ID")
		}
		ids[name] = id
		if test.next != nil {
			test.next.Name, test.next.Pinning = name, ebpf.PinByName
			spec.Maps[name] = test.next
		}
	}
	for range 2 { // A removed pin is absent on the next load.
		if err := removeIncompatiblePinnedMaps(spec, pinPath); err != nil {
			t.Fatal(err)
		}
	}
	checkKept := func(name string, m *ebpf.Map) {
		t.Helper()
		info, err := m.Info()
		if err != nil {
			t.Fatal(err)
		}
		if id, ok := info.ID(); !ok || id != ids[name] {
			t.Fatalf("%s: replaced retained map %d with %d", name, ids[name], id)
		}
		var value uint32
		if err := m.Lookup(uint32(0), &value); err != nil || value != contents {
			t.Fatalf("%s: retained contents = %#x, %v; want %#x", name, value, err, contents)
		}
	}
	for _, test := range tests {
		name := test.name
		m, err := ebpf.LoadPinnedMap(filepath.Join(pinPath, name), nil)
		if !test.keep {
			if m != nil {
				m.Close()
			}
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s: incompatible pin was not removed: %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		checkKept(name, m)
		m.Close()
	}
	for range 2 {
		collection, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: pinPath}})
		if err != nil {
			t.Fatal(err)
		}
		for _, test := range tests {
			if test.next == nil {
				continue
			}
			m := collection.Maps[test.name]
			if err := test.next.Compatible(m); err != nil {
				t.Fatalf("%s: rebuilt map does not match its new shape: %v", test.name, err)
			}
			if test.keep {
				checkKept(test.name, m)
			}
		}
		collection.Close()
	}
}

// The socket owner storage keeps the name of the cookie-keyed LRU it replaced.
// Loading over an upgraded pin directory drops the old LRU and pins the
// storage, which later loads reuse.
func TestSocketOwnerStorageIsReusedAcrossLoads(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("pinning eBPF maps requires privileges")
	}
	pinPath, err := os.MkdirTemp("/sys/fs/bpf", "dae-owner-map-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(pinPath); err != nil {
			t.Error(err)
		}
	})
	full, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	spec := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{"socket_owner_map": full.Maps["socket_owner_map"]}}
	var pinned ebpf.MapID
	for range 2 {
		if err := removeIncompatiblePinnedMaps(spec, pinPath); err != nil {
			t.Fatal(err)
		}
		m, err := ebpf.NewMapWithOptions(spec.Maps["socket_owner_map"], ebpf.MapOptions{PinPath: pinPath})
		if err != nil {
			t.Fatal(err)
		}
		info, err := m.Info()
		m.Close()
		if err != nil {
			t.Fatal(err)
		}
		if info.Type != ebpf.SkStorage {
			t.Fatalf("pinned socket owner map type = %s", info.Type)
		}
		id, ok := info.ID()
		if !ok {
			t.Skip("map IDs unavailable")
		}
		if pinned != 0 && id != pinned {
			t.Fatalf("second load replaced the pinned storage: map %d, want %d", id, pinned)
		}
		pinned = id
	}
	entries, err := os.ReadDir(pinPath)
	if err != nil || len(entries) != 1 {
		t.Fatalf("pins after reload = %v, %v", entries, err)
	}
}

func TestBPFProgramStackBudget(t *testing.T) {
	check := func(t *testing.T, spec *ebpf.CollectionSpec) {
		t.Helper()
		reports, err := kernel.CheckCollectionStack(spec, kernel.MaxBPFStack)
		for _, r := range reports {
			t.Logf("%-26s calls=%d stack=%3d/%d  %s", r.Program, r.Calls, r.Combined, kernel.MaxBPFStack, r.FormatChain())
		}
		if err != nil {
			t.Fatal(err)
		}
	}

	t.Run("embedded-tproxy", func(t *testing.T) {
		spec, err := loadBpf()
		if err != nil {
			t.Fatal(err)
		}
		check(t, spec)
	})
	t.Run("embedded-map-usage", func(t *testing.T) {
		spec, err := loadBpfusage()
		if err != nil {
			t.Fatal(err)
		}
		check(t, spec)
	})
	for _, obj := range []string{"bpf_bpfel.o", "bpf_bpfeb.o", "bpfusage_bpfel.o", "bpfusage_bpfeb.o"} {
		if _, err := os.Stat(obj); errors.Is(err, os.ErrNotExist) {
			continue
		}
		t.Run(obj, func(t *testing.T) {
			spec, err := ebpf.LoadCollectionSpec(obj)
			if err != nil {
				t.Fatal(err)
			}
			check(t, spec)
		})
	}
}
