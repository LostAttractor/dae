//go:build linux && dae_bpf_tests

package tests

import (
	"encoding/binary"
	"errors"
	"math"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/internal/routingabi"
	"golang.org/x/sys/unix"
)

// Checksums are irrelevant to TC program tests, which inspect routing before
// the host IP/TCP stacks. Exercise both address families with the same MAC.
func devicePacket(ipv6 bool, proto byte, flags byte) ([]byte, bpftestTuplesKey) {
	mac := [6]byte{2, 0, 0, 0, 0, 10}
	key := bpftestTuplesKey{Sport: nativeUint16(32000), Dport: nativeUint16(443), L4proto: proto}
	size := 20
	if ipv6 {
		size = 40
	}
	transport := 20
	if proto == unix.IPPROTO_UDP {
		transport = 8
	}
	packet := make([]byte, 14+size+transport+8)
	copy(packet[6:12], mac[:])
	if ipv6 {
		binary.BigEndian.PutUint16(packet[12:14], unix.ETH_P_IPV6)
		key.Sip.U6Addr8 = netip.MustParseAddr("fd00::10").As16()
		key.Dip.U6Addr8 = netip.MustParseAddr("2001:db8::1").As16()
		packet[14] = 0x60
		packet[20] = proto
		packet[21] = 64
		binary.BigEndian.PutUint16(packet[18:20], uint16(transport+8))
		copy(packet[22:38], key.Sip.U6Addr8[:])
		copy(packet[38:54], key.Dip.U6Addr8[:])
	} else {
		binary.BigEndian.PutUint16(packet[12:14], unix.ETH_P_IP)
		key.Sip.U6Addr8 = netip.MustParseAddr("192.0.2.10").As16()
		key.Dip.U6Addr8 = netip.MustParseAddr("198.51.100.1").As16()
		packet[14] = 0x45
		packet[22] = 64
		packet[23] = proto
		binary.BigEndian.PutUint16(packet[16:18], uint16(size+transport+8))
		copy(packet[26:30], key.Sip.U6Addr8[12:])
		copy(packet[30:34], key.Dip.U6Addr8[12:])
	}
	payload := packet[14+size:]
	binary.BigEndian.PutUint16(payload[:2], 32000)
	binary.BigEndian.PutUint16(payload[2:4], 443)
	if proto == unix.IPPROTO_TCP {
		payload[12] = 0x50
		payload[13] = flags
	} else {
		binary.BigEndian.PutUint16(payload[4:6], uint16(transport+8))
	}
	return packet, key
}

func TestDeviceRouteEpochs(t *testing.T) {
	obj, err := loadTestObjects(t)
	if err != nil {
		t.Fatal(err)
	}
	const (
		next     = uint32(math.MaxUint32)
		drop     = uint32(2)
		redirect = uint32(7)
	)
	mac := [6]byte{2, 0, 0, 0, 0, 10}
	run := func(packet []byte, want uint32) {
		t.Helper()
		status, _, _, err := runBpfProgram(obj.LanIngressL2, packet, make([]byte, 256))
		if err != nil || status != want {
			t.Fatalf("TC status=%d want=%d: %v", status, want, err)
		}
	}
	spec, err := loadBpftest()
	if err != nil {
		t.Fatal(err)
	}
	devices, err := ebpf.NewMap(spec.Maps["device_routes_map"].InnerMap)
	if err != nil {
		t.Fatal(err)
	}
	defer devices.Close()
	if err := obj.DeviceRoutesMap.Update(uint32(0), devices, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	epoch := func(value uint64, updating uint32) {
		t.Helper()
		if err := devices.Update(mac, bpftestDeviceRouteState{Epoch: value, Updating: updating}, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	route := func(outbound uint8) {
		t.Helper()
		if err := obj.RoutingMap.Update(uint32(0), bpftestMatchSet{Type: 11, Outbound: outbound}, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	for _, ipv6 := range []bool{false, true} {
		t.Logf("IPv6=%v", ipv6)
		version := uint8(4)
		if ipv6 {
			version = 6
		}
		for _, proto := range []uint8{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
			if err := obj.OutboundConnectivityMap.Update(bpftestOutboundConnectivityQuery{Outbound: 2, Ipversion: version, L4proto: proto}, bpftestOutboundConnectivity{}, ebpf.UpdateAny); err != nil {
				t.Fatal(err)
			}
		}
		epoch(0, 0)
		route(0)
		syn, key := devicePacket(ipv6, unix.IPPROTO_TCP, 0x02)
		ack, _ := devicePacket(ipv6, unix.IPPROTO_TCP, 0x10)
		rst, _ := devicePacket(ipv6, unix.IPPROTO_TCP, 0x04)
		run(syn, next)
		run(ack, next)
		epoch(0, 1)
		run(ack, drop)
		epoch(0, 0)
		run(ack, next) // rolled-back update preserves native flow
		epoch(1, 0)
		run(ack, redirect)
		run(rst, redirect)
		other := slices.Clone(ack)
		other[11]++
		run(other, next) // the retained admission still matches this unchanged device epoch
		// API TCP traffic survives even with an old/missing tuple. Exemptions
		// are published together with the API port.
		addresses, err := ebpf.NewMap(spec.Maps["lpm_array_map"].InnerMap)
		if err != nil {
			t.Fatal(err)
		}
		defer addresses.Close()
		exempt := struct {
			PrefixLen uint32
			Address   [16]byte
		}{128, key.Dip.U6Addr8}
		if err := addresses.Update(exempt, uint32(1), ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		if err := obj.LpmArrayMap.Update(uint32(0), addresses, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		if err := obj.ApiLpmSlot.Set(uint32(0)); err != nil {
			t.Fatal(err)
		}
		if err := obj.ApiPort.Set(key.Dport); err != nil {
			t.Fatal(err)
		}
		run(ack, next)
		if err := obj.TcpFlowMap.Update(key, bpftestTcpFlowState{RouteEpoch: 0}, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		run(ack, next) // an old native flow is also exempt
		epoch(1, 1)
		run(ack, next)
		run(syn, next) // both exemption lookups must survive an in-progress update
		run(ack, next)
		// A scoped listener must also own this ingress for the device exemption.
		ingress, err := ebpf.NewMap(spec.Maps["lpm_array_map"].InnerMap)
		if err != nil {
			t.Fatal(err)
		}
		defer ingress.Close()
		if err := obj.LpmArrayMap.Update(uint32(1), ingress, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		if err := obj.ApiIngressSlot.Set(uint32(1)); err != nil {
			t.Fatal(err)
		}
		run(ack, drop)
		lo, err := net.InterfaceByName("lo")
		if err != nil {
			t.Fatal(err)
		}
		iface := exempt
		iface.Address = [16]byte{}
		binary.BigEndian.PutUint32(iface.Address[12:], uint32(lo.Index))
		if err := ingress.Update(iface, uint32(1), ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		run(ack, next)
		if err := ingress.Delete(iface); err != nil {
			t.Fatal(err)
		}
		run(ack, drop)
		if err := obj.ApiIngressSlot.Set(^uint32(0)); err != nil {
			t.Fatal(err)
		}
		// Exemptions apply only to this TCP destination, including during updates.
		transportOffset := 14 + 20
		if ipv6 {
			transportOffset = 14 + 40
		}
		otherPort := slices.Clone(ack)
		otherPort[transportOffset+3]++
		run(otherPort, drop)
		otherIP := slices.Clone(ack)
		otherIP[transportOffset-1]++
		run(otherIP, drop)
		udp, _ := devicePacket(ipv6, unix.IPPROTO_UDP, 0)
		run(udp, drop)
		epoch(1, 0)
		if err := addresses.Delete(exempt); err != nil {
			t.Fatal(err)
		}
		if err := obj.ApiPort.Set(uint16(0)); err != nil {
			t.Fatal(err)
		}
		run(ack, redirect) // removing the exemption restores epoch enforcement
		if err := obj.ObserveFlags.Set(uint32(routingabi.OBSERVE_FLOW_EVENTS)); err != nil {
			t.Fatal(err)
		}
		binary.BigEndian.PutUint32(syn[transportOffset+4:transportOffset+8], 1)
		run(syn, next)
		run(ack, next)
		var saved bpftestTcpFlowState
		if err := obj.TcpFlowMap.Lookup(key, &saved); err != nil || saved.RouteEpoch != 1 || saved.Fallback != 0 {
			t.Fatalf("new direct flow %+v: %v", saved, err)
		}
		if saved.FlowId == 0 || saved.StartNs == 0 || saved.UploadBytes == 0 {
			t.Fatalf("direct flow did not start accounting: %+v", saved)
		}
		observed := saved
		epoch(2, 0)
		run(ack, redirect)
		if err := obj.TcpFlowMap.Lookup(key, &saved); err != nil || saved.StartNs != observed.StartNs|(uint64(1)<<63) || saved.UploadBytes != observed.UploadBytes {
			t.Fatalf("revoked flow must retire observation and preserve admission: %+v, %v", saved, err)
		}
		if err := obj.ObserveFlags.Set(uint32(0)); err != nil {
			t.Fatal(err)
		}
		route(2)
		binary.BigEndian.PutUint32(syn[transportOffset+4:transportOffset+8], 2)
		run(syn, redirect)
		run(ack, redirect)
		if err := obj.TcpFlowMap.Lookup(key, &saved); !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatalf("proxy retained a native admission %+v: %v", saved, err)
		}
		run(rst, redirect) // a live proxied flow's RST reaches its relay

		epoch(0, 0)
		route(0)
		udp, udpTuple := devicePacket(ipv6, unix.IPPROTO_UDP, 0)
		source := bpftestUdpRoutingCacheKey{Sport: udpTuple.Sport}
		source.Sip.U6Addr8 = udpTuple.Sip.U6Addr8
		run(udp, next)
		route(2)
		run(udp, next) // first packet's route is pinned
		epoch(0, 1)
		run(udp, drop)
		epoch(0, 0)
		run(udp, next)
		epoch(1, 0)
		run(udp, redirect)
		var decision bpftestUdpRoutingCacheValue
		if err := obj.UdpRoutingCacheMap.Lookup(source, &decision); err != nil || decision.Result.RouteEpoch != 1 || decision.Result.Outbound != 2 {
			t.Fatalf("new UDP route %+v: %v", decision, err)
		}
		binding := bpftestUdpBinding{RouteEpoch: 1, Mac: decision.Result.Mac, SourceOrigin: decision.Result.SourceOrigin}
		if err := obj.UdpBindingsMap.Update(source, binding, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		epoch(2, 0)
		run(udp, drop) // wait for the old endpoint to release ownership
		if err := obj.UdpBindingsMap.Delete(source); err != nil {
			t.Fatal(err)
		}
		run(udp, redirect) // same source port starts a new lifetime
		if err := obj.UdpRoutingCacheMap.Lookup(source, &decision); err != nil || decision.Result.RouteEpoch != 2 {
			t.Fatalf("reused UDP port %+v: %v", decision, err)
		}
	}
}
