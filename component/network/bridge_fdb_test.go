// SPDX-License-Identifier: AGPL-3.0-only

package network

import (
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestBuildInterfaceSnapshotHierarchyAndRoles(t *testing.T) {
	prevWireless := wirelessCheck
	wirelessCheck = func(name string) bool { return name == "ap0" }
	t.Cleanup(func() { wirelessCheck = prevWireless })

	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: 10, Name: "br-lan", Flags: net.FlagUp}}
	lan1 := &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "eth1", MasterIndex: 10, Flags: net.FlagUp, HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}}, LinkType: "device"}
	ap0 := &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: 12, Name: "ap0", MasterIndex: 10, Flags: net.FlagUp}, LinkType: "device"}
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Index: 13, Name: "veth-app", MasterIndex: 10, Flags: net.FlagUp}}
	wan := &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: 20, Name: "pppoe-wan", Flags: net.FlagUp}, LinkType: "ppp"}
	wg := &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Index: 21, Name: "wg0", Flags: net.FlagUp}}
	lo := &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback}, LinkType: "device"}

	snap := BuildInterfaceSnapshot(
		[]netlink.Link{br, lan1, ap0, veth, wan, wg, lo},
		map[uint32]struct{}{10: {}},
		map[uint32]struct{}{20: {}, 21: {}},
	)

	gotBr := snap.ByIndex[10]
	if gotBr.Kind != "bridge" || gotBr.Role != "lan" || !slices.Equal(gotBr.BridgePorts, []uint32{11, 12, 13}) {
		t.Fatalf("unexpected bridge info: %+v", gotBr)
	}
	if snap.ByName["eth1"].Kind != "ethernet" || snap.ByName["eth1"].Role != "lan" || snap.ByName["eth1"].MasterName != "br-lan" {
		t.Fatalf("unexpected eth1 info: %+v", snap.ByName["eth1"])
	}
	if snap.ByName["ap0"].Kind != "wifi" || snap.ByName["ap0"].Role != "lan" {
		t.Fatalf("unexpected ap0 info: %+v", snap.ByName["ap0"])
	}
	if snap.ByName["veth-app"].Kind != "veth" || snap.ByName["veth-app"].Role != "lan" {
		t.Fatalf("unexpected veth info: %+v", snap.ByName["veth-app"])
	}
	if snap.ByName["pppoe-wan"].Kind != "ppp" || snap.ByName["pppoe-wan"].Role != "wan" {
		t.Fatalf("unexpected wan info: %+v", snap.ByName["pppoe-wan"])
	}
	if snap.ByName["wg0"].Kind != "wireguard" || snap.ByName["wg0"].Role != "wan" {
		t.Fatalf("unexpected wg0 info: %+v", snap.ByName["wg0"])
	}
	if snap.ByName["lo"].Kind != "loopback" || snap.ByName["lo"].Role != "local" {
		t.Fatalf("unexpected lo info: %+v", snap.ByName["lo"])
	}
}

func TestBridgeFDBTrackerDumpRoamingENOBUFSAndEvict(t *testing.T) {
	mgr := &InterfaceManager{
		stop: make(chan struct{}),
		links: map[int]netlink.Link{
			10: &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: 10, Name: "br-lan"}},
			11: &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "lan1", MasterIndex: 10}, LinkType: "device"},
			12: &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: 12, Name: "wlan0", MasterIndex: 10}, LinkType: "device"},
		},
	}

	mac1 := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	mac2 := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}
	selfMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x10}

	var listMu sync.Mutex
	dumpEntries := []netlink.Neigh{
		// Valid member port entry.
		{Family: unix.AF_BRIDGE, LinkIndex: 11, MasterIndex: 10, HardwareAddr: mac1, Vlan: 100},
		// Bridge-self entry must be ignored.
		{Family: unix.AF_BRIDGE, LinkIndex: 10, MasterIndex: 10, Flags: unix.NTF_SELF, HardwareAddr: selfMAC},
		// Non-bridge ARP entry must be ignored.
		{Family: unix.AF_INET, LinkIndex: 11, MasterIndex: 10, HardwareAddr: mac2},
	}
	var dumpCalls atomic.Int32
	listFn := func(_ int, family int) ([]netlink.Neigh, error) {
		if family != unix.AF_BRIDGE {
			t.Errorf("unexpected NeighList family %d, want AF_BRIDGE", family)
		}
		dumpCalls.Add(1)
		listMu.Lock()
		defer listMu.Unlock()
		return slices.Clone(dumpEntries), nil
	}

	var (
		subMu     sync.Mutex
		subCh     chan<- netlink.NeighUpdate
		subClose  func()
		errCB     func(error)
		subCnt    atomic.Int32
	)
	subFn := func(ch chan<- netlink.NeighUpdate, done <-chan struct{}, opts netlink.NeighSubscribeOptions) error {
		var closeOnce sync.Once
		closeCh := func() { closeOnce.Do(func() { close(ch) }) }
		subMu.Lock()
		subCh = ch
		subClose = closeCh
		errCB = opts.ErrorCallback
		subMu.Unlock()
		subCnt.Add(1)
		go func() {
			<-done
			closeCh()
		}()
		return nil
	}

	tracker, err := newBridgeFDBTracker(mgr, subFn, listFn, 10*time.Millisecond, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("newBridgeFDBTracker: %v", err)
	}
	defer tracker.Close()

	// Initial dump populated mac1 on lan1 VLAN 100 and ignored NTF_SELF.
	entry, ok := tracker.LookupMACString(10, "aa:bb:cc:dd:ee:01")
	if !ok || entry.PortIfIndex != 11 || entry.PortName != "lan1" || entry.VLAN != 100 {
		t.Fatalf("initial lookup mac1 = (%+v, %v), want port=11/lan1 vlan=100", entry, ok)
	}
	if _, ok := tracker.LookupMACString(10, "02:00:00:00:00:10"); ok {
		t.Fatal("expected NTF_SELF entry to be ignored")
	}

	// Wi-Fi roaming: RTM_NEWNEIGH moves mac1 from lan1 (11) -> wlan0 (12) without MasterIndex (resolved via ifMgr).
	subMu.Lock()
	ch := subCh
	cb := errCB
	subMu.Unlock()
	ch <- netlink.NeighUpdate{
		Type: unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{
			Family:       unix.AF_BRIDGE,
			LinkIndex:    12,
			HardwareAddr: mac1,
			Vlan:         100,
		},
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if e, ok := tracker.LookupMACString(10, "aa:bb:cc:dd:ee:01"); ok && e.PortIfIndex == 12 && e.PortName == "wlan0" && e.VLAN == 100 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if e, ok := tracker.LookupMACString(10, "aa:bb:cc:dd:ee:01"); !ok || e.PortIfIndex != 12 || e.PortName != "wlan0" {
		t.Fatalf("roaming update did not move mac1 to wlan0: %+v (%v)", e, ok)
	}

	// ENOBUFS triggers debounced resync picking up mac2.
	listMu.Lock()
	dumpEntries = append(dumpEntries, netlink.Neigh{
		Family: unix.AF_BRIDGE, LinkIndex: 11, MasterIndex: 10, HardwareAddr: mac2,
	})
	listMu.Unlock()
	cb(unix.ENOBUFS)
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if e, ok := tracker.LookupMACString(10, "aa:bb:cc:dd:ee:02"); ok && e.PortIfIndex == 11 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if e, ok := tracker.LookupMACString(10, "aa:bb:cc:dd:ee:02"); !ok || e.PortIfIndex != 11 {
		t.Fatalf("ENOBUFS resync did not pick up mac2: %+v (%v)", e, ok)
	}

	// Port departure evicts all entries on port 11.
	tracker.EvictPort(11)
	if _, ok := tracker.LookupMACString(10, "aa:bb:cc:dd:ee:02"); ok {
		t.Fatal("expected EvictPort(11) to remove mac2")
	}

	// Closing subscription channel triggers reconnect + resync.
	prevSubs := subCnt.Load()
	subMu.Lock()
	closeFirst := subClose
	subMu.Unlock()
	closeFirst()
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) && subCnt.Load() <= prevSubs {
		time.Sleep(5 * time.Millisecond)
	}
	if subCnt.Load() <= prevSubs {
		t.Fatal("expected reconnect after channel close")
	}
}

func TestBridgeFDBTrackerRetriesInterruptedDumps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var overflow func(error)
		subscribe := func(ch chan<- netlink.NeighUpdate, done <-chan struct{}, opts netlink.NeighSubscribeOptions) error {
			overflow = opts.ErrorCallback
			go func() {
				<-done
				close(ch)
			}()
			return nil
		}
		mac := [6]byte{2, 0, 0, 0, 0, 1}
		calls := 0
		list := func(int, int) ([]netlink.Neigh, error) {
			calls++
			if calls%2 == 1 {
				return nil, netlink.ErrDumpInterrupted
			}
			return []netlink.Neigh{{Family: unix.AF_BRIDGE, LinkIndex: calls, MasterIndex: 1, HardwareAddr: mac[:]}}, nil
		}
		tracker, err := newBridgeFDBTracker(nil, subscribe, list, time.Second, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer tracker.Close()
		time.Sleep(time.Second)
		synctest.Wait()
		if entry, ok := tracker.Lookup(1, mac); !ok || entry.PortIfIndex != 2 {
			t.Fatalf("initial dump retry: entry=%+v, calls=%d", entry, calls)
		}
		overflow(unix.ENOBUFS)
		synctest.Wait()
		time.Sleep(500 * time.Millisecond)
		overflow(unix.ENOBUFS)
		synctest.Wait()
		time.Sleep(1500 * time.Millisecond)
		synctest.Wait()
		if entry, ok := tracker.Lookup(1, mac); !ok || entry.PortIfIndex != 4 {
			t.Fatalf("overflow dump retry: entry=%+v, calls=%d", entry, calls)
		}
	})
}

func TestBridgeFDBTrackerKeepsVLANsIndependent(t *testing.T) {
	mac := [6]byte{0x02, 0, 0, 0, 0, 1}
	first := netlink.Neigh{Family: unix.AF_BRIDGE, LinkIndex: 11, MasterIndex: 10, HardwareAddr: mac[:], Vlan: 100}
	second := netlink.Neigh{Family: unix.AF_BRIDGE, LinkIndex: 12, MasterIndex: 10, HardwareAddr: mac[:], Vlan: 200}
	tracker := &BridgeFDBTracker{
		listNeigh: func(int, int) ([]netlink.Neigh, error) { return []netlink.Neigh{first, second}, nil },
	}
	if err := tracker.resync(); err != nil {
		t.Fatal(err)
	}
	if entry, ok := tracker.Lookup(10, mac); ok {
		t.Fatalf("expected ambiguous member port, got %+v", entry)
	}

	moved := second
	moved.LinkIndex = first.LinkIndex
	tracker.applyUpdate(netlink.NeighUpdate{Type: unix.RTM_NEWNEIGH, Neigh: moved})
	second.MasterIndex = 0
	tracker.applyUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH, Neigh: second})
	if entry, ok := tracker.Lookup(10, mac); !ok || entry.PortIfIndex != 11 || entry.VLAN != 0 {
		t.Fatalf("expected the shared port after a stale deletion, got %+v (%v)", entry, ok)
	}

	moved.MasterIndex = 0
	tracker.applyUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH, Neigh: moved})
	if entry, ok := tracker.Lookup(10, mac); !ok || entry.PortIfIndex != 11 || entry.VLAN != 100 {
		t.Fatalf("expected the remaining VLAN 100 entry, got %+v (%v)", entry, ok)
	}
}
