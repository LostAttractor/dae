// SPDX-License-Identifier: AGPL-3.0-only

package network

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// BridgeFDBKey indexes a client MAC address learned on a Linux bridge master.
type BridgeFDBKey struct {
	MasterIfIndex uint32
	MAC           [6]byte
}

type bridgeFDBVLANKey struct {
	BridgeFDBKey
	vlan uint16
}

// BridgeFDBEntry records the physical/virtual bridge member port where a client
// MAC was last observed by the Linux bridge FDB.
type BridgeFDBEntry struct {
	PortIfIndex uint32
	PortName    string
	VLAN        uint16
}

type neighSubscribeFunc func(chan<- netlink.NeighUpdate, <-chan struct{}, netlink.NeighSubscribeOptions) error
type neighListFunc func(linkIndex, family int) ([]netlink.Neigh, error)

const (
	bridgeFDBRetryInterval  = time.Second
	bridgeFDBResyncDebounce = 150 * time.Millisecond
)

// BridgeFDBTracker maintains a lock-free atomic snapshot of AF_BRIDGE FDB
// entries learned via Netlink NeighSubscribe
// with initial NeighList dump and ENOBUFS/reconnect resync. It complements
// control/kern/bridge_rx.c when br_netfilter/tp_btf physinif is unavailable.
type BridgeFDBTracker struct {
	ifMgr     *InterfaceManager
	listNeigh neighListFunc

	closeOnce  sync.Once
	stop       chan struct{}
	done       chan struct{}
	resyncCh   chan struct{}
	mu         sync.Mutex
	entries    map[bridgeFDBVLANKey]BridgeFDBEntry
	snapshot   atomic.Pointer[map[BridgeFDBKey]BridgeFDBEntry]
	retryDelay time.Duration
	debounce   time.Duration
}

// NewBridgeFDBTracker creates and starts an AF_BRIDGE FDB tracker attached to ifMgr.
func NewBridgeFDBTracker(ifMgr *InterfaceManager) (*BridgeFDBTracker, error) {
	return newBridgeFDBTracker(ifMgr, netlink.NeighSubscribeWithOptions, netlink.NeighList, bridgeFDBRetryInterval, bridgeFDBResyncDebounce)
}

func newBridgeFDBTracker(
	ifMgr *InterfaceManager,
	subscribe neighSubscribeFunc,
	listNeigh neighListFunc,
	retryDelay time.Duration,
	debounce time.Duration,
) (*BridgeFDBTracker, error) {
	t := &BridgeFDBTracker{
		ifMgr:      ifMgr,
		listNeigh:  listNeigh,
		stop:       make(chan struct{}),
		done:       make(chan struct{}),
		resyncCh:   make(chan struct{}, 1),
		entries:    make(map[bridgeFDBVLANKey]BridgeFDBEntry),
		retryDelay: retryDelay,
		debounce:   debounce,
	}
	empty := make(map[BridgeFDBKey]BridgeFDBEntry)
	t.snapshot.Store(&empty)

	ch, err := t.subscribe(subscribe)
	if err != nil {
		t.stopLoop()
		return nil, fmt.Errorf("subscribe to AF_BRIDGE FDB updates: %w", err)
	}
	err = t.resync()
	if err != nil {
		log.WithError(err).Debug("Initial AF_BRIDGE FDB dump failed; retrying")
	}
	go t.monitor(ch, subscribe, err != nil)
	return t, nil
}

func (t *BridgeFDBTracker) subscribe(subscribe neighSubscribeFunc) (chan netlink.NeighUpdate, error) {
	ch := make(chan netlink.NeighUpdate, 256)
	err := subscribe(ch, t.stop, netlink.NeighSubscribeOptions{
		ErrorCallback: func(err error) {
			select {
			case <-t.stop:
				return
			default:
			}
			if errors.Is(err, unix.ENOBUFS) {
				t.triggerResync()
			}
			log.WithError(err).Debug("AF_BRIDGE FDB stream error")
		},
	})
	return ch, err
}

func (t *BridgeFDBTracker) triggerResync() {
	select {
	case t.resyncCh <- struct{}{}:
	default:
	}
}

func (t *BridgeFDBTracker) stopLoop() {
	t.closeOnce.Do(func() {
		close(t.stop)
	})
}

func (t *BridgeFDBTracker) monitor(ch <-chan netlink.NeighUpdate, subscribe neighSubscribeFunc, retryDump bool) {
	defer close(t.done)
	retryDelay := max(t.retryDelay, time.Millisecond)
	var resyncC <-chan time.Time
	if retryDump {
		resyncC = time.After(retryDelay)
	}
	for {
		select {
		case <-t.stop:
			if ch != nil {
				for range ch {
				}
			}
			return
		case <-t.resyncCh:
			// Keep the first deadline so repeated overflows cannot postpone recovery.
			if resyncC == nil {
				resyncC = time.After(t.debounce)
			}
		case <-resyncC:
			if _, err := restoreSubscription(&ch, func() (<-chan netlink.NeighUpdate, error) { return t.subscribe(subscribe) }); err != nil {
				log.WithError(err).Debug("Failed to restore AF_BRIDGE FDB subscription; retrying")
			} else if err := t.resync(); err != nil {
				log.WithError(err).Debug("Failed to resync AF_BRIDGE FDB; retrying")
			} else {
				resyncC = nil
				continue
			}
			resyncC = time.After(retryDelay)
		case update, ok := <-ch:
			if !ok {
				ch = nil
				resyncC = time.After(retryDelay)
				continue
			}
			t.applyUpdate(update)
		}
	}
}

func (t *BridgeFDBTracker) parseNeigh(n netlink.Neigh) (bridgeFDBVLANKey, BridgeFDBEntry, bool) {
	if n.Family != unix.AF_BRIDGE {
		return bridgeFDBVLANKey{}, BridgeFDBEntry{}, false
	}
	// Skip bridge-self / device-self entries; we only want learned/static member ports.
	if n.Flags&unix.NTF_SELF != 0 {
		return bridgeFDBVLANKey{}, BridgeFDBEntry{}, false
	}
	if n.LinkIndex <= 0 || len(n.HardwareAddr) != 6 {
		return bridgeFDBVLANKey{}, BridgeFDBEntry{}, false
	}
	var mac [6]byte
	copy(mac[:], n.HardwareAddr)
	if mac == ([6]byte{}) || mac[0]&1 != 0 {
		return bridgeFDBVLANKey{}, BridgeFDBEntry{}, false
	}
	master := n.MasterIndex
	if master <= 0 && t.ifMgr != nil {
		master = t.ifMgr.MasterIndex(n.LinkIndex)
	}
	if master <= 0 || master == n.LinkIndex {
		return bridgeFDBVLANKey{}, BridgeFDBEntry{}, false
	}
	var portName string
	if t.ifMgr != nil {
		portName = t.ifMgr.NameByIndex(n.LinkIndex)
	}
	vlan := bridgeFDBVLAN(n.Vlan)
	return bridgeFDBVLANKey{MasterIfIndex: uint32(master), MAC: mac, vlan: vlan}, BridgeFDBEntry{
		PortIfIndex: uint32(n.LinkIndex),
		PortName:    portName,
		VLAN:        vlan,
	}, true
}

func bridgeFDBVLAN(vlan int) uint16 {
	if vlan > 0 && vlan <= 4095 {
		return uint16(vlan)
	}
	return 0
}

// Without a known VLAN, only publish a member port shared by all entries for
// this MAC. An empty entry marks an ambiguous port for the rest of the scan.
func (t *BridgeFDBTracker) publishLocked() {
	snap := make(map[BridgeFDBKey]BridgeFDBEntry, len(t.entries))
	for k, entry := range t.entries {
		macKey := k.BridgeFDBKey
		if current, exists := snap[macKey]; exists {
			if current.PortIfIndex != entry.PortIfIndex {
				entry = BridgeFDBEntry{}
			} else {
				entry.VLAN = 0
			}
		}
		snap[macKey] = entry
	}
	t.snapshot.Store(&snap)
}

func (t *BridgeFDBTracker) resync() error {
	if t.listNeigh == nil {
		return nil
	}
	list, err := t.listNeigh(0, unix.AF_BRIDGE)
	if err != nil {
		return err
	}
	next := make(map[bridgeFDBVLANKey]BridgeFDBEntry, len(list))
	for _, n := range list {
		if k, entry, ok := t.parseNeigh(n); ok {
			next[k] = entry
		}
	}
	t.mu.Lock()
	t.entries = next
	t.publishLocked()
	t.mu.Unlock()
	return nil
}

func (t *BridgeFDBTracker) applyUpdate(update netlink.NeighUpdate) {
	if update.Family != unix.AF_BRIDGE || update.Flags&unix.NTF_SELF != 0 {
		return
	}
	switch update.Type {
	case unix.RTM_NEWNEIGH:
		k, entry, ok := t.parseNeigh(update.Neigh)
		if !ok {
			return
		}
		t.mu.Lock()
		if cur, exists := t.entries[k]; exists && cur == entry {
			t.mu.Unlock()
			return
		}
		t.entries[k] = entry
		t.publishLocked()
		t.mu.Unlock()
	case unix.RTM_DELNEIGH:
		if len(update.HardwareAddr) != 6 {
			return
		}
		var mac [6]byte
		copy(mac[:], update.HardwareAddr)
		master := update.MasterIndex
		if master <= 0 && t.ifMgr != nil && update.LinkIndex > 0 {
			master = t.ifMgr.MasterIndex(update.LinkIndex)
		}
		vlan := bridgeFDBVLAN(update.Vlan)
		t.mu.Lock()
		previousLen := len(t.entries)
		if master > 0 {
			k := bridgeFDBVLANKey{MasterIfIndex: uint32(master), MAC: mac, vlan: vlan}
			if cur, exists := t.entries[k]; exists && (update.LinkIndex <= 0 || cur.PortIfIndex == uint32(update.LinkIndex)) {
				delete(t.entries, k)
			}
		} else if update.LinkIndex > 0 {
			maps.DeleteFunc(t.entries, func(k bridgeFDBVLANKey, cur BridgeFDBEntry) bool {
				return k.MAC == mac && k.vlan == vlan && cur.PortIfIndex == uint32(update.LinkIndex)
			})
		}
		if len(t.entries) != previousLen {
			t.publishLocked()
		}
		t.mu.Unlock()
	}
}

// EvictPort removes all FDB entries pointing to a departed bridge member port.
func (t *BridgeFDBTracker) EvictPort(portIfIndex uint32) {
	if t == nil || portIfIndex == 0 {
		return
	}
	t.mu.Lock()
	previousLen := len(t.entries)
	maps.DeleteFunc(t.entries, func(_ bridgeFDBVLANKey, entry BridgeFDBEntry) bool {
		return entry.PortIfIndex == portIfIndex
	})
	if len(t.entries) != previousLen {
		t.publishLocked()
	}
	t.mu.Unlock()
}

// Lookup resolves an unambiguous member port without locking. VLAN is zero
// when the MAC was learned on multiple VLANs of that port.
func (t *BridgeFDBTracker) Lookup(masterIfIndex uint32, mac [6]byte) (BridgeFDBEntry, bool) {
	if t == nil || masterIfIndex == 0 || mac == ([6]byte{}) {
		return BridgeFDBEntry{}, false
	}
	snap := t.snapshot.Load()
	if snap == nil {
		return BridgeFDBEntry{}, false
	}
	entry, ok := (*snap)[BridgeFDBKey{MasterIfIndex: masterIfIndex, MAC: mac}]
	if !ok || entry.PortIfIndex == 0 {
		return BridgeFDBEntry{}, false
	}
	if entry.PortName == "" && t.ifMgr != nil {
		entry.PortName = t.ifMgr.NameByIndex(int(entry.PortIfIndex))
	}
	return entry, true
}

// LookupMACString parses macStr and performs a lock-free FDB lookup on masterIfIndex.
func (t *BridgeFDBTracker) LookupMACString(masterIfIndex uint32, macStr string) (BridgeFDBEntry, bool) {
	if t == nil || masterIfIndex == 0 || macStr == "" {
		return BridgeFDBEntry{}, false
	}
	hw, err := net.ParseMAC(macStr)
	if err != nil || len(hw) != 6 {
		return BridgeFDBEntry{}, false
	}
	var mac [6]byte
	copy(mac[:], hw)
	return t.Lookup(masterIfIndex, mac)
}

// Close stops the Netlink AF_BRIDGE monitor and waits for it to exit.
func (t *BridgeFDBTracker) Close() error {
	if t == nil {
		return nil
	}
	t.stopLoop()
	<-t.done
	return nil
}
