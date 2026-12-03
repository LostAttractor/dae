// SPDX-License-Identifier: AGPL-3.0-only

package network

import (
	"cmp"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
)

// InterfaceInfo describes a Linux network interface and its bridge hierarchy.
type InterfaceInfo struct {
	IfIndex       uint32
	Name          string
	Kind          string   // bridge, ethernet, wifi, veth, vlan, wireguard, ppp, tun, bond, loopback, other
	Role          string   // lan, wan, local, or ""
	MasterIfIndex uint32   // non-zero when attached to a bridge or bond master
	MasterName    string   // master interface name when MasterIfIndex > 0
	BridgePorts   []uint32 // sorted member ifindexes when Kind == "bridge"
	MAC           string   // lowercase hardware address when present
	Up            bool
}

// InterfaceSnapshot is an immutable point-in-time view of Linux interfaces and
// bridge master -> member port relationships.
type InterfaceSnapshot struct {
	Interfaces []InterfaceInfo
	ByIndex    map[uint32]InterfaceInfo
	ByName     map[string]InterfaceInfo
}

// wirelessCheck detects Linux 802.11 interfaces via sysfs. Injectable for tests.
var wirelessCheck = defaultWirelessCheck

func defaultWirelessCheck(name string) bool {
	if name == "" || strings.ContainsRune(name, filepath.Separator) {
		return false
	}
	if _, err := os.Stat(filepath.Join("/sys/class/net", name, "wireless")); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join("/sys/class/net", name, "phy80211")); err == nil {
		return true
	}
	return false
}

// ClassifyInterfaceKind maps a netlink.Link to a stable interface kind label.
func ClassifyInterfaceKind(link netlink.Link) string {
	if link == nil || link.Attrs() == nil {
		return "other"
	}
	attrs := link.Attrs()
	name := strings.ToLower(strings.TrimSpace(attrs.Name))
	if attrs.Flags&net.FlagLoopback != 0 || name == "lo" {
		return "loopback"
	}
	switch strings.ToLower(strings.TrimSpace(link.Type())) {
	case "bridge":
		return "bridge"
	case "veth":
		return "veth"
	case "vlan", "802.1q":
		return "vlan"
	case "wireguard":
		return "wireguard"
	case "tun", "tuntap", "tap":
		return "tun"
	case "bond":
		return "bond"
	case "ppp":
		return "ppp"
	case "macvlan", "ipvlan", "vxlan", "gre", "gretap", "ip6gre", "ip6tnl", "sit", "xfrm", "dummy":
		return strings.ToLower(strings.TrimSpace(link.Type()))
	}
	switch {
	case strings.HasPrefix(name, "ppp"):
		return "ppp"
	case strings.HasPrefix(name, "wg"):
		return "wireguard"
	case strings.HasPrefix(name, "wl") || wirelessCheck(attrs.Name):
		return "wifi"
	case strings.HasPrefix(name, "veth"):
		return "veth"
	case strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "tap"):
		return "tun"
	}
	if strings.EqualFold(link.Type(), "device") || len(attrs.HardwareAddr) == 6 {
		return "ethernet"
	}
	return "other"
}

// IsBridge reports whether the cached link with index is a Linux bridge master.
func (m *InterfaceManager) IsBridge(index int) bool {
	if m == nil || index <= 0 {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	link := m.links[index]
	return link != nil && strings.EqualFold(link.Type(), "bridge")
}

// MasterIndex returns the cached bridge/bond master ifindex for index, or 0.
func (m *InterfaceManager) MasterIndex(index int) int {
	if m == nil || index <= 0 {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	link := m.links[index]
	if link == nil || link.Attrs() == nil {
		return 0
	}
	return link.Attrs().MasterIndex
}

// Snapshot returns an atomic Linux interface and bridge hierarchy snapshot.
// Configured lanIfaces and wanIfaces ifindex sets assign roles, with bridge
// member ports inheriting their bridge master's role when not explicitly listed.
func (m *InterfaceManager) Snapshot(lanIfaces, wanIfaces map[uint32]struct{}) InterfaceSnapshot {
	if m == nil {
		return InterfaceSnapshot{}
	}
	m.mu.Lock()
	if len(m.links) == 0 && m.listLinks != nil && !m.isStopped() {
		if links, err := m.listLinks(); err == nil {
			for _, link := range links {
				if link != nil && link.Attrs() != nil {
					m.links[link.Attrs().Index] = link
				}
			}
		}
	}
	links := make([]netlink.Link, 0, len(m.links))
	for _, link := range m.links {
		if link != nil && link.Attrs() != nil {
			links = append(links, link)
		}
	}
	m.mu.Unlock()

	return BuildInterfaceSnapshot(links, lanIfaces, wanIfaces)
}

// BuildInterfaceSnapshot builds an InterfaceSnapshot from netlink links and
// configured LAN/WAN ifindex sets.
func BuildInterfaceSnapshot(links []netlink.Link, lanIfaces, wanIfaces map[uint32]struct{}) InterfaceSnapshot {
	if len(links) == 0 {
		return InterfaceSnapshot{}
	}
	nameByIdx := make(map[uint32]string, len(links))
	portsByMaster := make(map[uint32][]uint32)
	for _, link := range links {
		if link == nil || link.Attrs() == nil {
			continue
		}
		attrs := link.Attrs()
		if attrs.Index <= 0 {
			continue
		}
		idx := uint32(attrs.Index)
		nameByIdx[idx] = attrs.Name
		if attrs.MasterIndex > 0 {
			master := uint32(attrs.MasterIndex)
			portsByMaster[master] = append(portsByMaster[master], idx)
		}
	}
	for master, ports := range portsByMaster {
		slices.Sort(ports)
		portsByMaster[master] = ports
	}

	infos := make([]InterfaceInfo, 0, len(links))
	for _, link := range links {
		if link == nil || link.Attrs() == nil {
			continue
		}
		attrs := link.Attrs()
		if attrs.Index <= 0 {
			continue
		}
		idx := uint32(attrs.Index)
		kind := ClassifyInterfaceKind(link)
		var masterIdx uint32
		var masterName string
		if attrs.MasterIndex > 0 {
			masterIdx = uint32(attrs.MasterIndex)
			masterName = nameByIdx[masterIdx]
		}
		var role string
		switch {
		case hasIfIndex(lanIfaces, idx):
			role = "lan"
		case hasIfIndex(wanIfaces, idx):
			role = "wan"
		case masterIdx > 0 && hasIfIndex(lanIfaces, masterIdx):
			role = "lan"
		case masterIdx > 0 && hasIfIndex(wanIfaces, masterIdx):
			role = "wan"
		case kind == "loopback":
			role = "local"
		}
		var mac string
		if len(attrs.HardwareAddr) > 0 {
			mac = strings.ToLower(attrs.HardwareAddr.String())
		}
		var ports []uint32
		if kind == "bridge" {
			ports = slices.Clone(portsByMaster[idx])
		}
		infos = append(infos, InterfaceInfo{
			IfIndex:       idx,
			Name:          attrs.Name,
			Kind:          kind,
			Role:          role,
			MasterIfIndex: masterIdx,
			MasterName:    masterName,
			BridgePorts:   ports,
			MAC:           mac,
			Up:            attrs.Flags&net.FlagUp != 0,
		})
	}
	slices.SortFunc(infos, func(a, b InterfaceInfo) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.IfIndex, b.IfIndex))
	})

	byIndex := make(map[uint32]InterfaceInfo, len(infos))
	byName := make(map[string]InterfaceInfo, len(infos))
	for _, info := range infos {
		byIndex[info.IfIndex] = info
		if info.Name != "" {
			byName[info.Name] = info
		}
	}
	return InterfaceSnapshot{
		Interfaces: infos,
		ByIndex:    byIndex,
		ByName:     byName,
	}
}

func hasIfIndex(set map[uint32]struct{}, idx uint32) bool {
	if len(set) == 0 {
		return false
	}
	_, ok := set[idx]
	return ok
}
