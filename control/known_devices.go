// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"context"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/macaddr"
)

const knownDevicesNeighborTimeout = 500 * time.Millisecond

type knownDeviceAcc struct {
	mac             [6]byte
	hostname        string
	ips             map[netip.Addr]struct{}
	activeFlows     int64
	uploadRateBPS   uint64
	downloadRateBPS uint64
	clientSets      map[string]struct{}
	mitmOverride    *bool
	lastSeen        time.Time
}

func (a *knownDeviceAcc) addIP(ip netip.Addr) {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return
	}
	if a.ips == nil {
		a.ips = make(map[netip.Addr]struct{}, 2)
	}
	a.ips[ip] = struct{}{}
}

func (a *knownDeviceAcc) addClientSet(name string) {
	if name == "" {
		return
	}
	if a.clientSets == nil {
		a.clientSets = make(map[string]struct{}, 2)
	}
	a.clientSets[name] = struct{}{}
}

type observedDeviceSummary struct {
	mac             [6]byte
	hostname        string
	hostnameAt      time.Time
	hostnameActive  bool
	ips             map[netip.Addr]struct{}
	activeFlows     int64
	uploadRateBPS   uint64
	downloadRateBPS uint64
	lastSeen        time.Time
}

func observeFlowTimestamp(f *api.FlowRecord) time.Time {
	if f == nil {
		return time.Time{}
	}
	ts := f.UpdatedAt
	if f.ClosedAt.After(ts) {
		ts = f.ClosedAt
	}
	if ts.IsZero() {
		ts = f.StartedAt
	}
	return ts
}

// snapshotObservedDevices aggregates LAN devices currently tracked by ObserveHub
// on demand without maintaining extra resident state.
func (h *ObserveHub) snapshotObservedDevices() []*observedDeviceSummary {
	if h == nil {
		return nil
	}

	h.ipToMACMu.RLock()
	ipToMAC := make(map[string]string, len(h.ipToMAC))
	now := time.Now()
	for ip, entry := range h.ipToMAC {
		if entry.mac != "" && now.Before(entry.expiresAt) {
			ipToMAC[ip] = entry.mac
		}
	}
	h.ipToMACMu.RUnlock()

	byMAC := make(map[[6]byte]*observedDeviceSummary)
	getOrCreate := func(mac [6]byte) *observedDeviceSummary {
		acc := byMAC[mac]
		if acc == nil {
			acc = &observedDeviceSummary{mac: mac}
			byMAC[mac] = acc
		}
		return acc
	}
	parseValidIP := func(raw string) (netip.Addr, bool) {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return netip.Addr{}, false
		}
		addr = addr.Unmap().WithZone("")
		if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
			return netip.Addr{}, false
		}
		return addr, true
	}
	for rawIP, rawMAC := range ipToMAC {
		addr, ok := parseValidIP(rawIP)
		if !ok {
			continue
		}
		mac, err := macaddr.ParseClient(strings.TrimSpace(rawMAC))
		if err != nil {
			continue
		}
		acc := getOrCreate(mac)
		if acc.ips == nil {
			acc.ips = make(map[netip.Addr]struct{}, 2)
		}
		acc.ips[addr] = struct{}{}
	}

	resolveFlowMAC := func(f *api.FlowRecord) ([6]byte, bool) {
		if f == nil {
			return [6]byte{}, false
		}
		if strings.EqualFold(f.Origin, "local") || strings.EqualFold(f.Origin, "daemon") {
			return [6]byte{}, false
		}
		if raw := strings.TrimSpace(f.MAC); raw != "" {
			if mac, err := macaddr.ParseClient(raw); err == nil {
				return mac, true
			}
		}
		return [6]byte{}, false
	}

	ingest := func(flows []*api.FlowRecord, active bool) {
		for _, f := range flows {
			mac, ok := resolveFlowMAC(f)
			if !ok {
				continue
			}
			acc := getOrCreate(mac)
			if active {
				acc.activeFlows++
				acc.uploadRateBPS += f.UploadRateBPS
				acc.downloadRateBPS += f.DownloadRateBPS
			}
			ts := observeFlowTimestamp(f)
			if ts.After(acc.lastSeen) {
				acc.lastSeen = ts
			}
			if host := strings.TrimSpace(f.Hostname); host != "" {
				if acc.hostname == "" ||
					(active && !acc.hostnameActive) ||
					(active == acc.hostnameActive && ts.After(acc.hostnameAt)) {
					acc.hostname = host
					acc.hostnameAt = ts
					acc.hostnameActive = active
				}
			}
		}
	}

	active, recent := h.snapshotFlows()
	ingest(active, true)
	ingest(recent, false)

	out := make([]*observedDeviceSummary, 0, len(byMAC))
	for _, acc := range byMAC {
		out = append(out, acc)
	}
	return out
}

func (c *ControlPlane) knownLANNeighbors(ctx context.Context) map[[6]byte][]netip.Addr {
	if c == nil || c.core == nil || c.core.bpf == nil || c.core.bpf.Runtime == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	queryCtx, cancel := context.WithTimeout(ctx, knownDevicesNeighborTimeout)
	defer cancel()
	return c.core.bpf.Runtime.LANNeighbors(queryCtx)
}

func (h *ObserveHub) recordNeighborOwners(owners map[netip.Addr][6]byte, now time.Time) {
	if len(owners) == 0 || !h.beginIngest() {
		return
	}
	defer h.ingestMu.RUnlock()
	if !h.clientIdentityActive() {
		return
	}
	for ip, mac := range owners {
		if mac != ([6]byte{}) {
			h.recordIPMAC(ip.String(), net.HardwareAddr(mac[:]).String(), now)
		}
	}
}

func knownDeviceIPRank(ip netip.Addr) int {
	switch {
	case ip.Is4() && !ip.IsLinkLocalUnicast():
		return 0
	case ip.Is6() && !ip.IsLinkLocalUnicast():
		return 1
	case ip.Is4():
		return 2
	default:
		return 3
	}
}

func sortedKnownDeviceIPs(set map[netip.Addr]struct{}) ([]netip.Addr, []string) {
	if len(set) == 0 {
		return nil, []string{}
	}
	addrs := slices.Collect(maps.Keys(set))
	slices.SortFunc(addrs, func(a, b netip.Addr) int {
		if r := cmp.Compare(knownDeviceIPRank(a), knownDeviceIPRank(b)); r != 0 {
			return r
		}
		return a.Compare(b)
	})
	stringsOut := make([]string, len(addrs))
	for i, ip := range addrs {
		stringsOut[i] = ip.String()
	}
	return addrs, stringsOut
}

func compareKnownDevices(a, b api.KnownDevice) int {
	if a.Active != b.Active {
		if a.Active {
			return -1
		}
		return 1
	}
	aConfigured := len(a.ClientSets) > 0 || a.MITMOverride != nil
	bConfigured := len(b.ClientSets) > 0 || b.MITMOverride != nil
	if aConfigured != bConfigured {
		if aConfigured {
			return -1
		}
		return 1
	}
	if r := cmp.Compare(b.ActiveFlows, a.ActiveFlows); r != 0 {
		return r
	}
	if !a.LastSeen.Equal(b.LastSeen) {
		if a.LastSeen.After(b.LastSeen) {
			return -1
		}
		return 1
	}
	if (a.Hostname != "") != (b.Hostname != "") {
		if a.Hostname != "" {
			return -1
		}
		return 1
	}
	if r := cmp.Compare(strings.ToLower(a.Hostname), strings.ToLower(b.Hostname)); r != 0 {
		return r
	}
	if r := cmp.Compare(a.Hostname, b.Hostname); r != 0 {
		return r
	}
	return cmp.Compare(a.MAC, b.MAC)
}

// KnownDevices aggregates all known LAN devices from configured client sets,
// saved MITM overrides, kernel LAN neighbors, and live ObserveHub telemetry
// when attached. Works with zero extra resident state even when ObserveHub is nil.
func (c *ControlPlane) KnownDevices(ctx context.Context) api.KnownDevices {
	result := api.KnownDevices{Devices: []api.KnownDevice{}}
	if c == nil {
		return result
	}

	byMAC := make(map[[6]byte]*knownDeviceAcc)
	getOrCreate := func(mac [6]byte) *knownDeviceAcc {
		acc := byMAC[mac]
		if acc == nil {
			acc = &knownDeviceAcc{mac: mac}
			byMAC[mac] = acc
		}
		return acc
	}

	// 1. Start from all configured MACs (client sets + explicit MITM overrides).
	if c.settings != nil {
		c.settingsMu.Lock()
		for _, name := range c.clientSets() {
			for _, mac := range c.settings.Members(name) {
				if !macaddr.ValidClient(mac) {
					continue
				}
				getOrCreate(mac).addClientSet(name)
			}
		}
		for mac, enabled := range c.settings.MITMOverrides() {
			if !macaddr.ValidClient(mac) {
				continue
			}
			getOrCreate(mac).mitmOverride = new(enabled)
		}
		c.settingsMu.Unlock()
	}

	// 2. Merge known kernel LAN neighbors.
	neighbors := c.knownLANNeighbors(ctx)
	neighborOwner := make(map[netip.Addr][6]byte)
	hub := c.observeHub()
	now := time.Now()
	for mac, ips := range neighbors {
		if !macaddr.ValidClient(mac) {
			continue
		}
		acc := getOrCreate(mac)
		for _, ip := range ips {
			acc.addIP(ip)
			key := ip.Unmap().WithZone("")
			if other, exists := neighborOwner[key]; exists && other != mac {
				neighborOwner[key] = [6]byte{}
			} else {
				neighborOwner[key] = mac
			}
		}
	}
	hub.recordNeighborOwners(neighborOwner, now)

	// 3. Merge live ObserveHub devices when attached.
	if hub != nil {
		for _, obs := range hub.snapshotObservedDevices() {
			if !macaddr.ValidClient(obs.mac) {
				continue
			}
			acc := getOrCreate(obs.mac)
			acc.activeFlows += obs.activeFlows
			acc.uploadRateBPS += obs.uploadRateBPS
			acc.downloadRateBPS += obs.downloadRateBPS
			if obs.lastSeen.After(acc.lastSeen) {
				acc.lastSeen = obs.lastSeen
			}
			for ip := range obs.ips {
				if owner, found := neighborOwner[ip]; !found || owner == obs.mac {
					acc.addIP(ip)
				}
			}
			if host := c.trimObserveHostname(obs.hostname); host != "" && acc.hostname == "" {
				acc.hostname = host
			}
		}
	}

	// 4. Enrich hostnames from cached LAN reverse-DNS, normalize, and sort deterministically.
	devices := make([]api.KnownDevice, 0, len(byMAC))
	for mac, acc := range byMAC {
		addrs, ipStrings := sortedKnownDeviceIPs(acc.ips)
		hostname := acc.hostname
		if hostname == "" {
			for _, ip := range addrs {
				if resolved := c.resolveLANHostname(ip); resolved != "" {
					hostname = resolved
					break
				}
			}
		}
		sets := []string{}
		if len(acc.clientSets) > 0 {
			sets = slices.Sorted(maps.Keys(acc.clientSets))
		}
		devices = append(devices, api.KnownDevice{
			MAC:             net.HardwareAddr(mac[:]).String(),
			Hostname:        hostname,
			IPs:             ipStrings,
			Active:          acc.activeFlows > 0,
			ActiveFlows:     acc.activeFlows,
			UploadRateBPS:   acc.uploadRateBPS,
			DownloadRateBPS: acc.downloadRateBPS,
			ClientSets:      sets,
			MITMOverride:    acc.mitmOverride,
			LastSeen:        acc.lastSeen,
		})
	}
	slices.SortFunc(devices, compareKnownDevices)
	result.Devices = devices
	return result
}
