// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/internal/routingabi"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

type inspectTargetKey struct {
	Address [16]byte
	Config  uint32
}

// Inspect candidates have their own capacity and cannot displace routing evidence.
// DomainRegistry serializes projection updates with DNS evidence changes.
type inspectProjection struct {
	scope       plugin.Scope
	config      bpfInspectConfig
	literals    map[netip.Addr]uint32
	resident    map[netip.Addr]uint32
	waiting     map[netip.Addr]struct{}
	matchDomain bool
	kernel      *ebpf.Map
}

func compileInspectProjection(cfg InspectCaptureConfig) (*inspectProjection, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	var ports []uint16
	for _, rule := range cfg.Scope {
		if !rule.Exclude {
			ports = append(ports, rule.Ports...)
		}
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	ports = slices.DeleteFunc(ports, func(port uint16) bool { return port == 0 })
	if len(ports) == 0 {
		return nil, nil
	}
	if len(ports) > routingabi.INSPECT_MAX_PORTS {
		return nil, fmt.Errorf("inspect capture supports at most %d distinct ports", routingabi.INSPECT_MAX_PORTS)
	}
	// The published scope is immutable and can also serve diagnostic snapshots.
	scope := slices.Clone(cfg.Scope)
	for i := range scope {
		scope[i].Ports = slices.Clone(scope[i].Ports)
	}
	p := &inspectProjection{scope: scope, literals: make(map[netip.Addr]uint32)}
	copy(p.config.Ports[:], ports)
	for i, port := range ports {
		domainExclusion := false
		for _, rule := range cfg.Scope {
			if len(rule.Ports) != 0 && !slices.Contains(rule.Ports, port) {
				continue
			}
			if rule.Host == "*" {
				if !rule.Exclude && !domainExclusion {
					p.config.Mask |= 1 << i
				}
				break
			}
			if rule.Exclude {
				_, ipErr := netip.ParseAddr(rule.Host)
				domainExclusion = domainExclusion || ipErr != nil
			}
		}
	}
	for _, rule := range cfg.Scope {
		if ip, err := netip.ParseAddr(rule.Host); err == nil {
			ip = ip.Unmap()
			p.literals[ip] = p.hostMask(ip.String())
		} else if rule.Host != "*" {
			p.matchDomain = true
		}
	}
	return p, nil
}

func (p *inspectProjection) hostMask(host string) (mask uint32) {
	for i, port := range p.config.Ports {
		if port == 0 {
			break
		}
		if p.scope.Match(host, port) {
			mask |= 1 << i
		}
	}
	return mask
}

func (p *inspectProjection) updateIP(ip netip.Addr, record *ipRecord, capacity int) error {
	mask, literal := p.literals[ip]
	if !ip.IsValid() || !literal && !p.matchDomain {
		return nil
	}
	if !literal && (!p.matchDomain || record == nil) {
		mask = p.config.Mask
	}
	if p.matchDomain && record != nil {
		for _, pair := range record.pairs {
			mask |= p.hostMask(strings.TrimSuffix(pair.record.name, "."))
		}
	}
	previous, exists := p.resident[ip]
	if !exists && mask != p.config.Mask && len(p.resident) >= capacity {
		p.waiting[ip] = struct{}{}
		return nil
	}
	delete(p.waiting, ip)
	if !exists && mask == p.config.Mask || exists && mask == previous {
		return nil
	}
	key := inspectTargetKey{Address: ip.As16()}
	if mask == p.config.Mask {
		if p.kernel != nil {
			if err := p.kernel.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
		}
		delete(p.resident, ip)
		return nil
	}
	if p.kernel != nil {
		if err := p.kernel.Update(key, bpfInspectConfig{Mask: mask}, ebpf.UpdateAny); err != nil {
			return err
		}
	}
	p.resident[ip] = mask
	return nil
}

// Caller holds DomainRegistry.mu (including while publishing to the kernel).
func (g *DomainRegistry) syncInspectIP(ip netip.Addr) {
	if g.inspect != nil {
		if err := g.inspect.updateIP(ip, g.byIP[ip], g.kernel.max); err != nil {
			log.WithError(err).Debug("Update inspect candidate")
		}
	}
}

func (g *DomainRegistry) fillInspectSlots() {
	if p := g.inspect; p != nil {
		for ip := range p.waiting {
			if len(p.resident) >= g.kernel.max {
				return
			}
			g.syncInspectIP(ip)
		}
	}
}

func (g *DomainRegistry) setInspectProjection(p *inspectProjection, outer *ebpf.Map) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("domain registry is closed")
	}
	old := g.inspect
	if p == nil && old == nil || p != nil && old != nil && slices.EqualFunc(p.scope, old.scope, func(a, b plugin.HostRule) bool {
		return a.Host == b.Host && a.Exclude == b.Exclude && slices.Equal(a.Ports, b.Ports)
	}) {
		return nil
	}
	return g.installInspectProjection(p, outer)
}

func (g *DomainRegistry) installInspectProjection(p *inspectProjection, outer *ebpf.Map) error {
	if p == nil {
		if outer != nil {
			if err := outer.Delete(uint32(0)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
		}
	} else {
		capacity := g.kernel.max
		if outer == nil && capacity == 0 {
			capacity = len(g.byIP) + len(p.literals)
		}
		if len(p.literals) > capacity {
			return fmt.Errorf("inspect IP rules exceed kernel capacity %d", capacity)
		}
		p.resident = make(map[netip.Addr]uint32)
		p.waiting = make(map[netip.Addr]struct{})
		if outer != nil {
			m, err := ebpf.NewMap(&ebpf.MapSpec{
				Type: ebpf.Hash, Flags: unix.BPF_F_NO_PREALLOC,
				KeySize: 20, ValueSize: 36, MaxEntries: uint32(capacity) + 1,
			})
			if err != nil {
				return err
			}
			defer func() {
				if g.inspect != p {
					_ = m.Close()
				}
			}()
			p.kernel = m
			if err := m.Update(inspectTargetKey{Config: 1}, p.config, ebpf.UpdateAny); err != nil {
				return err
			}
		}
		for ip := range p.literals {
			if err := p.updateIP(ip, g.byIP[ip], capacity); err != nil {
				return err
			}
		}
		for ip, record := range g.byIP {
			if err := p.updateIP(ip, record, capacity); err != nil {
				return err
			}
		}
		if outer != nil {
			if err := outer.Update(uint32(0), p.kernel, ebpf.UpdateAny); err != nil {
				return err
			}
		}
	}
	if old := g.inspect; old != nil && old.kernel != nil {
		_ = old.kernel.Close()
	}
	g.inspect = p
	return nil
}

func (g *DomainRegistry) matchesInspect(dst netip.AddrPort, domain string, kernel bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.inspect.matches(dst, domain, kernel)
}

func (p *inspectProjection) matches(dst netip.AddrPort, domain string, kernel bool) bool {
	if p == nil || !dst.IsValid() || dst.Port() == 0 {
		return false
	}
	if !kernel && domain != "" {
		return p.scope.Match(domain, dst.Port())
	}
	mask, exists := p.resident[dst.Addr().Unmap()]
	if !exists {
		mask = p.config.Mask
	}
	idx := slices.Index(p.config.Ports[:], dst.Port())
	return idx >= 0 && mask&(1<<idx) != 0
}
