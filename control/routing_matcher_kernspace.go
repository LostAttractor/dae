/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common/consts"
	log "github.com/sirupsen/logrus"
)

type _bpfLpmKey struct {
	PrefixLen uint32
	Data      [4]uint32
}

func newLpmMap(prefixes []netip.Prefix) (m *ebpf.Map, err error) {
	spec, err := parsedBPFSpec()
	if err != nil {
		return nil, err
	}
	m, err = ebpf.NewMap(spec.Maps[bpfMapLpmArrayMap].InnerMap.Copy())
	if err != nil {
		return nil, err
	}
	if len(prefixes) == 0 {
		return m, nil
	}
	keys := make([]_bpfLpmKey, len(prefixes))
	values := make([]uint32, len(prefixes))
	for i, prefix := range prefixes {
		keys[i], values[i] = cidrToBpfLpmKey(prefix), 1
	}
	if _, err = m.BatchUpdate(keys, values, &ebpf.BatchOptions{
		ElemFlags: uint64(ebpf.UpdateAny),
	}); err != nil {
		_ = m.Close()
		return nil, err
	}
	return m, nil
}

func cidrToBpfLpmKey(prefix netip.Prefix) _bpfLpmKey {
	bits := prefix.Bits()
	if prefix.Addr().Is4() {
		bits += 96
	}
	ip := prefix.Addr().As16()
	return _bpfLpmKey{
		PrefixLen: uint32(bits),
		Data:      ipv6BytesToWords(ip[:]),
	}
}

func encodeRoutingProfiles(profiles []routingProfile) (ids []uint32, values []bpfRoutingProfile) {
	ids = make([]uint32, len(profiles))
	values = make([]bpfRoutingProfile, len(profiles))
	for i, profile := range profiles {
		ids[i] = profile.ID
		value := &values[i]
		for _, span := range profile.Spans {
			for matchIndex := span.Start; matchIndex < span.End; matchIndex++ {
				value.Steps[value.Length] = uint16(matchIndex)
				value.Length++
			}
		}
	}
	return ids, values
}

func (m *RoutingMatcher) BuildKernspace() error {
	// Each configuration uploads once into fresh private maps. Mutable client
	// sets, API addresses and interface bindings update their own slots after preparation.
	if err := m.uploadLPMTries(); err != nil {
		return err
	}
	slot := ^uint32(0)
	if m.apiSetSlot != nil {
		slot = *m.apiSetSlot
	}
	if err := m.bpf.ApiLpmSlot.Set(slot); err != nil {
		return fmt.Errorf("publish API address slot: %w", err)
	}
	slot = ^uint32(0)
	if m.apiIngressSlot != nil {
		slot = *m.apiIngressSlot
	}
	if err := m.bpf.ApiIngressSlot.Set(slot); err != nil {
		return fmt.Errorf("publish API ingress slot: %w", err)
	}
	if !m.bpf.compiledRouting {
		// The embedded reference evaluator is used by kernel test fixtures.
		if err := m.uploadRoutingPool(); err != nil {
			return err
		}
		if err := m.uploadRoutingProfiles(); err != nil {
			return err
		}
	}
	if err := m.activateInterfaceRulePatches(); err != nil {
		return fmt.Errorf("initialize interface routing rules: %w", err)
	}
	if err := m.activateProfileBindings(); err != nil {
		return fmt.Errorf("initialize interface routing profiles: %w", err)
	}
	if err := m.bpf.DefaultRoutingProfile.Set(m.defaultProfileID); err != nil {
		return fmt.Errorf("select default routing policy: %w", err)
	}
	return nil
}

func (m *RoutingMatcher) uploadLPMTries() error {
	for i, cidrs := range m.simulatedLpmTries[:m.kernelLpmLen] {
		kernelMap, err := newLpmMap(cidrs)
		if err != nil {
			return fmt.Errorf("create LPM map %d: %w", i, err)
		}
		if err := m.bpf.LpmArrayMap.Update(uint32(i), kernelMap, ebpf.UpdateAny); err != nil {
			kernelMap.Close()
			return fmt.Errorf("update LPM map slot %d: %w", i, err)
		}
		kernelMap.Close()
	}
	return nil
}

func (m *RoutingMatcher) uploadRoutingPool() error {
	keys := make([]uint32, m.routing.end)
	for i := range keys {
		keys[i] = uint32(i)
	}
	if _, err := m.bpf.RoutingMap.BatchUpdate(keys, m.matches[:m.routing.end], &ebpf.BatchOptions{
		ElemFlags: uint64(ebpf.UpdateAny),
	}); err != nil {
		return fmt.Errorf("batch update routing map: %w", err)
	}
	log.Infof("Routing match set len: %v/%v", m.routing.end, consts.MaxMatchSetLen)
	return nil
}

func (m *RoutingMatcher) uploadRoutingProfiles() error {
	ids, values := encodeRoutingProfiles(m.profileInfo)
	options := &ebpf.BatchOptions{ElemFlags: uint64(ebpf.UpdateAny)}
	if _, err := m.bpf.RoutingProfileMap.BatchUpdate(ids, values, options); err != nil {
		return fmt.Errorf("batch update routing profiles: %w", err)
	}
	return nil
}

func ipv6BytesToWords(_ip []byte) (ip [4]uint32) {
	for j := 0; j < 16; j += 4 {
		ip[j/4] = binary.NativeEndian.Uint32(_ip[j : j+4])
	}
	return ip
}
