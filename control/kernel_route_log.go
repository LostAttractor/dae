// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/logger"
	log "github.com/sirupsen/logrus"
)

const (
	// Matches route_debug.h. Addresses and ports remain in network byte order.
	kernelRouteEventSize = 64
	kernelRouteWAN       = 1
	kernelRouteIPv6      = 2
)

var kernelRouteReasons = [...]string{"policy", "no_connectivity", "skipped_no_connectivity"}

type kernelRouteEvent struct {
	Src, Dst                           [16]byte
	Sport, Dport                       [2]byte
	Generation, Profile, Mark, Ifindex uint32
	MAC                                [6]byte
	L4Proto, DSCP, Flags               uint8
	Outbound, OriginalOutbound, Reason uint8
}

func decodeKernelRouteEvent(raw []byte) (kernelRouteEvent, bool) {
	var event kernelRouteEvent
	if len(raw) != kernelRouteEventSize {
		return event, false
	}
	_, err := binary.Decode(raw, binary.NativeEndian, &event)
	return event, err == nil && event.Outbound <= uint8(consts.OutboundBlock) &&
		int(event.Reason) < len(kernelRouteReasons) && event.Flags&^(kernelRouteWAN|kernelRouteIPv6) == 0
}

func (e kernelRouteEvent) fields(c *ControlPlane, iface, profile string, outbounds []string) log.Fields {
	var network common.NetworkType
	switch consts.L4ProtoType(e.L4Proto) {
	case consts.L4ProtoType_TCP:
		network.L4Proto = consts.L4ProtoStr_TCP
	case consts.L4ProtoType_UDP, consts.L4ProtoType_UDP | consts.L4ProtoType_uTP:
		network.L4Proto = consts.L4ProtoStr_UDP
	default:
		return nil
	}
	src, dst := netip.AddrFrom16(e.Src), netip.AddrFrom16(e.Dst)
	if e.Flags&kernelRouteIPv6 != 0 {
		network.IpVersion = consts.IpVersionStr_6
	} else {
		network.IpVersion = consts.IpVersionStr_4
		src, dst = src.Unmap(), dst.Unmap()
	}
	result := &routingResult{Mac: e.MAC, Dscp: e.DSCP}
	direction := "wan_egress"
	if e.Flags&kernelRouteWAN == 0 {
		direction = "lan_ingress"
		result.SourceOrigin = uint8(plugin.SourceLAN)
	}
	// Reserve the common route fields and kernel decision metadata together.
	fields := make(log.Fields, 16)
	c.addRouteLogFields(fields, result, iface, network.String(),
		netip.AddrPortFrom(src, binary.BigEndian.Uint16(e.Sport[:])),
		netip.AddrPortFrom(dst, binary.BigEndian.Uint16(e.Dport[:])),
		routeLogTarget{dnsHint: c.core.domainRegistry.dnsHint(dst)})
	fields["datapath"] = "kernel"
	fields["generation"] = e.Generation
	fields["profile_id"] = e.Profile
	if profile != "" {
		fields["profile"] = profile
	}
	fields["direction"] = direction
	fields["outbound"] = consts.OutboundIndex(e.Outbound).String()
	if consts.OutboundIndex(e.Outbound) == consts.OutboundBlock {
		fields["action"] = "block"
	}
	fields["mark"] = e.Mark
	fields["reason"] = kernelRouteReasons[e.Reason]
	if e.Reason != 0 {
		fields["fallback"] = true
	}
	if e.OriginalOutbound != e.Outbound {
		original := consts.OutboundIndex(e.OriginalOutbound).String()
		if i := int(e.OriginalOutbound); i < len(outbounds) && outbounds[i] != "" {
			original = outbounds[i]
		}
		fields["original_outbound"] = original
	}
	return fields
}

// KernelRouteLogEnabled uses the candidate generation's configured level.
func KernelRouteLogEnabled(logLevel string) bool {
	return logger.EffectiveLevel(logLevel) >= routeLogLevel
}

func kernelRouteLogValue(enabled bool) uint8 {
	if enabled {
		return 1
	}
	return 0
}

func (c *ControlPlane) startKernelRouteLog() {
	b := c.core.bpf
	if !c.kernelRouteLog || b.routeLog != nil {
		return
	}
	budgetMap, losses := b.RouteDebugBudget, b.RouteDebugLosses
	if budgetMap == nil || budgetMap.Type() != ebpf.PerCPUArray || budgetMap.KeySize() != 4 ||
		budgetMap.ValueSize() != 24 || budgetMap.MaxEntries() != 1 || !validKernelEventLosses(losses) {
		log.Warn("Kernel route log maps unavailable or incompatible")
		return
	}
	cpuCount, err := ebpf.PossibleCPU()
	if err != nil {
		log.WithError(err).Warn("Prepare kernel route log budgets")
		return
	}
	budgets := make([]bpfRouteDebugWindow, cpuCount)
	profiles := make(map[uint32]string, len(c.routingMatcher.profileInfo))
	for _, p := range c.routingMatcher.profileInfo {
		profiles[p.ID] = p.Name
	}
	outbounds := make([]string, len(c.outbounds))
	for i, group := range c.outbounds {
		if group != nil {
			outbounds[i] = group.Name
		}
	}
	var lastLimited, lastDropped uint64
	var lastWarning time.Time
	reportLosses := func(now time.Time) {
		dropped, err := readKernelEventLosses(losses)
		if err == nil {
			err = budgetMap.Lookup(uint32(0), budgets)
		}
		if err != nil {
			if lastWarning.IsZero() || now.Sub(lastWarning) >= time.Minute {
				log.WithError(err).Warn("Read kernel route log losses")
				lastWarning = now
			}
			return
		}
		var limited uint64
		for _, cpu := range budgets {
			limited += cpu.Limited
		}
		if limited != lastLimited || dropped != lastDropped {
			log.WithFields(log.Fields{"generation": b.routingGeneration,
				"rate_limited": limited - lastLimited, "ring_full": dropped - lastDropped}).Log(routeLogLevel, "kernel route log losses")
			lastLimited, lastDropped = limited, dropped
		}
	}
	b.routeLog, err = startKernelEvents(b.RouteDebugEvents, 5*time.Second, kernelEventSink{
		sample: func(raw []byte) {
			if !log.IsLevelEnabled(routeLogLevel) {
				return
			}
			if event, ok := decodeKernelRouteEvent(raw); ok && event.Generation == b.routingGeneration {
				if fields := event.fields(c, c.interfaceName(event.Ifindex), profiles[event.Profile], outbounds); fields != nil {
					log.WithFields(fields).Log(routeLogLevel, routeLogMessage)
				}
			}
		},
		poll: reportLosses,
		exit: func(err error) {
			reportLosses(time.Now())
			if err != nil {
				log.WithError(err).Warn("Read kernel route event ring; forwarding is unchanged")
			}
		},
	})
	if err != nil {
		log.WithError(err).Warn("Open kernel route event ring; forwarding is unchanged")
	}
}
