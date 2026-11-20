// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>

package control

import (
	"bytes"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/plugin"
	log "github.com/sirupsen/logrus"
)

const (
	routeLogMessage = "route"
	routeLogLevel   = log.InfoLevel
)

func RefineSourceToShow(src netip.AddrPort, dst netip.Addr) string {
	if src.Addr() == dst {
		// If nothing else, this means this packet is sent from localhost.
		return net.JoinHostPort("localhost", strconv.Itoa(int(src.Port())))
	}
	return RefineAddrPortToShow(src)
}

func RefineAddrPortToShow(addrPort netip.AddrPort) string {
	ip := addrPort.Addr()
	if !ip.IsValid() {
		return net.JoinHostPort("<nil>", strconv.Itoa(int(addrPort.Port())))
	}
	return netip.AddrPortFrom(ip.Unmap().WithZone(""), addrPort.Port()).String()
}

func ProcessName2String(pname []uint8) string {
	return string(bytes.TrimRight(pname, "\x00"))
}

func Mac2String(mac []uint8) string {
	return net.HardwareAddr(mac).String()
}

type routeLogTarget struct {
	dial, sniffed, dnsHint string
}

func (c *ControlPlane) addRouteLogFields(fields log.Fields, routingResult *routingResult, interfaceName, network string, src, dst netip.AddrPort, target routeLogTarget) {
	if routingResult.Pid != 0 {
		fields["pid"] = routingResult.Pid
	}
	if pname := ProcessName2String(routingResult.Pname[:]); pname != "" {
		fields["pname"] = pname
	}
	if interfaceName != "" {
		fields["interface"] = interfaceName
	}
	if routingResult.Dscp != 0 {
		fields["dscp"] = routingResult.Dscp
	}
	if routingResult.Mac != [6]uint8{} {
		fields["mac"] = Mac2String(routingResult.Mac[:])
	}
	fields["action"] = "forward"
	fields["network"] = network
	names := c.logNames.Load()
	if names == nil {
		names = &routeLogNames{}
	}
	var name string
	if routingResult.sourceOrigin() == plugin.SourceLAN {
		name = names.lan.name(src.Addr())
	}
	src, dst = common.ConvergeAddrPort(src), common.ConvergeAddrPort(dst)
	source := RefineSourceToShow(src, dst.Addr())
	if name != "" || src.Addr() == dst.Addr() {
		fields["source_ip"] = RefineAddrPortToShow(src)
	}
	if name != "" {
		source = net.JoinHostPort(names.shortName(name), strconv.Itoa(int(src.Port())))
	}
	fields["source"] = source
	target.addFields(fields, names, dst)
}

func (t routeLogTarget) addFields(fields log.Fields, names *routeLogNames, dst netip.AddrPort) {
	ip := RefineAddrPortToShow(dst)
	fields["destination"] = ip
	if t.dial != "" && t.dial != ip {
		if addr, err := netip.ParseAddrPort(t.dial); err == nil {
			t.dial = common.ConvergeAddrPort(addr).String()
		}
	}
	// A changed dial target takes precedence over the name observed on ingress.
	if t.dial != "" && t.dial != ip {
		host, port, err := net.SplitHostPort(t.dial)
		display := t.dial
		if err == nil {
			display = net.JoinHostPort(names.shortName(host), port)
		}
		fields["destination"], fields["destination_ip"] = display, ip
		if t.sniffed != "" && !strings.EqualFold(strings.TrimSuffix(t.sniffed, "."), strings.TrimSuffix(host, ".")) {
			fields["sniffed"] = names.shortName(t.sniffed)
		}
		return
	}
	name, origin := t.sniffed, "sniffed"
	if t.dnsHint != "" {
		name, origin = t.dnsHint, "dns"
	}
	if name == "" {
		return
	}
	if addr, err := netip.ParseAddr(name); err == nil {
		if t.sniffed != "" && addr.Unmap() != dst.Addr() {
			fields["sniffed"] = name
		}
		return
	}
	fields["destination"] = net.JoinHostPort(names.shortName(name), strconv.Itoa(int(dst.Port())))
	fields["destination_ip"], fields["destination_name_source"] = ip, origin
}

func (c *ControlPlane) interfaceName(ifindex uint32) string {
	if ifindex == 0 || c == nil || c.core == nil || c.core.ifmgr == nil {
		return ""
	}
	return c.core.ifmgr.NameByIndex(int(ifindex))
}

func (c *ControlPlane) logBlocked(src, dst netip.AddrPort, domain, network string, routingResult *routingResult, blocked *routeBlocked) {
	if !log.IsLevelEnabled(routeLogLevel) {
		return
	}
	fields := log.Fields{}
	c.addRouteLogFields(fields, routingResult, c.interfaceName(routingResult.Ifindex), network, src, dst, routeLogTarget{sniffed: domain})
	fields["action"] = "block"
	fields["outbound"] = consts.OutboundBlock.String()
	if blocked.original != nil {
		addOriginalOutbound(fields, blocked.original)
	}
	log.WithFields(fields).Log(routeLogLevel, routeLogMessage)
}

// addOriginalOutbound names the routed group whose no-connectivity behavior
// handled the flow.
func addOriginalOutbound(fields log.Fields, original *outbound.DialerGroup) {
	fields["fallback"] = true
	fields["original_outbound"] = original.Name
	if policy := original.DisplayPolicy(); policy != "" {
		fields["original_policy"] = policy
	}
}

func (c *ControlPlane) logDial(src, dst netip.AddrPort, domain string, dialOption *DialOption, network string, routingResult *routingResult) {
	if log.IsLevelEnabled(routeLogLevel) {
		fields := log.Fields{}
		c.addRouteLogFields(fields, routingResult, c.interfaceName(routingResult.Ifindex), network, src, dst, routeLogTarget{dial: dialOption.DialTarget, sniffed: domain})
		fields["target_kind"] = dialOption.Outbound.TargetKind.String()
		fields["dialer"] = dialOption.Dialer.Name
		if consts.OutboundIndex(routingResult.Outbound) == consts.OutboundControlPlaneRouting {
			fields["control_plane_route"] = true
		}
		if dialOption.FallbackIpVersion {
			fields["fallback"] = true
		}
		fields["outbound"] = dialOption.Outbound.Name
		if dialOption.OriginalOutbound != nil {
			addOriginalOutbound(fields, dialOption.OriginalOutbound)
		} else if policy := dialOption.Outbound.DisplayPolicy(); policy != "" {
			fields["policy"] = policy
		}
		log.WithFields(fields).Log(routeLogLevel, routeLogMessage)
	}
}
