// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/logger"
	log "github.com/sirupsen/logrus"
)

const kernelRouteLogRatePerSec = 16

var kernelRouteReasons = [...]string{"policy", "no_connectivity", "skipped_no_connectivity"}

// kernelRouteLogThrottle enforces the independent 16/sec text log budget on the
// single ringbuf reader goroutine so higher-rate flow telemetry never floods logs.
type kernelRouteLogThrottle struct {
	second int64
	count  int
}

func (t *kernelRouteLogThrottle) allow(now time.Time) bool {
	sec := now.Unix()
	if t.second != sec {
		t.second = sec
		t.count = 0
	}
	if t.count >= kernelRouteLogRatePerSec {
		return false
	}
	t.count++
	return true
}

func (e KernelFlowEvent) fields(c *ControlPlane, iface, profile string, outbounds []string, sni string) log.Fields {
	var network common.NetworkType
	switch consts.L4ProtoType(e.L4Proto) {
	case consts.L4ProtoType_TCP:
		network.L4Proto = consts.L4ProtoStr_TCP
	case consts.L4ProtoType_UDP, consts.L4ProtoType_UDP | consts.L4ProtoType_uTP:
		network.L4Proto = consts.L4ProtoStr_UDP
	default:
		return nil
	}
	if e.IsIPv6() {
		network.IpVersion = consts.IpVersionStr_6
	} else {
		network.IpVersion = consts.IpVersionStr_4
	}
	src, dst := e.SourceAddrPort(), e.DestAddrPort()
	result := &routingResult{
		bpfRoutingResult: bpfRoutingResult{
			Mac:      e.MAC,
			Dscp:     e.DSCP,
			Physinif: e.Physinif,
			RuleId:   e.RuleID,
		},
		Pid:   e.PID,
		Pname: e.Pname,
	}
	direction := "wan_egress"
	if !e.IsWAN() {
		direction = "lan_ingress"
		result.SourceOrigin = uint8(plugin.SourceLAN)
	}
	// Reserve the common route fields and kernel decision metadata together.
	fields := make(log.Fields, 18)
	target := routeLogTarget{sniffed: sni}
	if sni == "" {
		target.dnsHint = c.core.domainRegistry.dnsHint(dst.Addr())
	}
	c.addRouteLogFields(fields, result, iface, network.String(), src, dst, target)
	if sni != "" {
		fields["destination_name_source"] = "sni"
	}
	fields["datapath"] = "kernel"
	fields["generation"] = e.Generation
	fields["profile_id"] = e.Profile
	if profile != "" {
		fields["profile"] = profile
	}
	if e.RuleID != RouteRuleNone {
		fields["rule_id"] = e.RuleID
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

func (c *ControlPlane) startKernelRouteLog() {
	c.startKernelFlowEvents()
}
