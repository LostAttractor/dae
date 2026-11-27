/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/netip"
	"testing"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestRouteParamRoutingInputPreservesUTP(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.1.10:51413")
	dst := netip.MustParseAddrPort("198.51.100.20:6881")

	t.Run("udp_with_utp_flow_flag", func(t *testing.T) {
		p := &RouteParam{
			routingResult: &routingResult{
				bpfRoutingResult: bpfRoutingResult{
					// Include upper provenance flags alongside L4ProtoType_UDP | L4ProtoType_uTP.
					FlowFlags: 0xC0 | uint8(consts.L4ProtoType_UDP|consts.L4ProtoType_uTP),
				},
			},
			networkType: common.NetworkType{L4Proto: consts.L4ProtoStr_UDP, IpVersion: consts.IpVersionStr_4},
			Src:         src,
			Dest:        dst,
		}
		got := p.routingInput("", dst)
		want := consts.L4ProtoType_UDP | consts.L4ProtoType_uTP
		if got.l4proto != want {
			t.Fatalf("l4proto = %v, want %v", got.l4proto, want)
		}
	})

	t.Run("plain_udp_without_utp_flag", func(t *testing.T) {
		p := &RouteParam{
			routingResult: &routingResult{
				bpfRoutingResult: bpfRoutingResult{
					FlowFlags: uint8(consts.L4ProtoType_UDP),
				},
			},
			networkType: common.NetworkType{L4Proto: consts.L4ProtoStr_UDP, IpVersion: consts.IpVersionStr_4},
			Src:         src,
			Dest:        dst,
		}
		got := p.routingInput("", dst)
		if got.l4proto != consts.L4ProtoType_UDP {
			t.Fatalf("l4proto = %v, want %v", got.l4proto, consts.L4ProtoType_UDP)
		}
	})

	t.Run("tcp_never_inherits_utp_bit", func(t *testing.T) {
		p := &RouteParam{
			routingResult: &routingResult{
				bpfRoutingResult: bpfRoutingResult{
					FlowFlags: uint8(consts.L4ProtoType_TCP | consts.L4ProtoType_uTP),
				},
			},
			networkType: common.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4},
			Src:         src,
			Dest:        dst,
		}
		got := p.routingInput("", dst)
		if got.l4proto != consts.L4ProtoType_TCP {
			t.Fatalf("l4proto = %v, want %v", got.l4proto, consts.L4ProtoType_TCP)
		}
	})

	t.Run("matcher_evaluates_l4proto_utp_on_reroute", func(t *testing.T) {
		b := newRoutingMatcherBuilder(map[string]uint8{"direct": uint8(consts.OutboundDirect), "proxy": uint8(consts.OutboundUserDefinedMin)}, nil, nil)
		utpRule := &config_parser.RoutingRule{
			AndFunctions: []*config_parser.Function{{
				Name:   consts.Function_L4Proto,
				Params: []*config_parser.Param{{Val: "utp"}},
			}},
			Outbound: config_parser.Function{Name: "direct"},
		}
		if err := b.rulesBuilder.Apply([]*config_parser.RoutingRule{utpRule}); err != nil {
			t.Fatalf("build uTP rule: %v", err)
		}
		fallback, err := b.parseFallback(&config_parser.Function{Name: "proxy"})
		if err != nil {
			t.Fatalf("parse fallback: %v", err)
		}
		fbSpan, err := b.addFallback(fallback, nil)
		if err != nil {
			t.Fatalf("add fallback: %v", err)
		}
		b.profiles = []routingProfile{{
			ID:    1,
			Name:  "default",
			Spans: []routingSpan{{Start: 0, End: fbSpan.Start}, fbSpan},
		}}
		b.defaultProfileID = 1
		b.routing.end = len(b.rules)
		if err := b.validate(); err != nil {
			t.Fatalf("validate matcher: %v", err)
		}
		matcher, err := b.BuildUserspace()
		if err != nil {
			t.Fatalf("build userspace matcher: %v", err)
		}

		utpParam := &RouteParam{
			routingResult: &routingResult{
				bpfRoutingResult: bpfRoutingResult{
					FlowFlags: uint8(consts.L4ProtoType_UDP | consts.L4ProtoType_uTP),
				},
			},
			networkType: common.NetworkType{L4Proto: consts.L4ProtoStr_UDP, IpVersion: consts.IpVersionStr_4},
			Src:         src,
			Dest:        dst,
		}
		outbound, _, _, err := matcher.match(utpParam.routingInput("", dst))
		if err != nil || outbound != consts.OutboundDirect {
			t.Fatalf("uTP reroute = (%v, %v), want (%v, nil)", outbound, err, consts.OutboundDirect)
		}

		plainParam := &RouteParam{
			routingResult: &routingResult{
				bpfRoutingResult: bpfRoutingResult{
					FlowFlags: uint8(consts.L4ProtoType_UDP),
				},
			},
			networkType: common.NetworkType{L4Proto: consts.L4ProtoStr_UDP, IpVersion: consts.IpVersionStr_4},
			Src:         src,
			Dest:        dst,
		}
		outbound, _, _, err = matcher.match(plainParam.routingInput("", dst))
		if err != nil || outbound != consts.OutboundUserDefinedMin {
			t.Fatalf("plain UDP reroute = (%v, %v), want (%v, nil)", outbound, err, consts.OutboundUserDefinedMin)
		}
	})
}
