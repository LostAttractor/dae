/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestRoutingBuilderEmitsTypedInstructions(t *testing.T) {
	b := newRoutingMatcherBuilder(map[string]uint8{"direct": 0, "proxy": 2}, nil, nil)
	if err := b.rulesBuilder.Apply([]*config_parser.RoutingRule{{
		AndFunctions: []*config_parser.Function{
			{Name: "dport", Not: true, Params: []*config_parser.Param{{Val: "80"}, {Val: "443"}}},
			{Name: "l4proto", Params: []*config_parser.Param{{Val: "tcp"}}},
			{Name: "dscp", Params: []*config_parser.Param{{Val: "1"}, {Val: "2"}}},
		},
		Outbound: config_parser.Function{Name: "proxy", Params: []*config_parser.Param{
			{Key: "mark", Val: "0x1234"}, {Val: "skip_while_noalive"},
		}},
	}}); err != nil {
		t.Fatal(err)
	}
	// Emission resolves actions; finalization supplies relative jumps.
	// Logical edges must never retain packet-side effects.
	for i, action := range []consts.MatchAction{consts.MatchActionOr, consts.MatchActionAnd, consts.MatchActionAnd, consts.MatchActionOr} {
		set := b.rules[i]
		wantFlags := uint8(0)
		if i < 2 {
			wantFlags = matchFlagNot
		}
		if set.Action != uint8(action) || set.Outbound != 0 || set.Mark != 0 || set.Flags != wantFlags {
			t.Fatalf("logical instruction %d retains routing effects or an unresolved action: %+v", i, set)
		}
	}
	fallbackFunc := &config_parser.Function{Name: "direct", Params: []*config_parser.Param{{Key: "mark", Val: "11"}}}
	fallback, err := b.parseFallback(fallbackFunc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.addFallback(fallback, fallbackFunc); err != nil {
		t.Fatal(err)
	}
	b.defaultProfileID = 1
	b.profiles = []routingProfile{{ID: 1, Spans: []routingSpan{{Start: 0, End: uint32(len(b.rules))}}}}
	b.routing.end = len(b.rules)
	if err := b.validate(); err != nil {
		t.Fatal(err)
	}
	m, err := b.BuildUserspace()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		port     uint16
		proto    consts.L4ProtoType
		usable   bool
		outbound consts.OutboundIndex
		mark     uint32
	}{
		{"match", 445, consts.L4ProtoType_TCP, true, 2, 0x1234},
		{"negated OR", 443, consts.L4ProtoType_TCP, true, 0, 11},
		{"AND failure", 445, consts.L4ProtoType_UDP, true, 0, 11},
		{"unavailable tail", 445, consts.L4ProtoType_TCP, false, 0, 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m.outboundUsable = func(uint8, consts.L4ProtoType, consts.IpVersionType) bool { return tc.usable }
			outbound, mark, must, err := m.match(routingInput{
				src:     netip.MustParseAddrPort("192.0.2.1:12345"),
				dst:     netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), tc.port),
				l4proto: tc.proto, dscp: 2,
			})
			if err != nil || outbound != tc.outbound || mark != tc.mark || must {
				t.Fatalf("got %v/%d/%t, %v; want %v/%d without must", outbound, mark, must, err, tc.outbound, tc.mark)
			}
		})
	}
}

func TestRoutingMatcherBuilderRejectsSkipWhileNoaliveOnBuiltins(t *testing.T) {
	outboundName2ID := map[string]uint8{
		consts.OutboundDirect.String(): uint8(consts.OutboundDirect),
		consts.OutboundBlock.String():  uint8(consts.OutboundBlock),
	}

	for _, outboundName := range []string{consts.OutboundDirect.String(), consts.OutboundBlock.String()} {
		t.Run(outboundName, func(t *testing.T) {
			rules := []*config_parser.RoutingRule{{
				AndFunctions: []*config_parser.Function{{
					Name:   consts.Function_DestPort,
					Params: []*config_parser.Param{{Val: "80"}},
				}},
				Outbound: config_parser.Function{
					Name:   outboundName,
					Params: []*config_parser.Param{{Val: consts.OutboundParam_SkipWhileNoalive}},
				},
			}}

			_, err := compileTestRouting(preparedRules{routing: testRoutingConfig(rules, &config_parser.Function{Name: consts.OutboundDirect.String()})}, outboundName2ID, nil, nil)
			if err == nil {
				t.Fatal("expected configuration error")
			}
			if !strings.Contains(err.Error(), "skip_while_noalive cannot be used on outbound "+outboundName) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestRoutingMatcherBuilderCriticalOutbounds(t *testing.T) {
	const (
		criticalID = uint8(consts.OutboundUserDefinedMin) + iota
		skipOnlyID
		mixedID
		unusedID
		fallbackID
	)
	rule := func(port, outbound string, skip bool) *config_parser.RoutingRule {
		var params []*config_parser.Param
		if skip {
			params = []*config_parser.Param{{Val: consts.OutboundParam_SkipWhileNoalive}}
		}
		return &config_parser.RoutingRule{
			AndFunctions: []*config_parser.Function{{
				Name:   consts.Function_DestPort,
				Params: []*config_parser.Param{{Val: port}},
			}},
			Outbound: config_parser.Function{Name: outbound, Params: params},
		}
	}

	builder, err := compileTestRouting(preparedRules{routing: testRoutingConfig([]*config_parser.RoutingRule{
		rule("80", "critical", false),
		rule("81", "skip-only", true),
		rule("82", "mixed", true),
		rule("83", "mixed", false),
	},
		&config_parser.Function{Name: "fallback"})}, map[string]uint8{
		"critical":  criticalID,
		"skip-only": skipOnlyID,
		"mixed":     mixedID,
		"unused":    unusedID,
		"fallback":  fallbackID,
	},
		nil,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	critical := builder.criticalOutbounds(int(fallbackID) + 1)
	tests := []struct {
		name string
		id   uint8
		want bool
	}{
		{name: "ordinary rule", id: criticalID, want: true},
		{name: "skip-only rules", id: skipOnlyID},
		{name: "mixed rules", id: mixedID, want: true},
		{name: "unreferenced", id: unusedID},
		{name: "fallback", id: fallbackID, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := critical[tt.id]; got != tt.want {
				t.Fatalf("criticalOutbounds()[%d] = %v, want %v", tt.id, got, tt.want)
			}
		})
	}
}

func TestRoutingBuilderReservesNoRuleID(t *testing.T) {
	b := newRoutingMatcherBuilder(nil, nil, nil)
	b.routing.end = int(RouteRuleNone) + 1
	if err := b.validate(); err == nil {
		t.Fatal("last physical rule was allowed to claim the missing-rule ID")
	}
}
