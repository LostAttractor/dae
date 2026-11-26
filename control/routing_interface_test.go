// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"net/netip"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/vishvananda/netlink"
)

func TestRoutingInterfaceBridgeMember(t *testing.T) {
	for _, test := range []struct {
		name, predicate string
		ifindex, member uint32
		port            uint16
		match           bool
	}{
		{"bridge", "interface(br-lan)", 7, 8, 443, true},
		{"member", "interface(lan)", 7, 8, 443, true},
		{"other member", "interface(lan)", 7, 9, 443, false},
		{"absent metadata", "interface(lan)", 7, 0, 443, false},
		{"unresolved", "interface(missing)", 7, 0, 443, false},
		{"no identity", "interface(missing)", 0, 0, 443, false},
		{"multi value", "interface(direct,lan)", 7, 8, 443, true},
		{"negated member", "!interface(lan)", 7, 8, 443, false},
		{"negated bridge", "!interface(br-lan)", 7, 8, 443, false},
		{"negated multi value", "!interface(direct,lan)", 7, 8, 443, false},
		{"negated miss", "!interface(direct)", 7, 8, 443, true},
		{"both identities", "interface(br-lan) && interface(lan)", 7, 8, 443, true},
		{"wrong port", "interface(lan)", 7, 8, 22, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			matcher, builder := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", test.predicate+" && dport(443) -> proxy(mark:37)"))
			indices := map[string]uint32{"br-lan": 7, "lan": 8, "direct": 9}
			for _, patch := range builder.interfaceRulePatches {
				if err := matcher.updateIfindex(patch.matchIndex, indices[patch.ifname], false); err != nil {
					t.Fatal(err)
				}
			}
			identity := routingResult{Ifindex: test.ifindex, Physinif: test.member}
			input := identity.routingInput(netip.MustParseAddrPort("192.0.2.2:40001"), netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), test.port), "", consts.L4ProtoType_TCP)
			outbound, mark, _, err := matcher.match(input)
			want, wantMark := consts.OutboundDirect, uint32(0)
			if test.match {
				want, wantMark = consts.OutboundUserDefinedMin, 37
			}
			if err != nil || outbound != want || mark != wantMark {
				t.Fatalf("route: outbound=%d mark=%d err=%v, want=%d/%d", outbound, mark, err, want, wantMark)
			}
		})
	}
}

func TestBridgeObserverCompiledPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, config          string
		want, plugin, onlyBr0 bool
	}{
		{name: "no predicate", config: "dport(443) -> block\nfallback: direct"},
		{name: "bridge only", config: "interface(br0) -> block\nfallback: direct", want: true, onlyBr0: true},
		{name: "negated bridge only", config: "!interface(br0) -> block\nfallback: direct", want: true, onlyBr0: true},
		{name: "bridge and future member", config: "interface(br0,absent0) -> block\nfallback: direct", want: true},
		{name: "unresolved interface", config: "!interface(absent0) -> block\nfallback: direct", want: true},
		{name: "destination", config: "rules { interface(lan0) -> dnat(198.51.100.20) }\nfallback: direct", want: true},
		{name: "bound policy", config: "policy { other { interface(lan0) -> block\nfallback: direct } }\ninterface { br0: other }\nfallback: direct", want: true},
		{name: "binding only", config: "policy { other { fallback: block } }\ninterface { br0: other }\nfallback: direct"},
		{name: "unused fragments", config: "rule_set { unused { interface(lan0) -> block } }\nfallback: direct"},
		{name: "late plugin route", config: "fallback: direct", plugin: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := parseStructuredTestConfig(t, tc.config)
			rules := preparedRules{routing: &conf.Routing}
			if tc.plugin {
				late := parseStructuredTestConfig(t, "interface(lan0) -> block\nfallback: direct")
				rules.lateRoutes = []*config_parser.RoutingRule{late.Routing.Policies[0].Statements[0].Rule}
			}
			matcher, _ := routingMatcherForTest(t, rules)
			spec, err := prepareRoutingSpec(t.Context(), matcher)
			if err != nil {
				t.Fatal(err)
			}
			var enabled uint8
			if err := spec.Variables[bpfVarBridgeRxEnabled].Get(&enabled); err != nil {
				t.Fatal(err)
			}
			if enabled > 1 || matcher.hasInterfacePredicates() != tc.want || (enabled == 1) != tc.want {
				t.Fatalf("compiled interface predicate=%v, kernel observation=%d, want %v", matcher.hasInterfacePredicates(), enabled, tc.want)
			}
			binder := hostBinder{routingMatcher: matcher}
			for _, name := range []string{"br0", "br1"} {
				want := tc.want && !(name == "br0" && tc.onlyBr0)
				if got := binder.needsBridgeObserver(&netlink.Bridge{Name: name}); got != want {
					t.Errorf("observer on %s = %v, want %v", name, got, want)
				}
			}
		})
	}
}
