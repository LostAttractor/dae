// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/daeuniverse/dae/plugins/surge"
)

func moduleRulePlan(t *testing.T) plugin.Plan {
	t.Helper()
	dir := t.TempDir()
	modulePath := filepath.Join(dir, "rules.sgmodule")
	content := `[Rule]
DOMAIN,api.cloudflare.com,DIRECT
DOMAIN,api.biliapi.com,REJECT,pre-matching,extended-matching
DOMAIN,app.biliapi.com,REJECT,pre-matching,extended-matching
DOMAIN,api.biliapi.net,REJECT,pre-matching,extended-matching
DOMAIN,app.biliapi.net,REJECT,pre-matching,extended-matching
AND,((DOMAIN-SUFFIX,chat.bilibili.com),(OR,((DOMAIN-KEYWORD,stun),(DOMAIN-KEYWORD,tracker),(DOMAIN-KEYWORD,p2p)))),REJECT,pre-matching
AND,((DOMAIN-SUFFIX,negative.example),(NOT,((OR,((DOMAIN,private.negative.example),(DOMAIN-WILDCARD,secret?.negative.example)))))),REJECT
DOMAIN-WILDCARD,api-*.wild.example,DIRECT
DOMAIN-KEYWORD,api.,REJECT
[MITM]
hostname = grpc.biliapi.net, api.cloudflare.com
`
	if err := os.WriteFile(modulePath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	sections, err := config_parser.Parse("surge { module { 'file:rules.sgmodule' } }")
	if err != nil {
		t.Fatal(err)
	}
	configured, err := surge.Plugin.Configure(plugin.Spec{ID: "surge", Type: "surge", Config: sections[0]})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := configured.Prepare(t.Context(), plugin.ResourceServices{BaseDir: dir, HTTPClient: http.DefaultClient})
	if err != nil {
		t.Fatal(err)
	}
	return prepared.Plan
}

func moduleRuleMatcher(t *testing.T, plan plugin.Plan, userRules []*config_parser.RoutingRule) *RoutingMatcher {
	t.Helper()
	rules := slices.Concat(plan.EarlyRoutes, userRules, plan.Routes)
	builder, err := compileTestRouting(preparedRules{routing: testRoutingConfig(rules, &config_parser.Function{Name: "proxy"})}, map[string]uint8{
		"direct": uint8(consts.OutboundDirect), "block": uint8(consts.OutboundBlock), "proxy": uint8(consts.OutboundUserDefinedMin),
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := builder.BuildUserspace()
	if err != nil {
		t.Fatal(err)
	}
	return matcher
}

func TestSurgeModuleRulesNativeRouting(t *testing.T) {
	plan := moduleRulePlan(t)
	matcher := moduleRuleMatcher(t, plan, nil)
	for _, test := range []struct {
		host  string
		proto consts.L4ProtoType
		want  consts.OutboundIndex
	}{
		{"api.cloudflare.com", consts.L4ProtoType_TCP, consts.OutboundDirect},
		{"api.biliapi.com", consts.L4ProtoType_TCP, consts.OutboundBlock},
		{"app.biliapi.com", consts.L4ProtoType_TCP, consts.OutboundBlock},
		{"api.biliapi.net", consts.L4ProtoType_TCP, consts.OutboundBlock},
		{"app.biliapi.net", consts.L4ProtoType_TCP, consts.OutboundBlock},
		{"stun.chat.bilibili.com", consts.L4ProtoType_UDP, consts.OutboundBlock},
		{"tracker.chat.bilibili.com", consts.L4ProtoType_TCP, consts.OutboundBlock},
		{"p2p.chat.bilibili.com", consts.L4ProtoType_UDP, consts.OutboundBlock},
		{"chat.bilibili.com", consts.L4ProtoType_TCP, consts.OutboundUserDefinedMin},
		{"stun.chat.bilibili.com.evil", consts.L4ProtoType_TCP, consts.OutboundUserDefinedMin},
		{"public.negative.example", consts.L4ProtoType_TCP, consts.OutboundBlock},
		{"private.negative.example", consts.L4ProtoType_TCP, consts.OutboundUserDefinedMin},
		{"secret1.negative.example", consts.L4ProtoType_TCP, consts.OutboundUserDefinedMin},
		{"secret12.negative.example", consts.L4ProtoType_TCP, consts.OutboundBlock},
		{"api-one.two.wild.example", consts.L4ProtoType_TCP, consts.OutboundDirect},
		{"api-one.wild.example.evil", consts.L4ProtoType_TCP, consts.OutboundUserDefinedMin},
		{"api.example.com", consts.L4ProtoType_TCP, consts.OutboundBlock},
		{"API.EXAMPLE.COM.", consts.L4ProtoType_TCP, consts.OutboundBlock},
		{"capillary.example.com", consts.L4ProtoType_TCP, consts.OutboundUserDefinedMin},
		{"api-v2.example.com", consts.L4ProtoType_TCP, consts.OutboundUserDefinedMin},
	} {
		got, _, _ := matchRoute(t, matcher, test.host, test.proto)
		if got != test.want {
			t.Errorf("module route(%s,%v)=%v, want %v", test.host, test.proto, got, test.want)
		}
	}
}

func TestSurgeModuleDirectCannotOverrideExplicitUserPolicy(t *testing.T) {
	plan := moduleRulePlan(t)
	for _, test := range []struct {
		policy string
		want   consts.OutboundIndex
	}{{"block", consts.OutboundBlock}, {"proxy", consts.OutboundUserDefinedMin}} {
		rule := &config_parser.RoutingRule{AndFunctions: []*config_parser.Function{{Name: "domain", Params: []*config_parser.Param{{Key: "full", Val: "api.cloudflare.com"}}}}, Outbound: config_parser.Function{Name: test.policy}}
		matcher := moduleRuleMatcher(t, plan, []*config_parser.RoutingRule{rule})
		got, _, _ := matchRoute(t, matcher, "api.cloudflare.com", consts.L4ProtoType_TCP)
		if got != test.want {
			t.Fatalf("module DIRECT overrode user %s with %v", test.policy, got)
		}

	}
}

func TestSurgeModulePreRejectPrecedesUserDirect(t *testing.T) {
	rule := &config_parser.RoutingRule{AndFunctions: []*config_parser.Function{{Name: "domain", Params: []*config_parser.Param{{Key: "full", Val: "api.biliapi.com"}}}}, Outbound: config_parser.Function{Name: "direct"}}
	matcher := moduleRuleMatcher(t, moduleRulePlan(t), []*config_parser.RoutingRule{rule})
	got, _, _ := matchRoute(t, matcher, "api.biliapi.com", consts.L4ProtoType_TCP)
	if got != consts.OutboundBlock {
		t.Fatalf("pre-matching reject lost priority: %v", got)
	}
}

func matchRoute(t *testing.T, matcher *RoutingMatcher, host string, proto consts.L4ProtoType) (consts.OutboundIndex, uint32, bool) {
	t.Helper()
	address := make([]byte, 16)
	outbound, mark, must, err := matcher.Match(address, address, 12345, 443, consts.IpVersion_4, proto, host, [16]uint8{}, 0, 0, address)
	if err != nil {
		t.Fatal(err)
	}
	return outbound, mark, must
}
