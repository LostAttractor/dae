// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/component/settings"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

func outboundUsageConfig(t *testing.T, text string) *config.Config {
	t.Helper()
	sections, err := config_parser.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := config.New(sections)
	if err != nil {
		t.Fatal(err)
	}
	return conf
}

func outboundUsageNodes(conf *config.Config) []outbound.NodeDescriptor {
	var nodes []outbound.NodeDescriptor
	for _, node := range conf.Node {
		nodes = append(nodes, outbound.NodeDescriptor{Name: node.Name, Link: node.Link, Required: true})
	}
	return nodes
}

func outboundUsagePlane(t *testing.T, conf *config.Config, store *settings.Store, load func(*http.Client) (PreparedMITM, error)) *ControlPlane {
	t.Helper()
	if store == nil {
		var err error
		store, err = settings.Open(filepath.Join(t.TempDir(), "runtime-state.json"))
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	plane, err := NewUserspaceControlPlane(ctx, UserspaceResources{}, &PreparedRules{rules: preparedRules{routing: &conf.Routing}}, outboundUsageNodes(conf), conf, store, load)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plane.Close() })
	return plane
}

func TestOutboundUsageFollowsActivePoliciesAndTemplates(t *testing.T) {
	conf := outboundUsageConfig(t, `
global {}
node {
 entry: 'socks5://127.0.0.1:1'
 exit: 'socks5://127.0.0.1:2'
 unused_node: 'socks5://127.0.0.1:3'
}
group {
 unused_selector { policy: random }
 unused_target { policy: selector }
 template { node(entry) }
 chain { group(template) -> node(exit)
         policy: random }
}
routing {
 rule_set {
  shared { dport(80) -> chain(skip_while_noalive) }
  nested { use: shared }
  unused { dport(90) -> unused_node }
  flow { dport(53) -> must
 dport(443) -> dnat(198.51.100.20) }
 }
 policy {
  main { rules { use: flow }
 use: nested
         fallback: direct }
  bound { use: shared
          dport(81) -> exit(skip_while_noalive)
          fallback: entry }
  inactive { dport(82) -> chain
             use: unused
             fallback: unused_target }
 }
 default: main
 interface { eth0: bound }
}`)
	plane := outboundUsagePlane(t, conf, nil, nil)
	want := map[string]bool{"direct": false, "block": false, "chain": true, "exit": true, "entry": false}
	if len(plane.outbounds) != len(want) {
		t.Fatalf("materialized %d targets, want %d", len(plane.outbounds), len(want))
	}
	for index, group := range plane.outbounds {
		async, ok := want[group.Name]
		if !ok || plane.outboundCheckAsync[index] != async {
			t.Errorf("target %q: async=%v, expected active=%v async=%v", group.Name, plane.outboundCheckAsync[index], ok, async)
		}
		if group.Name == "chain" && (len(group.Dialers) != 1 || group.Dialers[0].Name != "entry -> exit") {
			t.Fatalf("template chain was not materialized correctly: %+v", group.Dialers)
		}
	}
	if selectors := plane.Selectors(); len(selectors) != 0 {
		t.Fatalf("unused selector exposed in API: %+v", selectors)
	}
	for _, group := range plane.StatusSnapshot("test").Groups {
		if _, ok := want[group.Name]; !ok {
			t.Errorf("unused target exposed in status: %q", group.Name)
		}
	}
}

func TestGroupSkipWhileNoaliveRouting(t *testing.T) {
	conf := outboundUsageConfig(t, `
global {}
node { proxy: 'socks5://127.0.0.1:1' }
group {
 proxy { skip_while_noalive: true }
 wrapper { group(proxy) }
}
routing {
 rule_set { shared { dport(80,81) -> proxy(mark:11) } }
 use: shared
 dport(80,81) -> block
 dport(82) -> proxy(skip_while_noalive: false, mark:22)
 dport(83) -> wrapper(mark:33)
 fallback: proxy(mark:44)
}`)
	plane := outboundUsagePlane(t, conf, nil, nil)
	m := *plane.routingMatcher
	names := make(map[uint8]string)
	for index, group := range plane.outbounds {
		names[uint8(index)] = group.Name
	}
	for _, tc := range []struct {
		port    uint16
		alive   bool
		want    string
		mark    uint32
		skipped bool
	}{
		{80, true, "proxy", 11, false},
		{81, false, "block", 0, true},
		{82, false, "proxy", 22, false},
		{83, false, "wrapper", 33, false},
		{84, false, "proxy", 44, false},
	} {
		m.outboundUsable = func(uint8, consts.L4ProtoType, consts.IpVersionType) bool { return tc.alive }
		input := routingInput{src: netip.MustParseAddrPort("192.0.2.1:12345"),
			dst: netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), tc.port), l4proto: consts.L4ProtoType_TCP}
		got, steps, _, _, err := m.explainSpans(t.Context(), m.profiles[m.defaultProfileID], input, nil, names, "kernel")
		if err != nil || names[uint8(got.outbound)] != tc.want || got.mark != tc.mark {
			t.Errorf("port %d: route = %+v, %v; want %s mark %d", tc.port, got, err, tc.want, tc.mark)
		}
		skipped := false
		for _, step := range steps {
			if step.Outbound == "proxy" && step.Status == "skipped" && step.Reason == "outbound_unavailable" {
				skipped = true
			}
		}
		if skipped != tc.skipped {
			t.Errorf("port %d: explain skipped proxy = %t, want %t", tc.port, skipped, tc.skipped)
		}
	}
}

func TestOutboundUsageGroupFilterDoesNotActivateSource(t *testing.T) {
	conf := outboundUsageConfig(t, `
global {}
node {
 entry: 'socks5://127.0.0.1:1'
 exit: 'socks5://127.0.0.1:2'
}
group {
 filtered {
  filter: group(source) && name('entry -> exit')
  policy: min_moving_avg
 }
 source {
  node(entry) -> node(exit)
  node(exit)
  policy: selector
  check_async: false
 }
}
routing {
 dport(80) -> filtered(skip_while_noalive)
 fallback: direct
}`)
	plane := outboundUsagePlane(t, conf, nil, nil)
	if len(plane.outbounds) != 3 {
		t.Fatalf("materialized %d outbounds, want direct, block and filtered", len(plane.outbounds))
	}
	group := plane.outbounds[2]
	if group.Name != "filtered" || group.TargetKind != outbound.TargetKindGroup || !plane.outboundCheckAsync[2] ||
		len(group.Dialers) != 1 || group.Dialers[0].Name != "entry -> exit" {
		t.Fatalf("filtered target = %+v, async = %v", group, plane.outboundCheckAsync[2])
	}
	if selectors := plane.Selectors(); len(selectors) != 0 {
		t.Fatalf("source selector was activated by a filter reference: %+v", selectors)
	}
}

func TestUnusedOutboundsDoNotConsumeRuntimeCapacity(t *testing.T) {
	// Empty selectors would fail at transport construction. More validation-only
	// targets than the runtime ID space must still compile without wrapping IDs.
	var groups, rules strings.Builder
	for i := range int(consts.OutboundUserDefinedMax) + 10 {
		fmt.Fprintf(&groups, " unused_%d { policy: random }\n", i)
		fmt.Fprintf(&rules, " dport(80) -> unused_%d\n", i)
	}
	conf := outboundUsageConfig(t, "global {}\ngroup {\n"+groups.String()+"}\nrouting {\nrule_set { unused {\n"+rules.String()+"} }\nfallback: direct\n}")
	plane := outboundUsagePlane(t, conf, nil, nil)
	if len(plane.outbounds) != 2 {
		t.Fatalf("unused groups consumed runtime IDs: %+v", plane.outbounds)
	}
	if len(plane.core.outboundConnectivityValues) != 0 {
		t.Fatal("unused groups registered connectivity checks")
	}
}

func TestUnusedOutboundDefinitionsStillValidated(t *testing.T) {
	for _, tc := range []struct{ name, groups, rule, want string }{
		{"missing target", "", "dport(80) -> missing", "target not found"},
		{"builtin skip", "", "dport(80) -> direct(skip_while_noalive)", "skip_while_noalive cannot be used"},
		{"invalid predicate", "", "domain(regex: '(') -> direct", "regex"},
		{"missing dependency", "unused { group(missing) }", "", "group not found"},
		{"cycle", "a { group(b) }\nb { group(a) }", "", "cycle"},
		{"invalid policy", "unused { policy: unknown }", "", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := outboundUsageConfig(t, "global {}\ngroup {\n"+tc.groups+"\n}\nrouting {\nfallback: direct\npolicy { inactive {\n"+tc.rule+"\nfallback: direct\n} }\n}")
			built, err := (&controlPlaneCore{outboundResources: &outbound.Resources{}}).buildOutbounds(t.Context(), nil, conf.Group, &conf.Routing, &conf.Global, consts.OutboundDirect)
			if err == nil {
				defer built.close()
				_, err = compileTestRouting(preparedRules{routing: &conf.Routing, validationOutbounds: built.validationOutbounds}, built.nameToID, nil, nil)
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestOutboundUsageReloadRestoresSavedSelector(t *testing.T) {
	conf := outboundUsageConfig(t, `
global {}
node {
 first: 'socks5://127.0.0.1:1'
 second: 'socks5://127.0.0.1:2'
}
group { selected { policy: selector } }
routing {
 policy {
  enabled { dport(80) -> selected(skip_while_noalive)
            fallback: direct }
  disabled { fallback: direct }
 }
 default: enabled
}`)
	first := outboundUsagePlane(t, conf, nil, nil)
	selector := first.Selectors()[0]
	saved := selector.Nodes[1].ID
	if _, err := first.Select("selected", saved, "test"); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	conf.Routing.Default = "disabled"
	pruned := outboundUsagePlane(t, conf, first.settings, nil)
	if len(pruned.outbounds) != 2 || len(pruned.Selectors()) != 0 {
		t.Fatal("deactivated selector retained runtime state")
	}
	if err := pruned.restoreRuntimeSettings(true); err != nil {
		t.Fatal(err)
	}
	hints := pruned.PreparationSelectorHints()
	if !first.settings.Selection("selected").Matches(hints["selected"], true) {
		t.Fatal("preflight omitted a saved preference for the pruned selector")
	}
	if err := pruned.Close(); err != nil {
		t.Fatal(err)
	}
	conf.Routing.Default = "enabled"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	prefetch, err := NewUserspaceControlPlane(ctx, UserspaceResources{SelectorHints: hints},
		&PreparedRules{rules: preparedRules{routing: &conf.Routing}}, outboundUsageNodes(conf), conf, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = prefetch.Close() })
	if len(prefetch.outbounds) != 3 || prefetch.outbounds[2].Selection() != saved {
		t.Fatal("preflight did not restore the saved choice after pruning")
	}
	restored := outboundUsagePlane(t, conf, first.settings, nil)
	if got := restored.Selectors()[0]; got.NodeID != saved || !got.Overridden {
		t.Fatalf("saved choice not restored after pruning: %+v", got)
	}
	// Hints do not replace the settings read after the old writer finishes.
	latest := selector.Nodes[0].ID
	if _, err := restored.Select("selected", latest, "test"); err != nil {
		t.Fatal(err)
	}
	if err := restored.Close(); err != nil {
		t.Fatal(err)
	}
	final := outboundUsagePlane(t, conf, first.settings, nil)
	if final.Selectors()[0].NodeID != latest || prefetch.outbounds[2].Selection() != saved {
		t.Fatal("prefetch hints replaced final settings or changed with later edits")
	}
}

func TestPluginRoutingMaterializesOnlyItsTargets(t *testing.T) {
	conf := outboundUsageConfig(t, `
global {}
node { base: 'socks5://127.0.0.1:1' }
group {
 unused { policy: selector }
 plugin_only { policy: random skip_while_noalive: true }
 plugin_sync { policy: random skip_while_noalive: true }
}

routing { dport(80) -> base(skip_while_noalive)
          fallback: direct }
`)
	routes := planRulesForTest(t, "dport(81) -> plugin_only\ndport(82) -> plugin_sync(skip_while_noalive: false)\ndport(83) -> base")
	load := func(*http.Client) (PreparedMITM, error) {
		plan := plugin.Plan{Routes: routes}
		host, err := mitm.New(mitm.Options{}, mitm.Instance{ID: "test", Plugin: &controlTestPlugin{plan: plan}, Plan: plan})
		if err != nil {
			return PreparedMITM{}, err
		}
		return PrepareMITM(t.Context(), host, nil)
	}
	plane := outboundUsagePlane(t, conf, nil, load)
	if len(plane.outbounds) != 5 {
		t.Fatalf("plugin targets = %+v", plane.outbounds)
	}
	for index, group := range plane.outbounds {
		if group.Name == "unused" {
			t.Fatal("plugin loading instantiated an unused selector")
		}
		if plane.outboundCheckAsync[index] != (group.Name == "plugin_only") {
			t.Errorf("%s: async=%v after plugin references", group.Name, plane.outboundCheckAsync[index])
		}
		if slices.Contains([]string{"base", "plugin_sync"}, group.Name) && !group.Dialers[0].ConnectivitySnapshot().InitialCheckDone {
			t.Errorf("%s: critical plugin target did not finish its check", group.Name)
		}
	}
}

func TestPluginHTTPPoliciesLoadWithoutAddingCapture(t *testing.T) {
	conf := outboundUsageConfig(t, `
global {}
node { base: 'socks5://127.0.0.1:1' }
group {
 unused { policy: selector }
 script_only { policy: selector skip_while_noalive: true }
}
routing { fallback: direct }
`)
	load := func(*http.Client) (PreparedMITM, error) {
		plan := plugin.Plan{RequiredOutbounds: []string{"script_only"}}
		host, err := mitm.New(mitm.Options{}, mitm.Instance{ID: "test", Plugin: &controlTestPlugin{plan: plan}, Plan: plan})
		if err != nil {
			return PreparedMITM{}, err
		}
		return PrepareMITM(t.Context(), host, nil)
	}
	plane := outboundUsagePlane(t, conf, nil, load)
	if len(plane.outbounds) != 3 || len(plane.Selectors()) != 1 || plane.Selectors()[0].Name != "script_only" {
		t.Fatalf("required HTTP policy not available: %+v", plane.outbounds)
	}
	index := slices.IndexFunc(plane.outbounds, func(g *outbound.DialerGroup) bool { return g.Name == "script_only" })
	if !plane.criticalOutbounds[index] || plane.outboundCheckAsync[index] {
		t.Fatal("required policy skipped initial connectivity checks")
	}
	plan := plane.MITMHost().Plan()
	if len(plan.HTTP)+len(plan.DNS)+len(plan.EarlyRoutes)+len(plan.Routes)+len(plan.Destinations) != 0 {
		t.Fatal("HTTP policy dependency expanded ingress capture or routing")
	}
	changed := plane.mitmPlan
	changed.RequiredOutbounds = []string{"unused"}
	if plane.CanReplaceMITM(PreparedMITM{plan: changed}) {
		t.Fatal("new outbound dependency reused an incomplete plane")
	}
}
