// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/clientmatch"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/macaddr"
	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/geodata"
	"google.golang.org/protobuf/proto"
)

func diagnosticPlane(t *testing.T, rules, controls string) *ControlPlane {
	t.Helper()
	prepared := prepareFlowRulesForTest(t, controls, rules)
	return diagnosticPreparedPlane(t, prepared)
}

func diagnosticPreparedPlane(t *testing.T, prepared preparedRules) *ControlPlane {
	t.Helper()
	matcher, builder := routingMatcherForTest(t, prepared)
	return newControlPlaneTestBuilder(t).withSettings().withRouting(matcher, builder).build()
}

func diagnosticRequest() api.ExplainRequest {
	return api.ExplainRequest{Context: api.DiagnosticContext{Origin: "lan", SourceIP: "192.0.2.10", SourcePort: new(40000), MAC: "02:00:00:00:00:10", IfIndex: new(uint32(0)), PhysicalIfIndex: new(uint32(0)), DSCP: new(0)}, Flow: api.DiagnosticFlow{Protocol: "tcp", Destination: api.DiagnosticTarget{IP: "198.51.100.10", Port: 443}}, Detail: "predicates"}
}

func TestDiagnosticsIPIngressHasNoMACMembership(t *testing.T) {
	c := diagnosticPlane(t, "client(work) -> block\nmac('02:00:00:00:00:10') -> block", "")
	request := diagnosticRequest()
	request.Context.LinkType, request.Context.MAC = "ip", ""
	result, err := c.Explain(t.Context(), request, true)
	if err != nil || !result.Current.Decision.Complete || result.Current.Decision.Outbound != "direct" {
		t.Fatalf("known IP ingress treated as an unknown device: %+v %v", result, err)
	}
	request.Compare = &api.DiagnosticAssumptions{ClientSets: map[string]bool{"work": true}}
	if _, err := c.Explain(t.Context(), request, true); err == nil {
		t.Fatal("IP ingress accepted a hypothetical MAC membership")
	}
	request.Context.MAC = "02:00:00:00:00:10"
	if _, err := c.Explain(t.Context(), request, false); err == nil {
		t.Fatal("IP ingress accepted an Ethernet identity")
	}
}

func TestDiagnosticsKernelEvidenceDoesNotBorrowSNI(t *testing.T) {
	c := diagnosticPlane(t, "domain(full: target.example) -> block", "")
	request := diagnosticRequest()
	request.Flow.SNI = new("target.example")
	response, err := c.Explain(t.Context(), request, false)
	if err != nil || !response.Current.Decision.Complete || response.Current.Decision.Verdict != "kernel_direct" {
		t.Fatalf("SNI without mapping: %+v, %v", response, err)
	}
	request.Compare = &api.DiagnosticAssumptions{Bindings: []api.DiagnosticBinding{{IP: request.Flow.Destination.IP, Domains: []string{"target.example"}}}}
	response, err = c.Explain(t.Context(), request, false)
	if err != nil || response.Compared.Decision.Verdict != "drop" || response.Current.Decision.Verdict != "kernel_direct" {
		t.Fatalf("assumed mapping: %+v, %v", response, err)
	}
	if usage := c.core.domainRegistry.Usage(); usage.UserUsed != 0 || usage.KernelUsed != 0 {
		t.Fatal("diagnostics published assumed DNS evidence")
	}
}

func TestDiagnosticsExplicitIPDoesNotBorrowDNSMapping(t *testing.T) {
	c := diagnosticPlane(t, "domain(full: unrelated.example) -> block", "")
	request := diagnosticRequest()
	request.Context.Origin = "daemon"
	request.Compare = &api.DiagnosticAssumptions{Bindings: []api.DiagnosticBinding{{IP: request.Flow.Destination.IP, Domains: []string{"unrelated.example"}}}}
	response, err := c.Explain(t.Context(), request, false)
	if err != nil {
		t.Fatal(err)
	}
	if response.Current.Decision.Outbound != "direct" || response.Compared.Decision.Outbound != "direct" || !response.Compared.Decision.Complete {
		t.Fatalf("explicit IP borrowed another flow's identity: %+v", response)
	}
}

func TestDiagnosticsMembershipComparisonIsPrivate(t *testing.T) {
	c := diagnosticPlane(t, "client(work) && dport(443) -> block\n!client(work) && dport(80) -> block", "")
	request := diagnosticRequest()
	request.Compare = &api.DiagnosticAssumptions{ClientSets: map[string]bool{"work": true}}
	before := slices.Clone(c.routingMatcher.matches)
	response, err := c.Explain(t.Context(), request, false)
	if err != nil || response.Current.Decision.Verdict != "kernel_direct" || response.Compared.Decision.Verdict != "drop" {
		t.Fatalf("membership: %+v, %v", response, err)
	}
	if len(c.settings.Members("work")) != 0 || !reflect.DeepEqual(before, c.routingMatcher.matches) {
		t.Fatal("comparison changed live state")
	}
	impact, err := c.ClientImpact(t.Context(), "work", api.ClientImpactRequest{Context: request.Context, Joined: new(true), Flow: &request.Flow}, false)
	if err != nil || len(impact.Rules) != 2 || impact.Rules[0].Conditions[0].Expected != "true" || impact.Rules[1].Conditions[0].Expected != "false" {
		t.Fatalf("impact: %+v, %v", impact, err)
	}
}

func TestClientImpactResolveAndConnectionBehavior(t *testing.T) {
	c := diagnosticPlane(t, "client(work) && dip(198.51.100.77) -> block", "")
	c.closeOnRouteChange = true
	if c.clients == nil {
		c.clients = make(map[string]config.Client)
	}
	c.clients["work"] = config.Client{Name: "work"}
	c.clients["export_only"] = config.Client{Name: "export_only", IPSet: "ext_set"}
	c.core.domainRegistry.Upsert("resolve.example.", netip.MustParseAddr("198.51.100.77"), testBitmap(0), 60, time.Now())

	ctx := diagnosticRequest().Context
	domainFlow := &api.DiagnosticFlow{Protocol: "tcp", Destination: api.DiagnosticTarget{Domain: "resolve.example", Port: 443}}

	// Routed set with membership change (false -> true) + Resolve=true:
	// reports close AND resolves the domain IP in the trace.
	impact, err := c.ClientImpact(t.Context(), "work", api.ClientImpactRequest{Context: ctx, Joined: new(true), Flow: domainFlow, Resolve: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	if impact.ConnectionBehavior != "close" {
		t.Fatalf("routed membership change behavior = %q, want close", impact.ConnectionBehavior)
	}
	if impact.Trace == nil || !impact.Trace.Compared.Decision.Complete || impact.Trace.Compared.Decision.Verdict != "drop" {
		t.Fatalf("ClientImpact did not forward Resolve into Explain: %+v", impact.Trace)
	}

	// Routed set with unchanged membership (false -> false): retains connections.
	noop, err := c.ClientImpact(t.Context(), "work", api.ClientImpactRequest{Context: ctx, Joined: new(false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if noop.ConnectionBehavior != "retain" {
		t.Fatalf("unchanged membership behavior = %q, want retain", noop.ConnectionBehavior)
	}

	// Export-only set (ipset/nftset not referenced in dae routing): retains connections even on change.
	exportOnly, err := c.ClientImpact(t.Context(), "export_only", api.ClientImpactRequest{Context: ctx, Joined: new(true)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if exportOnly.ConnectionBehavior != "retain" {
		t.Fatalf("export-only set behavior = %q, want retain", exportOnly.ConnectionBehavior)
	}
}

func TestDiagnosticsClientReferencesPreserveRulesAndPolicies(t *testing.T) {
	prepared := prepareFlowRulesForTest(t, `client(work) && dport(53) -> dnat('127.0.0.54:53')
client(work) && dport(443) -> must
!client(work) && dport(80) -> bump`, "")
	controls := prepared.routing.Policies[0].Rules
	prepared.routing = &parseStructuredTestConfig(t, `rule_set {
  shared { client(work) -> direct }
}
policy {
  main {
    use: shared, shared
    fallback: proxy
  }
  tor {
    use: shared
    fallback: block
  }
}
default: main
interface { diag_tor: tor }`).Routing
	prepared.routing.Policies[0].Rules = controls
	c := diagnosticPreparedPlane(t, prepared)
	before := slices.Clone(c.routingMatcher.matches)
	impact, err := c.ClientImpact(t.Context(), "work", api.ClientImpactRequest{Context: diagnosticRequest().Context, Joined: new(true)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(impact.Rules) != 6 || impact.Trace != nil {
		t.Fatalf("expected three main flow rules and three routing occurrences: %+v", impact)
	}
	ids := make(map[string]bool)
	counts := make(map[string]int)
	for _, step := range impact.Rules {
		if ids[step.ID] {
			t.Fatalf("duplicate reference ID: %s", step.ID)
		}
		ids[step.ID] = true
		if step.Status != "referenced" || step.Match != "unknown" || step.Reason != "client_reference" {
			t.Fatalf("reference presented as an evaluated rule: %+v", step)
		}
		if len(step.Sources) == 0 || step.Sources[0].Line == 0 || len(step.Conditions) != 1 {
			t.Fatalf("source or membership evidence lost: %+v", step)
		}
		if step.Section == "rules" {
			if step.Policy != "main" || step.Parent != "main" {
				t.Fatalf("flow rule missing its policy: %+v", step)
			}
			counts["rules"]++
			if step.Action == "capture" && step.Expression != `client("work") && dport("53") -> dnat("127.0.0.54:53")` {
				t.Fatalf("DNAT target replaced by an internal action: %+v", step)
			}
			if step.Action != "capture" && !strings.HasSuffix(step.Expression, " -> "+step.Action) {
				t.Fatalf("flow action is not readable: %+v", step)
			}
		} else {
			if step.Section != "routing" || step.Parent != step.Policy {
				t.Fatalf("routing policy missing: %+v", step)
			}
			counts[step.Policy]++
		}
		condition := step.Conditions[0]
		wantBefore, wantAfter := "false", "true"
		if strings.HasPrefix(condition.Expression, "!") {
			wantBefore, wantAfter = "true", "false"
		}
		if condition.Actual != wantBefore || condition.Expected != wantAfter {
			t.Fatalf("membership predicate change: %+v", condition)
		}
	}
	if !reflect.DeepEqual(counts, map[string]int{"rules": 3, "main": 2, "tor": 1}) {
		t.Fatalf("shared or repeated policy references collapsed incorrectly: %v", counts)
	}
	if len(c.settings.Members("work")) != 0 || !reflect.DeepEqual(before, c.routingMatcher.matches) {
		t.Fatal("reference listing changed live routing or membership")
	}
}

func TestDiagnosticsDNATMetadataPreservesTargets(t *testing.T) {
	for _, target := range []string{"127.0.0.54:53", "[2001:db8::53]:1053", "198.51.100.53"} {
		t.Run(target, func(t *testing.T) {
			c := diagnosticPlane(t, "", "dport(443) -> dnat('"+target+"')")
			result, err := c.Explain(t.Context(), diagnosticRequest(), false)
			if err != nil {
				t.Fatal(err)
			}
			stages := make(map[string]bool)
			for _, step := range result.Current.Steps {
				if step.Action != "capture" && step.Action != "destination" {
					continue
				}
				if step.Section != "rules" || step.Policy != "default" || !strings.HasSuffix(step.Expression, ` -> dnat("`+target+`")`) || len(step.Sources) != 1 {
					t.Fatalf("DNAT metadata incomplete at %s: %+v", step.Stage, step)
				}
				stages[step.Action] = true
			}
			if !stages["capture"] || !stages["destination"] {
				t.Fatalf("missing DNAT stages: %+v", result.Current.Steps)
			}
		})
	}
}

func TestDiagnosticsMissingContextCannotSelectFallback(t *testing.T) {
	for _, test := range []struct {
		rule     string
		complete bool
	}{{"sport(40000) -> block", false}, {"sport(40000) && dport(22) -> block", true}, {"dport(443) -> direct\nsport(40000) -> block", true}} {
		t.Run(test.rule, func(t *testing.T) {
			c := diagnosticPlane(t, test.rule, "")
			request := diagnosticRequest()
			request.Context.SourcePort = nil
			response, err := c.Explain(t.Context(), request, false)
			if err != nil || response.Current.Decision.Complete != test.complete {
				t.Fatalf("%+v %v", response, err)
			}
			if !test.complete && (response.Current.Decision.Verdict != "unknown" || !slices.Contains(response.Current.Decision.Missing, "source_port")) {
				t.Fatalf("fabricated zero source port: %+v", response.Current)
			}
		})
	}
}

func TestDiagnosticsDestinationAndMust(t *testing.T) {
	c := diagnosticPlane(t, "dip(203.0.113.20) -> direct(mark:91)", "dip(198.51.100.10) && dport(443) -> dnat(203.0.113.20)\ndport(443) -> must")
	request := diagnosticRequest()
	request.Flow.SNI = new("")
	response, err := c.Explain(t.Context(), request, false)
	if err != nil || response.Current.Decision.Verdict != "userspace" || response.Current.Decision.Outbound != "direct" || response.Current.Decision.Mark != 91 || !response.Current.Decision.Must || !slices.Equal(response.Current.Decision.Targets, []string{"203.0.113.20:443"}) {
		t.Fatalf("destination route: %+v, %v", response, err)
	}
}

func TestDiagnosticsUnknownDestinationNeverBecomesUnspecifiedAddress(t *testing.T) {
	c := diagnosticPlane(t, "dip(0.0.0.0/32) -> block", "")
	request := diagnosticRequest()
	request.Flow.Destination.IP = ""
	request.Flow.Destination.Domain = "target.example"
	response, err := c.Explain(t.Context(), request, false)
	if err != nil || response.Current.Decision.Complete || response.Current.Decision.Verdict != "unknown" {
		t.Fatalf("%+v, %v", response, err)
	}
}

func TestDiagnosticsRetainsOptimizedRuleOrigins(t *testing.T) {
	c := diagnosticPlane(t, "dport(80) -> block\ndport(443) -> block", "")
	response, err := c.Explain(t.Context(), diagnosticRequest(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Current.Steps[0].Sources) != 2 || response.Current.Steps[0].Sources[0].Line == 0 {
		t.Fatalf("origins lost: %+v", response.Current.Steps)
	}
	if response.Current.Steps[1].Status != "not_reached" {
		t.Fatal("fallback reported as evaluated", response.Current.Steps)
	}
}

func TestDiagnosticsDomainFiltersIntersect(t *testing.T) {
	c := diagnosticPlane(t, "domain(full: target.example) -> block", "")
	ip, otherIP := netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("198.51.100.11")
	c.core.domainRegistry.ObserveDNS([]domainObservation{
		{name: "target.example.", ips: []netip.Addr{ip, otherIP}, bitmap: testBitmap(0), ttl: 120},
		{name: "shared.example.", ips: []netip.Addr{ip}, bitmap: testBitmap(0), ttl: 120},
	}, time.Now())
	for _, test := range []struct {
		name, kind, domain, ip string
		want                   []string
	}{
		{"intersection", "domain", "TaRgEt.Example.", ip.String(), []string{"target.example./198.51.100.10"}},
		{"mapped IP", "domain", "target.example", "::ffff:198.51.100.10", []string{"target.example./198.51.100.10"}},
		{"domain only", "domain", "target.example", "", []string{"target.example./198.51.100.10", "target.example./198.51.100.11"}},
		{"IP only", "domain", "", ip.String(), []string{"shared.example./198.51.100.10", "target.example./198.51.100.10"}},
		{"missing pair", "domain", "shared.example", otherIP.String(), nil},
		{"flow preserves union", "flow", "target.example", ip.String(), []string{"shared.example./198.51.100.10", "target.example./198.51.100.10", "target.example./198.51.100.11"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := diagnosticRequest()
			request.Kind, request.Flow.Destination.Domain, request.Flow.Destination.IP = test.kind, test.domain, test.ip
			response, err := c.Explain(t.Context(), request, false)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, evidence := range response.Current.Domains {
				got = append(got, evidence.Domain+"/"+evidence.IP)
			}
			if !slices.Equal(got, test.want) {
				t.Fatalf("domain records = %v, want %v", got, test.want)
			}
			if len(test.want) == 0 && len(response.Current.Notes) == 0 {
				t.Fatal("empty intersection omitted the no-evidence note")
			}
		})
	}
	request := diagnosticRequest()
	request.Kind, request.Flow.Destination.Domain = "domain", "target.example"
	request.Compare = &api.DiagnosticAssumptions{Bindings: []api.DiagnosticBinding{{IP: ip.String(), Domains: []string{"target.example", "assumed.example"}}}}
	response, err := c.Explain(t.Context(), request, false)
	if err != nil {
		t.Fatal(err)
	}
	if records := response.Compared.Domains; len(records) != 1 || records[0].Domain != "target.example." || records[0].IP != ip.String() || records[0].Source != "assumption" {
		t.Fatalf("comparison did not apply the same intersection: %+v", records)
	}
}

func TestDiagnosticsDomainSnapshotDoesNotRefreshRetention(t *testing.T) {
	c := diagnosticPlane(t, "domain(full: target.example) -> block", "")
	g := c.core.domainRegistry
	when := time.Now().Add(-time.Minute)
	ip := netip.MustParseAddr("198.51.100.10")
	g.ObserveDNS([]domainObservation{{name: "target.example.", ips: []netip.Addr{ip}, bitmap: c.routingMatcher.domainMatcher.MatchDomainBitmap("target.example"), ttl: 120}}, when)
	before := g.evidence()
	response, err := c.Explain(t.Context(), diagnosticRequest(), false)
	if err != nil || response.Current.Decision.Verdict != "drop" {
		t.Fatalf("%+v %v", response, err)
	}
	if !maps.EqualFunc(g.evidence(), before, maps.Equal) {
		t.Fatal("read refreshed DNS retention")
	}
	if _, err := json.Marshal(response); err != nil {
		t.Fatal(err)
	}
}

func TestDiagnosticsSharedFragmentOccurrences(t *testing.T) {
	c := diagnosticPlane(t, "rule_set { repeated { dport(443) -> block } }\nuse: repeated, repeated", "")
	response, err := c.Explain(t.Context(), diagnosticRequest(), false)
	if err != nil {
		t.Fatal(err)
	}
	steps := response.Current.Steps
	if len(steps) != 3 || steps[0].Status != "selected" || steps[1].Status != "not_reached" || steps[0].ID == steps[1].ID {
		t.Fatalf("shared bytecode confused logical occurrences: %+v", steps)
	}
	for i, want := range []string{"evaluated", "supplementary"} {
		if got := steps[i].Conditions; len(got) != 1 || got[0].Status != want {
			t.Fatalf("shared predicate occurrence %d: conditions = %+v, want %s", i, got, want)
		}
	}
}

type diagnosticResolver struct{}

func (diagnosticResolver) WrapDNS(plugin.DNSHandler) plugin.DNSHandler {
	panic("diagnostics entered DNS execution")
}
func (diagnosticResolver) ExplainDNS(context.Context, plugin.DNSExplainRequest) plugin.DNSExplanation {
	return plugin.DNSExplanation{Complete: true, Dials: []plugin.DiagnosticDial{{Protocol: "tcp", Target: api.DiagnosticTarget{IP: "203.0.113.53", Domain: "resolver.example", Port: 853}}}}
}

func TestDiagnosticsDNSRoutesChosenUpstreamWithOriginalIdentity(t *testing.T) {
	c := diagnosticPlane(t, "sip(192.0.2.10) && dip(203.0.113.53) && dport(853) -> direct(mark:91)", "")
	host, err := mitm.New(mitm.Options{}, mitm.Instance{ID: "resolver", Type: "fixture", Plugin: diagnosticResolver{}, Plan: plugin.Plan{DNS: []plugin.DNSScope{{}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	c.mitmHost = host
	request := diagnosticRequest()
	request.Kind = "dns"
	request.Flow.Protocol = "udp"
	request.Flow.Destination.Port = 53
	request.DNS = &api.DiagnosticDNS{Name: "target.example", Type: "A"}
	response, err := c.Explain(t.Context(), request, false)
	if err != nil || !response.Current.Decision.Complete || response.Current.Decision.Mark != 91 || !slices.Equal(response.Current.Decision.Targets, []string{"203.0.113.53:853"}) {
		t.Fatalf("upstream routing: %+v, %v", response, err)
	}
	request.Context.SourceIP = ""
	response, err = c.Explain(t.Context(), request, false)
	if err != nil || response.Current.Decision.Complete || !slices.Contains(response.Current.Decision.Missing, "source_ip") {
		t.Fatalf("missing client identity became zero: %+v %v", response, err)
	}
}

// Both plain-DNS transports of one resolver address share an upstream identity.
type diagnosticTransports struct{}

func (diagnosticTransports) WrapDNS(plugin.DNSHandler) plugin.DNSHandler {
	panic("diagnostics entered DNS execution")
}
func (diagnosticTransports) ExplainDNS(context.Context, plugin.DNSExplainRequest) plugin.DNSExplanation {
	dial := func(protocol string) plugin.DiagnosticDial {
		return plugin.DiagnosticDial{Protocol: protocol, Endpoint: "dns://resolver.example:53", Target: api.DiagnosticTarget{IP: "203.0.113.53", Domain: "resolver.example", Port: 53}}
	}
	return plugin.DNSExplanation{Complete: true, Dials: []plugin.DiagnosticDial{dial("udp"), dial("tcp")}}
}

type diagnosticCache struct{ cached plugin.DNSUpstreamKey }

func (diagnosticCache) LookupDNSUpstream(*plugin.DNSExchange) *plugin.DNSResponse {
	panic("diagnostics entered DNS execution")
}
func (diagnosticCache) RecordDNSUpstream(*plugin.DNSExchange, bool) {
	panic("diagnostics changed cache counters")
}
func (diagnosticCache) StoreDNSUpstream(*plugin.DNSExchange, *plugin.DNSResponse) *plugin.DNSResponse {
	panic("diagnostics entered DNS execution")
}
func (c diagnosticCache) ExplainDNSCache(_ context.Context, req plugin.DNSCacheExplainRequest) plugin.DNSCacheExplanation {
	return plugin.DNSCacheExplanation{Complete: req.Query.Egress != "", CacheHit: req.Query.UpstreamKey() == c.cached}
}

type capturingDiagnosticDNS struct {
	gotContext api.DiagnosticContext
	called     bool
}

func (*capturingDiagnosticDNS) WrapDNS(plugin.DNSHandler) plugin.DNSHandler {
	panic("diagnostics entered DNS execution")
}
func (d *capturingDiagnosticDNS) ExplainDNS(_ context.Context, req plugin.DNSExplainRequest) plugin.DNSExplanation {
	d.called = true
	d.gotContext = req.Context
	return plugin.DNSExplanation{Complete: true}
}

type capturingDiagnosticCache struct {
	gotContext api.DiagnosticContext
	called     bool
}

func (*capturingDiagnosticCache) LookupDNSUpstream(*plugin.DNSExchange) *plugin.DNSResponse {
	panic("diagnostics entered DNS execution")
}
func (*capturingDiagnosticCache) RecordDNSUpstream(*plugin.DNSExchange, bool) {
	panic("diagnostics changed cache counters")
}
func (*capturingDiagnosticCache) StoreDNSUpstream(*plugin.DNSExchange, *plugin.DNSResponse) *plugin.DNSResponse {
	panic("diagnostics entered DNS execution")
}
func (c *capturingDiagnosticCache) ExplainDNSCache(_ context.Context, req plugin.DNSCacheExplainRequest) plugin.DNSCacheExplanation {
	c.called = true
	c.gotContext = req.Context
	return plugin.DNSCacheExplanation{Complete: true}
}

func TestDiagnosticsDNSCacheReceivesContext(t *testing.T) {
	for _, withDest := range []bool{false, true} {
		t.Run(map[bool]string{false: "policy_only", true: "with_destination"}[withDest], func(t *testing.T) {
			c := diagnosticPlane(t, "dport(53) -> direct", "")
			dnsMiddleware := new(capturingDiagnosticDNS)
			dnsCache := new(capturingDiagnosticCache)
			dnsPlan := plugin.Plan{DNS: []plugin.DNSScope{{}}}
			host, err := mitm.New(mitm.Options{},
				mitm.Instance{ID: "cache", Type: "fixture", Plugin: dnsCache, Plan: dnsPlan},
				mitm.Instance{ID: "middleware", Type: "fixture", Plugin: dnsMiddleware, Plan: dnsPlan},
			)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = host.Close() })
			c.mitmHost = host

			req := diagnosticRequest()
			req.Kind = "dns"
			req.Flow.Protocol = "udp"
			req.Flow.Destination.Port = 53
			if !withDest {
				req.Flow.Destination.IP = ""
			}
			req.Context.Origin = "local"
			req.Context.MAC = ""
			req.Context.ProcessName = new("dig")
			req.Context.Policy = "default"
			req.DNS = &api.DiagnosticDNS{Name: "target.example", Type: "A"}

			if _, err := c.Explain(t.Context(), req, false); err != nil {
				t.Fatal(err)
			}
			if !dnsMiddleware.called || !dnsCache.called {
				t.Fatalf("explainers called: middleware=%v cache=%v, want both true", dnsMiddleware.called, dnsCache.called)
			}
			if !reflect.DeepEqual(dnsCache.gotContext, dnsMiddleware.gotContext) {
				t.Fatalf("DNSCacheExplainer context = %+v, want %+v", dnsCache.gotContext, dnsMiddleware.gotContext)
			}
			if dnsCache.gotContext.Origin != "local" || dnsCache.gotContext.ProcessName == nil || *dnsCache.gotContext.ProcessName != "dig" || dnsCache.gotContext.Policy != "default" || dnsCache.gotContext.IfIndex == nil || *dnsCache.gotContext.IfIndex != 0 {
				t.Fatalf("DNSCacheExplainer dropped context fields: %+v", dnsCache.gotContext)
			}
		})
	}
}

// A random group's answers stand for the group, so its cache entry is known
// without a sampled node.
func TestDiagnosticsDNSCacheOfRandomGroup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plane, group := checkedPlane(t, consts.DialerSelectionPolicy_Random, new(checkedTransport), new(checkedTransport))
		time.Sleep(time.Second)
		synctest.Wait()
		c := diagnosticPlane(t, "dip(203.0.113.53) -> proxy", "")
		// The fixture's nodes serve TCP only; its UDP transport is blocked.
		c.outbounds, c.noConnectivityOutbound = plane.outbounds, consts.OutboundBlock
		cached := plugin.DNSUpstreamKey{Egress: c.dnsEgress(group, group.Dialers[0], false, 0), Endpoint: "dns://resolver.example:53"}
		dnsPlan := plugin.Plan{DNS: []plugin.DNSScope{{}}}
		host, err := mitm.New(mitm.Options{}, mitm.Instance{ID: "cache", Type: "fixture", Plugin: diagnosticCache{cached}, Plan: dnsPlan}, mitm.Instance{ID: "resolver", Type: "fixture", Plugin: diagnosticTransports{}, Plan: dnsPlan})
		if err != nil {
			t.Fatal(err)
		}
		defer host.Close()
		c.mitmHost = host
		request := diagnosticRequest()
		request.Kind = "dns"
		request.Flow.Protocol = "udp"
		request.Flow.Destination.Port = 53
		request.DNS = &api.DiagnosticDNS{Name: "target.example", Type: "A"}
		response, err := c.Explain(t.Context(), request, false)
		if err != nil || !response.Current.Decision.Complete || len(response.Current.Decision.Targets) != 0 {
			t.Fatalf("random group cache hit was not determined: %+v, %v", response.Current.Decision, err)
		}
	})
}

func TestDiagnosticsDNSCacheCoversTransportsSharingAnEgress(t *testing.T) {
	unused := downloadTestDialer(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed })
	proxy := downloadTestGroup(t, "proxy", unused)
	for _, test := range []struct {
		rules  string
		egress string
		hit    bool
	}{
		{"dip(203.0.113.53) -> direct(mark:91)", "direct/91", true},
		{"dip(203.0.113.53) && l4proto(tcp) -> direct(mark:92)\ndip(203.0.113.53) -> direct(mark:91)", "direct/91", false},
		// The sampled node, not the group, identifies a proxied resolver.
		{"dip(203.0.113.53) -> proxy", new(ControlPlane).dnsEgress(proxy, proxy.Dialers[0], false, 0), true},
	} {
		c := diagnosticPlane(t, test.rules, "")
		c.outbounds = []*outbound.DialerGroup{downloadTestGroup(t, "direct", unused), downloadTestGroup(t, "block", unused), proxy}
		cached := plugin.DNSUpstreamKey{Egress: test.egress, Endpoint: "dns://resolver.example:53"}
		dnsPlan := plugin.Plan{DNS: []plugin.DNSScope{{}}}
		host, err := mitm.New(mitm.Options{}, mitm.Instance{ID: "cache", Type: "fixture", Plugin: diagnosticCache{cached}, Plan: dnsPlan}, mitm.Instance{ID: "resolver", Type: "fixture", Plugin: diagnosticTransports{}, Plan: dnsPlan})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = host.Close() })
		c.mitmHost = host
		request := diagnosticRequest()
		request.Kind = "dns"
		request.Flow.Protocol = "udp"
		request.Flow.Destination.Port = 53
		request.DNS = &api.DiagnosticDNS{Name: "target.example", Type: "A"}
		response, err := c.Explain(t.Context(), request, false)
		if err != nil || (len(response.Current.Decision.Targets) == 0) != test.hit || response.Current.Decision.Complete != test.hit {
			t.Fatalf("rules %q: %+v, %v", test.rules, response.Current.Decision, err)
		}
	}
}

func TestDiagnosticsExplicitTargetRewritesBeforeRouting(t *testing.T) {
	c := diagnosticPlane(t, "dip(198.51.100.10) -> block", "dip(198.51.100.10) -> dnat(203.0.113.10)")
	request := diagnosticRequest()
	request.Context.Origin = "daemon"
	response, err := c.Explain(t.Context(), request, false)
	if err != nil || !response.Current.Decision.Complete || response.Current.Decision.Verdict != "userspace" || response.Current.Decision.Outbound != "direct" || !slices.Equal(response.Current.Decision.Targets, []string{"203.0.113.10:443"}) {
		t.Fatalf("%+v %v", response, err)
	}
}

func TestDiagnosticsRemovingBindingDoesNotRetainHostnameTrust(t *testing.T) {
	c := diagnosticPlane(t, "domain(full: target.example) -> block\ndport(443) -> proxy", "")
	c.sniffVerifyMode, c.rerouteMode = consts.SniffVerifyMode_Loose, consts.RerouteMode_WhilePossible
	request := diagnosticRequest()
	request.Flow.SNI = new("target.example")
	ip := netip.MustParseAddr(request.Flow.Destination.IP)
	c.core.domainRegistry.ObserveDNS([]domainObservation{{name: "target.example.", ips: []netip.Addr{ip}, bitmap: c.routingMatcher.domainMatcher.MatchDomainBitmap("target.example"), ttl: 120}}, time.Now())
	request.Compare = &api.DiagnosticAssumptions{Bindings: []api.DiagnosticBinding{{IP: ip.String(), Domains: []string{}}}}
	response, err := c.Explain(t.Context(), request, false)
	if err != nil || response.Current.Decision.Verdict != "drop" || response.Compared.Decision.Complete || !slices.Contains(response.Compared.Decision.Missing, "hostname_verification") {
		t.Fatalf("removed evidence still verified hostname: %+v %v", response, err)
	}
}

func TestDiagnosticsConcurrentMembershipSnapshot(t *testing.T) {
	c := diagnosticPlane(t, "client(work) -> block", "")
	request := diagnosticRequest()
	request.Compare = &api.DiagnosticAssumptions{ClientSets: map[string]bool{"work": true}}
	mac, _ := macaddr.ParseClient(request.Context.MAC)
	var workers sync.WaitGroup
	workers.Go(func() {
		for i := range 30 {
			if _, err := c.UpdateClientSet("work", netip.MustParseAddr(request.Context.SourceIP), mac, i%2 == 0); err != nil {
				t.Error(err)
				return
			}
		}
	})
	workers.Go(func() {
		for range 30 {
			response, err := c.Explain(t.Context(), request, false)
			if err != nil {
				t.Error(err)
				return
			}
			joined := false
			for _, field := range response.Context {
				if field.Name == "client.work" {
					joined = field.Value == "true"
				}
			}
			if (response.Current.Decision.Verdict == "drop") != joined || response.Compared.Decision.Verdict != "drop" {
				t.Errorf("membership and route snapshots diverged: %+v", response)
				return
			}
		}
	})
	workers.Wait()
}

func TestDiagnosticsHTTPAdmissionUsesCurrentAndAssumedClientPolicy(t *testing.T) {
	extension := mitmRoutingPlugin("198.51.100.10")
	prepared := prepareFlowRulesForTest(t, "", "")
	prepared.enableMITMPlan(extension.Plan())
	plane := diagnosticPreparedPlane(t, prepared)
	plane.mitmHost = controlTestHost(t, extension, nil)
	plane.mitmClients, _ = clientmatch.Parse([]string{"all"})
	if err := plane.restoreHTTPClients(); err != nil {
		t.Fatal(err)
	}
	request := diagnosticRequest()
	request.Flow.SNI = new("198.51.100.10")
	request.Compare = &api.DiagnosticAssumptions{MITM: new(false)}
	result, err := plane.Explain(t.Context(), request, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Current.Decision.Capture) == 0 || result.Compared.Decision.Verdict != "kernel_direct" || len(result.Compared.Decision.Capture) != 0 {
		t.Fatalf("HTTP admission comparison: %+v", result)
	}
	if !slices.ContainsFunc(result.Compared.Steps, func(step api.ExplainStep) bool { return step.Reason == "client_not_allowed" }) {
		t.Fatal("excluded capture lacks client reason")
	}
	for _, step := range result.Compared.Steps {
		if step.Reason == "client_not_allowed" && (step.Status != "skipped" || len(step.Conditions) != 0) {
			t.Fatalf("excluded capture evaluated its scope: %+v", step)
		}
	}
	request.Compare = nil
	request.Context.SourceIP, request.Context.MAC = "", ""
	result, err = plane.Explain(t.Context(), request, false)
	if err != nil || result.Current.Decision.Complete || !slices.Contains(result.Current.Decision.Missing, "mitm_client_identity") {
		t.Fatalf("unknown identity guessed HTTP admission: %+v %v", result, err)
	}
}

func TestDiagnosticsUDPInspectNeedsQUICOnlyForAdmittedCandidates(t *testing.T) {
	prepared := prepareFlowRulesForTest(t, "", "")
	prepared.enableInspectCapture()
	c := diagnosticPreparedPlane(t, prepared)
	request := diagnosticRequest()
	if err := setTestMITM(c.settings, [6]byte{2, 0, 0, 0, 0, 16}, new(true)); err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyInspectCapture(InspectCaptureConfig{Enabled: true, Scope: plugin.Scope{
		{Host: request.Flow.Destination.IP, Ports: []uint16{443}},
	}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, proto, verdict string
		port                 int
		deny, needsQUIC      bool
		capture              bool
	}{
		{"TCP candidate", "tcp", "userspace", 443, false, false, true},
		{"UDP candidate", "udp", "unknown", 443, false, true, false},
		{"UDP outside scope", "udp", "kernel_direct", 8443, false, false, false},
		{"UDP denied client", "udp", "kernel_direct", 443, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := request
			request.Flow.Protocol, request.Flow.Destination.Port = tc.proto, tc.port
			if tc.deny {
				request.Compare = &api.DiagnosticAssumptions{MITM: new(false)}
			}
			response, err := c.Explain(t.Context(), request, false)
			if err != nil {
				t.Fatal(err)
			}
			result := response.Current
			if tc.deny {
				result = *response.Compared
			}
			decision := result.Decision
			if decision.Verdict != tc.verdict || decision.Complete == tc.needsQUIC ||
				slices.Contains(decision.Missing, "quic") != tc.needsQUIC || slices.Contains(decision.Capture, "http") != tc.capture {
				t.Fatalf("unexpected inspect decision: %+v", decision)
			}
			if tc.needsQUIC && !slices.ContainsFunc(result.Steps, func(step api.ExplainStep) bool {
				return step.Action == "capture" && step.Status == "conditional" && step.Match == "unknown"
			}) {
				t.Fatalf("missing conditional capture: %+v", result.Steps)
			}
		})
	}
	request.Flow.Protocol = "udp"
	input, _, _, err := diagnosticInput(request, c.routingMatcher)
	if err != nil {
		t.Fatal(err)
	}
	input.kernel = false
	input.domain = request.Flow.Destination.IP
	if route, err := c.routingMatcher.matchDetail(input); err != nil || route.captureFlags&captureHTTP == 0 {
		t.Fatalf("live UDP routing changed: %+v, %v", route, err)
	}
}

func TestDiagnosticsInspectSnapshotRetainsCandidateAndScope(t *testing.T) {
	prepared := prepareFlowRulesForTest(t, "", "")
	prepared.enableInspectCapture()
	c := diagnosticPreparedPlane(t, prepared)
	request := diagnosticRequest()
	if err := setTestMITM(c.settings, [6]byte{2, 0, 0, 0, 0, 16}, new(true)); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr(request.Flow.Destination.IP)
	now := time.Now()
	g := c.core.domainRegistry
	g.Upsert("edge.example.", ip, nil, 60, now)
	scope := plugin.Scope{{Host: "*.example", Ports: []uint16{443}}}
	if err := c.ApplyInspectCapture(InspectCaptureConfig{Enabled: true, Scope: scope}); err != nil {
		t.Fatal(err)
	}
	matcher := c.routingMatcher.diagnosticSnapshot()
	input, missing, _, err := diagnosticInput(request, matcher)
	if err != nil {
		t.Fatal(err)
	}
	state, err := c.diagnosticState(request, input, matcher)
	if err != nil {
		t.Fatal(err)
	}
	scope[0].Ports[0] = 8443
	scope[0].Host = "other.test"
	g.Sweep(now.Add(2 * time.Hour))
	if g.matchesInspect(input.dst, "", true) || !g.matchesInspect(input.dst, "edge.example", false) {
		t.Fatal("published scope aliased caller data or DNS expiry did not remove the candidate")
	}
	if err := c.ApplyInspectCapture(InspectCaptureConfig{}); err != nil {
		t.Fatal(err)
	}
	compared, err := state.assumed(api.DiagnosticAssumptions{}, input.mac)
	if err != nil {
		t.Fatal(err)
	}
	for _, snapshot := range []*diagnosticState{state, compared} {
		if !snapshot.inspect.matches(input.dst, "edge.example", false) {
			t.Fatal("snapshot lost its hostname scope")
		}
		result, err := c.explainState(t.Context(), request, snapshot, input, missing)
		if err != nil || !result.Decision.Complete || !slices.Contains(result.Decision.Capture, "http") {
			t.Fatalf("snapshot lost its installed IP candidate: %+v, %v", result.Decision, err)
		}
	}
	response, err := c.Explain(t.Context(), request, false)
	if err != nil || response.Current.Decision.Verdict != "kernel_direct" {
		t.Fatalf("fresh explain must use disabled inspect: %+v, %v", response, err)
	}
}

// A destination rule that captures a flow but does not rewrite it leaves the
// dial target to the sniffed name, as in live routing.
func TestDiagnosticsUnmatchedDestinationRuleDialsName(t *testing.T) {
	c := diagnosticPlane(t, "dport(443) -> proxy", "domain(full: other.example) -> dnat(203.0.113.20)")
	unused := downloadTestDialer(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed })
	c.outbounds = []*outbound.DialerGroup{downloadTestGroup(t, "direct", unused), downloadTestGroup(t, "block", unused), downloadTestGroup(t, "proxy", unused)}
	c.dialTargetOverride = true
	request := diagnosticRequest()
	request.Flow.SNI = new("named.example")
	// The address answered both names, so the kernel captures the flow.
	request.Compare = &api.DiagnosticAssumptions{Bindings: []api.DiagnosticBinding{{IP: request.Flow.Destination.IP, Domains: []string{"named.example", "other.example"}}}}
	response, err := c.Explain(t.Context(), request, false)
	decision := response.Compared.Decision
	if err != nil || decision.Outbound != "proxy" || !slices.Equal(decision.Targets, []string{"named.example:443"}) {
		t.Fatalf("dial target: %+v, %v", decision, err)
	}
}

// With dial_target_override, a group unavailable on one TCP family but
// available on the other hands that family to userspace, as the kernel does:
// a trusted name can reach the other family's node.
func TestDiagnosticsHandoffAdmitsUnavailableFamilyWithServingPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		checked, _ := checkedPlane(t, consts.DialerSelectionPolicy_MinLastLatency, &checkedTransport{ipv6Only: true})
		time.Sleep(time.Second)
		synctest.Wait()
		for _, override := range []bool{false, true} {
			c := diagnosticPlane(t, "dport(443) -> proxy", "")
			c.outbounds, c.noConnectivityOutbound, c.rerouteMode, c.dialTargetOverride = checked.outbounds, consts.OutboundDirect, consts.RerouteMode_WhileNeed, override
			response, err := c.Explain(t.Context(), diagnosticRequest(), false)
			if err != nil {
				t.Fatal(err)
			}
			if degraded := response.Current.Decision.Verdict == "kernel_direct"; degraded == override {
				t.Fatalf("override=%v: %+v", override, response.Current.Decision)
			}
		}
	})
}

func TestDiagnosticsPreservesGeoRuleExpressionsAndFallback(t *testing.T) {
	dir := t.TempDir()
	cnCIDRs := make([]*geodata.CIDR, 0, 500)
	for i := range 500 {
		cnCIDRs = append(cnCIDRs, &geodata.CIDR{Ip: []byte{198, 51, byte(i / 256), byte(i % 256)}, Prefix: 32})
	}
	privateCIDRs := []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}, {Ip: []byte{192, 168, 0, 0}, Prefix: 16}}
	geoIPBytes, err := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{
		{CountryCode: "cn", Cidr: cnCIDRs},
		{CountryCode: "private", Cidr: privateCIDRs},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), geoIPBytes, 0600); err != nil {
		t.Fatal(err)
	}
	cnDomains := make([]*geodata.Domain, 0, 500)
	for i := range 500 {
		cnDomains = append(cnDomains, &geodata.Domain{Type: geodata.Domain_RootDomain, Value: strings.Repeat("a", 1+(i%5)) + netip.AddrFrom4([4]byte{1, 2, byte(i / 256), byte(i % 256)}).String() + ".cn"})
	}
	geoSiteBytes, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{
		{CountryCode: "cn", Domain: cnDomains},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), geoSiteBytes, 0600); err != nil {
		t.Fatal(err)
	}

	conf := parseStructuredTestConfig(t, `dip(geoip:private) -> direct
dip(geoip:cn) -> direct
domain(geosite:cn) -> direct
fallback: block`)
	prepared, err := prepareRoutingRules(t.Context(), &conf.Routing, []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	c := diagnosticPreparedPlane(t, prepared)
	response, err := c.Explain(t.Context(), diagnosticRequest(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Current.Steps) != 3 {
		t.Fatalf("expected 3 steps (merged dip, domain, fallback), got %+v", response.Current.Steps)
	}
	dipStep := response.Current.Steps[0]
	if dipStep.Expression != `dip(geoip: "private", geoip: "cn") -> direct` {
		t.Fatalf("dip expression = %q, want readable geoip references", dipStep.Expression)
	}
	if len(dipStep.Conditions) != 1 || dipStep.Conditions[0].Expression != `dip(geoip: "private", geoip: "cn")` {
		t.Fatalf("dip condition = %+v, want readable geoip references", dipStep.Conditions)
	}
	domainStep := response.Current.Steps[1]
	if domainStep.Expression != `domain(geosite: "cn") -> direct` {
		t.Fatalf("domain expression = %q, want readable geosite reference", domainStep.Expression)
	}
	fallbackStep := response.Current.Steps[2]
	if fallbackStep.Expression != "fallback -> block" {
		t.Fatalf("fallback expression = %q, want fallback -> block", fallbackStep.Expression)
	}
}

func TestDiagnosticsControlFlowTreeLinksNestedConditionalUse(t *testing.T) {
	conf := parseStructuredTestConfig(t, `rule_set {
 leaf { dport(443) -> block }
 outer { l4proto(tcp) -> use(leaf) }
}
sip(192.0.2.0/24) -> use(outer)
fallback: direct`)
	c := diagnosticPreparedPlane(t, preparedRules{routing: &conf.Routing})
	for _, tc := range []struct {
		name, sourceIP, childStatus string
	}{
		{"entered", "192.0.2.10", "selected"},
		{"skipped", "198.51.100.1", "skipped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := diagnosticRequest()
			req.Context.SourceIP = tc.sourceIP
			response, err := c.Explain(t.Context(), req, false)
			if err != nil {
				t.Fatal(err)
			}
			var outer, leaf, block *api.ExplainStep
			for i := range response.Current.Steps {
				step := &response.Current.Steps[i]
				switch {
				case strings.Contains(step.Expression, `use("outer")`):
					outer = step
				case strings.Contains(step.Expression, `use("leaf")`):
					leaf = step
				case step.Outbound == "block":
					block = step
				}
			}
			if outer == nil || leaf == nil || block == nil {
				t.Fatalf("missing nested steps: %+v", response.Current.Steps)
			}
			if leaf.Parent != outer.ID {
				t.Fatalf("leaf.Parent = %q, want outer.ID %q", leaf.Parent, outer.ID)
			}
			if block.Parent != leaf.ID {
				t.Fatalf("block.Parent = %q, want leaf.ID %q", block.Parent, leaf.ID)
			}
			if block.Status != tc.childStatus {
				t.Fatalf("block.Status = %q, want %q", block.Status, tc.childStatus)
			}
		})
	}
}

func TestDiagnosticsFlowEndOmittedOnPassthroughAndShownOnHandoff(t *testing.T) {
	c := diagnosticPlane(t, "dport(443) -> direct", "dport(8443) -> bump")
	// Port 443 does not match bump, so flow_end is a pass-through barrier and should not appear.
	pass, err := c.Explain(t.Context(), diagnosticRequest(), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range pass.Current.Steps {
		if step.Action == "flow_end" {
			t.Fatalf("unexpected pass-through flow_end step: %+v", step)
		}
	}
	// Port 8443 matches bump, so flow_end hands off to userspace and should be shown clearly.
	req := diagnosticRequest()
	req.Flow.Destination.Port = 8443
	req.Flow.SNI = new("example.com")
	handoff, err := c.Explain(t.Context(), req, false)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, step := range handoff.Current.Steps {
		if step.Action == "flow_end" && step.Status == "selected" && step.Reason == "flow_control_handoff" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected flow_control_handoff step on bump, got %+v", handoff.Current.Steps)
	}
}

func TestDiagnosticsLiteralURLDoesNotResolve(t *testing.T) {
	c := diagnosticPlane(t, "domain(full:198.51.100.42) -> block", "")
	c.diagnosticLookupIP = func(context.Context, string, string) ([]netip.Addr, error) {
		t.Fatal("literal destination triggered a DNS lookup")
		return nil, nil
	}
	for _, tc := range []struct {
		url, source, explicitIP, origin, target, verdict string
	}{
		{"https://198.51.100.42/", "192.0.2.10", "", "lan", "198.51.100.42:443", "kernel_direct"},
		{"http://[2001:db8::42]:8080/", "2001:db8::10", "", "lan", "[2001:db8::42]:8080", "kernel_direct"},
		{"https://198.51.100.42/", "192.0.2.10", "198.51.100.43", "lan", "198.51.100.43:443", "kernel_direct"},
		{"https://198.51.100.42/", "", "", "daemon", "198.51.100.42:443", "userspace"},
	} {
		request := diagnosticRequest()
		request.Context.SourceIP = tc.source
		request.Context.Origin = tc.origin
		request.Flow.Destination = api.DiagnosticTarget{IP: tc.explicitIP}
		request.Flow.HTTP = &api.DiagnosticHTTP{URL: tc.url, Method: "GET"}
		request.Resolve = true
		resp, err := c.Explain(t.Context(), request, false)
		if err != nil {
			t.Fatal(err)
		}
		decision := resp.Current.Decision
		if !decision.Complete || decision.OriginalTarget != tc.target || decision.Verdict != tc.verdict || decision.Outbound != "direct" || len(resp.Current.Domains) != 0 {
			t.Fatalf("%s (%s): decision=%+v domains=%+v, want %s direct to %s without synthetic evidence", tc.url, tc.origin, decision, resp.Current.Domains, tc.verdict, tc.target)
		}
	}
}

func TestDiagnosticsResolveAutoFillCacheAndDNS(t *testing.T) {
	c := diagnosticPlane(t, "domain(full: target.example) -> block\ndip(198.51.100.77) -> direct", "")
	lookupCalls := 0
	var lookupErr error
	lookupIPs := []netip.Addr{
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("198.51.100.42"),
		netip.MustParseAddr("198.51.100.43"),
	}
	c.diagnosticLookupIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		lookupCalls++
		if lookupErr != nil {
			return nil, lookupErr
		}
		return lookupIPs, nil
	}

	baseReq := func(resolve bool) api.ExplainRequest {
		req := diagnosticRequest()
		req.Flow.Destination = api.DiagnosticTarget{Port: 443}
		req.Flow.HTTP = &api.DiagnosticHTTP{URL: "https://target.example", Method: "GET"}
		req.Resolve = resolve
		return req
	}

	// Resolve=false never calls DNS and leaves destination.ip missing.
	resp, err := c.Explain(t.Context(), baseReq(false), false)
	if err != nil || resp.Current.Decision.Complete || !slices.Contains(resp.Current.Decision.Missing, "destination.ip") || lookupCalls != 0 {
		t.Fatalf("resolve=false: complete=%v missing=%v calls=%d err=%v", resp.Current.Decision.Complete, resp.Current.Decision.Missing, lookupCalls, err)
	}

	// Resolve=true with empty cache resolves via DNS, picks IPv4 for IPv4 source,
	// simulates the domain-IP binding so domain() matches, and leaves live registry untouched.
	resp, err = c.Explain(t.Context(), baseReq(true), false)
	if err != nil || !resp.Current.Decision.Complete || resp.Current.Decision.Verdict != "drop" || lookupCalls != 1 {
		t.Fatalf("resolve=true DNS: decision=%+v calls=%d err=%v", resp.Current.Decision, lookupCalls, err)
	}
	var ipField api.DiagnosticField
	for _, f := range resp.Context {
		if f.Name == "destination.ip" {
			ipField = f
		}
	}
	if ipField.Value != "198.51.100.42" || ipField.Source != "dns" {
		t.Fatalf("destination.ip context = %+v, want 198.51.100.42 [dns]", ipField)
	}
	if len(resp.Current.Domains) != 2 || resp.Current.Domains[0].Source != "dns" {
		t.Fatalf("expected both IPv4 DNS candidates in domains, got %+v", resp.Current.Domains)
	}
	for _, evidence := range resp.Current.Domains {
		if evidence.Resident {
			t.Fatalf("DNS simulation reported live kernel evidence: %+v", evidence)
		}
	}
	if usage := c.core.domainRegistry.Usage(); usage.UserUsed != 0 || usage.KernelUsed != 0 {
		t.Fatalf("DNS resolve mutated live domain registry: %+v", usage)
	}

	// Resolve=true with DNS failure degrades gracefully to incomplete result with a note.
	lookupErr = errors.New("no such host")
	resp, err = c.Explain(t.Context(), baseReq(true), false)
	if err != nil || resp.Current.Decision.Complete || !slices.Contains(resp.Current.Decision.Missing, "destination.ip") {
		t.Fatalf("resolve=true DNS error: %+v %v", resp.Current.Decision, err)
	}
	if !slices.ContainsFunc(resp.Current.Notes, func(n string) bool { return strings.Contains(n, "no such host") }) {
		t.Fatalf("expected DNS error note, got %v", resp.Current.Notes)
	}

	// Resolve=true with cached domainRegistry entry uses cache without calling DNS.
	lookupErr = nil
	callsBefore := lookupCalls
	cachedIP := netip.MustParseAddr("198.51.100.77")
	c.core.domainRegistry.ObserveDNS([]domainObservation{
		{name: "target.example.", ips: []netip.Addr{cachedIP}, bitmap: testBitmap(0), ttl: 120},
	}, time.Now())
	resp, err = c.Explain(t.Context(), baseReq(true), false)
	if err != nil || !resp.Current.Decision.Complete || lookupCalls != callsBefore {
		t.Fatalf("resolve=true cache: decision=%+v calls=%d/%d err=%v", resp.Current.Decision, lookupCalls, callsBefore, err)
	}
	for _, f := range resp.Context {
		if f.Name == "destination.ip" {
			ipField = f
		}
	}
	if ipField.Value != "198.51.100.77" || ipField.Source != "cache" {
		t.Fatalf("cached destination.ip context = %+v, want 198.51.100.77 [cache]", ipField)
	}

	// Kind="plugins" shares the same cache/DNS destination IP auto-fill.
	pluginsReq := baseReq(true)
	pluginsReq.Kind = "plugins"
	resp, err = c.Explain(t.Context(), pluginsReq, false)
	if err != nil || lookupCalls != callsBefore {
		t.Fatalf("plugins resolve=true cache: calls=%d/%d err=%v", lookupCalls, callsBefore, err)
	}
	ipField = api.DiagnosticField{}
	for _, f := range resp.Context {
		if f.Name == "destination.ip" {
			ipField = f
		}
	}
	if ipField.Value != "198.51.100.77" || ipField.Source != "cache" {
		t.Fatalf("plugins destination.ip cache context = %+v, want 198.51.100.77 [cache]", ipField)
	}
}

func TestDiagnosticsMarksInjectedRulesAndKeepsMultiKeyDomainSingleStep(t *testing.T) {
	prepared := prepareFlowRulesForTest(t, "", "domain(full: a.example, suffix: b.example, keyword: c.example) -> block\ndport(443) -> direct")
	prepared.apiPort = 9080
	prepared.apiScoped = true
	prepared.apiBypass = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:9080")}
	prepared.capture = &routingCapture{requestRouting: []plugin.Scope{{{Host: "capture.example", Ports: []uint16{443}}}}}
	c := diagnosticPreparedPlane(t, prepared)
	resp, err := c.Explain(t.Context(), diagnosticRequest(), false)
	if err != nil {
		t.Fatal(err)
	}
	var internalCount, domainCount int
	var apiIngress bool
	for _, step := range resp.Current.Steps {
		if step.Origin == "internal" {
			internalCount++
			apiIngress = apiIngress || strings.Contains(step.Expression, "api_ingress(")
		}
		if strings.Contains(step.Expression, "a.example") {
			domainCount++
			if step.Origin != "" {
				t.Fatalf("user domain rule marked with origin %q: %+v", step.Origin, step)
			}
		}
	}
	if internalCount < 2 || !apiIngress {
		t.Fatalf("expected api_bypass and http_request capture to carry origin=internal, got %d in %+v", internalCount, resp.Current.Steps)
	}
	if domainCount != 1 {
		t.Fatalf("multi-key domain(A, B, C) split into %d steps, want 1: %+v", domainCount, resp.Current.Steps)
	}
}

func TestDiagnosticsMergesPluginRulesAndExplainsCachedKernelDomain(t *testing.T) {
	mitmPrepared, err := PrepareMITMPlan(t.Context(), moduleRulePlan(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	prepared := prepareFlowRulesForTest(t, "", "dport(80) -> direct")
	prepared.enableMITMPlan(mitmPrepared.plan)
	c := diagnosticPreparedPlane(t, prepared)
	ip := netip.MustParseAddr("198.51.100.10")
	// Observe a domain that matches no domain rules so it stays cached but non-resident in kernel.
	c.core.domainRegistry.ObserveDNS([]domainObservation{
		{name: "google.com.", ips: []netip.Addr{ip}, bitmap: nil, ttl: 120},
	}, time.Now())
	resp, err := c.Explain(t.Context(), diagnosticRequest(), false)
	if err != nil {
		t.Fatal(err)
	}
	biliSteps := 0
	for _, step := range resp.Current.Steps {
		if step.Action == "capture" {
			continue
		}
		if strings.Contains(step.Expression, "biliapi") {
			biliSteps++
			if step.Origin != "plugin" {
				t.Fatalf("plugin_early rule missing origin=plugin: %+v", step)
			}
			for _, host := range []string{"api.biliapi.com", "app.biliapi.com", "api.biliapi.net", "app.biliapi.net"} {
				if !strings.Contains(step.Expression, host) {
					t.Fatalf("merged plugin_early rule missing %s: %q", host, step.Expression)
				}
			}
			if len(step.Conditions) == 0 || !strings.Contains(step.Conditions[0].Actual, "google.com") {
				t.Fatalf("kernel domain condition did not mention cached domain: %+v", step.Conditions)
			}
		}
	}
	if biliSteps != 1 {
		t.Fatalf("expected 4 consecutive Surge biliapi block rules to merge into 1, got %d in %+v", biliSteps, resp.Current.Steps)
	}
}

func TestDiagnosticsClientImpactExpandsConditionalUseBlocks(t *testing.T) {
	conf := parseStructuredTestConfig(t, `rule_set {
  steam_udp { dport(27015) -> direct }
  steam {
    domain(full: store.steampowered.com) -> direct
    l4proto(udp) -> use(steam_udp)
  }
}
!client(steam) -> use(steam)
fallback: proxy`)
	c := diagnosticPreparedPlane(t, preparedRules{routing: &conf.Routing})
	impact, err := c.ClientImpact(t.Context(), "steam", api.ClientImpactRequest{Context: diagnosticRequest().Context, Joined: new(true)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(impact.Rules) != 4 {
		t.Fatalf("expected use(steam) + 3 expanded child rules, got %d: %+v", len(impact.Rules), impact.Rules)
	}
	root, domainRule, nestedUse, udpRule := impact.Rules[0], impact.Rules[1], impact.Rules[2], impact.Rules[3]
	if root.Action != "use" || root.Reason != "client_reference" || len(root.Conditions) != 1 || root.Conditions[0].Actual != "true" || root.Conditions[0].Expected != "false" {
		t.Fatalf("unexpected root use step: %+v", root)
	}
	if domainRule.Parent != root.ID || domainRule.Reason != "client_block_rule" || domainRule.Outbound != "direct" {
		t.Fatalf("unexpected direct child rule: %+v", domainRule)
	}
	if nestedUse.Parent != root.ID || nestedUse.Action != "use" || nestedUse.Reason != "client_block_rule" {
		t.Fatalf("unexpected nested use step: %+v", nestedUse)
	}
	if udpRule.Parent != nestedUse.ID || udpRule.Reason != "client_block_rule" || udpRule.Outbound != "direct" {
		t.Fatalf("unexpected deeply nested rule: %+v", udpRule)
	}
}
