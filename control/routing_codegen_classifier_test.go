// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"io"
	"slices"
	"testing"

	"github.com/cilium/ebpf/btf"
)

func TestRoutingCodegenLinksClassifier(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, tc := range []struct {
		name, rule    string
		domainLookups int
	}{
		{"port", "dport(443) -> block", 0},
		{"domain", "domain(example.org) -> block", 1},
		{"domain group", "domain(a.example) -> direct(mark:37)\ndomain(b.example) -> block", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", tc.rule))
			spec, err := loadBPFSpec()
			if err != nil {
				t.Fatal(err)
			}
			domainMap := *spec.Maps["domain_routing_map"]
			if err := m.specializeRouting(t.Context(), spec); err != nil {
				t.Fatal(err)
			}
			if linked := spec.Maps["domain_routing_map"]; linked.Type != domainMap.Type || linked.MaxEntries != domainMap.MaxEntries ||
				linked.Flags != domainMap.Flags || linked.KeySize != domainMap.KeySize || linked.ValueSize != domainMap.ValueSize {
				t.Fatalf("linked domain map changed ABI: %v, want %v", linked, domainMap)
			}
			for _, name := range []string{"lan_ingress_l2", "lan_ingress_l3", "tproxy_wan_egress_l2", "tproxy_wan_egress_l3"} {
				program := spec.Programs[name].Instructions
				if !slices.Contains(program.FunctionReferences(), "route_rules") {
					t.Fatalf("%s: missing routing function", name)
				}
				var domainLookups int
				for _, ins := range program {
					switch ins.Reference() {
					case "routing_map", "routing_profile_map", "routing_interface_map", "route_select_profile":
						t.Fatalf("%s: specialized rule still references %s", name, ins.Reference())
					case "domain_routing_map":
						domainLookups++
					}
					if ins.Symbol() == "route_rules" {
						if fn := btf.FuncMetadata(&ins); fn == nil || fn.Linkage != btf.GlobalFunc {
							t.Fatal("rules function lost its global verifier boundary")
						}
					}
				}
				if domainLookups != tc.domainLookups {
					t.Fatalf("%s: %d domain lookups, want %d", name, domainLookups, tc.domainLookups)
				}
				if err := program.Marshal(io.Discard, spec.ByteOrder); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			}
		})
	}
}
