// SPDX-License-Identifier: AGPL-3.0-only

package dnsrouter

import (
	"testing"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/config_parser"
	dns "github.com/miekg/dns"
)

func TestRouterExplainFamilyPreferenceUsesQtypeName(t *testing.T) {
	for _, tc := range []struct {
		pref int
		want string
	}{
		{4, "preferred qtype A"},
		{6, "preferred qtype AAAA"},
	} {
		cfg, err := config_parser.Parse("dns-router { ipversion_prefer: " + string(rune('0'+tc.pref)) + "\n upstream { local: 'udp://192.0.2.53:53' } }")
		if err != nil {
			t.Fatal(err)
		}
		configured, err := Configure(plugin.Spec{ID: "dns-router", Type: "dns-router", Config: cfg[0]})
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := configured.Prepare(t.Context(), plugin.ResourceServices{})
		if err != nil {
			t.Fatal(err)
		}
		p, err := prepared.Build(t.Context(), plugin.RuntimeServices{})
		if err != nil {
			t.Fatal(err)
		}
		r := p.(*Router)
		defer r.Close()
		exp := r.ExplainDNS(t.Context(), plugin.DNSExplainRequest{
			Query: plugin.DNSRequest{DNSPacket: plugin.DNSMessage(new(dns.Msg).SetQuestion("example.com.", dns.TypeA))},
			DNS:   &api.DiagnosticDNS{Name: "example.com", Type: "A"},
		})
		found := false
		for _, step := range exp.Steps {
			if step.ID == "family_preference" && step.Expression == tc.want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("ipversion_prefer=%d missing %q in steps: %+v", tc.pref, tc.want, exp.Steps)
		}
	}
}
