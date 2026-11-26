// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/membuffer"
	dns "github.com/miekg/dns"
)

func TestScriptMatchURLsDeduplicatesSNI(t *testing.T) {
	u, err := url.Parse("https://api.example.com/v1/feed")
	if err != nil {
		t.Fatal(err)
	}
	if got := scriptMatchURLs(u, "api.example.com", "api.example.com"); !slices.Equal(got, []string{"https://api.example.com/v1/feed"}) {
		t.Fatalf("duplicate URLs for normal HTTPS: %v", got)
	}

	uPort, err := url.Parse("https://192.0.2.1:8443/v1/feed")
	if err != nil {
		t.Fatal(err)
	}
	if got := scriptMatchURLs(uPort, "api.example.com:8443", "api.example.com"); !slices.Equal(got, []string{"https://192.0.2.1:8443/v1/feed", "https://api.example.com:8443/v1/feed"}) {
		t.Fatalf("unexpected URLs when Host and SNI match: %v", got)
	}
	if got := scriptMatchURLs(uPort, "host.example.com:8443", "sni.example.com"); !slices.Equal(got, []string{"https://192.0.2.1:8443/v1/feed", "https://host.example.com:8443/v1/feed", "https://sni.example.com:8443/v1/feed"}) {
		t.Fatalf("missing distinct Host/SNI aliases: %v", got)
	}
}

func TestDNSHostIndexPriorityAndLookup(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"mod.sgmodule": `[Host]
RULE-SET:kw.list = 192.0.2.10
exact.example = 192.0.2.1
éxample.test = 192.0.2.4
*.example = 192.0.2.2
DOMAIN-SET:set.list = 192.0.2.3
`,
		"kw.list":  "DOMAIN-KEYWORD,priority\n",
		"set.list": "exact.example\n.sub.example\nonlyset.test\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := Load(t.Context(), "file:mod.sgmodule", nil, LoadOptions{BaseDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEngine(t, EngineOptions{Modules: []*Module{m}})
	if _, applicable := e.UseDNSAddress("Éxample.test."); !applicable {
		t.Fatal("DNS host index missed the uppercase Unicode hostname")
	}
	for _, tc := range []struct {
		query string
		want  string
	}{
		// RULE-SET keyword appears before exact/wildcard, so it must win.
		{"priority.example.", "192.0.2.10"},
		// exact.example appears before *.example and DOMAIN-SET.
		{"EXACT.EXAMPLE.", "192.0.2.1"},
		// *.example appears before DOMAIN-SET .sub.example.
		{"a.sub.example.", "192.0.2.2"},
		// DOMAIN-SET matches onlyset.test.
		{"onlyset.test.", "192.0.2.3"},
		// Unmatched domain passes through.
		{"miss.other.", ""},
	} {
		forwarded := false
		resp, err := e.WrapDNS(func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) {
			forwarded = true
			return nil, nil
		})(t.Context(), hostDNSRequest(t, tc.query, dns.TypeA))
		if err != nil {
			t.Fatalf("query %s: %v", tc.query, err)
		}
		if tc.want == "" {
			if !forwarded || resp != nil {
				t.Fatalf("query %s unexpectedly matched: %v", tc.query, resp)
			}
			continue
		}
		if forwarded || resp == nil {
			t.Fatalf("query %s did not match host index", tc.query)
		}
		msg := resp.MessageCopy()
		if len(msg.Answer) != 1 || msg.Answer[0].(*dns.A).A.String() != tc.want {
			t.Fatalf("query %s got %v, want %s", tc.query, msg.Answer, tc.want)
		}
	}
}

func BenchmarkDNSLookup(b *testing.B) {
	dir := b.TempDir()
	var set strings.Builder
	for i := range 500 {
		fmt.Fprintf(&set, "host%d.set.example\n.suffix%d.example\n", i, i)
	}
	mod := `[Host]
exact.example = 192.0.2.1
*.wild.example = 192.0.2.2
DOMAIN-SET:domains.list = 192.0.2.3
`
	if err := os.WriteFile(filepath.Join(dir, "domains.list"), []byte(set.String()), 0600); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dns.sgmodule"), []byte(mod), 0600); err != nil {
		b.Fatal(err)
	}
	m, err := Load(b.Context(), "file:dns.sgmodule", nil, LoadOptions{BaseDir: dir})
	if err != nil {
		b.Fatal(err)
	}
	e, err := NewEngine(EngineOptions{
		Modules: []*Module{m}, BodyMemory: membuffer.NewBudget(1 << 20),
		MaxBodySize: 1 << 20, MaxConcurrentScripts: 4, ScriptTimeout: time.Second,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer e.Close()
	handler := e.WrapDNS(func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) {
		return nil, nil
	})
	for _, tc := range []struct {
		name, query string
	}{
		{"miss", "www.unmatched.org."},
		{"exact", "exact.example."},
		{"wildcard", "sub.wild.example."},
		{"domain-set-suffix", "a.b.suffix499.example."},
	} {
		b.Run(tc.name, func(b *testing.B) {
			msg := new(dns.Msg).SetQuestion(tc.query, dns.TypeA)
			wire, err := msg.Pack()
			if err != nil {
				b.Fatal(err)
			}
			req := plugin.NewDNSExchange(plugin.DNSRequest{DNSPacket: plugin.DNSWire(wire), Network: "udp"}, plugin.DNSExchangeOptions{})
			b.ReportAllocs()
			for b.Loop() {
				if _, err := handler(b.Context(), req); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
