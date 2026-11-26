// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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

func TestRuntimeStoreNoopWriteAndNonBlockingReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	store, err := openRuntimeStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if !store.write(t.Context(), testLocalScope, "k", "v1", false) {
		t.Fatal("initial write failed")
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Writing the same value or deleting an absent key must be a no-op (no file replacement).
	if !store.write(t.Context(), testLocalScope, "k", "v1", false) {
		t.Fatal("no-op write failed")
	}
	if !store.write(t.Context(), testLocalScope, "missing", "", true) {
		t.Fatal("no-op delete failed")
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("no-op write replaced the store file on disk")
	}

	// Verify concurrent reads and beginExecution do not block behind a slow syncDir during write.
	enteredSync := make(chan struct{})
	releaseSync := make(chan struct{})
	store.syncDir = func(string) error {
		close(enteredSync)
		<-releaseSync
		return nil
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		if !store.write(t.Context(), testLocalScope, "k", "v2", false) {
			t.Error("blocked write failed")
		}
	})
	<-enteredSync
	val, err := store.read(t.Context(), testLocalScope, "k")
	if err != nil || val != "v2" {
		t.Fatalf("read during syncDir = (%v, %v), want (v2, nil)", val, err)
	}
	if err := store.beginExecution(t.Context(), testDeviceMAC); err != nil {
		t.Fatalf("beginExecution blocked during syncDir: %v", err)
	}
	store.endExecution(testDeviceMAC)
	close(releaseSync)
	wg.Wait()
}

func BenchmarkHTTPRewriteNoMatch(b *testing.B) {
	var mod strings.Builder
	mod.WriteString("[MITM]\nhostname = api.example.com\n[Header Rewrite]\n")
	for i := range 10 {
		fmt.Fprintf(&mod, "http-request ^https://api\\.example\\.com/v%d/ header-add X-H%d yes\n", i, i)
		fmt.Fprintf(&mod, "http-response ^https://api\\.example\\.com/v%d/ header-add X-R%d yes\n", i, i)
	}
	mod.WriteString("[URL Rewrite]\n")
	for i := range 10 {
		fmt.Fprintf(&mod, "^https://api\\.example\\.com/old%d/(.*) https://api.example.com/new%d/$1 302\n", i, i)
	}
	mod.WriteString("[Map Local]\n")
	for i := range 5 {
		fmt.Fprintf(&mod, "^https://api\\.example\\.com/static%d/ data-type=text data=ok\n", i)
	}
	mod.WriteString("[Script]\n")
	for i := range 10 {
		fmt.Fprintf(&mod, "req%d = type=http-request,pattern=^https://api\\.example\\.com/script%d/,script-path=a.js\n", i, i)
		fmt.Fprintf(&mod, "resp%d = type=http-response,pattern=^https://api\\.example\\.com/script%d/,script-path=a.js\n", i, i)
	}
	m, err := Parse(mod.String(), nil)
	if err != nil {
		b.Fatal(err)
	}
	rt, err := NewRuntime(b.Context(), RuntimeOptions{Timeout: time.Second})
	if err != nil {
		b.Fatal(err)
	}
	defer rt.Close()
	budget := membuffer.NewBudget(64 << 20)
	e, err := NewEngine(EngineOptions{
		Modules: []*Module{m}, Runtime: rt, BodyMemory: budget,
		MaxBodySize: 1 << 20, MaxConcurrentScripts: 4, ScriptTimeout: time.Second,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer e.Close()
	scoped := e.forConnection("api.example.com", 443)
	tlsState := &tls.ConnectionState{ServerName: "api.example.com"}

	b.ReportAllocs()
	for b.Loop() {
		req := httptest.NewRequest(http.MethodGet, "https://api.example.com/unmatched/path?page=1", nil)
		req.TLS = tlsState
		pr := plugin.NewRequest(req, budget)
		ex := &plugin.Exchange{Request: pr}
		if _, err := scoped.processRequest(ex); err != nil {
			b.Fatal(err)
		}
		resp := &http.Response{Request: pr.Head, StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
		pResp := plugin.NewResponse(resp, budget)
		if err := scoped.processResponse(pr, ex.Client, pResp); err != nil {
			b.Fatal(err)
		}
		_ = pResp.Close()
		_ = pr.Body().Close()
	}
}

func TestForConnectionPreservesModuleOrderAndFirstMatch(t *testing.T) {
	m1, err := Parse(`[MITM]
hostname = api.example.com
[Header Rewrite]
http-request ^https://api\.example\.com/ header-add X-Order m1
[URL Rewrite]
^https://api\.example\.com/dup https://api.example.com/from-m1 302
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := Parse(`[MITM]
hostname = other.example.com
[Header Rewrite]
http-request ^https://api\.example\.com/ header-add X-Order m2
[URL Rewrite]
^https://api\.example\.com/dup https://api.example.com/from-m2 302
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	m3, err := Parse(`[MITM]
hostname = *.example.com
[Header Rewrite]
http-request ^https://api\.example\.com/ header-add X-Order m3
[URL Rewrite]
^https://api\.example\.com/dup https://api.example.com/from-m3 302
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEngine(t, EngineOptions{Modules: []*Module{m1, m2, m3}})
	// Engine preparation copies modules to attach scopes; compare prepared pointers.
	m1, m3 = e.options.Modules[0], e.options.Modules[2]

	// Non-contiguous subset (m1 and m3 match; m2 does not).
	scoped := e.forConnection("api.example.com", 443)
	if len(scoped.options.Modules) != 2 || scoped.options.Modules[0] != m1 || scoped.options.Modules[1] != m3 {
		t.Fatalf("matched modules = %v, want [m1 m3]", scoped.options.Modules)
	}
	req := httptest.NewRequest(http.MethodGet, "https://api.example.com/dup", nil)
	pr := plugin.NewRequest(req, e.options.BodyMemory)
	defer pr.Body().Close()
	resp, err := scoped.processRequest(&plugin.Exchange{Request: pr})
	if err != nil || resp == nil {
		t.Fatalf("processRequest: resp=%v err=%v", resp, err)
	}
	defer resp.Close()
	if got := pr.Head.Header.Values("X-Order"); !slices.Equal(got, []string{"m1", "m3"}) {
		t.Fatalf("header rewrite order = %v, want [m1 m3]", got)
	}
	if got := resp.Head.Header.Get("Location"); got != "https://api.example.com/from-m1" {
		t.Fatalf("URL rewrite first-match = %q, want from-m1", got)
	}

	// Single matched module (m3 only) reuses prebuilt slice.
	scopedOnlyM3 := e.forConnection("sub.example.com", 443)
	if len(scopedOnlyM3.options.Modules) != 1 || scopedOnlyM3.options.Modules[0] != m3 {
		t.Fatalf("matched modules for sub = %v, want [m3]", scopedOnlyM3.options.Modules)
	}
	// No matched module.
	scopedNone := e.forConnection("unmatched.org", 443)
	if len(scopedNone.options.Modules) != 0 || len(scopedNone.conn) != 0 {
		t.Fatalf("matched modules for unmatched = %v, want empty", scopedNone.options.Modules)
	}
}

func BenchmarkForConnectionHeaderRewrites1024(b *testing.B) {
	var mod strings.Builder
	mod.WriteString("[MITM]\nhostname = api.example.com\n[Header Rewrite]\n")
	for i := range 512 {
		fmt.Fprintf(&mod, "http-request ^https://api\\.example\\.com/v%d/ header-add X-H%d yes\n", i, i)
		fmt.Fprintf(&mod, "http-response ^https://api\\.example\\.com/v%d/ header-add X-R%d yes\n", i, i)
	}
	m, err := Parse(mod.String(), nil)
	if err != nil {
		b.Fatal(err)
	}
	budget := membuffer.NewBudget(64 << 20)
	e, err := NewEngine(EngineOptions{
		Modules: []*Module{m}, BodyMemory: budget,
		MaxBodySize: 1 << 20, MaxConcurrentScripts: 4, ScriptTimeout: time.Second,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer e.Close()

	b.ReportAllocs()
	var sink *Engine
	for b.Loop() {
		sink = e.forConnection("api.example.com", 443)
	}
	if sink == nil || len(sink.conn) != 1 {
		b.Fatalf("unexpected scoped engine: %+v", sink)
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

func BenchmarkRuntimeStoreReadNoopWrite(b *testing.B) {
	for _, persisted := range []bool{false, true} {
		name := "memory"
		var path string
		if persisted {
			name = "disk"
			path = filepath.Join(b.TempDir(), "store.json")
		}
		store, err := openRuntimeStore(path)
		if err != nil {
			b.Fatal(err)
		}
		if !store.write(b.Context(), testLocalScope, "token", "abc123", false) {
			b.Fatal("seed write failed")
		}
		b.Run(name+"/read", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if v, err := store.read(b.Context(), testLocalScope, "token"); err != nil || v != "abc123" {
					b.Fatalf("read = (%v, %v)", v, err)
				}
			}
		})
		b.Run(name+"/noop-write", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if !store.write(b.Context(), testLocalScope, "token", "abc123", false) {
					b.Fatal("noop write failed")
				}
			}
		})
		b.Run(name+"/read-parallel", func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if v, err := store.read(b.Context(), testLocalScope, "token"); err != nil || v != "abc123" {
						b.Errorf("read = (%v, %v)", v, err)
						return
					}
				}
			})
		})
	}
}
