// SPDX-License-Identifier: AGPL-3.0-only

package dnscache

import (
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
)

func TestExplainDoesNotTouchCacheLifetimeOrLRU(t *testing.T) {
	c := testCache(t, "")
	request := testRequest()
	c.StoreDNSUpstream(request, testResponse(request))
	other := request.Copy()
	other.Egress = "path/proxy"
	c.StoreDNSUpstream(other, testResponse(other))
	before := c.store.Snapshot()
	req := plugin.DNSCacheExplainRequest{Query: request.DNSRequest}
	result := c.ExplainDNSCache(t.Context(), req)
	if !result.Complete || !result.CacheHit || !strings.HasPrefix(result.Steps[0].Reason, "cache_hit") {
		t.Fatalf("%+v", result)
	}
	if c.store.Snapshot() != before {
		t.Fatal("explanation touched live cache state")
	}
	k, _ := cacheKey(request)
	entry, _ := c.store.Peek(k)
	entry.Expires = time.Now().Add(-time.Second)
	c.store.Put(k, entry, 512)
	before = c.store.Snapshot()
	result = c.ExplainDNSCache(t.Context(), req)
	if !result.Complete || result.CacheHit || result.Steps[0].Reason != "cache_expired" || c.store.Snapshot() != before {
		t.Fatal("expired peek mutated cache", result)
	}
	if result := c.ExplainDNSCache(t.Context(), plugin.DNSCacheExplainRequest{}); result.Complete || result.Steps[0].Match != "unknown" {
		t.Fatal("missing upstream reported as a miss")
	}
	pinnedReq := plugin.DNSCacheExplainRequest{Query: request.DNSRequest, Samples: plugin.NewDiagnosticSamples()}
	first := c.ExplainDNSCache(t.Context(), pinnedReq)
	entry.Expires = time.Now().Add(time.Hour)
	c.store.Put(k, entry, 512)
	second := c.ExplainDNSCache(t.Context(), pinnedReq)
	if first.Steps[0].Reason != second.Steps[0].Reason || first.CacheHit != second.CacheHit {
		t.Fatal("comparison resampled a live cache entry")
	}
}

func TestExplainKnownQuestionWithoutIdentityStaysUnknown(t *testing.T) {
	c := testCache(t, "")
	request := testRequest()
	request.Egress = ""
	if result := c.ExplainDNSCache(t.Context(), plugin.DNSCacheExplainRequest{Query: request.DNSRequest}); result.Complete || result.Steps[0].Reason != "cache_lookup_after_upstream_routing" {
		t.Fatalf("incomplete identity became a cache miss: %+v", result)
	}
}
