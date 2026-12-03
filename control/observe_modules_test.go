// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/common/stats"
	"github.com/daeuniverse/dae/config"
	"github.com/prometheus/client_golang/prometheus"
)

func TestObserveFilterMultipleRules(t *testing.T) {
	flow := &api.FlowRecord{Domain: "api.example.com", ProcessName: "curl", DestPort: 443}
	for _, tc := range []struct {
		name   string
		filter api.FlowFilter
		want   bool
	}{
		{"include all", api.FlowFilter{Search: "example", SearchTerms: []string{"CURL", "443"}}, true},
		{"include missing", api.FlowFilter{SearchTerms: []string{"example", "missing"}}, false},
		{"exclude any", api.FlowFilter{Exclude: &api.FlowFilterExclude{Search: "other", SearchTerms: []string{"curl"}}}, false},
		{"exclude path all", api.FlowFilter{ExcludePaths: []api.FlowFilterExclude{{Search: "example", SearchTerms: []string{"curl"}}}}, false},
		{"exclude path partial", api.FlowFilter{ExcludePaths: []api.FlowFilterExclude{{Search: "example", SearchTerms: []string{"other"}}}}, true},
		{"expression conjunction", api.FlowFilter{Expr: "pname(curl) || dport(80)", Expressions: []string{"dport(80)"}}, false},
		{"expressions only", api.FlowFilter{Expressions: []string{"pname(curl)", "dport(443)"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := CompileFlowFilter(tc.filter)
			if err != nil || f.Empty() || !f.HasScopeConstraints() || f.Match(flow) != tc.want {
				t.Fatalf("filter %v: expected scoped match %v, got %v, error %v", tc.filter, tc.want, f, err)
			}
		})
	}
	f, err := CompileFlowFilter(api.FlowFilter{Expr: "dport(443)", Expressions: []string{"method(POST)", "status(503)"}})
	if err != nil || !f.HasL7Predicates() {
		t.Fatalf("additional L7 predicates must load correlated exchanges: %v", err)
	}
	exchanges := []flowL7Evidence{{Method: "POST", Status: 200}, {Method: "GET", Status: 503}}
	if f.matchWithExchangesAt(flow, exchanges, time.Now()) {
		t.Fatal("two exchanges must not jointly satisfy an AND predicate")
	}
	exchanges[1].Method = "POST"
	if !f.matchWithExchangesAt(flow, exchanges, time.Now()) {
		t.Fatal("an exchange satisfying all predicates should match")
	}
	_, err = CompileFlowFilter(api.FlowFilter{Expressions: []string{"dport(443)", "method("}})
	if err == nil || !strings.Contains(err.Error(), "filter.expressions[1]") {
		t.Fatalf("invalid additional expression should identify its index: %v", err)
	}
}

func TestObserveFilterStructuredAndDSL(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	flow := &api.FlowRecord{
		ID:            "flow-1",
		FlowID:        1,
		State:         "active",
		Datapath:      "userspace",
		Verdict:       "proxy",
		Protocol:      "tcp",
		IPVersion:     4,
		StartedAt:     now.Add(-10 * time.Second),
		UpdatedAt:     now,
		SourceIP:      "192.168.1.42",
		SourcePort:    51234,
		DestIP:        "1.1.1.1",
		DestPort:      443,
		Domain:        "api.cloudflare.com",
		SNI:           "api.cloudflare.com",
		MAC:           "AA:BB:CC:DD:EE:FF",
		Hostname:      "macbook",
		ProcessName:   "curl",
		Outbound:      "proxy",
		NodeID:        "node-hk-01",
		NodeName:      "hk-01",
		DestGeo:       &api.GeoLocation{CountryCode: "US", CountryName: "United States", City: "San Jose", ASN: 13335, ASOrg: "Cloudflare, Inc."},
		MITM:          true,
		L7Protocol:    "h2",
		UploadBytes:   1024,
		DownloadBytes: 4096,
	}
	l7 := &api.L7Exchange{
		ID:            "ex-1",
		FlowID:        1,
		StartedAt:     now,
		Protocol:      "HTTP/2.0",
		Kind:          "http",
		Method:        "POST",
		Host:          "api.cloudflare.com",
		Path:          "/v1/items",
		Status:        503,
		PluginMutated: true,
		Upstream:      &api.L7Upstream{Outbound: "proxy"},
	}
	detail := &api.L7ExchangeDetail{
		Exchange: *l7,
		PluginSteps: []api.L7PluginStep{
			{InstanceID: "surge-1", Type: "surge", Action: "rewrite"},
		},
	}

	// Structured FlowFilter matching all fields.
	cf, err := CompileFlowFilter(api.FlowFilter{
		Verdicts:    []string{"PROXY"},
		Datapaths:   []string{"userspace"},
		Protocols:   []string{"tcp"},
		Outbounds:   []string{"proxy"},
		Nodes:       []string{"hk-01"},
		MACs:        []string{"aa-bb-cc-dd-ee-ff"},
		SourceIPs:   []string{"192.168.1.0/24"},
		DestIPs:     []string{"1.1.1.0/24"},
		Ports:       []int{443},
		Domains:     []string{"suffix:cloudflare.com"},
		Processes:   []string{"curl"},
		Countries:   []string{"us"},
		ASNs:        []uint32{13335},
		L7Protocols: []string{"http2"},
		ActiveOnly:  true,
		MITMOnly:    true,
		Search:      "san jose",
		Since:       now.Add(-time.Minute),
		Until:       now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("CompileFlowFilter failed: %v", err)
	}
	if !cf.Match(flow) {
		t.Fatal("expected structured FlowFilter to match flow")
	}

	// Complex DSL expression with precedence, negation, ranges, and L7 predicates.
	exprCases := []struct {
		expr string
		want bool
	}{
		{`domain(cloudflare.com) && dport(80, 443) && country(US) && asn(AS13335)`, true},
		{`(verdict(direct) || verdict(proxy)) && !datapath(kernel) && node("hk-01")`, true},
		{`sip(192.168.1.0/24) && dip(1.1.1.1) && sport(50000-60000) && l4proto(tcp) && mac(aa:bb:cc:dd:ee:ff) && pname(curl) && outbound(proxy)`, true},
		{`l7(h2) && status(500-599) && method(POST)`, true},
		{`status(200-299) || method(GET)`, false},
		{`!country(CN) && !verdict(block)`, true},
		{`domain(full:cloudflare.com)`, false},
		{`domain(full:api.cloudflare.com) && domain(keyword:cloud)`, true},
	}
	for _, tc := range exprCases {
		f, err := CompileFlowFilter(api.FlowFilter{Expr: tc.expr})
		if err != nil {
			t.Fatalf("CompileFlowFilter(%q) error: %v", tc.expr, err)
		}
		if got := f.MatchWithL7(flow, l7); got != tc.want {
			t.Fatalf("expr %q = %v, want %v", tc.expr, got, tc.want)
		}
	}

	// Invalid DSL expressions must fail with descriptive errors.
	for _, bad := range []string{
		`unknown(foo)`,
		`dport()`,
		`dport(99999)`,
		`dip(not-an-ip)`,
		`domain(a.com`,
		`verdict(proxy) &&`,
		`verdict(proxy) & country(US)`,
		`status(500-400)`,
		`domain("unterminated`,
	} {
		if _, err := CompileFlowFilter(api.FlowFilter{Expr: bad}); err == nil {
			t.Fatalf("expected error for invalid expr %q", bad)
		}
	}

	// CompiledL7Filter
	l7f, err := CompileL7Filter(api.L7Filter{
		FlowID:      1,
		Hosts:       []string{"cloudflare.com"},
		Methods:     []string{"post"},
		StatusMin:   500,
		StatusMax:   599,
		Protocols:   []string{"h2"},
		Outbounds:   []string{"proxy"},
		Plugins:     []string{"surge-1"},
		MutatedOnly: true,
		Search:      "/v1/items",
	})
	if err != nil {
		t.Fatalf("CompileL7Filter failed: %v", err)
	}
	if !l7f.Match(l7, detail) {
		t.Fatal("expected L7Filter to match exchange")
	}
	l7fMiss, _ := CompileL7Filter(api.L7Filter{Plugins: []string{"other-plugin"}})
	if l7fMiss.Match(l7, detail) {
		t.Fatal("expected L7Filter plugin mismatch")
	}
}

// Minimal self-written 24-bit MMDB writer for ObserveGeoManager tests.
func writeObserveTestMMDB(t testing.TB, dir, name, dbType string, cidrs []string, records [][]byte) string {
	t.Helper()
	nodes := [][2]int{{-1, -1}}
	for idx, raw := range cidrs {
		prefix := netip.MustParsePrefix(raw)
		ip := prefix.Addr().As16()
		start, bits := 96, prefix.Bits()
		node := 0
		for bit := range bits {
			side := int(ip[(start+bit)/8] >> (7 - (start+bit)%8) & 1)
			if bit == bits-1 {
				nodes[node][side] = -2 - idx
				break
			}
			next := nodes[node][side]
			if next < 0 {
				next = len(nodes)
				nodes[node][side] = next
				nodes = append(nodes, [2]int{-1, -1})
			}
			node = next
		}
	}
	var data []byte
	offsets := make([]int, len(records))
	for i, rec := range records {
		offsets[i] = len(data)
		data = append(data, rec...)
	}
	var content []byte
	for _, node := range nodes {
		for _, ptr := range node {
			if ptr == -1 {
				ptr = len(nodes)
			} else if ptr < -1 {
				ptr = len(nodes) + 16 + offsets[-2-ptr]
			}
			content = append(content, byte(ptr>>16), byte(ptr>>8), byte(ptr))
		}
	}
	content = append(content, make([]byte, 16)...)
	content = append(content, data...)
	content = append(content, []byte("\xab\xcd\xefMaxMind.com")...)
	content = append(content, obsMMDBMap(
		"binary_format_major_version", obsMMDBUint(2),
		"binary_format_minor_version", obsMMDBUint(0),
		"database_type", obsMMDBStr(dbType),
		"build_epoch", obsMMDBUint(1700000123),
		"ip_version", obsMMDBUint(4),
		"record_size", obsMMDBUint(24),
		"node_count", obsMMDBUint(len(nodes)),
	)...)
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func obsMMDBStr(s string) []byte {
	n := len(s)
	if n < 29 {
		return append([]byte{0x40 | byte(n)}, s...)
	}
	if n < 285 {
		return append([]byte{0x40 | 29, byte(n - 29)}, s...)
	}
	panic("test string too long")
}
func obsMMDBUint(n int) []byte { return binary.BigEndian.AppendUint32([]byte{0xc4}, uint32(n)) }
func obsMMDBFloat64(v float64) []byte {
	return binary.BigEndian.AppendUint64([]byte{0x68}, math.Float64bits(v))
}
func obsMMDBMap(pairs ...any) []byte {
	out := []byte{0xe0 | byte(len(pairs)/2)}
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, obsMMDBStr(pairs[i].(string))...)
		out = append(out, pairs[i+1].([]byte)...)
	}
	return out
}

func TestObserveGeoRefreshesNodeWhenDatabaseAndDNSBecomeReady(t *testing.T) {
	var attempts atomic.Int32
	ip := netip.MustParseAddr("192.0.2.8")
	mgr, err := NewObserveGeoManager(config.ObservabilityGeoIP{}, nil,
		WithObserveGeoResolveInterval(0),
		func(m *ObserveGeoManager) { m.errBackoff = time.Millisecond },
		WithObserveGeoLookupIP(func(_ context.Context, _ string) ([]netip.Addr, error) {
			if attempts.Add(1) == 1 {
				return nil, fmt.Errorf("temporary DNS failure")
			}
			return []netip.Addr{ip}, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	mgr.SyncNodes([]ObserveNodeEndpoint{
		{NodeID: "literal", Address: ip.String()},
		{NodeID: "host", Address: "node.example"},
	})
	if loc := mgr.NodeLocation("literal"); loc != nil {
		t.Fatalf("missing database reported location %+v", loc)
	}
	path := writeObserveTestMMDB(t, t.TempDir(), "geoip.mmdb", "country", []string{"192.0.2.0/24"},
		[][]byte{obsMMDBMap("country", obsMMDBMap("iso_code", obsMMDBStr("JP")))})
	if err := mgr.engine.Reload(buildGeoIPConfig(config.ObservabilityGeoIP{MMDB: path}, nil)); err != nil {
		t.Fatal(err)
	}
	if loc := mgr.NodeLocation("literal"); loc == nil || loc.CountryCode != "JP" {
		t.Fatalf("literal node missed newly loaded database: %+v", loc)
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if loc := mgr.NodeLocation("host"); loc != nil && loc.CountryCode == "JP" {
			return
		}
		select {
		case <-timer.C:
			t.Fatal("hostname node did not retry after DNS error")
		case <-tick.C:
		}
	}
}

func TestObserveGeoManagerAndNodeGeoAsync(t *testing.T) {
	dir := t.TempDir()
	writeObserveTestMMDB(t, dir, "GeoLite2-City.mmdb", "GeoLite2-City",
		[]string{"192.0.2.0/24", "198.51.100.0/24"},
		[][]byte{
			obsMMDBMap("country", obsMMDBMap("iso_code", obsMMDBStr("HK")), "city", obsMMDBMap("names", obsMMDBMap("en", obsMMDBStr("Hong Kong")))),
			obsMMDBMap("country", obsMMDBMap("iso_code", obsMMDBStr("JP")), "city", obsMMDBMap("names", obsMMDBMap("en", obsMMDBStr("Tokyo")))),
		},
	)
	writeObserveTestMMDB(t, dir, "GeoLite2-ASN.mmdb", "GeoLite2-ASN",
		[]string{"192.0.2.0/24"},
		[][]byte{
			obsMMDBMap("autonomous_system_number", obsMMDBUint(45102), "autonomous_system_organization", obsMMDBStr("Alibaba")),
		},
	)

	var dnsCalls atomic.Int32
	mgr, err := NewObserveGeoManager(
		config.ObservabilityGeoIP{AutoDiscover: true},
		assets.NewLocationFinder([]string{dir}),
		WithObserveGeoResolveInterval(0),
		WithObserveGeoLookupIP(func(_ context.Context, host string) ([]netip.Addr, error) {
			dnsCalls.Add(1)
			if host == "jp.example.test" {
				return []netip.Addr{netip.MustParseAddr("198.51.100.8")}, nil
			}
			return nil, fmt.Errorf("unknown host %s", host)
		}),
	)
	if err != nil {
		t.Fatalf("NewObserveGeoManager failed: %v", err)
	}
	defer mgr.Close()

	capInfo := mgr.Capability()
	if !capInfo.Available || capInfo.Source != "mmdb" || !capInfo.HasCity || !capInfo.HasASN || capInfo.BuildEpoch != 1700000123 {
		t.Fatalf("unexpected geo capability: %+v", capInfo)
	}

	loc := mgr.LookupIPString("192.0.2.9")
	if loc == nil || loc.CountryCode != "HK" || loc.City != "Hong Kong" || loc.ASN != 45102 {
		t.Fatalf("LookupIPString = %+v", loc)
	}

	mgr.SyncNodes([]ObserveNodeEndpoint{
		{NodeID: "n1", NodeName: "hk-literal", Outbound: "proxy", Address: "192.0.2.10:443"},
		{NodeID: "n2", NodeName: "jp-host", Outbound: "proxy", Address: "jp.example.test:443"},
	})
	// Literal IP is resolved immediately without waiting on DNS.
	if n1 := mgr.NodeLocation("n1"); n1 == nil || n1.CountryCode != "HK" {
		t.Fatalf("literal node location = %+v", n1)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := mgr.WaitNodeGeo(ctx); err != nil {
		t.Fatalf("WaitNodeGeo failed: %v", err)
	}
	if n2 := mgr.NodeLocation("n2"); n2 == nil || n2.CountryCode != "JP" || n2.City != "Tokyo" {
		t.Fatalf("async hostname node location = %+v", n2)
	}
	if got := dnsCalls.Load(); got != 1 {
		t.Fatalf("expected 1 DNS call, got %d", got)
	}
	// Re-syncing within TTL uses cached entry without another DNS call.
	mgr.SyncNodes([]ObserveNodeEndpoint{
		{NodeID: "n1", NodeName: "hk-literal", Outbound: "proxy", Address: "192.0.2.10:443"},
		{NodeID: "n2", NodeName: "jp-host", Outbound: "proxy", Address: "jp.example.test:443"},
	})
	if err := mgr.WaitNodeGeo(ctx); err != nil {
		t.Fatal(err)
	}
	if got := dnsCalls.Load(); got != 1 {
		t.Fatalf("cached node triggered extra DNS call: %d", got)
	}
	locs := mgr.NodeLocations()
	if len(locs) != 2 || locs[0].ResolvedIP != "192.0.2.10" || locs[1].ResolvedIP != "198.51.100.8" {
		t.Fatalf("NodeLocations = %+v", locs)
	}
}

func TestObserveInboundDeviceAndTrafficArcs(t *testing.T) {
	now := time.Now()
	agg := NewObserveStatsAggregator(stats.DefaultStore)
	defer agg.Close()
	agg.SetRouterOriginLocation(&api.GeoLocation{CountryCode: "CN", Latitude: 30, Longitude: 100})
	peerGeo := &api.GeoLocation{CountryCode: "US", Latitude: 40, Longitude: -100}
	outbound := &api.FlowRecord{FlowID: 1, SourceIP: "192.168.1.20", DestIP: "203.0.113.10", DestGeo: peerGeo,
		State: "active", Verdict: "direct", StartedAt: now, UpdatedAt: now, UploadBytes: 100, DownloadBytes: 200}
	forwarded := &api.FlowRecord{FlowID: 2, SourceIP: "203.0.113.10", DestIP: "192.168.1.50", DestGeo: peerGeo,
		Direction: "inbound", Origin: "wan", EgressIfIndex: 3, State: "active", Verdict: "direct", StartedAt: now, UpdatedAt: now, UploadBytes: 300, DownloadBytes: 400}
	local := &api.FlowRecord{FlowID: 3, SourceIP: forwarded.SourceIP, DestIP: "192.168.1.1", DestGeo: peerGeo,
		Direction: "inbound", Origin: "wan", State: "active", Verdict: "direct", StartedAt: now, UpdatedAt: now, UploadBytes: 30, DownloadBytes: 40}
	filter, err := CompileFlowFilter(api.FlowFilter{DeviceIDs: []string{forwarded.DestIP}})
	if err != nil {
		t.Fatal(err)
	}
	if !filter.MatchFlowWithStore(forwarded, nil) || filter.MatchFlowWithStore(local, nil) || filter.MatchFlowWithStore(outbound, nil) {
		t.Fatal("device filter did not match only the forwarded LAN destination")
	}
	filter, err = CompileFlowFilter(api.FlowFilter{DeviceIDs: []string{forwarded.SourceIP, local.DestIP}})
	if err != nil {
		t.Fatal(err)
	}
	if filter.MatchFlowWithStore(forwarded, nil) || filter.MatchFlowWithStore(local, nil) {
		t.Fatal("device filter matched a WAN peer or router-local destination")
	}
	result, err := agg.BuildStats(api.ObserveStatsRequest{Window: "all"}, []*api.FlowRecord{outbound, forwarded, local}, nil, nil, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if result.Summary.ActiveDevices != 2 || len(result.TopDevices) != 2 || result.TopDevices[0].Key != forwarded.DestIP || result.TopDevices[1].Key != outbound.SourceIP {
		t.Fatalf("device ranking included non-device endpoints: %+v", result.TopDevices)
	}
	if len(result.Arcs) != 2 {
		t.Fatalf("expected one arc for each direction, got %+v", result.Arcs)
	}
	in, out := result.Arcs[0], result.Arcs[1]
	if in.Direction != "inbound" || in.SourceCountry != "US" || in.SourceLat != 40 || in.SourceLon != -100 ||
		in.DestCountry != "CN" || in.DestLat != 30 || in.DestLon != 100 || in.UploadBytes != 330 || in.DownloadBytes != 440 || in.Flows != 2 ||
		out.Direction != "outbound" || out.SourceCountry != "CN" || out.DestCountry != "US" || out.Flows != 1 {
		t.Fatalf("arc endpoints or counters disagree with direction: inbound=%+v outbound=%+v", in, out)
	}
}

func TestObserveGeoDistinctPlacesWithTheSameCityName(t *testing.T) {
	now := time.Now()
	agg := NewObserveStatsAggregator(stats.DefaultStore)
	defer agg.Close()
	agg.SetRouterOriginLocation(new(api.GeoLocation{CountryCode: "CN", Latitude: 31.23, Longitude: 121.47}))
	flows := []*api.FlowRecord{
		{FlowID: 1, State: "active", Verdict: "direct", StartedAt: now, UpdatedAt: now,
			DestGeo: new(api.GeoLocation{CountryCode: "US", City: "Springfield", Latitude: 39.78, Longitude: -89.65})},
		{FlowID: 2, State: "active", Verdict: "direct", StartedAt: now, UpdatedAt: now,
			DestGeo: new(api.GeoLocation{CountryCode: "US", City: "Springfield", Latitude: 42.10, Longitude: -72.59})},
	}
	got, err := agg.BuildStats(api.ObserveStatsRequest{Window: "all"}, flows, nil, nil, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Geo) != 1 || len(got.Geo[0].Cities) != 2 || len(got.Arcs) != 2 {
		t.Fatalf("want two cities and two arcs, got geo=%+v arcs=%+v", got.Geo, got.Arcs)
	}
}

func TestObserveGeoCityAndMultiTargetAggregation(t *testing.T) {
	now := time.Now()
	agg := NewObserveStatsAggregator(stats.DefaultStore)
	defer agg.Close()
	agg.SetRouterOriginLocation(&api.GeoLocation{
		CountryCode: "CN",
		CountryName: "China",
		City:        "Shanghai",
		Latitude:    31.2304,
		Longitude:   121.4737,
	})

	hkNodeGeo := &api.GeoLocation{
		CountryCode: "HK",
		CountryName: "Hong Kong",
		City:        "Central",
		Latitude:    22.2819,
		Longitude:   114.1589,
	}

	flows := []*api.FlowRecord{
		// US / San Jose — two distinct targets via same proxy node.
		{
			FlowID: 1, State: "active", Verdict: "proxy", Outbound: "proxy",
			NodeID: "n-hk", NodeName: "hk-01", NodeGeo: hkNodeGeo,
			Domain: "api.github.com.", DestIP: "140.82.112.6",
			DestGeo:   &api.GeoLocation{CountryCode: "US", CountryName: "United States", City: "San Jose", Latitude: 37.3382, Longitude: -121.8863},
			StartedAt: now, UpdatedAt: now, UploadBytes: 1000, DownloadBytes: 9000,
		},
		{
			FlowID: 2, State: "closed", Verdict: "proxy", Outbound: "proxy",
			NodeID: "n-hk", NodeName: "hk-01", NodeGeo: hkNodeGeo,
			SNI: "objects.githubusercontent.com", DestIP: "185.199.108.133",
			DestGeo:   &api.GeoLocation{CountryCode: "US", CountryName: "United States", City: "San Jose", Latitude: 37.3390, Longitude: -121.8900},
			StartedAt: now, UpdatedAt: now, UploadBytes: 500, DownloadBytes: 2500,
		},
		// US / Ashburn — distinct city in the same country via the same proxy node.
		{
			FlowID: 3, State: "active", Verdict: "proxy", Outbound: "proxy",
			NodeID: "n-hk", NodeName: "hk-01", NodeGeo: hkNodeGeo,
			Domain: "s3.amazonaws.com", DestIP: "52.216.10.1",
			DestGeo:   &api.GeoLocation{CountryCode: "US", CountryName: "United States", City: "Ashburn", Latitude: 39.0438, Longitude: -77.4874},
			StartedAt: now, UpdatedAt: now, UploadBytes: 200, DownloadBytes: 4800,
		},
		// US / Seattle — inbound flow without domain (should attribute remote SourceIP and swap SourceCity/DestCity).
		{
			FlowID: 4, State: "active", Direction: "inbound", Origin: "wan", Verdict: "direct",
			SourceIP: "203.0.113.42", DestIP: "192.168.1.50",
			DestGeo:   &api.GeoLocation{CountryCode: "US", CountryName: "United States", City: "Seattle", Latitude: 47.6062, Longitude: -122.3321},
			StartedAt: now, UpdatedAt: now, UploadBytes: 100, DownloadBytes: 900,
		},
		// JP — unnamed distinct coordinates (quantized 0.1 deg) should still split into distinct cities & arcs.
		{
			FlowID: 5, State: "active", Verdict: "direct",
			Domain: "edge-east.example.jp", DestIP: "198.51.100.1",
			DestGeo:   &api.GeoLocation{CountryCode: "JP", Latitude: 35.68, Longitude: 139.76},
			StartedAt: now, UpdatedAt: now, UploadBytes: 300, DownloadBytes: 700,
		},
		{
			FlowID: 6, State: "active", Verdict: "direct",
			Domain: "edge-west.example.jp", DestIP: "198.51.100.2",
			DestGeo:   &api.GeoLocation{CountryCode: "JP", Latitude: 34.69, Longitude: 135.50},
			StartedAt: now, UpdatedAt: now, UploadBytes: 100, DownloadBytes: 200,
		},
	}

	// DE — country-only DB (no City, centroid/zero coords) with 7 distinct targets -> no Cities, TargetCount=7, TopTargets capped at 5.
	for i := range 7 {
		flows = append(flows, &api.FlowRecord{
			FlowID: uint64(100 + i), State: "closed", Verdict: "direct",
			Domain:    "svc-" + string(rune('a'+i)) + ".de.example",
			DestIP:    "192.0.2." + string(rune('1'+i)),
			DestGeo:   &api.GeoLocation{CountryCode: "DE"},
			StartedAt: now, UpdatedAt: now,
			UploadBytes: uint64(100 * (i + 1)), DownloadBytes: uint64(200 * (i + 1)),
		})
	}

	// GB — 20 distinct named cities -> Cities capped at maxObserveGeoCities (16).
	for i := range 20 {
		flows = append(flows, &api.FlowRecord{
			FlowID: uint64(200 + i), State: "closed", Verdict: "direct",
			DestIP: "198.51.100.50",
			DestGeo: &api.GeoLocation{
				CountryCode: "GB",
				City:        "City-" + string(rune('A'+i)),
				Latitude:    51.0 + float64(i)*0.2,
				Longitude:   -1.0 - float64(i)*0.1,
			},
			StartedAt: now, UpdatedAt: now,
			UploadBytes: uint64(10 * (i + 1)), DownloadBytes: uint64(20 * (i + 1)),
		})
	}

	resp, err := agg.BuildStats(api.ObserveStatsRequest{Window: "all"}, flows, nil, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildStats failed: %v", err)
	}

	geoByCC := make(map[string]api.ObserveGeoStat, len(resp.Geo))
	for _, g := range resp.Geo {
		geoByCC[g.CountryCode] = g
	}

	// 1. Verify US city-level breakdown and multi-target attribution.
	us := geoByCC["US"]
	if us.TargetCount != 4 || len(us.TopTargets) != 4 {
		t.Fatalf("expected 4 distinct US targets, got count=%d top=%+v", us.TargetCount, us.TopTargets)
	}
	if us.TopTargets[0].Label != "api.github.com" || us.TopTargets[0].Bytes != 10000 || us.TopTargets[0].Verdict != "proxy" {
		t.Fatalf("unexpected US top target[0]: %+v", us.TopTargets[0])
	}
	if len(us.Cities) != 3 {
		t.Fatalf("expected 3 US cities (San Jose, Ashburn, Seattle), got %+v", us.Cities)
	}
	if us.Cities[0].City != "San Jose" || us.Cities[0].TargetCount != 2 || len(us.Cities[0].TopTargets) != 2 || us.Cities[0].Latitude != 37.3382 {
		t.Fatalf("unexpected US top city[0]: %+v", us.Cities[0])
	}
	if us.Cities[1].City != "Ashburn" || us.Cities[1].TargetCount != 1 || us.Cities[1].Latitude != 39.0438 {
		t.Fatalf("unexpected US city[1]: %+v", us.Cities[1])
	}
	if us.Cities[2].City != "Seattle" || us.Cities[2].TargetCount != 1 || us.Cities[2].TopTargets[0].Label != "203.0.113.42" {
		t.Fatalf("unexpected US inbound city[2]: %+v", us.Cities[2])
	}

	// 2. Verify DE country-only DB omits Cities while exposing TargetCount=7 and TopTargets capped at 5.
	de := geoByCC["DE"]
	if len(de.Cities) != 0 {
		t.Fatalf("expected no cities for country-only DE geo, got %+v", de.Cities)
	}
	if de.TargetCount != 7 || len(de.TopTargets) != maxObserveGeoTargets {
		t.Fatalf("expected DE target_count=7 and top_targets=%d, got count=%d len=%d", maxObserveGeoTargets, de.TargetCount, len(de.TopTargets))
	}
	if de.TopTargets[0].Label != "svc-g.de.example" || de.TopTargets[0].Bytes != 2100 {
		t.Fatalf("expected highest-byte DE target first, got %+v", de.TopTargets[0])
	}

	// 3. Verify JP unnamed distinct coordinates split into 2 city entries and 2 distinct arcs.
	jp := geoByCC["JP"]
	if len(jp.Cities) != 2 || jp.Cities[0].Latitude != 35.68 || jp.Cities[1].Latitude != 34.69 {
		t.Fatalf("expected 2 quantized JP locations, got %+v", jp.Cities)
	}

	// 4. Verify GB cities are bounded at maxObserveGeoCities.
	gb := geoByCC["GB"]
	if len(gb.Cities) != maxObserveGeoCities || gb.Cities[0].City != "City-T" {
		t.Fatalf("expected GB cities capped at %d with highest-byte city first, got len=%d first=%+v", maxObserveGeoCities, len(gb.Cities), gb.Cities[0])
	}

	// 5. Verify US produces 3 distinct city arcs (San Jose proxy, Ashburn proxy, Seattle inbound) with city names & targets.
	var usArcs []api.ObserveTrafficArc
	var deArcs []api.ObserveTrafficArc
	for _, arc := range resp.Arcs {
		if arc.DestCountry == "US" || arc.SourceCountry == "US" {
			usArcs = append(usArcs, arc)
		}
		if arc.DestCountry == "DE" {
			deArcs = append(deArcs, arc)
		}
	}
	if len(usArcs) != 3 {
		t.Fatalf("expected 3 distinct US city arcs, got %d: %+v", len(usArcs), usArcs)
	}
	if usArcs[0].SourceCity != "Shanghai" || usArcs[0].ViaCity != "Central" || usArcs[0].DestCity != "San Jose" ||
		usArcs[0].DestLat != 37.3382 || usArcs[0].TargetCount != 2 || len(usArcs[0].TopTargets) != 2 {
		t.Fatalf("unexpected US San Jose proxy arc: %+v", usArcs[0])
	}
	if usArcs[1].DestCity != "Ashburn" || usArcs[1].DestLat != 39.0438 || usArcs[1].TargetCount != 1 {
		t.Fatalf("unexpected US Ashburn proxy arc: %+v", usArcs[1])
	}
	if usArcs[2].Direction != "inbound" || usArcs[2].SourceCity != "Seattle" || usArcs[2].DestCity != "Shanghai" ||
		usArcs[2].SourceLat != 47.6062 || usArcs[2].TargetCount != 1 || usArcs[2].TopTargets[0].Label != "203.0.113.42" {
		t.Fatalf("unexpected US Seattle inbound arc: %+v", usArcs[2])
	}
	if len(deArcs) != 1 || deArcs[0].DestCity != "" || deArcs[0].TargetCount != 7 || len(deArcs[0].TopTargets) != maxObserveGeoTargets {
		t.Fatalf("expected single country-level DE arc with 7 targets (top 5), got %+v", deArcs)
	}
}

func TestObserveStatsAggregatorMultiWindowAndArcs(t *testing.T) {
	store := stats.DefaultStore
	agg := NewObserveStatsAggregator(store)
	defer agg.Close()
	agg.SetRouterOriginLocation(&api.GeoLocation{CountryCode: "CN", Latitude: 31.2304, Longitude: 121.4737})

	base := time.Now().Truncate(10 * time.Second)
	var seenStoreWindows []string
	agg.trafficSeriesFn = func(window string, now time.Time) (api.TrafficSeriesResponse, error) {
		seenStoreWindows = append(seenStoreWindows, window)
		win, _, stepSec, err := api.NormalizeTrafficWindow(window)
		if err != nil {
			return api.TrafficSeriesResponse{}, err
		}
		step := time.Duration(stepSec) * time.Second
		return api.TrafficSeriesResponse{
			Schema:      api.TrafficSeriesSchemaVersion,
			Window:      win,
			StepSeconds: stepSec,
			ObservedAt:  now,
			Series: []api.TrafficSeriesPoint{
				{
					Timestamp: base.Add(-step).Truncate(step),
					UploadBPS: 200, DownloadBPS: 300,
					DirectUploadBPS: 70, DirectDownloadBPS: 100,
					ProxyUploadBPS: 130, ProxyDownloadBPS: 200,
					ActiveConnections: 5,
				},
				{
					Timestamp: base.Truncate(step),
					UploadBPS: 500, DownloadBPS: 600,
					DirectUploadBPS: 200, DirectDownloadBPS: 200,
					ProxyUploadBPS: 300, ProxyDownloadBPS: 400,
					ActiveConnections: 4,
				},
			},
		}, nil
	}

	proxyFlow := &api.FlowRecord{
		FlowID: 101, State: "active", Verdict: "proxy", Datapath: "userspace", Protocol: "tcp",
		StartedAt: base.Add(-5 * time.Second), UpdatedAt: base,
		SourceIP: "192.168.1.10", MAC: "aa:bb:cc:dd:ee:01", Hostname: "laptop",
		DestIP: "1.1.1.1", DestPort: 443, Domain: "example.com",
		Outbound: "proxy", NodeID: "n-hk", NodeName: "hk-01",
		DestGeo:     &api.GeoLocation{CountryCode: "US", CountryName: "United States", Latitude: 37.77, Longitude: -122.41},
		NodeGeo:     &api.GeoLocation{CountryCode: "HK", CountryName: "Hong Kong", Latitude: 22.31, Longitude: 114.16},
		UploadBytes: 2000, DownloadBytes: 8000,
	}
	directFlow := &api.FlowRecord{
		FlowID: 102, State: "closed", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
		StartedAt: base.Add(-3 * time.Second), UpdatedAt: base,
		SourceIP: "192.168.1.11", MAC: "aa:bb:cc:dd:ee:02", ProcessName: "curl",
		DestIP: "223.5.5.5", DestPort: 443, Domain: "alidns.com",
		Outbound:    "direct",
		DestGeo:     &api.GeoLocation{CountryCode: "CN", CountryName: "China", Latitude: 35.86, Longitude: 104.19},
		UploadBytes: 500, DownloadBytes: 1500,
	}

	agg.RecordFlowOpen(proxyFlow)
	agg.RecordFlowDelta(proxyFlow, 2000, 8000)
	agg.RecordFlowOpen(directFlow)
	agg.RecordFlowClose(directFlow, 500, 1500)

	// Verify Prometheus export of dae_geo_traffic_bytes_total on stats.DefaultStore.
	reg := prometheus.NewRegistry()
	reg.MustRegister(store)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	foundGeoProm := false
	for _, fam := range families {
		if fam.GetName() == "dae_geo_traffic_bytes_total" && len(fam.GetMetric()) >= 2 {
			foundGeoProm = true
		}
	}
	if !foundGeoProm {
		t.Fatal("dae_geo_traffic_bytes_total not exported by stats.DefaultStore")
	}

	resp15m, err := agg.BuildStats(
		api.ObserveStatsRequest{Window: "15m", TopK: 5},
		[]*api.FlowRecord{proxyFlow},
		[]*api.FlowRecord{directFlow},
		[]api.NodeGeo{{NodeID: "n-hk", NodeName: "hk-01", Outbound: "proxy", Location: *proxyFlow.NodeGeo}},
		7, base,
	)
	if err != nil {
		t.Fatalf("BuildStats(15m) failed: %v", err)
	}
	if resp15m.StepSeconds != 10 || len(resp15m.Series) != 2 || resp15m.SeriesScoped {
		t.Fatalf("unexpected 15m series: step=%d len=%d scoped=%v", resp15m.StepSeconds, len(resp15m.Series), resp15m.SeriesScoped)
	}
	if resp15m.Series[0].NewFlows != 2 {
		t.Fatalf("expected lightweight flow-open overlay count 2 on bucket[0], got %+v", resp15m.Series)
	}
	if resp15m.Summary.TotalFlows != 2 || resp15m.Summary.ActiveConnections != 1 || resp15m.Summary.Countries != 2 {
		t.Fatalf("unexpected summary: %+v", resp15m.Summary)
	}
	if len(resp15m.Geo) != 2 || resp15m.Geo[0].CountryCode != "US" || resp15m.Geo[0].DownloadBytes != 8000 {
		t.Fatalf("unexpected Geo breakdown: %+v", resp15m.Geo)
	}
	// Verify World Map Router -> Proxy Node -> Destination arc!
	if len(resp15m.Arcs) != 2 {
		t.Fatalf("expected 2 traffic arcs, got %d: %+v", len(resp15m.Arcs), resp15m.Arcs)
	}
	if resp15m.Arcs[0].SourceCountry != "CN" || resp15m.Arcs[0].ViaNodeName != "hk-01" || resp15m.Arcs[0].ViaCountry != "HK" || resp15m.Arcs[0].DestCountry != "US" {
		t.Fatalf("unexpected proxy traffic arc: %+v", resp15m.Arcs[0])
	}
	if len(resp15m.TopDomains) != 2 || resp15m.TopDomains[0].Key != "example.com" {
		t.Fatalf("unexpected TopDomains: %+v", resp15m.TopDomains)
	}

	// Verify 1h, 24h, and "all" (mapped to 24h store rollup) windows work, and invalid window returns error.
	for _, w := range []string{"1h", "24h", "all"} {
		r, err := agg.BuildStats(api.ObserveStatsRequest{Window: w}, nil, nil, nil, 7, base)
		if err != nil || len(r.Series) == 0 || r.SeriesScoped {
			t.Fatalf("window %s failed: len=%d scoped=%v err=%v", w, len(r.Series), r.SeriesScoped, err)
		}
	}
	if got := seenStoreWindows[len(seenStoreWindows)-2:]; got[0] != api.TrafficWindow24h || got[1] != api.TrafficWindow1m {
		t.Fatalf("window=all delegated to %v, want 24h series and latest 1m sample", got)
	}
	if _, err := agg.BuildStats(api.ObserveStatsRequest{Window: "7d"}, nil, nil, nil, 7, base); err == nil {
		t.Fatal("expected invalid window error")
	}

	// Verify 1m window delegates to stats.Store directly when trafficSeriesFn is nil.
	agg.trafficSeriesFn = nil
	path := stats.Path{NodeID: "n-hk", Outbound: "proxy", Dialer: "hk-01", Network: common.NetworkTCP4}
	c := store.OpenConnection(path, false)
	c.RecordUpload(100)
	_ = c.Close()
	if _, err := agg.BuildStats(api.ObserveStatsRequest{Window: "1m"}, []*api.FlowRecord{proxyFlow}, nil, nil, 7, base); err != nil {
		t.Fatalf("BuildStats(1m) failed: %v", err)
	}
}

func TestObserveTopologyDAGAndTailCollapsing(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	var flows []*api.FlowRecord
	// Create 10 distinct destinations so MaxNodes=16 (perColumn=4) forces collapsing (+7 more).
	for i := range 10 {
		flows = append(flows, &api.FlowRecord{
			FlowID:        uint64(i + 1),
			State:         "active",
			Verdict:       "proxy",
			Datapath:      "userspace",
			Protocol:      "tcp",
			StartedAt:     now.Add(-5 * time.Second),
			UpdatedAt:     now,
			SourceIP:      "192.168.1.5",
			MAC:           "aa:bb:cc:dd:ee:10",
			Hostname:      "workstation",
			DestIP:        fmt.Sprintf("198.51.100.%d", i+1),
			Domain:        fmt.Sprintf("svc-%d.example.com", i),
			Outbound:      "proxy",
			NodeID:        "node-1",
			NodeName:      "sg-01",
			Rule:          &api.FlowRuleAttribution{Policy: "default", RuleID: "r1", Expression: "domain(example.com) -> proxy"},
			UploadBytes:   uint64((10 - i) * 100),
			DownloadBytes: uint64((10 - i) * 1000),
		})
	}

	topo, err := BuildObserveTopology(api.TopologyRequest{Window: "1m", MaxNodes: 16}, flows, nil, 3, now)
	if err != nil {
		t.Fatalf("BuildObserveTopology failed: %v", err)
	}
	if topo.Schema != api.ObserveSchemaVersion || topo.Generation != 3 {
		t.Fatalf("unexpected topology header: %+v", topo)
	}

	var dstNodes []api.TopologyNode
	var collapsed *api.TopologyNode
	for i := range topo.Nodes {
		n := &topo.Nodes[i]
		if n.Column == "destination" {
			dstNodes = append(dstNodes, *n)
			if n.Kind == "collapsed" {
				collapsed = n
			}
		}
	}
	if len(dstNodes) != 4 || collapsed == nil || collapsed.CollapsedCount != 7 || collapsed.Label != "+7 more" {
		t.Fatalf("unexpected destination tail collapsing: nodes=%+v", dstNodes)
	}
	// Sum of download bytes across destination column must conserve exact total (55,000).
	var totalDown uint64
	for _, n := range dstNodes {
		totalDown += n.DownloadBytes
	}
	if totalDown != 55000 {
		t.Fatalf("destination download bytes = %d, want 55000", totalDown)
	}
	// Edges into collapsed destination must merge cleanly to 1 edge.
	collapsedEdges := 0
	for _, e := range topo.Edges {
		if e.Target == collapsed.ID {
			collapsedEdges++
			if e.TotalFlows != 7 {
				t.Fatalf("collapsed edge TotalFlows = %d, want 7", e.TotalFlows)
			}
		}
	}
	if collapsedEdges != 1 {
		t.Fatalf("expected 1 merged edge to collapsed node, got %d", collapsedEdges)
	}
}

func TestObserveL7StoreRingBudgetAndCodecDecode(t *testing.T) {
	store := NewObserveL7Store(ObserveL7StoreConfig{
		MaxExchanges:        4,
		MaxBodyBudget:       1024,
		MaxDecodedBodyBytes: 4096,
	})
	now := time.Now().Truncate(time.Second)

	// 1. Gzip-compressed JSON response -> lazily decompressed via codec.HTTPView.
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte(`{"status":"ok","msg":"hello moon"}`))
	_ = gzw.Close()

	// 2. Brotli-compressed text request.
	var brBuf bytes.Buffer
	brw := brotli.NewWriter(&brBuf)
	_, _ = brw.Write([]byte("hello brotli world"))
	_ = brw.Close()

	store.Record(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				ID: "ex-codec", FlowID: 42, StartedAt: now, Kind: "http", Protocol: "HTTP/2.0",
				Method: "POST", Host: "api.example.com", Path: "/hello", Status: 200,
				HasRequestBody: true, HasResponseBody: true,
			},
		},
		RequestBody:  &ObserveL7BodyInput{Data: brBuf.Bytes(), ContentType: "text/plain", ContentEncoding: "br", RawBytes: int64(brBuf.Len())},
		ResponseBody: &ObserveL7BodyInput{Data: gzBuf.Bytes(), ContentType: "application/json", ContentEncoding: "gzip", RawBytes: int64(gzBuf.Len())},
	})

	bodyResp, ok, err := store.GetBody(t.Context(), "ex-codec")
	if err != nil || !ok {
		t.Fatalf("GetBody(ex-codec) failed: ok=%v err=%v", ok, err)
	}
	if bodyResp.Request == nil || !bodyResp.Request.Decoded || bodyResp.Request.Encoding != "utf8" || bodyResp.Request.Data != "hello brotli world" {
		t.Fatalf("brotli request decode mismatch: %+v", bodyResp.Request)
	}
	if bodyResp.Response == nil || !bodyResp.Response.Decoded || bodyResp.Response.Encoding != "utf8" || bodyResp.Response.Data != `{"status":"ok","msg":"hello moon"}` {
		t.Fatalf("gzip response decode mismatch: %+v", bodyResp.Response)
	}

	// 3. Zip-bomb guard: gzip payload expanding to 32 KiB exceeds MaxDecodedBodyBytes (4 KiB).
	var bombBuf bytes.Buffer
	bgzw := gzip.NewWriter(&bombBuf)
	_, _ = bgzw.Write(bytes.Repeat([]byte("A"), 32768))
	_ = bgzw.Close()

	store.Record(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{ID: "ex-bomb", FlowID: 42, StartedAt: now.Add(time.Second), Kind: "http", Status: 200, HasResponseBody: true},
		},
		ResponseBody: &ObserveL7BodyInput{Data: bombBuf.Bytes(), ContentType: "text/plain", ContentEncoding: "gzip", RawBytes: int64(bombBuf.Len())},
	})
	bombResp, ok, err := store.GetBody(t.Context(), "ex-bomb")
	if err != nil || !ok {
		t.Fatalf("GetBody(ex-bomb) failed: ok=%v err=%v", ok, err)
	}
	if bombResp.Response == nil || bombResp.Response.Decoded || bombResp.Response.OmittedReason != "decoded_size_limit_exceeded" {
		t.Fatalf("zip-bomb was not capped safely: %+v", bombResp.Response)
	}

	// 4. gRPC gzip-framed body decoded via codec.GRPCDecoder.
	var grpcPayload bytes.Buffer
	ggzw := gzip.NewWriter(&grpcPayload)
	_, _ = ggzw.Write([]byte{0x0a, 0x05, 'h', 'e', 'l', 'l', 'o'})
	_ = ggzw.Close()
	grpcFrame := make([]byte, 5+grpcPayload.Len())
	grpcFrame[0] = 1 // compressed flag
	binary.BigEndian.PutUint32(grpcFrame[1:5], uint32(grpcPayload.Len()))
	copy(grpcFrame[5:], grpcPayload.Bytes())
	var httpBody bytes.Buffer
	outer := brotli.NewWriter(&httpBody)
	if _, err := outer.Write(grpcFrame); err != nil {
		t.Fatal(err)
	}
	if err := outer.Close(); err != nil {
		t.Fatal(err)
	}

	store.Record(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{ID: "ex-grpc", FlowID: 99, StartedAt: now.Add(2 * time.Second), Kind: "grpc", Status: 200, HasRequestBody: true},
			GRPC:     &api.L7GRPCInfo{Service: "moon.Test", Method: "Echo", Encoding: "identity"},
		},
		RequestBody:  &ObserveL7BodyInput{Data: grpcFrame, ContentType: "application/grpc", ContentEncoding: "identity", GRPCEncoding: "gzip", RawBytes: int64(len(grpcFrame))},
		ResponseBody: &ObserveL7BodyInput{Data: httpBody.Bytes(), ContentType: "application/grpc", ContentEncoding: "br", GRPCEncoding: "gzip", RawBytes: int64(httpBody.Len())},
	})
	grpcResp, ok, err := store.GetBody(t.Context(), "ex-grpc")
	if err != nil || !ok || grpcResp.Request == nil || !grpcResp.Request.Decoded || grpcResp.Request.Encoding != "base64" {
		t.Fatalf("gRPC decode failed: ok=%v err=%v request=%+v", ok, err, grpcResp.Request)
	}
	if grpcResp.Response == nil || !grpcResp.Response.Decoded || grpcResp.Response.Data != grpcResp.Request.Data {
		t.Fatalf("gRPC response with outer HTTP encoding = %+v", grpcResp.Response)
	}
	rawDecoded, err := base64.StdEncoding.DecodeString(grpcResp.Request.Data)
	if err != nil || !bytes.Equal(rawDecoded, []byte{0x0a, 0x05, 'h', 'e', 'l', 'l', 'o'}) {
		t.Fatalf("gRPC decoded payload = %x, err=%v", rawDecoded, err)
	}

	// 5. Query pagination & ByFlow lookup.
	q1, err := store.Query(api.L7QueryRequest{Limit: 2}, now)
	if err != nil || q1.Total != 3 || len(q1.Exchanges) != 2 || q1.Exchanges[0].ID != "ex-grpc" || q1.NextCursor == "" {
		t.Fatalf("Query page 1 = %+v, err=%v", q1, err)
	}
	q2, err := store.Query(api.L7QueryRequest{Limit: 2, Cursor: q1.NextCursor}, now)
	if err != nil || len(q2.Exchanges) != 1 || q2.Exchanges[0].ID != "ex-codec" || q2.NextCursor != "" {
		t.Fatalf("Query page 2 = %+v, err=%v", q2, err)
	}
	if byFlow := store.ByFlow(42, 10); len(byFlow) != 2 || byFlow[0].ID != "ex-bomb" {
		t.Fatalf("ByFlow(42) = %+v", byFlow)
	}

	// 6. Body budget eviction & concurrent safety under -race.
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				store.Record(ObserveL7RecordInput{
					Detail: api.L7ExchangeDetail{
						Exchange: api.L7Exchange{ID: fmt.Sprintf("c-%d-%d", id, i), FlowID: uint64(id + 1), StartedAt: now},
					},
					ResponseBody: &ObserveL7BodyInput{Data: bytes.Repeat([]byte("x"), 300), ContentType: "text/plain"},
				})
				_, _ = store.Query(api.L7QueryRequest{Limit: 5}, now)
			}
		}(g)
	}
	wg.Wait()
	_, _, used, limit := store.Stats()
	if used > limit || store.Len() > 4 {
		t.Fatalf("bounds violated: len=%d used=%d limit=%d", store.Len(), used, limit)
	}
}

func TestObserveExportTruncatedGRPCBody(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 64})
	defer hub.Close()
	for _, tc := range []struct {
		name   string
		prefix []byte
	}{
		{name: "partial first frame"},
		{name: "partial last frame", prefix: []byte{0, 0, 0, 0, 2, 'o', 'k'}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captured := make([]byte, 64<<10)
			copy(captured, tc.prefix)
			offset := len(tc.prefix)
			binary.BigEndian.PutUint32(captured[offset+1:offset+5], 128<<10)
			hub.RecordL7Exchange(ObserveL7RecordInput{
				Detail: api.L7ExchangeDetail{Exchange: api.L7Exchange{
					ID: tc.name, StartedAt: time.Now(), Kind: "grpc", HasResponseBody: true,
				}},
				ResponseBody: &ObserveL7BodyInput{
					Data: captured, Truncated: true, ContentType: "application/grpc", RawBytes: int64(offset + 5 + (128 << 10)),
				},
			})
			body, found, err := hub.L7Store.GetBody(t.Context(), tc.name)
			if err != nil || !found || body.Response == nil || !body.Response.Truncated {
				t.Fatalf("truncated preview missing: found = %v, err = %v", found, err)
			}
			if wantDecoded := offset != 0; body.Response.Decoded != wantDecoded {
				t.Fatalf("decoded = %v, want %v", body.Response.Decoded, wantDecoded)
			}
			want := captured
			if body.Response.Decoded {
				want = tc.prefix[5:]
			}
			if got, err := base64.StdEncoding.DecodeString(body.Response.Data); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("unexpected gRPC preview (%d bytes): %v", len(got), err)
			}
			for _, format := range []string{"har", "jsonl"} {
				_, _, _, err := hub.ExportL7(t.Context(), api.L7ExportRequest{
					ExchangeIDs: []string{tc.name}, Format: format, IncludeBodies: true,
				})
				if err != nil {
					t.Fatalf("%s export: %v", format, err)
				}
			}
		})
	}
}

func TestObserveL7StoreRequestHeadCompleteness(t *testing.T) {
	for _, tc := range []struct {
		name     string
		url      string
		header   string
		metadata bool
		want     bool
	}{
		{"complete", "https://example.org/?a=1", "", false, false},
		{"metadata", "", "", true, true},
		{"target truncated", "https://example.org/" + strings.Repeat("a", l7SummaryTextLimit), "", false, true},
		{"headers discarded", "https://example.org/", strings.Repeat("a", 256), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := NewObserveL7Store(ObserveL7StoreConfig{MaxBodyBudget: 128})
			input := ObserveL7RecordInput{Detail: api.L7ExchangeDetail{Exchange: api.L7Exchange{Method: "GET", URL: tc.url}}, metadataOnly: tc.metadata}
			if tc.header != "" {
				input.Detail.RequestHeaders = []api.L7Header{{Name: "X-Test", Value: tc.header}}
			}
			ex := store.Record(input)
			detail, ok := store.Get(ex.ID)
			if !ok || detail.RequestHeadIncomplete != tc.want {
				t.Fatalf("request head incomplete = %t, want %t", detail.RequestHeadIncomplete, tc.want)
			}
		})
	}
}

func TestObserveL7StoreBudgetsWebSocketPreviews(t *testing.T) {
	store := NewObserveL7Store(ObserveL7StoreConfig{MaxBodyBudget: 512})
	ex := store.Record(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{Kind: "websocket", Status: 101},
			WSFrames: []api.L7WSFrame{{Opcode: "text", Preview: strings.Repeat("a", 4096)}},
		},
	})
	detail, ok := store.Get(ex.ID)
	if !ok || len(detail.WSFrames) != 1 || !detail.WSFrames[0].Truncated || detail.WSFrames[0].Preview != "" {
		t.Fatalf("oversized preview must be omitted while preserving the frame: %+v", detail)
	}
	_, _, used, limit := store.Stats()
	if used <= 0 || used > limit {
		t.Fatalf("budget = %d/%d, want the retained frame to be charged", used, limit)
	}
}

func TestObserveGeoSanitizesURICredentialsAndResolvesMoreThan256Nodes(t *testing.T) {
	// 1. extractHost and sanitizeNodeEndpointAddress must strip credentials/secrets.
	if got := extractHost("vless://secret-uuid@proxy.example.com:443?security=reality#hk"); got != "proxy.example.com" {
		t.Fatalf("extractHost(vless URI) = %q, want proxy.example.com", got)
	}
	if got := extractHost("user:pass@relay.example.com:8443/path"); got != "relay.example.com" {
		t.Fatalf("extractHost(userinfo) = %q, want relay.example.com", got)
	}
	if got := sanitizeNodeEndpointAddress("", "trojan://super-secret-password@node.example.com:443?sni=foo#bar"); got != "node.example.com:443" {
		t.Fatalf("sanitizeNodeEndpointAddress(link) = %q, want node.example.com:443", got)
	}
	if got := sanitizeNodeEndpointAddress("ss://secret@198.51.100.1:8388", ""); got != "198.51.100.1:8388" {
		t.Fatalf("sanitizeNodeEndpointAddress(url address) = %q, want 198.51.100.1:8388", got)
	}

	// 2. ObserveGeoManager must resolve >256 hostname nodes without dropping any.
	var resolvedCount atomic.Int64
	mgr, err := NewObserveGeoManager(
		config.ObservabilityGeoIP{AutoDiscover: false},
		nil,
		WithObserveGeoResolveInterval(0),
		WithObserveGeoLookupIP(func(_ context.Context, host string) ([]netip.Addr, error) {
			if strings.Contains(host, "secret") || strings.Contains(host, "@") || strings.Contains(host, "://") {
				t.Errorf("DNS resolver received unsanitized credential string: %q", host)
			}
			resolvedCount.Add(1)
			return []netip.Addr{netip.MustParseAddr("198.51.100.42")}, nil
		}),
	)
	if err != nil {
		t.Fatalf("NewObserveGeoManager: %v", err)
	}
	defer mgr.Close()

	const totalNodes = 300
	endpoints := make([]ObserveNodeEndpoint, totalNodes)
	for i := range totalNodes {
		endpoints[i] = ObserveNodeEndpoint{
			NodeID:   fmt.Sprintf("node-%03d", i),
			NodeName: fmt.Sprintf("n-%03d", i),
			Outbound: "proxy",
			Address:  fmt.Sprintf("node-%03d.example.com:443", i),
		}
	}
	mgr.SyncNodes(endpoints)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := mgr.WaitNodeGeo(ctx); err != nil {
		t.Fatalf("WaitNodeGeo failed: %v", err)
	}
	if got := resolvedCount.Load(); got != totalNodes {
		t.Fatalf("resolved %d/%d hostname nodes", got, totalNodes)
	}
	locs := mgr.NodeLocations()
	if len(locs) != totalNodes {
		t.Fatalf("NodeLocations len = %d, want %d", len(locs), totalNodes)
	}
	for _, ng := range locs {
		if ng.ResolvedIP != "198.51.100.42" {
			t.Fatalf("node %s was not resolved: %+v", ng.NodeID, ng)
		}
	}
}

func TestObserveL7StoreDuplicateIDReplacementAndBudgetAccounting(t *testing.T) {
	store := NewObserveL7Store(ObserveL7StoreConfig{
		MaxExchanges:  4,
		MaxBodyBudget: 1000,
	})
	now := time.Now().Truncate(time.Second)

	// Generated ID must be returned when input ID is empty.
	gen := store.Record(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{FlowID: 1, StartedAt: now, Kind: "http", Method: "GET", Status: 200},
		},
	})
	if !strings.HasPrefix(gen.ID, "l7-") {
		t.Fatalf("expected generated l7-* ID, got %q", gen.ID)
	}

	// Re-recording the same ID must replace cleanly without ghost entries or budget leaks.
	store.Record(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{ID: "dup-1", FlowID: 10, StartedAt: now, Kind: "http", Status: 101},
		},
		ResponseBody: &ObserveL7BodyInput{Data: bytes.Repeat([]byte("a"), 600), ContentType: "text/plain"},
	})
	store.Record(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{ID: "dup-1", FlowID: 10, StartedAt: now.Add(time.Second), Kind: "ws", Status: 101},
		},
		ResponseBody: &ObserveL7BodyInput{Data: bytes.Repeat([]byte("b"), 500), ContentType: "text/plain"},
	})

	if store.Len() != 2 {
		t.Fatalf("Len() = %d, want 2 (gen + single dup-1)", store.Len())
	}
	q, err := store.Query(api.L7QueryRequest{Limit: 10}, now)
	if err != nil {
		t.Fatal(err)
	}
	if q.Total != 2 || len(q.Exchanges) != 2 {
		t.Fatalf("Query returned ghost duplicates: total=%d len=%d ex=%+v", q.Total, len(q.Exchanges), q.Exchanges)
	}
	if q.Exchanges[0].ID != "dup-1" || q.Exchanges[0].Kind != "ws" {
		t.Fatalf("expected updated dup-1 first, got %+v", q.Exchanges[0])
	}
	_, _, used, _ := store.Stats()
	if used != 500 {
		t.Fatalf("budgetUsed = %d, want 500", used)
	}
}

func TestObserveL7ReplacementInWrappedRing(t *testing.T) {
	s := NewObserveL7Store(ObserveL7StoreConfig{MaxExchanges: 3})
	for _, id := range []string{"A", "B", "C", "D", "C"} {
		s.Record(ObserveL7RecordInput{Detail: api.L7ExchangeDetail{Exchange: api.L7Exchange{ID: id}}})
	}
	rows, err := s.Query(api.L7QueryRequest{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows.Exchanges) != 3 || rows.Exchanges[0].ID != "C" || rows.Exchanges[1].ID != "D" || rows.Exchanges[2].ID != "B" {
		t.Fatalf("expected C, D, B after replacement, got %+v", rows.Exchanges)
	}
}

func TestObserveStatsDirectMITMClassificationAndAuthoritativeRates(t *testing.T) {
	store := stats.DefaultStore
	agg := NewObserveStatsAggregator(store)
	defer agg.Close()

	base := time.Now().Truncate(10 * time.Second)
	agg.trafficSeriesFn = func(window string, now time.Time) (api.TrafficSeriesResponse, error) {
		return api.TrafficSeriesResponse{
			Schema:      api.TrafficSeriesSchemaVersion,
			Window:      window,
			StepSeconds: 10,
			ObservedAt:  now,
			Series: []api.TrafficSeriesPoint{{
				Timestamp:         base,
				UploadBPS:         9000,
				DownloadBPS:       25000,
				ActiveConnections: 3,
			}},
		}, nil
	}

	directMITM := &api.FlowRecord{
		FlowID: 1, State: "active", Verdict: "mitm", Datapath: "mitm", MITM: true, Protocol: "tcp",
		StartedAt: base.Add(-2 * time.Second), UpdatedAt: base,
		Outbound: "direct", DestIP: "198.51.100.1",
		DestGeo:     &api.GeoLocation{CountryCode: "JP"},
		UploadBytes: 100, DownloadBytes: 200, UploadRateBPS: 10, DownloadRateBPS: 20,
	}
	proxyMITM := &api.FlowRecord{
		FlowID: 2, State: "active", Verdict: "mitm", Datapath: "mitm", MITM: true, Protocol: "tcp",
		StartedAt: base.Add(-2 * time.Second), UpdatedAt: base,
		Outbound: "proxy", NodeID: "n1", DestIP: "198.51.100.2",
		DestGeo:     &api.GeoLocation{CountryCode: "US"},
		UploadBytes: 300, DownloadBytes: 400, UploadRateBPS: 5, DownloadRateBPS: 5,
	}

	for _, f := range []*api.FlowRecord{directMITM, proxyMITM} {
		agg.RecordFlowDelta(f, f.UploadBytes, f.DownloadBytes)
	}
	resp, err := agg.BuildStats(api.ObserveStatsRequest{Window: "15m"}, []*api.FlowRecord{directMITM, proxyMITM}, nil, nil, 1, base)
	if err != nil {
		t.Fatal(err)
	}
	if resp.SeriesScoped {
		t.Fatal("unfiltered stats should have SeriesScoped=false")
	}
	if resp.Summary.MITMFlows != 2 || resp.Summary.DirectFlows != 1 || resp.Summary.ProxyFlows != 1 {
		t.Fatalf("MITM direct/proxy classification mismatch: %+v", resp.Summary)
	}
	if resp.Summary.DirectUploadBytes != 100 || resp.Summary.DirectDownloadBytes != 200 || resp.Summary.ProxyUploadBytes != 300 || resp.Summary.ProxyDownloadBytes != 400 {
		t.Fatalf("MITM direct/proxy bytes mismatch: %+v", resp.Summary)
	}
	// Unfiltered summary must prefer authoritative stats.Store rates (9000/25000) over partial flow rates (15/25).
	if resp.Summary.UploadRateBPS != 9000 || resp.Summary.DownloadRateBPS != 25000 {
		t.Fatalf("rates = %d/%d, want authoritative 9000/25000", resp.Summary.UploadRateBPS, resp.Summary.DownloadRateBPS)
	}
}

func TestObserveFlowFilterMissingSourceMAC(t *testing.T) {
	const ip = "192.0.2.8"
	mac := &api.FlowRecord{MAC: "02:00:00:00:00:08", SourceIP: ip}
	bare := &api.FlowRecord{SourceIP: ip}
	for _, filter := range []api.FlowFilter{
		{HasMAC: new(false), SourceIPs: []string{ip}},
		{Exclude: &api.FlowFilterExclude{HasMAC: new(true)}, SourceIPs: []string{ip}},
	} {
		compiled, err := CompileFlowFilter(filter)
		if err != nil {
			t.Fatal(err)
		}
		if compiled.Empty() || compiled.MatchFlowWithStore(mac, nil) || !compiled.MatchFlowWithStore(bare, nil) || compiled.MatchFlowWithStore(&api.FlowRecord{SourceIP: "192.0.2.9"}, nil) {
			t.Fatal("missing-MAC device lookup must match only the IP fallback counted in top_devices")
		}
	}
}

func TestObserveFilterExcludeHasDomainAndNodeID(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	nasFlow := &api.FlowRecord{
		ID: "f-nas", FlowID: 1, State: "active", Datapath: "userspace", Verdict: "proxy", Protocol: "tcp",
		StartedAt: now, UpdatedAt: now, SourceIP: "192.168.1.20", SourcePort: 50001, DestIP: "1.1.1.1", DestPort: 443,
		Domain: "backup.apple.com", MAC: "BC:24:11:22:33:44", Hostname: "nas", ProcessName: "rsync",
		Outbound: "proxy", OriginalOutbound: "primary-group", NodeID: "node-hk-01", NodeName: "HK-01",
		DestGeo:    &api.GeoLocation{CountryCode: "US", ASN: 13335, City: "San Jose"},
		L7Protocol: "h2",
	}
	directFlow := &api.FlowRecord{
		ID: "f-direct", FlowID: 2, State: "active", Datapath: "kernel", Verdict: "direct", Protocol: "udp",
		StartedAt: now, UpdatedAt: now, SourceIP: "192.168.1.30", SourcePort: 53000, DestIP: "223.5.5.5", DestPort: 53,
		MAC: "aa:bb:cc:dd:ee:01", Hostname: "laptop", ProcessName: "mosdns",
		Outbound: "direct", DestGeo: &api.GeoLocation{CountryCode: "CN", ASN: 45102},
	}
	usBareFlow := &api.FlowRecord{
		ID: "f-us-bare", FlowID: 3, State: "active", Datapath: "userspace", Verdict: "proxy", Protocol: "tcp",
		StartedAt: now, UpdatedAt: now, SourceIP: "192.168.1.30", SourcePort: 50002, DestIP: "198.51.100.9", DestPort: 8443,
		MAC: "aa:bb:cc:dd:ee:01", Hostname: "laptop", ProcessName: "curl",
		Outbound: "proxy", NodeID: "node-sg-02", NodeName: "",
		DestGeo: &api.GeoLocation{CountryCode: "US", ASN: 15169},
	}
	sniOnlyFlow := &api.FlowRecord{
		ID: "f-sni", FlowID: 4, State: "active", Datapath: "userspace", Verdict: "proxy", Protocol: "tcp",
		StartedAt: now, UpdatedAt: now, SourceIP: "192.168.1.31", SourcePort: 50003, DestIP: "198.51.100.10", DestPort: 443,
		SNI: "sni.example.org", MAC: "aa:bb:cc:dd:ee:02", Outbound: "proxy",
		NodeID: "node-jp-01", NodeName: "Tokyo",
	}
	l7Ex := &api.L7Exchange{ID: "ex-ws", FlowID: 3, Kind: "websocket", Protocol: "HTTP/1.1"}

	// 1. Empty() semantics for empty filter, empty Exclude struct, non-empty Exclude, and HasDomain.
	emptyCF, err := CompileFlowFilter(api.FlowFilter{Exclude: &api.FlowFilterExclude{}})
	if err != nil || !emptyCF.Empty() {
		t.Fatalf("empty Exclude struct should yield Empty()=true, got empty=%v err=%v", emptyCF.Empty(), err)
	}
	boolTrue, boolFalse := true, false
	hasDomCF, err := CompileFlowFilter(api.FlowFilter{HasDomain: &boolFalse})
	if err != nil || hasDomCF.Empty() {
		t.Fatalf("HasDomain!=nil should yield Empty()=false, got empty=%v err=%v", hasDomCF.Empty(), err)
	}
	exOnlyCF, err := CompileFlowFilter(api.FlowFilter{Exclude: &api.FlowFilterExclude{Outbounds: []string{"direct"}}})
	if err != nil || exOnlyCF.Empty() {
		t.Fatalf("non-empty Exclude should yield Empty()=false, got empty=%v err=%v", exOnlyCF.Empty(), err)
	}

	// 2. HasDomain=false matches ONLY domainless flows (Domain=="" && SNI==""); HasDomain=true matches Domain or SNI.
	if hasDomCF.Match(nasFlow) || hasDomCF.Match(sniOnlyFlow) || !hasDomCF.Match(directFlow) || !hasDomCF.Match(usBareFlow) {
		t.Fatal("HasDomain=false matching mismatch")
	}
	hasDomTrueCF, err := CompileFlowFilter(api.FlowFilter{HasDomain: &boolTrue})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDomTrueCF.Match(nasFlow) || !hasDomTrueCF.Match(sniOnlyFlow) || hasDomTrueCF.Match(directFlow) || hasDomTrueCF.Match(usBareFlow) {
		t.Fatal("HasDomain=true matching mismatch")
	}
	// Clicking dst:country:US (domainless US) matches usBareFlow and NOT nasFlow.
	bareUS, err := CompileFlowFilter(api.FlowFilter{Countries: []string{"US"}, HasDomain: &boolFalse})
	if err != nil {
		t.Fatal(err)
	}
	if bareUS.Match(nasFlow) || !bareUS.Match(usBareFlow) || bareUS.Match(directFlow) {
		t.Fatal("Countries=[US] + HasDomain=false parity mismatch")
	}

	// 3. NodeID case-insensitive matching even when NodeName is empty (out:node:<id> parity).
	nodeIDCF, err := CompileFlowFilter(api.FlowFilter{Nodes: []string{"NODE-SG-02"}})
	if err != nil {
		t.Fatal(err)
	}
	if !nodeIDCF.Match(usBareFlow) || nodeIDCF.Match(nasFlow) || nodeIDCF.Match(directFlow) {
		t.Fatal("Nodes matching by NodeID failed")
	}

	// 4. Union-of-exclusions: excluding NAS MAC AND direct outbound hides both NAS and direct, keeps usBareFlow & sniOnlyFlow.
	unionCF, err := CompileFlowFilter(api.FlowFilter{
		Exclude: &api.FlowFilterExclude{
			MACs:      []string{"bc-24-11-22-33-44"},
			Outbounds: []string{"DIRECT"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if unionCF.Match(nasFlow) || unionCF.Match(directFlow) || !unionCF.Match(usBareFlow) || !unionCF.Match(sniOnlyFlow) {
		t.Fatal("union-of-exclusions failed for MAC + Outbound")
	}

	// 5. Every single FlowFilterExclude dimension rejects matching flow and passes non-matching flow.
	dimCases := []struct {
		name     string
		exclude  api.FlowFilterExclude
		rejected *api.FlowRecord
		accepted *api.FlowRecord
		withL7   *api.L7Exchange
	}{
		{"verdicts", api.FlowFilterExclude{Verdicts: []string{"DIRECT"}}, directFlow, nasFlow, nil},
		{"datapaths", api.FlowFilterExclude{Datapaths: []string{"KERNEL"}}, directFlow, nasFlow, nil},
		{"protocols", api.FlowFilterExclude{Protocols: []string{"UDP"}}, directFlow, nasFlow, nil},
		{"outbounds-original", api.FlowFilterExclude{Outbounds: []string{"PRIMARY-GROUP"}}, nasFlow, usBareFlow, nil},
		{"nodes-id", api.FlowFilterExclude{Nodes: []string{"node-hk-01"}}, nasFlow, usBareFlow, nil},
		{"nodes-name", api.FlowFilterExclude{Nodes: []string{"tokyo"}}, sniOnlyFlow, usBareFlow, nil},
		{"macs", api.FlowFilterExclude{MACs: []string{"bc:24:11:22:33:44"}}, nasFlow, usBareFlow, nil},
		{"source_ips", api.FlowFilterExclude{SourceIPs: []string{"192.168.1.20/32"}}, nasFlow, usBareFlow, nil},
		{"dest_ips", api.FlowFilterExclude{DestIPs: []string{"1.1.1.0/24"}}, nasFlow, usBareFlow, nil},
		{"ports-dst", api.FlowFilterExclude{Ports: []int{53}}, directFlow, nasFlow, nil},
		{"ports-src", api.FlowFilterExclude{Ports: []int{50001}}, nasFlow, usBareFlow, nil},
		{"domains-suffix", api.FlowFilterExclude{Domains: []string{"apple.com"}}, nasFlow, usBareFlow, nil},
		{"domains-sni", api.FlowFilterExclude{Domains: []string{"full:sni.example.org"}}, sniOnlyFlow, usBareFlow, nil},
		{"processes", api.FlowFilterExclude{Processes: []string{"MOSDNS"}}, directFlow, nasFlow, nil},
		{"countries", api.FlowFilterExclude{Countries: []string{"cn"}}, directFlow, sniOnlyFlow, nil},
		{"asns", api.FlowFilterExclude{ASNs: []uint32{13335}}, nasFlow, sniOnlyFlow, nil},
		{"l7-flow", api.FlowFilterExclude{L7Protocols: []string{"http2"}}, nasFlow, usBareFlow, nil},
		{"l7-exchange", api.FlowFilterExclude{L7Protocols: []string{"ws"}}, usBareFlow, nasFlow, l7Ex},
		{"has_domain", api.FlowFilterExclude{HasDomain: &boolTrue}, nasFlow, usBareFlow, nil},
		{"search", api.FlowFilterExclude{Search: "san jose"}, nasFlow, usBareFlow, nil},
	}
	for _, tc := range dimCases {
		cf, err := CompileFlowFilter(api.FlowFilter{Exclude: &tc.exclude})
		if err != nil {
			t.Fatalf("%s: CompileFlowFilter error: %v", tc.name, err)
		}
		if cf.MatchWithL7(tc.rejected, tc.withL7) {
			t.Errorf("%s: expected flow %s to be rejected", tc.name, tc.rejected.ID)
		}
		if !cf.MatchWithL7(tc.accepted, nil) {
			t.Errorf("%s: expected flow %s to be accepted", tc.name, tc.accepted.ID)
		}
	}

	// 6. Invalid exclude dimensions return descriptive errors.
	badFilters := []api.FlowFilter{
		{Exclude: &api.FlowFilterExclude{SourceIPs: []string{"not-an-ip"}}},
		{Exclude: &api.FlowFilterExclude{DestIPs: []string{"999.999.999.999"}}},
		{Exclude: &api.FlowFilterExclude{Ports: []int{70000}}},
		{Exclude: &api.FlowFilterExclude{Domains: []string{"regexp:[unclosed"}}},
	}
	for i, bf := range badFilters {
		if _, err := CompileFlowFilter(bf); err == nil {
			t.Errorf("badFilters[%d]: expected compile error, got nil", i)
		}
	}
}

func TestObserveStatsFilterScopedSeriesAndPrecedence(t *testing.T) {
	agg := NewObserveStatsAggregator(stats.DefaultStore)
	defer agg.Close()
	now := time.Date(2026, 11, 23, 12, 0, 20, 0, time.UTC)

	agg.trafficSeriesFn = func(window string, ts time.Time) (api.TrafficSeriesResponse, error) {
		return api.TrafficSeriesResponse{
			Schema:      api.TrafficSeriesSchemaVersion,
			Window:      window,
			StepSeconds: 10,
			ObservedAt:  ts,
			Series: []api.TrafficSeriesPoint{{
				Timestamp:   now,
				UploadBPS:   99999,
				DownloadBPS: 99999,
			}},
		}, nil
	}

	// Flow spanning exactly 20s across two 10s buckets [12:00:00, 12:00:10) and [12:00:10, 12:00:20):
	// 2000 up / 4000 down => 100 up BPS / 200 down BPS in each 10s bucket!
	usProxy := &api.FlowRecord{
		FlowID: 1, State: "closed", Verdict: "proxy", Datapath: "userspace", Protocol: "tcp",
		StartedAt: now.Add(-20 * time.Second), UpdatedAt: now, ClosedAt: now,
		Outbound: "proxy", NodeID: "n1", DestGeo: &api.GeoLocation{CountryCode: "US"},
		UploadBytes: 2000, DownloadBytes: 4000,
	}
	// Short (<step) direct flow in bucket [12:00:10, 12:00:20): 500 up / 1000 down => +50 up / +100 down BPS.
	usShort := &api.FlowRecord{
		FlowID: 2, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
		StartedAt: now.Add(-2 * time.Second), UpdatedAt: now.Add(-1 * time.Second),
		Outbound: "direct", DestGeo: &api.GeoLocation{CountryCode: "US"},
		UploadBytes: 500, DownloadBytes: 1000,
	}
	// Blocked flow in bucket [12:00:10, 12:00:20).
	usBlocked := &api.FlowRecord{
		FlowID: 3, State: "blocked", Verdict: "block", Datapath: "kernel", Protocol: "udp",
		StartedAt: now.Add(-3 * time.Second), UpdatedAt: now.Add(-3 * time.Second), ClosedAt: now.Add(-3 * time.Second),
		Outbound: "block", DestGeo: &api.GeoLocation{CountryCode: "US"},
	}
	// Non-US flow that must be excluded from Country=US scoped series.
	cnFlow := &api.FlowRecord{
		FlowID: 4, State: "closed", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
		StartedAt: now.Add(-20 * time.Second), UpdatedAt: now, ClosedAt: now,
		Outbound: "direct", DestGeo: &api.GeoLocation{CountryCode: "CN"},
		UploadBytes: 100000, DownloadBytes: 200000,
	}
	// Very old flow (48h ago) to verify window:"all" inclusion.
	oldFlow := &api.FlowRecord{
		FlowID: 5, State: "closed", Verdict: "proxy", Datapath: "userspace", Protocol: "tcp",
		StartedAt: now.Add(-48 * time.Hour), UpdatedAt: now.Add(-48 * time.Hour), ClosedAt: now.Add(-48 * time.Hour),
		Outbound: "proxy", DestGeo: &api.GeoLocation{CountryCode: "JP"},
		UploadBytes: 1000, DownloadBytes: 2000,
	}

	// Simulate two actual samples rather than imputing bytes across the flow lifetime.
	sample := *usProxy
	for _, age := range []time.Duration{15 * time.Second, 5 * time.Second} {
		sample.UpdatedAt = now.Add(-age)
		agg.RecordFlowDelta(&sample, 1000, 2000)
	}
	agg.RecordFlowDelta(usShort, 500, 1000)
	// 1. Filtered stats (Countries=["US"]) produces SeriesScoped=true with observed byte buckets.
	scoped, err := agg.BuildStats(api.ObserveStatsRequest{
		Window: "15m",
		Filter: api.FlowFilter{Countries: []string{"US"}},
	}, []*api.FlowRecord{usShort}, []*api.FlowRecord{usProxy, usBlocked, cnFlow, oldFlow}, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildStats(scoped) failed: %v", err)
	}
	if !scoped.SeriesScoped || scoped.StepSeconds != 10 {
		t.Fatalf("expected SeriesScoped=true step=10, got scoped=%v step=%d", scoped.SeriesScoped, scoped.StepSeconds)
	}
	byTS := make(map[time.Time]api.ObserveSeriesPoint, len(scoped.Series))
	for _, pt := range scoped.Series {
		byTS[pt.Timestamp] = pt
	}
	b0 := byTS[now.Add(-20*time.Second)]
	if b0.ProxyUploadBPS != 100 || b0.ProxyDownloadBPS != 200 || b0.DirectUploadBPS != 0 || b0.UploadBPS != 100 || b0.DownloadBPS != 200 || b0.NewFlows != 1 {
		t.Fatalf("bucket[12:00:00] = %+v, want proxy 100/200, direct 0/0, new=1", b0)
	}
	b1 := byTS[now.Add(-10*time.Second)]
	if b1.ProxyUploadBPS != 100 || b1.ProxyDownloadBPS != 200 || b1.DirectUploadBPS != 50 || b1.DirectDownloadBPS != 100 ||
		b1.UploadBPS != 150 || b1.DownloadBPS != 300 || b1.NewFlows != 2 || b1.BlockedFlows != 1 {
		t.Fatalf("bucket[12:00:10] = %+v, want proxy 100/200 + direct 50/100, new=2 blocked=1", b1)
	}
	// Summary must NOT pull global 99999 rates when SeriesScoped=true.
	if scoped.Summary.UploadRateBPS == 99999 || scoped.Summary.TotalFlows != 3 {
		t.Fatalf("scoped summary leaked global rates or wrong count: %+v", scoped.Summary)
	}

	// 2. Explicit Filter.Since/Until takes precedence over req.Window and sets SeriesScoped=true.
	custom, err := agg.BuildStats(api.ObserveStatsRequest{
		Window: "1m",
		Filter: api.FlowFilter{
			Since: now.Add(-49 * time.Hour),
			Until: now.Add(-47 * time.Hour),
		},
	}, nil, []*api.FlowRecord{usProxy, oldFlow}, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildStats(explicit Since/Until) failed: %v", err)
	}
	if !custom.SeriesScoped || custom.Summary.TotalFlows != 1 {
		t.Fatalf("explicit Since/Until stats = scoped=%v flows=%d, want true/1", custom.SeriesScoped, custom.Summary.TotalFlows)
	}

	// 3. Filter.Window alone (no filter dimensions, no Since/Until) keeps SeriesScoped=false and uses stats.Store.
	winOnly, err := agg.BuildStats(api.ObserveStatsRequest{
		Filter: api.FlowFilter{Window: "15m"},
	}, []*api.FlowRecord{usShort}, []*api.FlowRecord{usProxy}, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildStats(Filter.Window only) failed: %v", err)
	}
	if winOnly.SeriesScoped || winOnly.Window != "15m" || len(winOnly.Series) != 1 || winOnly.Series[0].UploadBPS != 99999 {
		t.Fatalf("Filter.Window-only should use authoritative store series: scoped=%v win=%s series=%+v", winOnly.SeriesScoped, winOnly.Window, winOnly.Series)
	}

	// 4. Window="all" includes 48h-old flow while staying SeriesScoped=false when unfiltered.
	allStats, err := agg.BuildStats(api.ObserveStatsRequest{Window: "all"}, nil, []*api.FlowRecord{usProxy, oldFlow}, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildStats(all) failed: %v", err)
	}
	if allStats.SeriesScoped || allStats.Summary.TotalFlows != 2 {
		t.Fatalf("all stats = scoped=%v flows=%d, want false/2", allStats.SeriesScoped, allStats.Summary.TotalFlows)
	}
}

func TestObserveRollingWindowAcrossFlowL7DNS(t *testing.T) {
	t0 := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)

	// Invalid windows rejected across all 3 filter compilers.
	if _, err := CompileFlowFilter(api.FlowFilter{Window: "5m"}); err == nil {
		t.Fatal("CompileFlowFilter accepted invalid window")
	}
	if _, err := CompileL7Filter(api.L7Filter{Window: "7d"}); err == nil {
		t.Fatal("CompileL7Filter accepted invalid window")
	}
	if _, err := CompileDNSFilter(api.DNSFilter{Window: "bad"}); err == nil {
		t.Fatal("CompileDNSFilter accepted invalid window")
	}

	// Rolling FlowFilter evaluated dynamically against now (zero drift).
	ff, err := CompileFlowFilter(api.FlowFilter{Window: "1m"})
	if err != nil {
		t.Fatal(err)
	}
	closedFlow := &api.FlowRecord{FlowID: 1, State: "closed", StartedAt: t0, UpdatedAt: t0}
	activeFlow := &api.FlowRecord{FlowID: 2, State: "active", StartedAt: t0.Add(-10 * time.Minute), UpdatedAt: t0.Add(-5 * time.Minute)}
	if !ff.MatchAt(closedFlow, t0.Add(30*time.Second)) {
		t.Fatal("closed flow within 1m should match")
	}
	if ff.MatchAt(closedFlow, t0.Add(2*time.Minute)) {
		t.Fatal("closed flow outside rolling 1m window should stop matching as now advances")
	}
	if !ff.MatchAt(activeFlow, t0.Add(2*time.Minute)) {
		t.Fatal("active flow must stay visible in rolling window")
	}

	// Window="all" accepts arbitrarily old flows; explicit Since overrides Window.
	ffAll, err := CompileFlowFilter(api.FlowFilter{Window: "all"})
	if err != nil || !ffAll.MatchAt(closedFlow, t0.Add(48*time.Hour)) {
		t.Fatalf("window=all should match old flow: err=%v", err)
	}
	ffSince, err := CompileFlowFilter(api.FlowFilter{Window: "1m", Since: t0.Add(-time.Hour)})
	if err != nil || !ffSince.MatchAt(closedFlow, t0.Add(30*time.Minute)) {
		t.Fatalf("explicit Since must override rolling 1m window: err=%v", err)
	}

	// Rolling L7Filter via ObserveL7Store.Query.
	l7Store := NewObserveL7Store(ObserveL7StoreConfig{MaxExchanges: 8})
	l7Store.Record(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{Exchange: api.L7Exchange{ID: "old", StartedAt: t0}},
	})
	l7Store.Record(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{Exchange: api.L7Exchange{ID: "new", StartedAt: t0.Add(90 * time.Second)}},
	})
	qL7, err := l7Store.Query(api.L7QueryRequest{Filter: api.L7Filter{Window: "1m"}}, t0.Add(2*time.Minute))
	if err != nil || qL7.Total != 1 || qL7.Exchanges[0].ID != "new" {
		t.Fatalf("L7 rolling 1m query = %+v, err=%v", qL7, err)
	}
	qL7All, err := l7Store.Query(api.L7QueryRequest{Filter: api.L7Filter{Window: "all"}}, t0.Add(2*time.Minute))
	if err != nil || qL7All.Total != 2 {
		t.Fatalf("L7 window=all query = %+v, err=%v", qL7All, err)
	}

	// Rolling DNSFilter via ObserveDNSStore.Query.
	dnsStore := NewObserveDNSStore(ObserveDNSStoreConfig{MaxRecords: 8})
	dnsStore.Record(api.DNSQueryRecord{ID: "dns-old", Timestamp: t0, QName: "old.example.com"}, nil)
	dnsStore.Record(api.DNSQueryRecord{ID: "dns-new", Timestamp: t0.Add(90 * time.Second), QName: "new.example.com"}, nil)
	qDNS, err := dnsStore.Query(api.DNSQueryRequest{Filter: api.DNSFilter{Window: "1m"}}, t0.Add(2*time.Minute))
	if err != nil || qDNS.Total != 1 || qDNS.Queries[0].ID != "dns-new" {
		t.Fatalf("DNS rolling 1m query = %+v, err=%v", qDNS, err)
	}
	qDNSSince, err := dnsStore.Query(api.DNSQueryRequest{Filter: api.DNSFilter{Window: "1m", Since: t0.Add(-time.Second)}}, t0.Add(10*time.Minute))
	if err != nil || qDNSSince.Total != 2 {
		t.Fatalf("DNS explicit Since must override rolling 1m window: %+v err=%v", qDNSSince, err)
	}
}

func TestObserveTopologyColumnLimitsAndWindowAll(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	var flows []*api.FlowRecord
	for i := range 24 {
		flows = append(flows, &api.FlowRecord{
			FlowID: uint64(i + 1), State: "active", Verdict: "proxy", Datapath: "userspace", Protocol: "tcp",
			StartedAt: now.Add(-5 * time.Second), UpdatedAt: now,
			SourceIP: fmt.Sprintf("192.168.1.%d", i+1), MAC: fmt.Sprintf("aa:bb:cc:dd:00:%02x", i+1),
			DestIP: fmt.Sprintf("198.51.100.%d", i+1), Domain: fmt.Sprintf("svc-%02d.example.com", i),
			Outbound: "proxy", NodeID: "node-1", NodeName: "sg-01",
			DownloadBytes: uint64((30 - i) * 1000),
		})
	}
	oldClosed := &api.FlowRecord{
		FlowID: 99, State: "closed", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
		StartedAt: now.Add(-48 * time.Hour), UpdatedAt: now.Add(-48 * time.Hour), ClosedAt: now.Add(-48 * time.Hour),
		SourceIP: "192.168.1.99", MAC: "aa:bb:cc:dd:00:99", DestIP: "203.0.113.9", Domain: "ancient.example.com",
		Outbound: "direct", DownloadBytes: 500,
	}

	// Default MaxNodes=96 allows all 24 destinations without collapsing.
	defTopo, err := BuildObserveTopology(api.TopologyRequest{Window: "1m"}, flows, nil, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	dstCount := 0
	for _, n := range defTopo.Nodes {
		if n.Column == "destination" {
			dstCount++
			if n.Kind == "collapsed" {
				t.Fatalf("unexpected collapsed destination with 24 items under default MaxNodes=96: %+v", n)
			}
		}
	}
	if dstCount != 24 {
		t.Fatalf("default destination node count = %d, want 24", dstCount)
	}

	// ColumnLimits expands destination while clamping out-of-range values to [4, 200].
	expTopo, err := BuildObserveTopology(api.TopologyRequest{
		Window:   "1m",
		MaxNodes: 16, // default perColumn = 4
		ColumnLimits: map[string]int{
			"destination": 24,
			"source":      1, // clamped up to 4
		},
	}, flows, nil, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	srcNodes, dstNodes, srcCollapsed := 0, 0, false
	for _, n := range expTopo.Nodes {
		if n.Column == "source" {
			srcNodes++
			if n.Kind == "collapsed" {
				srcCollapsed = true
			}
		}
		if n.Column == "destination" {
			dstNodes++
		}
	}
	if dstNodes != 24 || srcNodes != 4 || !srcCollapsed {
		t.Fatalf("ColumnLimits mismatch: dst=%d src=%d srcCollapsed=%v", dstNodes, srcNodes, srcCollapsed)
	}

	// Window="all" includes ancient closed flow; explicit Filter.Since/Until scopes topology.
	allTopo, err := BuildObserveTopology(api.TopologyRequest{Window: "all"}, nil, []*api.FlowRecord{oldClosed}, 1, now)
	if err != nil || len(allTopo.Nodes) == 0 {
		t.Fatalf("topology window=all failed: nodes=%d err=%v", len(allTopo.Nodes), err)
	}
	rangeTopo, err := BuildObserveTopology(api.TopologyRequest{
		Window: "1m",
		Filter: api.FlowFilter{Since: now.Add(-49 * time.Hour), Until: now.Add(-47 * time.Hour)},
	}, flows, []*api.FlowRecord{oldClosed}, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	foundAncient := false
	for _, n := range rangeTopo.Nodes {
		if n.Label == "ancient.example.com" {
			foundAncient = true
		}
		if strings.HasPrefix(n.Label, "svc-") {
			t.Fatalf("recent flow leaked into historical Since/Until topology: %+v", n)
		}
	}
	if !foundAncient {
		t.Fatal("expected ancient.example.com in explicit Since/Until topology")
	}
}

func TestObserveWindowDoesNotRecountLongFlowOnClose(t *testing.T) {
	agg := NewObserveStatsAggregator(nil)
	now := time.Now().Truncate(time.Second)
	flow := api.FlowRecord{FlowID: 9, Domain: "example.org", Verdict: "proxy", State: "active", StartedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-time.Hour), UploadBytes: 1 << 30}
	agg.RecordFlowDelta(&flow, flow.UploadBytes, 0)
	flow.UpdatedAt, flow.ClosedAt, flow.State = now, now, "closed"
	agg.RecordFlowClose(&flow, 0, 0)
	res, err := agg.BuildStats(api.ObserveStatsRequest{Window: "1m", Filter: api.FlowFilter{Domains: []string{"example.org"}}}, nil, []*api.FlowRecord{&flow}, nil, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.TotalFlows != 1 || res.Summary.UploadBytes != 0 || len(res.TopDomains) != 1 || res.TopDomains[0].UploadBytes != 0 {
		t.Fatalf("unexpected window totals: %+v", res)
	}
	for _, pt := range res.Series {
		if pt.UploadBPS != 0 {
			t.Fatalf("unexpected old traffic at %v", pt.Timestamp)
		}
	}
}

func TestObserveStatsUntilOnlyOverridesRollingWindow(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	flow := api.FlowRecord{
		FlowID: 1, Verdict: "proxy", State: "closed",
		StartedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-90 * time.Minute),
		ClosedAt: now.Add(-90 * time.Minute), UploadBytes: 128,
	}
	agg := NewObserveStatsAggregator(nil)
	agg.RecordFlowDelta(&flow, 128, 0)
	resp, err := agg.BuildStats(api.ObserveStatsRequest{
		Window: "1m",
		Filter: api.FlowFilter{Until: now.Add(-time.Hour)},
	}, nil, []*api.FlowRecord{&flow}, nil, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Summary.TotalFlows != 1 || resp.Summary.UploadBytes != 128 || len(resp.Series) == 0 {
		t.Fatalf("until-only scope forgot retained bytes: %+v", resp)
	}
	if resp.Series[0].Timestamp.After(flow.StartedAt) {
		t.Fatalf("until-only series starts after the retained flow: first=%v, started=%v", resp.Series[0].Timestamp, flow.StartedAt)
	}
}

func TestL7ReplacementPreservesPaginationAndErasesReleasedBodies(t *testing.T) {
	s := NewObserveL7Store(ObserveL7StoreConfig{MaxExchanges: 3})
	add := func(id string) {
		s.Record(ObserveL7RecordInput{Detail: api.L7ExchangeDetail{Exchange: api.L7Exchange{ID: id}}, RequestBody: &ObserveL7BodyInput{Data: []byte("body")}})
	}
	add("first")
	add("second")
	old := s.byID["second"].reqBody.data
	page, err := s.Query(api.L7QueryRequest{Limit: 1}, time.Now())
	if err != nil || page.NextCursor == "" {
		t.Fatalf("first page: %+v %v", page, err)
	}
	add("second")
	page, err = s.Query(api.L7QueryRequest{Cursor: page.NextCursor, Limit: 1}, time.Now())
	if err != nil || len(page.Exchanges) != 1 || page.Exchanges[0].ID != "first" {
		t.Fatalf("continuation: %+v %v", page, err)
	}
	if string(old) != "\x00\x00\x00\x00" {
		t.Fatal("replaced body retained")
	}
	old = s.byID["first"].reqBody.data
	add("third")
	add("fourth")
	if string(old) != "\x00\x00\x00\x00" {
		t.Fatal("evicted body retained")
	}
	old = s.byID["fourth"].reqBody.data
	s.Clear()
	if string(old) != "\x00\x00\x00\x00" {
		t.Fatal("cleared body retained")
	}
}

func TestWindowBytesUsesCoverageForSelectedFlows(t *testing.T) {
	a := NewObserveStatsAggregator(nil)
	now := time.Now()
	a.coverageStart = now.Add(-time.Minute)
	a.evictedThrough = now.Add(-2 * time.Minute).UnixNano()
	flow := &api.FlowRecord{FlowID: 1, StartedAt: now.Add(-5 * time.Second)}
	points := []api.ObserveSeriesPoint{{Timestamp: flow.StartedAt, Incomplete: true}}
	if _, incomplete := a.windowBytes([]*api.FlowRecord{flow}, time.Time{}, now, points, 5); incomplete || !points[0].Incomplete {
		t.Fatal("unrelated eviction or previous point quality lost")
	}
	empty := []api.ObserveSeriesPoint{{Timestamp: now.Add(-time.Hour)}}
	if _, incomplete := a.windowBytes(nil, time.Time{}, empty[0].Timestamp, empty, 5); !incomplete || !empty[0].Incomplete {
		t.Fatal("empty query before collection reported complete")
	}
	flow.StartedAt = now.Add(-90 * time.Second)
	if _, incomplete := a.windowBytes([]*api.FlowRecord{flow}, time.Time{}, now, nil, 5); !incomplete {
		t.Fatal("range before collection reported complete")
	}
}

func TestFlowFilterBoundsExpressionComplexity(t *testing.T) {
	if _, err := CompileFlowFilter(api.FlowFilter{Expr: strings.Repeat("!", 520) + "error()"}); err == nil {
		t.Fatal("over-budget expression accepted")
	}
}
