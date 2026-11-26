// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"encoding/binary"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/geodata"
	"github.com/daeuniverse/dae/pkg/geoip"
	"google.golang.org/protobuf/proto"
)

type daemonGeoIPNet struct {
	prefix string
	record int
}

// writeDaemonTestMMDB creates a minimal self-written 24-bit MMDB fixture.
func writeDaemonTestMMDB(t *testing.T, dir, name, dbType string, networks []daemonGeoIPNet, records ...[]byte) string {
	t.Helper()
	nodes := [][2]int{{-1, -1}}
	for _, network := range networks {
		prefix := netip.MustParsePrefix(network.prefix)
		ip := prefix.Addr().As16()
		bits := prefix.Bits()
		if prefix.Addr().Is4() {
			ip[10], ip[11] = 0, 0
			bits += 96
		}
		node := 0
		for bit := range bits {
			side := int(ip[bit/8] >> (7 - bit%8) & 1)
			if bit == bits-1 {
				nodes[node][side] = -2 - network.record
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
	for i, record := range records {
		offsets[i] = len(data)
		data = append(data, record...)
	}
	var content []byte
	for _, node := range nodes {
		for _, pointer := range node {
			if pointer == -1 {
				pointer = len(nodes)
			} else if pointer < -1 {
				pointer = len(nodes) + 16 + offsets[-2-pointer]
			}
			content = append(content, byte(pointer>>16), byte(pointer>>8), byte(pointer))
		}
	}
	content = append(content, make([]byte, 16)...)
	content = append(content, data...)
	content = append(content, []byte("\xab\xcd\xefMaxMind.com")...)
	content = append(content, daemonMMDBMap(
		"binary_format_major_version", daemonMMDBUint(2),
		"binary_format_minor_version", daemonMMDBUint(0),
		"database_type", daemonMMDBStr(dbType),
		"build_epoch", daemonMMDBUint(1700000000),
		"ip_version", daemonMMDBUint(6),
		"record_size", daemonMMDBUint(24),
		"node_count", daemonMMDBUint(len(nodes)),
	)...)
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func daemonMMDBStr(s string) []byte {
	n := len(s)
	if n < 29 {
		return append([]byte{0x40 | byte(n)}, s...)
	}
	if n < 285 {
		return append([]byte{0x40 | 29, byte(n - 29)}, s...)
	}
	panic("test string too long")
}

func daemonMMDBUint(n int) []byte {
	return binary.BigEndian.AppendUint32([]byte{0xc4}, uint32(n))
}

func daemonMMDBMap(pairs ...any) []byte {
	out := []byte{0xe0 | byte(len(pairs)/2)}
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, daemonMMDBStr(pairs[i].(string))...)
		out = append(out, pairs[i+1].([]byte)...)
	}
	return out
}

func TestPluginGeoIPServiceLazyInitLookupReloadAndClose(t *testing.T) {
	dir := t.TempDir()
	// Country MMDB with lowercase code to verify uppercasing, plus ASN MMDB.
	writeDaemonTestMMDB(t, dir, "GeoLite2-Country.mmdb", "GeoLite2-Country",
		[]daemonGeoIPNet{
			{prefix: "1.1.1.0/24", record: 0},
			{prefix: "2606:4700:4700::/48", record: 1},
		},
		daemonMMDBMap("country", daemonMMDBMap("iso_code", daemonMMDBStr("us"))),
		daemonMMDBMap("country", daemonMMDBMap("iso_code", daemonMMDBStr("jp"))),
	)
	writeDaemonTestMMDB(t, dir, "GeoLite2-ASN.mmdb", "GeoLite2-ASN",
		[]daemonGeoIPNet{
			{prefix: "1.1.1.0/24", record: 0},
		},
		daemonMMDBMap(
			"autonomous_system_number", daemonMMDBUint(13335),
			"autonomous_system_organization", daemonMMDBStr("Cloudflare, Inc."),
		),
	)

	var opens atomic.Int32
	svc := newPluginGeoIPService([]string{t.TempDir()})
	svc.openEngine = func(ctx context.Context, cfg geoip.Config) (*geoip.Engine, error) {
		opens.Add(1)
		return geoip.OpenContext(ctx, cfg)
	}
	t.Cleanup(func() { _ = svc.Close() })

	// (a) Boot + Reload with zero lookups never opens or touches DB files.
	if svc.engine.Load() != nil || opens.Load() != 0 {
		t.Fatalf("engine initialized eagerly on construction: opens=%d", opens.Load())
	}
	if err := svc.Reload([]string{dir}); err != nil {
		t.Fatalf("Reload before init: %v", err)
	}
	if svc.engine.Load() != nil || opens.Load() != 0 {
		t.Fatalf("engine initialized eagerly on Reload before first lookup: opens=%d", opens.Load())
	}

	// (b) Concurrent first lookups trigger exactly one load.
	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			if cc := svc.LookupCountry(t.Context(), netip.MustParseAddr("1.1.1.1")); cc != "US" {
				t.Errorf("concurrent LookupCountry = %q, want US", cc)
			}
			if asn, org := svc.LookupASN(t.Context(), netip.MustParseAddr("1.1.1.1")); asn != 13335 || org != "Cloudflare, Inc." {
				t.Errorf("concurrent LookupASN = (%d, %q)", asn, org)
			}
		})
	}
	close(start)
	wg.Wait()
	if opens.Load() != 1 {
		t.Fatalf("concurrent first lookups opened engine %d times, want 1", opens.Load())
	}

	// IPv4-mapped IPv6 unmapping.
	if got := svc.LookupCountry(t.Context(), netip.MustParseAddr("::ffff:1.1.1.1")); got != "US" {
		t.Fatalf("mapped LookupCountry = %q, want US", got)
	}
	if asn, org := svc.LookupASN(t.Context(), netip.MustParseAddr("::ffff:1.1.1.1")); asn != 13335 || org != "Cloudflare, Inc." {
		t.Fatalf("mapped LookupASN = (%d, %q)", asn, org)
	}
	// IPv6 lookup.
	if gotV6 := svc.LookupCountry(t.Context(), netip.MustParseAddr("2606:4700:4700::1111")); gotV6 != "JP" {
		t.Fatalf("IPv6 LookupCountry = %q, want JP", gotV6)
	}
	if asn, org := svc.LookupASN(t.Context(), netip.MustParseAddr("2606:4700:4700::1111")); asn != 0 || org != "" {
		t.Fatalf("IPv6 LookupASN = (%d, %q), want (0, \"\")", asn, org)
	}
	// Invalid and unfound addresses return zero value.
	if got := svc.LookupCountry(t.Context(), netip.Addr{}); got != "" {
		t.Fatalf("invalid LookupCountry = %q", got)
	}
	if asn, org := svc.LookupASN(t.Context(), netip.Addr{}); asn != 0 || org != "" {
		t.Fatalf("invalid LookupASN = (%d, %q)", asn, org)
	}
	if got := svc.LookupCountry(t.Context(), netip.MustParseAddr("9.9.9.9")); got != "" {
		t.Fatalf("missing LookupCountry = %q", got)
	}
	var nilSvc *pluginGeoIPService
	if got := nilSvc.LookupCountry(t.Context(), netip.MustParseAddr("1.1.1.1")); got != "" {
		t.Fatalf("nil service LookupCountry = %q", got)
	}
	if asn, org := nilSvc.LookupASN(t.Context(), netip.MustParseAddr("1.1.1.1")); asn != 0 || org != "" {
		t.Fatalf("nil service LookupASN = (%d, %q)", asn, org)
	}

	// (c) Hot-reload from a second directory containing a geoip.dat fallback
	// while preserving the exact same *pluginGeoIPService pointer.
	dir2 := t.TempDir()
	raw, err := proto.Marshal(&geodata.GeoIPList{
		Entry: []*geodata.GeoIP{{
			CountryCode: "de",
			Cidr:        []*geodata.CIDR{{Ip: []byte{1, 1, 1, 0}, Prefix: 24}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "geoip.dat"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := svc.Reload([]string{dir2}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if err := svc.WaitReady(t.Context()); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}
	if after := svc.LookupCountry(t.Context(), netip.MustParseAddr("1.1.1.1")); after != "DE" {
		t.Fatalf("after reload LookupCountry = %q, want DE", after)
	}
	if asn, org := svc.LookupASN(t.Context(), netip.MustParseAddr("1.1.1.1")); asn != 0 || org != "" {
		t.Fatalf("after reload LookupASN = (%d, %q), want (0, \"\")", asn, org)
	}

	// (d) Close cleans up cleanly and rejects subsequent lazy opens.
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if afterClose := svc.LookupCountry(t.Context(), netip.MustParseAddr("1.1.1.1")); afterClose != "" {
		t.Fatalf("after Close LookupCountry = %q", afterClose)
	}
	if svc.engine.Load() != nil || opens.Load() != 1 {
		t.Fatalf("engine reopened after Close: opens=%d", opens.Load())
	}

	// Closing an unused service before first lookup is also clean.
	unused := newPluginGeoIPService([]string{dir})
	if err := unused.Close(); err != nil {
		t.Fatalf("Close unused: %v", err)
	}
	if got := unused.LookupCountry(t.Context(), netip.MustParseAddr("1.1.1.1")); got != "" {
		t.Fatalf("closed unused service returned %q", got)
	}
}

func TestPluginGeoIPServiceCanceledLookupKeepsSharedLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := newPluginGeoIPService(nil)
		t.Cleanup(func() { _ = svc.Close() })
		release := make(chan struct{})
		var opens int
		svc.openEngine = func(ctx context.Context, _ geoip.Config) (*geoip.Engine, error) {
			opens++
			select {
			case <-release:
				return new(geoip.Engine), nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		addr := netip.MustParseAddr("1.1.1.1")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := make(chan string, 1)
		go func() { first <- svc.LookupCountry(ctx, addr) }()
		synctest.Wait()
		if opens != 1 {
			t.Fatalf("started %d loads, want 1", opens)
		}
		cancel()
		if country := <-first; country != "" {
			t.Fatalf("canceled lookup returned %q", country)
		}
		second := make(chan struct{})
		go func() {
			svc.LookupASN(t.Context(), addr)
			close(second)
		}()
		synctest.Wait()
		close(release)
		<-second
		if opens != 1 || svc.engine.Load() == nil {
			t.Fatalf("shared load did not finish: opens=%d, engine=%v", opens, svc.engine.Load())
		}
	})
}

func TestPluginGeoIPServiceRetriesWhenOpenReturnsNoEngine(t *testing.T) {
	svc := newPluginGeoIPService(nil)
	t.Cleanup(func() { _ = svc.Close() })
	var opens int
	svc.openEngine = func(context.Context, geoip.Config) (*geoip.Engine, error) {
		opens++
		if opens == 1 {
			return nil, nil
		}
		return new(geoip.Engine), nil
	}
	addr := netip.MustParseAddr("1.1.1.1")
	svc.LookupCountry(t.Context(), addr)
	svc.LookupCountry(t.Context(), addr)
	if opens != 2 || svc.engine.Load() == nil {
		t.Fatalf("initialization was not retried: opens=%d, engine=%v", opens, svc.engine.Load())
	}
}

func TestPluginGeoIPServiceCloseCancelsInitialLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := newPluginGeoIPService(nil)
		stopped := make(chan struct{})
		svc.openEngine = func(ctx context.Context, _ geoip.Config) (*geoip.Engine, error) {
			defer close(stopped)
			<-ctx.Done()
			return new(geoip.Engine), ctx.Err()
		}
		lookedUp := make(chan struct{})
		go func() {
			svc.LookupCountry(t.Context(), netip.MustParseAddr("1.1.1.1"))
			close(lookedUp)
		}()
		synctest.Wait()
		if err := svc.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-stopped:
		default:
			t.Fatal("Close returned before the load stopped")
		}
		<-lookedUp
		if svc.engine.Load() != nil {
			t.Fatal("published an engine after Close")
		}
	})
}

func TestPluginGeoIPServiceFiltersPrivateIPsAndNonCountryTags(t *testing.T) {
	dir := t.TempDir()
	// MMDB containing non-public/special prefixes, globally reachable IANA
	// exceptions inside special ranges, AND a public IP with a non-country tag
	// ("CLOUDFLARE") alongside valid ASN and ASOrg.
	writeDaemonTestMMDB(t, dir, "GeoLite2-Country.mmdb", "GeoIP2-Enterprise",
		[]daemonGeoIPNet{
			// Non-globally-reachable special prefixes (must be filtered out).
			{prefix: "0.0.0.0/8", record: 0},
			{prefix: "10.0.0.0/8", record: 0},
			{prefix: "100.64.0.0/10", record: 0},
			{prefix: "127.0.0.0/8", record: 0},
			{prefix: "169.254.0.0/16", record: 0},
			{prefix: "172.16.0.0/12", record: 0},
			{prefix: "192.0.0.0/24", record: 0},
			{prefix: "192.0.2.0/24", record: 0},
			{prefix: "192.168.0.0/16", record: 0},
			{prefix: "198.18.0.0/15", record: 0},
			{prefix: "198.51.100.0/24", record: 0},
			{prefix: "203.0.113.0/24", record: 0},
			{prefix: "240.0.0.0/4", record: 0},
			{prefix: "64:ff9b:1::/48", record: 0},
			{prefix: "100::/64", record: 0},
			{prefix: "100:0:0:1::/64", record: 0},
			{prefix: "2001::/23", record: 0},
			{prefix: "2001:db8::/32", record: 0},
			{prefix: "3fff::/20", record: 0},
			{prefix: "5f00::/16", record: 0},
			{prefix: "fc00::/7", record: 0},
			// Globally reachable exceptions inside IANA special ranges (must NOT be filtered).
			{prefix: "192.0.0.9/32", record: 2},
			{prefix: "192.0.0.10/32", record: 2},
			{prefix: "64:ff9b::/96", record: 2},
			{prefix: "2001:1::1/128", record: 2},
			{prefix: "2001:1::2/128", record: 2},
			{prefix: "2001:1::3/128", record: 2},
			{prefix: "2001:3::/32", record: 2},
			{prefix: "2001:4:112::/48", record: 2},
			{prefix: "2001:20::/28", record: 2},
			{prefix: "2001:30::/28", record: 2},
			// Genuine public IP with non-country vendor tag.
			{prefix: "8.8.8.0/24", record: 1},
		},
		daemonMMDBMap(
			"country", daemonMMDBMap("iso_code", daemonMMDBStr("US")),
			"autonomous_system_number", daemonMMDBUint(64501),
			"autonomous_system_organization", daemonMMDBStr("Private Net"),
		),
		daemonMMDBMap(
			"country", daemonMMDBStr("CLOUDFLARE"),
			"autonomous_system_number", daemonMMDBUint(13335),
			"autonomous_system_organization", daemonMMDBStr("Cloudflare, Inc."),
		),
		daemonMMDBMap(
			"country", daemonMMDBMap("iso_code", daemonMMDBStr("GB")),
			"autonomous_system_number", daemonMMDBUint(112),
			"autonomous_system_organization", daemonMMDBStr("IANA Special Global"),
		),
	)

	// Un-unmapped IPv4-mapped IPv6 address must be rejected directly by isPublicGeoIPAddr.
	if isPublicGeoIPAddr(netip.MustParseAddr("::ffff:1.1.1.1")) {
		t.Fatal("isPublicGeoIPAddr(::ffff:1.1.1.1) = true, want false")
	}

	var opens atomic.Int32
	svc := newPluginGeoIPService([]string{dir})
	svc.openEngine = func(ctx context.Context, cfg geoip.Config) (*geoip.Engine, error) {
		opens.Add(1)
		return geoip.OpenContext(ctx, cfg)
	}
	t.Cleanup(func() { _ = svc.Close() })

	// Private, documentation, benchmarking, reserved, and other non-public IPs
	// must return empty country and zero ASN without triggering lazy DB loading.
	for _, rawIP := range []string{
		"0.0.0.0",
		"0.1.2.3",
		"10.1.2.3",
		"::ffff:10.1.2.3",
		"100.64.0.1",
		"127.0.0.1",
		"169.254.1.1",
		"172.16.0.1",
		"192.0.0.1",
		"192.0.0.8",
		"192.0.0.170",
		"192.0.2.1",
		"192.168.1.1",
		"198.18.0.1",
		"198.19.255.254",
		"198.51.100.42",
		"::ffff:198.51.100.42",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"64:ff9b:1::1",
		"100::1",
		"100:0:0:1::1",
		"2001::1",
		"2001:2::1",
		"2001:10::1",
		"2001:db8::1",
		"3fff::1",
		"3fff:fff::1",
		"5f00::1",
		"fc00::1",
		"fe80::1",
		"fe80::1%eth0",
		"ff02::1",
	} {
		addr := netip.MustParseAddr(rawIP)
		if cc := svc.LookupCountry(t.Context(), addr); cc != "" {
			t.Fatalf("non-public LookupCountry(%s) = %q, want empty", rawIP, cc)
		}
		if asn, org := svc.LookupASN(t.Context(), addr); asn != 0 || org != "" {
			t.Fatalf("non-public LookupASN(%s) = (%d, %q), want (0, \"\")", rawIP, asn, org)
		}
	}
	if opens.Load() != 0 {
		t.Fatalf("non-public IP lookups triggered %d engine opens, want 0", opens.Load())
	}

	// Globally reachable exceptions inside IANA special ranges must NOT be filtered.
	for _, rawIP := range []string{
		"192.0.0.9",
		"192.0.0.10",
		"64:ff9b::1.1.1.1",
		"2001:1::1",
		"2001:1::2",
		"2001:1::3",
		"2001:3::1",
		"2001:4:112::1",
		"2001:20::1",
		"2001:30::1",
	} {
		addr := netip.MustParseAddr(rawIP)
		if cc := svc.LookupCountry(t.Context(), addr); cc != "GB" {
			t.Fatalf("globally reachable exception LookupCountry(%s) = %q, want GB", rawIP, cc)
		}
		if asn, org := svc.LookupASN(t.Context(), addr); asn != 112 || org != "IANA Special Global" {
			t.Fatalf("globally reachable exception LookupASN(%s) = (%d, %q), want (112, IANA Special Global)", rawIP, asn, org)
		}
	}
	if opens.Load() != 1 {
		t.Fatalf("expected exactly 1 lazy open, got %d", opens.Load())
	}

	// Public IP with non-country tag "CLOUDFLARE" must return "" for country
	// while STILL returning its valid ASN and ASOrg.
	pub := netip.MustParseAddr("8.8.8.8")
	if cc := svc.LookupCountry(t.Context(), pub); cc != "" {
		t.Fatalf("non-country tag LookupCountry = %q, want empty", cc)
	}
	if asn, org := svc.LookupASN(t.Context(), pub); asn != 13335 || org != "Cloudflare, Inc." {
		t.Fatalf("non-country tag LookupASN = (%d, %q), want (13335, Cloudflare, Inc.)", asn, org)
	}
}

func TestPluginGeoIPServiceLazyFirstLookupSyncDat(t *testing.T) {
	dir := t.TempDir()
	raw, err := proto.Marshal(&geodata.GeoIPList{
		Entry: []*geodata.GeoIP{{
			CountryCode: "fr",
			Cidr:        []*geodata.CIDR{{Ip: []byte{8, 8, 8, 0}, Prefix: 24}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	svc := newPluginGeoIPService([]string{dir})
	t.Cleanup(func() { _ = svc.Close() })

	// First lazy lookup must immediately return FR without calling WaitReady.
	if got := svc.LookupCountry(t.Context(), netip.MustParseAddr("8.8.8.8")); got != "FR" {
		t.Fatalf("first lazy geoip.dat lookup = %q, want FR", got)
	}
}

func TestPluginGeoIPServiceDoesNotHangOnFIFO(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"GeoLite2-Country.mmdb", "GeoLite2-ASN.mmdb", "geoip.dat"} {
		if err := syscall.Mkfifo(filepath.Join(dir, name), 0o600); err != nil {
			t.Fatalf("mkfifo(%s): %v", name, err)
		}
	}
	svc := newPluginGeoIPService([]string{dir})
	done := make(chan struct{})
	go func() {
		defer close(done)
		if cc := svc.LookupCountry(t.Context(), netip.MustParseAddr("1.1.1.1")); cc != "" {
			t.Errorf("FIFO LookupCountry = %q, want empty", cc)
		}
		if err := svc.Reload([]string{dir}); err != nil {
			t.Errorf("FIFO Reload = %v", err)
		}
		if err := svc.Close(); err != nil {
			t.Errorf("FIFO Close = %v", err)
		}
	}()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		t.Fatal("pluginGeoIPService hung on FIFO assets")
	}
}

func TestLoadMITMWiresStableGeoIPServiceAcrossReloads(t *testing.T) {
	t.Setenv("DAE_LOCATION_CACHE", t.TempDir())
	dir := t.TempDir()
	writeDaemonTestMMDB(t, dir, "GeoLite2-Country.mmdb", "GeoLite2-Country",
		[]daemonGeoIPNet{{prefix: "1.1.1.0/24", record: 0}},
		daemonMMDBMap("country", daemonMMDBMap("iso_code", daemonMMDBStr("sg"))),
	)
	geo := newPluginGeoIPService([]string{dir})
	t.Cleanup(func() { _ = geo.Close() })

	var builds int
	var seen plugin.GeoIPService
	definitions := map[string]plugin.Definition{"fixture": {
		Configure: func(plugin.Spec) (plugin.Configured, error) {
			return plugin.Configured{
				Build: func(_ context.Context, services plugin.RuntimeServices) (plugin.Plugin, error) {
					builds++
					seen = services.GeoIP
					return new(deferredTestPlugin), nil
				},
			}, nil
		},
	}}
	conf := mitmConfigForTest(t, `plugins { fixture { type: fixture } }`)
	configured, err := configurePlugins(conf, definitions)
	if err != nil {
		t.Fatal(err)
	}

	first, err := loadMITM(t.Context(), conf, nil, http.DefaultClient, http.DefaultClient, configured, nil, []string{dir}, nil, nil, geo)
	if err == nil {
		err = first.Build(t.Context())
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Host.Close() })
	if seen != geo {
		t.Fatalf("plugin did not receive daemon GeoIP service: got %v", seen)
	}
	if cc := seen.LookupCountry(t.Context(), netip.MustParseAddr("1.1.1.1")); cc != "SG" {
		t.Fatalf("plugin GeoIP lookup = %q, want SG", cc)
	}

	// Reload with the same stable *pluginGeoIPService pointer reuses the plugin instance.
	second, err := loadMITM(t.Context(), conf, nil, http.DefaultClient, http.DefaultClient, configured, first.Host, []string{dir}, nil, nil, geo)
	if err == nil {
		err = second.Build(t.Context())
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Host.Close() })
	if builds != 1 {
		t.Fatalf("builds = %d, want 1 (stable GeoIPService pointer should preserve reuse)", builds)
	}
}
