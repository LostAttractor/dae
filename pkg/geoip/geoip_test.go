// SPDX-License-Identifier: AGPL-3.0-only

package geoip

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/pkg/geodata"
	"google.golang.org/protobuf/proto"
)

type testNet struct {
	prefix string
	record int
}

// writeTestMMDB constructs a minimal valid 24-bit MMDB file from self-written
// binary records with zero external dependencies.
func writeTestMMDB(t testing.TB, dir, name, dbType string, version int, networks []testNet, records ...[]byte) string {
	t.Helper()
	nodes := [][2]int{{-1, -1}}
	for _, network := range networks {
		prefix := netip.MustParsePrefix(network.prefix)
		ip := prefix.Addr().As16()
		start, bits := 0, prefix.Bits()
		if prefix.Addr().Is4() {
			if version == 4 {
				start = 96
			} else {
				ip[10], ip[11] = 0, 0
				bits += 96
			}
		}
		node := 0
		for bit := range bits {
			side := int(ip[(start+bit)/8] >> (7 - (start+bit)%8) & 1)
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
	content = append(content, mmdbMap(
		"binary_format_major_version", mmdbUint(2),
		"binary_format_minor_version", mmdbUint(0),
		"database_type", mmdbStr(dbType),
		"build_epoch", mmdbUint(1700000000),
		"ip_version", mmdbUint(version),
		"record_size", mmdbUint(24),
		"node_count", mmdbUint(len(nodes)),
	)...)
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mmdbStr(s string) []byte {
	n := len(s)
	if n < 29 {
		return append([]byte{0x40 | byte(n)}, s...)
	}
	if n < 285 {
		return append([]byte{0x40 | 29, byte(n - 29)}, s...)
	}
	panic("test string too long")
}

func mmdbUint(n int) []byte {
	return binary.BigEndian.AppendUint32([]byte{0xc4}, uint32(n))
}

func mmdbFloat64(v float64) []byte {
	return binary.BigEndian.AppendUint64([]byte{0x68}, math.Float64bits(v))
}

func mmdbMap(pairs ...any) []byte {
	count := len(pairs) / 2
	if count >= 29 {
		panic("test map too large")
	}
	data := []byte{0xe0 | byte(count)}
	for i := 0; i < len(pairs); i += 2 {
		data = append(data, mmdbStr(pairs[i].(string))...)
		data = append(data, pairs[i+1].([]byte)...)
	}
	return data
}

func mmdbSlice(items ...[]byte) []byte {
	if len(items) >= 29 {
		panic("test slice too large")
	}
	// Extended type 11 (array/slice): control byte = (0<<5)|len, next byte = 11-7 = 4.
	data := []byte{byte(len(items)), 0x04}
	for _, item := range items {
		data = append(data, item...)
	}
	return data
}

func writeTestGeoIPDat(t testing.TB, dir, name string, entries []*geodata.GeoIP, nonCanonical bool) string {
	t.Helper()
	raw, err := proto.Marshal(&geodata.GeoIPList{Entry: entries})
	if err != nil {
		t.Fatal(err)
	}
	if nonCanonical {
		// Prepend a valid unknown varint field (field 2 = 1) to exercise unknown-field skipping.
		raw = append([]byte{0x10, 0x01}, raw...)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustCIDR(s string) *geodata.CIDR {
	p := netip.MustParsePrefix(s)
	return &geodata.CIDR{
		Ip:     p.Addr().AsSlice(),
		Prefix: uint32(p.Bits()),
	}
}

// Reference list of recognized ISO-3166-1 alpha-2 codes, including XK.
const isoAlpha2Codes = "" +
	"ADAEAFAGAIALAMAOAQARASATAUAWAXAZ" +
	"BABBBDBEBFBGBHBIBJBLBMBNBOBQBRBSBTBVBWBYBZ" +
	"CACCCDCFCGCHCICKCLCMCNCOCRCUCVCWCXCYCZ" +
	"DEDJDKDMDODZ" +
	"ECEEEGEHERESET" +
	"FIFJFKFMFOFR" +
	"GAGBGDGEGFGGGHGIGLGMGNGPGQGRGSGTGUGWGY" +
	"HKHMHNHRHTHU" +
	"IDIEILIMINIOIQIRISIT" +
	"JEJMJOJP" +
	"KEKGKHKIKMKNKPKRKWKYKZ" +
	"LALBLCLILKLRLSLTLULVLY" +
	"MAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZ" +
	"NANCNENFNGNINLNONPNRNUNZ" +
	"OM" +
	"PAPEPFPGPHPKPLPMPNPRPSPTPWPY" +
	"QA" +
	"RERORSRURW" +
	"SASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSVSXSYSZ" +
	"TCTDTFTGTHTJTKTLTMTNTOTRTTTVTWTZ" +
	"UAUGUMUSUYUZ" +
	"VAVCVEVGVIVNVU" +
	"WFWS" +
	"XK" +
	"YEYT" +
	"ZAZMZW"

func TestISOAlpha2Integrity(t *testing.T) {
	if len(countryCentroids) != len(isoAlpha2Codes)/2 {
		t.Fatalf("country centroid count = %d, want %d", len(countryCentroids), len(isoAlpha2Codes)/2)
	}
	if len(isoAlpha2Codes) != 500 {
		t.Fatalf("expected 250 ISO codes (500 bytes), got %d bytes", len(isoAlpha2Codes))
	}
	seen := make(map[string]bool, 250)
	for i := 0; i < len(isoAlpha2Codes); i += 2 {
		code := isoAlpha2Codes[i : i+2]
		if seen[code] {
			t.Fatalf("duplicate code: %q", code)
		}
		seen[code] = true
		got, ok := isoAlpha2Code(code)
		if !ok || got != code {
			t.Fatalf("isoAlpha2Code(%q) = (%q, %v)", code, got, ok)
		}
		c, ok := LookupCountryCentroid(code)
		if !ok || c.Code != code || c.Name == "" || c.Continent == "" ||
			c.Lat < -90 || c.Lat > 90 || c.Lon < -180 || c.Lon > 180 {
			t.Fatalf("invalid centroid for %q: %+v", code, c)
		}
		gotB, okB := isoAlpha2CodeBytes([]byte(code))
		if !okB || gotB != code {
			t.Fatalf("isoAlpha2CodeBytes(%q) = (%q, %v)", code, gotB, okB)
		}
	}
	us, ok := isoAlpha2Code("us")
	if !ok || us != "US" {
		t.Fatalf("case-insensitive lookup failed: %q, %v", us, ok)
	}
	if !IsValidCountryCode("cn") || IsValidCountryCode("ZZ") || IsValidCountryCode("CLOUDFLARE") {
		t.Fatal("IsValidCountryCode mismatch")
	}
}

func TestSchemasMaxMindCityCountryASNAndSimple(t *testing.T) {
	dir := t.TempDir()

	// 1. MaxMind City + secondary ASN MMDB
	cityPath := writeTestMMDB(t, dir, "GeoLite2-City.mmdb", "GeoLite2-City", 6, []testNet{
		{"192.0.2.0/24", 0},
		{"198.51.100.0/24", 1},
		{"2001:db8::/32", 0},
	},
		mmdbMap(
			"country", mmdbMap("iso_code", mmdbStr("US"), "names", mmdbMap("en", mmdbStr("United States"))),
			"continent", mmdbMap("code", mmdbStr("NA")),
			"city", mmdbMap("names", mmdbMap("en", mmdbStr("San Francisco"))),
			"location", mmdbMap("latitude", mmdbFloat64(37.7749), "longitude", mmdbFloat64(-122.4194)),
		),
		// Fallback to registered_country when country is absent (common on anycast blocks)
		mmdbMap(
			"registered_country", mmdbMap("iso_code", mmdbStr("au"), "names", mmdbMap("en", mmdbStr("Australia"))),
			"continent", mmdbMap("code", mmdbStr("OC")),
		),
	)

	asnPath := writeTestMMDB(t, dir, "GeoLite2-ASN.mmdb", "GeoLite2-ASN", 6, []testNet{
		{"192.0.2.0/24", 0},
		{"203.0.113.0/24", 1},
	},
		mmdbMap("autonomous_system_number", mmdbUint(13335), "autonomous_system_organization", mmdbStr("Cloudflare, Inc.")),
		mmdbMap("autonomous_system_number", mmdbUint(15169), "autonomous_system_organization", mmdbStr("Google LLC")),
	)

	cfg := Config{PrimaryMMDB: cityPath, ASNMMDB: asnPath}
	lightweight, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer lightweight.Close()

	cfg.IncludeLocation = true
	engine, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	if caps := engine.Capabilities(); !caps.Available || !caps.HasCity || !caps.HasCoordinates || !caps.HasASN ||
		!caps.Primary.Loaded || caps.Primary.DatabaseType != "GeoLite2-City" || !caps.ASN.Loaded {
		t.Fatalf("city and ASN capabilities = %+v", caps)
	}

	// Exact Country + ASN match (including IPv4-in-IPv6 unmapping & IPv6 match)
	for _, rawIP := range []string{"192.0.2.42", "::ffff:192.0.2.42"} {
		ip := netip.MustParseAddr(rawIP)
		if cc := engine.LookupCountry(ip); cc != "US" {
			t.Fatalf("LookupCountry(%s) = %q, want US", rawIP, cc)
		}
		if asn, org := engine.LookupASN(ip); asn != 13335 || org != "Cloudflare, Inc." {
			t.Fatalf("LookupASN(%s) = (%d, %q)", rawIP, asn, org)
		}
		info := engine.Lookup(ip)
		if asn, org := lightweight.LookupASN(ip); asn != info.ASN || org != info.ASOrg || lightweight.LookupCountry(ip) != info.CountryCode {
			t.Fatalf("lightweight and full lookup disagree: %+v", info)
		}
		if simple := lightweight.Lookup(ip); simple.City != "" || simple.Latitude == info.Latitude || simple.Longitude == info.Longitude {
			t.Fatalf("lightweight lookup decoded city details: %+v", simple)
		}
		if info.CountryCode != "US" || info.ASN != 13335 || info.ASOrg != "Cloudflare, Inc." ||
			info.CountryName != "United States" || info.ContinentCode != "NA" || info.City != "San Francisco" ||
			!info.HasCoords || info.Latitude != 37.7749 || info.Longitude != -122.4194 {
			t.Fatalf("Lookup(%s) = %+v", rawIP, info)
		}
	}
	if cc := engine.LookupCountry(netip.MustParseAddr("2001:db8::1")); cc != "US" {
		t.Fatalf("ipv6 LookupCountry = %q", cc)
	}

	// registered_country fallback with case normalization
	if cc := engine.LookupCountry(netip.MustParseAddr("198.51.100.1")); cc != "AU" {
		t.Fatalf("registered_country LookupCountry = %q, want AU", cc)
	}
	au, _ := LookupCountryCentroid("AU")
	if info := engine.Lookup(netip.MustParseAddr("198.51.100.1")); info.CountryName != "Australia" ||
		info.ContinentCode != "OC" || !info.HasCoords || info.Latitude != au.Lat || info.Longitude != au.Lon {
		t.Fatalf("registered country did not use centroid: %+v", info)
	}

	if err := lightweight.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	if got := lightweight.Lookup(netip.MustParseAddr("192.0.2.42")); got.City != "San Francisco" {
		t.Fatalf("reload did not enable detailed lookup: %+v", got)
	}

	// ASN-only IP (not in primary DB)
	if cc := engine.LookupCountry(netip.MustParseAddr("203.0.113.9")); cc != "" {
		t.Fatalf("asn-only LookupCountry = %q, want empty", cc)
	}
	if asn, org := engine.LookupASN(netip.MustParseAddr("203.0.113.9")); asn != 15169 || org != "Google LLC" {
		t.Fatalf("asn-only LookupASN = (%d, %q)", asn, org)
	}

	// Unknown IP and invalid addr
	if got := engine.Lookup(netip.MustParseAddr("10.0.0.1")); got.Found() {
		t.Fatalf("expected empty lookup for unknown IP, got %+v", got)
	}
	if got := engine.Lookup(netip.Addr{}); got.Found() {
		t.Fatalf("expected empty lookup for invalid IP, got %+v", got)
	}
	if cc := engine.LookupCountry(netip.Addr{}); cc != "" {
		t.Fatalf("invalid LookupCountry = %q", cc)
	}
	if asn, org := engine.LookupASN(netip.Addr{}); asn != 0 || org != "" {
		t.Fatalf("invalid LookupASN = (%d, %q)", asn, org)
	}

	// 2. Hybrid single MMDB (Country + ASN in primary, no separate ASN DB)
	hybridPath := writeTestMMDB(t, dir, "hybrid.mmdb", "GeoIP2-Enterprise", 4, []testNet{
		{"192.0.2.0/24", 0},
	}, mmdbMap(
		"country", mmdbMap("iso_code", mmdbStr("sg")),
		"autonomous_system_number", mmdbUint(45102),
		"autonomous_system_organization", mmdbStr("Alibaba"),
	))
	eHybrid, err := Open(Config{PrimaryMMDB: hybridPath, DisableDiscovery: true, DisableFallback: true})
	if err != nil {
		t.Fatalf("Open hybrid failed: %v", err)
	}
	defer eHybrid.Close()
	if cc := eHybrid.LookupCountry(netip.MustParseAddr("192.0.2.1")); cc != "SG" {
		t.Fatalf("hybrid country = %q", cc)
	}
	if asn, org := eHybrid.LookupASN(netip.MustParseAddr("192.0.2.1")); asn != 45102 || org != "Alibaba" {
		t.Fatalf("hybrid ASN = (%d, %q)", asn, org)
	}

	// 3. sing-box / MetaCubeX root-string MMDB
	rootStrPath := writeTestMMDB(t, dir, "sing-geoip.mmdb", "sing-geoip", 4, []testNet{
		{"192.0.2.0/24", 0},
		{"198.51.100.0/24", 1},
	}, mmdbStr("cn"), mmdbStr("JP"))

	eRoot, err := Open(Config{PrimaryMMDB: rootStrPath, DisableDiscovery: true, DisableFallback: true})
	if err != nil {
		t.Fatalf("Open root-string failed: %v", err)
	}
	defer eRoot.Close()
	if cc := eRoot.LookupCountry(netip.MustParseAddr("192.0.2.1")); cc != "CN" {
		t.Fatalf("root-string lookup = %q, want CN", cc)
	}
	if cc := eRoot.LookupCountry(netip.MustParseAddr("198.51.100.1")); cc != "JP" {
		t.Fatalf("root-string lookup = %q, want JP", cc)
	}

	// 4. Flat-map MMDB (iso_code / country string)
	flatPath := writeTestMMDB(t, dir, "flat.mmdb", "custom-flat", 4, []testNet{
		{"192.0.2.0/24", 0},
		{"198.51.100.0/24", 1},
	},
		mmdbMap("iso_code", mmdbStr("de")),
		mmdbMap("country", mmdbStr("gb")),
	)
	eFlat, err := Open(Config{PrimaryMMDB: flatPath, DisableDiscovery: true, DisableFallback: true})
	if err != nil {
		t.Fatalf("Open flat-map failed: %v", err)
	}
	defer eFlat.Close()
	if de := eFlat.LookupCountry(netip.MustParseAddr("192.0.2.10")); de != "DE" {
		t.Fatalf("flat-map DE = %q", de)
	}
	if gb := eFlat.LookupCountry(netip.MustParseAddr("198.51.100.10")); gb != "GB" {
		t.Fatalf("flat-map GB = %q", gb)
	}
}

func TestGeoIPDatFallbackAndLongestPrefixMatch(t *testing.T) {
	for _, nonCanonical := range []bool{false, true} {
		t.Run(fmt.Sprintf("nonCanonical=%v", nonCanonical), func(t *testing.T) {
			dir := t.TempDir()
			writeTestGeoIPDat(t, dir, "geoip.dat", []*geodata.GeoIP{
				{
					CountryCode: "US",
					Cidr: []*geodata.CIDR{
						mustCIDR("192.0.0.0/16"),
						mustCIDR("2001:db8::/32"),
					},
				},
				{
					CountryCode: "jp",
					Cidr: []*geodata.CIDR{
						mustCIDR("192.0.2.0/24"),
						mustCIDR("2001:db8:abcd::/48"),
						mustCIDR("2001:db8:abcd::1/128"),
					},
				},
				{
					CountryCode: "DE",
					Cidr: []*geodata.CIDR{
						mustCIDR("192.0.2.128/25"),
					},
				},
				// Non-ISO vendor tags and InverseMatch entries must be ignored.
				{
					CountryCode: "CLOUDFLARE",
					Cidr:        []*geodata.CIDR{mustCIDR("192.0.2.0/24")},
				},
				{
					CountryCode:  "FR",
					InverseMatch: true,
					Cidr:         []*geodata.CIDR{mustCIDR("192.0.2.0/24")},
				},
			}, nonCanonical)

			engine, err := Open(Config{
				LocationFinder: assets.NewLocationFinder([]string{dir}),
				SyncFallback:   false, // test async background loading
			})
			if err != nil {
				t.Fatalf("Open fallback failed: %v", err)
			}
			defer engine.Close()

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := engine.WaitReady(ctx); err != nil {
				t.Fatalf("WaitReady failed: %v", err)
			}

			if caps := engine.Capabilities(); !caps.Available || !caps.GeoIPDat.Loaded || !caps.HasCoordinates {
				t.Fatalf("fallback capabilities = %+v", caps)
			}

			cases := []struct {
				ip   string
				want string
			}{
				{"192.0.1.5", "US"},
				{"192.0.2.5", "JP"},
				{"::ffff:192.0.2.200", "DE"},
				{"2001:db8::1", "US"},
				{"2001:db8:abcd::9", "JP"},
				{"2001:db8:abcd::1", "JP"},
				{"10.1.2.3", ""},
			}
			for _, tc := range cases {
				ip := netip.MustParseAddr(tc.ip)
				if got := engine.LookupCountry(ip); got != tc.want {
					t.Fatalf("LookupCountry(%s) = %q, want %q", tc.ip, got, tc.want)
				}
				got := engine.Lookup(ip)
				if got.CountryCode != tc.want {
					t.Fatalf("Lookup(%s) = %+v, want %q", tc.ip, got, tc.want)
				}
				if c, ok := LookupCountryCentroid(tc.want); ok && (!got.HasCoords ||
					got.Latitude != c.Lat || got.Longitude != c.Lon || got.CountryName != c.Name || got.ContinentCode != c.Continent) {
					t.Fatalf("fallback lookup missed centroid for %s: %+v", tc.ip, got)
				}
			}
		})
	}
}

func TestAutoDiscoverPrefersCountryMMDBOverCityAndGeoIPDat(t *testing.T) {
	dir := t.TempDir()
	writeTestGeoIPDat(t, dir, "geoip.dat", []*geodata.GeoIP{
		{CountryCode: "FR", Cidr: []*geodata.CIDR{mustCIDR("192.0.2.0/24")}},
	}, false)
	writeTestMMDB(t, dir, "GeoLite2-City.mmdb", "GeoLite2-City", 4, []testNet{
		{"192.0.2.0/24", 0},
	}, mmdbMap("country", mmdbMap("iso_code", mmdbStr("DE"))))
	writeTestMMDB(t, dir, "GeoLite2-Country.mmdb", "GeoLite2-Country", 4, []testNet{
		{"192.0.2.0/24", 0},
	}, mmdbMap("country", mmdbMap("iso_code", mmdbStr("SG"))))
	writeTestMMDB(t, dir, "GeoLite2-ASN.mmdb", "GeoLite2-ASN", 4, []testNet{
		{"192.0.2.0/24", 0},
	}, mmdbMap("autonomous_system_number", mmdbUint(45102), "autonomous_system_organization", mmdbStr("Alibaba")))

	engine, err := Open(Config{LocationFinder: assets.NewLocationFinder([]string{dir})})
	if err != nil {
		t.Fatalf("Open auto-discover failed: %v", err)
	}
	defer engine.Close()

	if engine.dat != nil {
		t.Fatal("geoip.dat fallback unexpectedly loaded when Country MMDB exists")
	}
	if cc := engine.LookupCountry(netip.MustParseAddr("192.0.2.1")); cc != "SG" {
		t.Fatalf("auto-discover country = %q, want SG (Country MMDB preferred over City)", cc)
	}
	if asn, org := engine.LookupASN(netip.MustParseAddr("192.0.2.1")); asn != 45102 || org != "Alibaba" {
		t.Fatalf("auto-discover ASN = (%d, %q)", asn, org)
	}

	if err := engine.Reload(Config{LocationFinder: assets.NewLocationFinder([]string{dir}), IncludeLocation: true}); err != nil {
		t.Fatal(err)
	}
	if cc := engine.LookupCountry(netip.MustParseAddr("192.0.2.1")); cc != "DE" {
		t.Fatalf("detailed auto-discovery country = %q, want DE (City MMDB preferred)", cc)
	}
}

func TestDiscoveryErrorPreservesSnapshot(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DAE_LOCATION_ASSET", dir)
	countryPath := writeTestMMDB(t, t.TempDir(), "country.mmdb", "GeoLite2-Country", 4,
		[]testNet{{"192.0.2.0/24", 0}}, mmdbMap("country", mmdbMap("iso_code", mmdbStr("US"))))
	asnPath := writeTestMMDB(t, t.TempDir(), "asn.mmdb", "GeoLite2-ASN", 4,
		[]testNet{{"192.0.2.0/24", 0}}, mmdbMap("autonomous_system_number", mmdbUint(123)))
	engine, err := Open(Config{PrimaryMMDB: countryPath, ASNMMDB: asnPath, DisableDiscovery: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })

	ip := netip.MustParseAddr("192.0.2.1")
	for _, name := range []string{"GeoLite2-Country.mmdb", "GeoLite2-ASN.mmdb", "geoip.dat"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			if err := os.Symlink(name, path); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Remove(path) })
			cfg := Config{LocationFinder: assets.NewLocationFinder(nil)}
			if err := engine.Reload(cfg); !errors.Is(err, syscall.ELOOP) {
				t.Fatalf("Reload for broken %s = %v, want ELOOP", name, err)
			}
			if got := engine.Lookup(ip); got.CountryCode != "US" || got.ASN != 123 {
				t.Fatalf("failed reload changed the snapshot: %+v", got)
			}
		})
	}
}

func TestOpenContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	engine, err := OpenContext(ctx, Config{PrimaryMMDB: "nonexistent.mmdb"})
	t.Cleanup(func() { _ = engine.Close() })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("OpenContext = %v, want context.Canceled", err)
	}
}

func TestHandleReuseAndConcurrentHotReload(t *testing.T) {
	dir := t.TempDir()
	dbPath := writeTestMMDB(t, dir, "geoip.mmdb", "GeoLite2-Country", 4, []testNet{
		{"192.0.2.0/24", 0},
	}, mmdbMap("country", mmdbMap("iso_code", mmdbStr("US"))))

	engine, err := Open(Config{PrimaryMMDB: dbPath, DisableDiscovery: true, DisableFallback: true})
	if err != nil {
		t.Fatal(err)
	}

	// Unchanged file identity reuses the exact same mmdbHandle pointer.
	firstHandle := engine.primary
	if err := engine.Reload(Config{PrimaryMMDB: dbPath, DisableDiscovery: true, DisableFallback: true}); err != nil {
		t.Fatal(err)
	}
	if engine.primary != firstHandle {
		t.Fatal("Reload reopened unchanged MMDB instead of reusing handle")
	}

	// Replace file atomically via rename.
	tmpPath := writeTestMMDB(t, dir, "geoip.mmdb.tmp", "GeoLite2-Country", 4, []testNet{
		{"192.0.2.0/24", 0},
	}, mmdbMap("country", mmdbMap("iso_code", mmdbStr("JP"))))
	if err := os.Rename(tmpPath, dbPath); err != nil {
		t.Fatal(err)
	}
	if err := engine.Reload(Config{PrimaryMMDB: dbPath, DisableDiscovery: true, DisableFallback: true}); err != nil {
		t.Fatal(err)
	}
	if engine.primary == firstHandle {
		t.Fatal("Reload did not swap replaced MMDB handle")
	}
	if got := engine.LookupCountry(netip.MustParseAddr("192.0.2.1")); got != "JP" {
		t.Fatalf("reloaded engine lookup = %q, want JP", got)
	}

	// Stress test concurrent Lookups vs atomic Reloads + Close under -race.
	var stop atomic.Bool
	var wg sync.WaitGroup
	targetIP := netip.MustParseAddr("192.0.2.55")
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				if cc := engine.LookupCountry(targetIP); cc != "" && cc != "US" && cc != "JP" && cc != "CN" {
					t.Errorf("unexpected country during reload: %q", cc)
					return
				}
				_, _ = engine.LookupASN(targetIP)
			}
		}()
	}

	codes := []string{"CN", "US", "JP"}
	for i := range 20 {
		code := codes[i%len(codes)]
		tmp := writeTestMMDB(t, dir, fmt.Sprintf("swap-%d.mmdb", i), "GeoLite2-Country", 4, []testNet{
			{"192.0.2.0/24", 0},
		}, mmdbMap("country", mmdbMap("iso_code", mmdbStr(code))))
		if err := os.Rename(tmp, dbPath); err != nil {
			t.Fatal(err)
		}
		if err := engine.Reload(Config{PrimaryMMDB: dbPath, DisableDiscovery: true, DisableFallback: true}); err != nil {
			t.Fatal(err)
		}
	}
	stop.Store(true)
	wg.Wait()

	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}
	if got := engine.LookupCountry(targetIP); got != "" {
		t.Fatalf("closed engine returned %q", got)
	}
}

func TestOffsetCacheBoundedAndConcurrent(t *testing.T) {
	c := newOffsetCache[geoAttribution](64)
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 1000 {
				off := uintptr(id*1000 + i)
				c.Put(off, geoAttribution{CountryCode: "US"})
				_, _ = c.Get(off)
			}
		}(g)
	}
	wg.Wait()
	if len(c.sets)*offsetCacheWays != 64 {
		t.Fatalf("expected bounded 64 slots, got %d", len(c.sets)*offsetCacheWays)
	}
}

func TestEmptyEngineGraceful(t *testing.T) {
	dir := t.TempDir()
	e, err := Open(Config{LocationFinder: assets.NewLocationFinder([]string{dir})})
	if err != nil {
		t.Fatalf("empty auto-discover should not error, got %v", err)
	}
	defer e.Close()
	if got := e.Lookup(netip.MustParseAddr("1.1.1.1")); got.Found() {
		t.Fatalf("expected empty lookup, got %+v", got)
	}
}

func TestRadixTrieEdgeCases(t *testing.T) {
	tr := newIPTrie()
	// /0 default routes, /32 host route, /128 host route, IPv4-in-IPv6 >=96, and unmasked <96.
	tr.Insert(netip.MustParsePrefix("0.0.0.0/0"), 1)
	tr.Insert(netip.MustParsePrefix("192.0.2.1/32"), 2)
	tr.Insert(netip.MustParsePrefix("::ffff:198.51.100.0/120"), 3)
	tr.Insert(netip.MustParsePrefix("::/0"), 4)
	tr.Insert(netip.MustParsePrefix("::ffff:1.2.3.4/64"), 5) // unmasked; masks to ::/64
	tr.Insert(netip.MustParsePrefix("2001:db8::1/128"), 6)
	tr.Tighten()

	cases := []struct {
		ip   string
		want uint16
	}{
		{"1.2.3.4", 1},
		{"192.0.2.1", 2},
		{"192.0.2.2", 1},
		{"198.51.100.42", 3},
		{"::ffff:198.51.100.42", 3},
		{"2001:db8::1", 6},
		{"2001:db8::2", 4},
		{"::1234", 5}, // matched by masked ::/64
	}
	for _, tc := range cases {
		got, ok := tr.Lookup(netip.MustParseAddr(tc.ip))
		if !ok || got != tc.want {
			t.Fatalf("Lookup(%s) = (%d, %v), want (%d, true)", tc.ip, got, ok, tc.want)
		}
	}

	// Verify insertRaw produces identical results to Insert for IPv4-mapped IPv6 prefixes.
	raw := newIPTrie()
	raw.insertRaw(netip.MustParseAddr("0.0.0.0").AsSlice(), 0, 1)
	raw.insertRaw(netip.MustParseAddr("192.0.2.1").AsSlice(), 32, 2)
	raw.insertRaw(netip.MustParseAddr("::ffff:198.51.100.0").AsSlice(), 120, 3)
	raw.insertRaw(netip.MustParseAddr("::").AsSlice(), 0, 4)
	raw.insertRaw(netip.MustParseAddr("::ffff:1.2.3.4").AsSlice(), 64, 5)
	raw.insertRaw(netip.MustParseAddr("2001:db8::1").AsSlice(), 128, 6)
	raw.Tighten()
	for _, tc := range cases {
		got, ok := raw.Lookup(netip.MustParseAddr(tc.ip))
		if !ok || got != tc.want {
			t.Fatalf("raw Lookup(%s) = (%d, %v), want (%d, true)", tc.ip, got, ok, tc.want)
		}
	}
}

func TestSecondaryASOrgMergeAndConflictAttribution(t *testing.T) {
	dir := t.TempDir()
	// Primary hybrid MMDB reports ASN without ASOrg on both prefixes.
	primaryPath := writeTestMMDB(t, dir, "hybrid.mmdb", "GeoIP2-Enterprise", 4, []testNet{
		{"192.0.2.0/24", 0},
		{"198.51.100.0/24", 1},
		{"203.0.113.0/24", 2},
	},
		mmdbMap("country", mmdbMap("iso_code", mmdbStr("US")), "autonomous_system_number", mmdbUint(13335)),
		mmdbMap("country", mmdbMap("iso_code", mmdbStr("JP")), "autonomous_system_number", mmdbUint(15169)),
		mmdbMap("country", mmdbMap("iso_code", mmdbStr("DE")), "autonomous_system_number", mmdbUint(3320), "autonomous_system_organization", mmdbStr("Primary Org")),
	)
	// Secondary ASN MMDB matches ASN on 192.0.2.0/24 and conflicts on 198.51.100.0/24.
	asnPath := writeTestMMDB(t, dir, "GeoLite2-ASN.mmdb", "GeoLite2-ASN", 4, []testNet{
		{"192.0.2.0/24", 0},
		{"198.51.100.0/24", 1},
		{"203.0.113.0/24", 2},
	},
		mmdbMap("autonomous_system_number", mmdbUint(13335), "autonomous_system_organization", mmdbStr("Cloudflare, Inc.")),
		mmdbMap("autonomous_system_number", mmdbUint(64512), "autonomous_system_organization", mmdbStr("Conflicting ISP")),
		mmdbMap("autonomous_system_number", mmdbUint(3320), "autonomous_system_organization", mmdbStr("Secondary Org")),
	)

	e, err := Open(Config{PrimaryMMDB: primaryPath, ASNMMDB: asnPath, DisableDiscovery: true, DisableFallback: true})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer e.Close()

	// Matching ASN fills missing ASOrg from secondary DB.
	matchIP := netip.MustParseAddr("192.0.2.10")
	if info := e.Lookup(matchIP); info.CountryCode != "US" || info.ASN != 13335 || info.ASOrg != "Cloudflare, Inc." {
		t.Fatalf("matching ASN Lookup = %+v, want US/13335/Cloudflare, Inc.", info)
	}
	if asn, org := e.LookupASN(matchIP); asn != 13335 || org != "Cloudflare, Inc." {
		t.Fatalf("matching ASN LookupASN = (%d, %q), want (13335, Cloudflare, Inc.)", asn, org)
	}

	// Conflicting ASN preserves primary DB attribution and does NOT mix secondary ASOrg.
	conflictIP := netip.MustParseAddr("198.51.100.10")
	if info := e.Lookup(conflictIP); info.CountryCode != "JP" || info.ASN != 15169 || info.ASOrg != "" {
		t.Fatalf("conflicting ASN Lookup = %+v, want JP/15169/\"\"", info)
	}
	if asn, org := e.LookupASN(conflictIP); asn != 15169 || org != "" {
		t.Fatalf("conflicting ASN LookupASN = (%d, %q), want (15169, \"\")", asn, org)
	}

	// Primary with both ASN and ASOrg keeps its own ASOrg.
	completeIP := netip.MustParseAddr("203.0.113.10")
	if asn, org := e.LookupASN(completeIP); asn != 3320 || org != "Primary Org" {
		t.Fatalf("complete primary LookupASN = (%d, %q), want (3320, Primary Org)", asn, org)
	}
}

func TestEngineReloadCancelsBackgroundDatAndJoinsOnClose(t *testing.T) {
	dir := t.TempDir()
	datPath := writeTestGeoIPDat(t, dir, "geoip.dat", []*geodata.GeoIP{
		{CountryCode: "US", Cidr: []*geodata.CIDR{mustCIDR("192.0.2.0/24")}},
	}, false)
	mmdbPath := writeTestMMDB(t, dir, "GeoLite2-Country.mmdb", "GeoLite2-Country", 4, []testNet{
		{"192.0.2.0/24", 0},
	}, mmdbMap("country", mmdbMap("iso_code", mmdbStr("JP"))))

	e, err := Open(Config{GeoIPDat: datPath, SyncFallback: false})
	if err != nil {
		t.Fatal(err)
	}
	// Immediately reload with a primary MMDB while background geoip.dat may still be running.
	if err := e.Reload(Config{PrimaryMMDB: mmdbPath, DisableDiscovery: true, DisableFallback: true}); err != nil {
		t.Fatal(err)
	}
	// WaitReady must return promptly without blocking on the canceled background loader.
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := e.WaitReady(ctx); err != nil {
		t.Fatalf("WaitReady after Reload to MMDB failed: %v", err)
	}
	if got := e.LookupCountry(netip.MustParseAddr("192.0.2.1")); got != "JP" {
		t.Fatalf("lookup after reload = %q, want JP", got)
	}
	// Trigger rapid reloads back to async geoip.dat and close immediately.
	for range 5 {
		if err := e.Reload(Config{GeoIPDat: datPath, SyncFallback: false}); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestEngineKeepsPreviousSnapshotOnInvalidFallback(t *testing.T) {
	dir := t.TempDir()
	datPath := filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(datPath, []byte{0xff}, 0o600); err != nil {
		t.Fatal(err)
	}
	path := writeTestMMDB(t, dir, "geoip.mmdb", "GeoLite2-Country", 4,
		[]testNet{{"192.0.2.0/24", 0}}, mmdbMap("country", mmdbMap("iso_code", mmdbStr("JP"))))
	e, err := Open(Config{PrimaryMMDB: path, DisableDiscovery: true})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	cfg := Config{GeoIPDat: datPath, DisableDiscovery: true}
	if err := e.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	if err := e.WaitReady(t.Context()); err == nil {
		t.Fatal("invalid fallback unexpectedly loaded")
	}
	ip := netip.MustParseAddr("192.0.2.1")
	if got := e.LookupCountry(ip); got != "JP" {
		t.Fatalf("invalid fallback replaced usable database: %q", got)
	}
	writeTestGeoIPDat(t, dir, "geoip.dat", []*geodata.GeoIP{
		{CountryCode: "US", Cidr: []*geodata.CIDR{mustCIDR("192.0.2.0/24")}},
	}, false)
	if err := e.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	if err := e.WaitReady(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.LookupCountry(ip); got != "US" {
		t.Fatalf("loaded fallback did not replace the previous snapshot: %q", got)
	}
}

func TestEmptyGeoIPDatPreservesValidSnapshot(t *testing.T) {
	dir := t.TempDir()
	datPath := writeTestGeoIPDat(t, dir, "geoip.dat", []*geodata.GeoIP{
		{CountryCode: "US", Cidr: []*geodata.CIDR{mustCIDR("1.1.1.0/24")}},
	}, false)

	e, err := Open(Config{GeoIPDat: datPath, DisableDiscovery: true, SyncFallback: true})
	if err != nil {
		t.Fatalf("Open valid geoip.dat: %v", err)
	}
	defer e.Close()

	ip := netip.MustParseAddr("1.1.1.1")
	if got := e.LookupCountry(ip); got != "US" {
		t.Fatalf("initial LookupCountry = %q, want US", got)
	}

	// Atomically replace geoip.dat with a 0-byte file.
	emptyTmp := filepath.Join(dir, "geoip.dat.empty")
	if err := os.WriteFile(emptyTmp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(emptyTmp, datPath); err != nil {
		t.Fatal(err)
	}

	// Synchronous Reload (explicit and auto-discovered) must report an error
	// and preserve the previously loaded US snapshot.
	if err := e.Reload(Config{GeoIPDat: datPath, DisableDiscovery: true, SyncFallback: true}); err == nil {
		t.Fatal("sync Reload of 0-byte explicit geoip.dat unexpectedly succeeded")
	}
	if got := e.LookupCountry(ip); got != "US" {
		t.Fatalf("after failed sync explicit Reload LookupCountry = %q, want US", got)
	}
	if err := e.Reload(Config{LocationFinder: assets.NewLocationFinder([]string{dir}), SyncFallback: true}); err == nil {
		t.Fatal("sync Reload of 0-byte discovered geoip.dat unexpectedly succeeded")
	}
	if got := e.LookupCountry(ip); got != "US" {
		t.Fatalf("after failed sync discovered Reload LookupCountry = %q, want US", got)
	}

	// Async Reload + WaitReady (explicit and auto-discovered) must report an error
	// and preserve the previously loaded US snapshot.
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"explicit", Config{GeoIPDat: datPath, DisableDiscovery: true, SyncFallback: false}},
		{"discovered", Config{LocationFinder: assets.NewLocationFinder([]string{dir}), SyncFallback: false}},
	} {
		if err := e.Reload(tc.cfg); err != nil {
			t.Fatalf("async Reload(%s) returned sync error: %v", tc.name, err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		err := e.WaitReady(ctx)
		cancel()
		if err == nil {
			t.Fatalf("async WaitReady(%s) on 0-byte geoip.dat unexpectedly succeeded", tc.name)
		}
		if got := e.LookupCountry(ip); got != "US" {
			t.Fatalf("after failed async Reload(%s) LookupCountry = %q, want US", tc.name, got)
		}
	}

	// Non-empty geoip.dat yielding zero valid ISO country entries must also fail
	// and preserve the previous snapshot.
	noValidTmp := writeTestGeoIPDat(t, dir, "geoip.dat.novalid", []*geodata.GeoIP{
		{CountryCode: "CLOUDFLARE", Cidr: []*geodata.CIDR{mustCIDR("1.1.1.0/24")}},
		{CountryCode: "FR", InverseMatch: true, Cidr: []*geodata.CIDR{mustCIDR("1.1.1.0/24")}},
	}, false)
	if err := os.Rename(noValidTmp, datPath); err != nil {
		t.Fatal(err)
	}
	if err := e.Reload(Config{GeoIPDat: datPath, DisableDiscovery: true, SyncFallback: true}); err == nil {
		t.Fatal("sync Reload of geoip.dat with zero valid entries unexpectedly succeeded")
	}
	if got := e.LookupCountry(ip); got != "US" {
		t.Fatalf("after zero-entry Reload LookupCountry = %q, want US", got)
	}

	// Replacing with a valid file again updates cleanly.
	validTmp := writeTestGeoIPDat(t, dir, "geoip.dat.jp", []*geodata.GeoIP{
		{CountryCode: "JP", Cidr: []*geodata.CIDR{mustCIDR("1.1.1.0/24")}},
	}, false)
	if err := os.Rename(validTmp, datPath); err != nil {
		t.Fatal(err)
	}
	if err := e.Reload(Config{GeoIPDat: datPath, DisableDiscovery: true, SyncFallback: true}); err != nil {
		t.Fatalf("sync Reload of valid replacement failed: %v", err)
	}
	if got := e.LookupCountry(ip); got != "JP" {
		t.Fatalf("after valid replacement LookupCountry = %q, want JP", got)
	}
}

func runWithinTimeout(t *testing.T, timeout time.Duration, desc string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		t.Fatalf("%s hung for >%s (possible blocking open on FIFO)", desc, timeout)
	}
}

func TestRejectsFIFOAndSupportsSymlinks(t *testing.T) {
	dir := t.TempDir()
	fifoDat := filepath.Join(dir, "geoip.dat")
	fifoMMDB := filepath.Join(dir, "GeoLite2-Country.mmdb")
	fifoASN := filepath.Join(dir, "GeoLite2-ASN.mmdb")
	for _, p := range []string{fifoDat, fifoMMDB, fifoASN} {
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatalf("mkfifo(%s): %v", p, err)
		}
	}

	// statFileIdentity must immediately reject FIFOs as non-regular files.
	for _, p := range []string{fifoDat, fifoMMDB} {
		if _, err := statFileIdentity(p); !errors.Is(err, fs.ErrInvalid) {
			t.Fatalf("statFileIdentity(%s) err = %v, want fs.ErrInvalid", p, err)
		}
	}

	ip := netip.MustParseAddr("1.1.1.1")

	// 1. Direct Open + first lookup + Reload + Close on FIFO MMDB & geoip.dat must not block.
	runWithinTimeout(t, 2*time.Second, "FIFO MMDB explicit Open/Lookup/Reload/Close", func() {
		e, err := Open(Config{PrimaryMMDB: fifoMMDB, ASNMMDB: fifoASN, DisableDiscovery: true, DisableFallback: true})
		if err == nil {
			t.Errorf("Open on FIFO MMDB unexpectedly succeeded")
		}
		if got := e.LookupCountry(ip); got != "" {
			t.Errorf("LookupCountry on FIFO MMDB = %q, want empty", got)
		}
		if err := e.Reload(Config{PrimaryMMDB: fifoMMDB, ASNMMDB: fifoASN, DisableDiscovery: true, DisableFallback: true}); err == nil {
			t.Errorf("Reload on FIFO MMDB unexpectedly succeeded")
		}
		if err := e.Close(); err != nil {
			t.Errorf("Close on FIFO MMDB engine: %v", err)
		}
	})

	runWithinTimeout(t, 2*time.Second, "FIFO geoip.dat sync+async Open/Lookup/Reload/Close", func() {
		e, err := Open(Config{GeoIPDat: fifoDat, DisableDiscovery: true, SyncFallback: true})
		if err == nil {
			t.Errorf("sync Open on FIFO geoip.dat unexpectedly succeeded")
		}
		if got := e.LookupCountry(ip); got != "" {
			t.Errorf("LookupCountry on FIFO geoip.dat = %q, want empty", got)
		}
		if err := e.Reload(Config{GeoIPDat: fifoDat, DisableDiscovery: true, SyncFallback: false}); err != nil {
			t.Errorf("async Reload on FIFO geoip.dat sync err: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		waitErr := e.WaitReady(ctx)
		cancel()
		if waitErr == nil {
			t.Errorf("async WaitReady on FIFO geoip.dat unexpectedly succeeded")
		}
		if err := e.Close(); err != nil {
			t.Errorf("Close on FIFO geoip.dat engine: %v", err)
		}
	})

	runWithinTimeout(t, 2*time.Second, "FIFO auto-discovery Open/Lookup/Reload/Close", func() {
		cfg := Config{LocationFinder: assets.NewLocationFinder([]string{dir}), SyncFallback: true}
		e, err := Open(cfg)
		if err != nil {
			t.Errorf("auto-discovery Open on FIFO dir: %v", err)
		}
		if got := e.LookupCountry(ip); got != "" {
			t.Errorf("auto-discovery FIFO LookupCountry = %q, want empty", got)
		}
		if err := e.Reload(cfg); err != nil {
			t.Errorf("auto-discovery Reload on FIFO dir: %v", err)
		}
		if err := e.Close(); err != nil {
			t.Errorf("auto-discovery Close on FIFO dir: %v", err)
		}
	})

	// 2. Replacing a valid database with a FIFO preserves the existing snapshot without blocking.
	swapDir := t.TempDir()
	validDat := writeTestGeoIPDat(t, swapDir, "geoip.dat", []*geodata.GeoIP{
		{CountryCode: "DE", Cidr: []*geodata.CIDR{mustCIDR("1.1.1.0/24")}},
	}, false)
	runWithinTimeout(t, 2*time.Second, "replace valid geoip.dat with FIFO", func() {
		e, err := Open(Config{GeoIPDat: validDat, DisableDiscovery: true, SyncFallback: true})
		if err != nil {
			t.Fatalf("Open valid geoip.dat: %v", err)
		}
		defer e.Close()
		if got := e.LookupCountry(ip); got != "DE" {
			t.Fatalf("initial LookupCountry = %q, want DE", got)
		}
		fifoSwap := filepath.Join(swapDir, "geoip.dat.fifo")
		if err := syscall.Mkfifo(fifoSwap, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(fifoSwap, validDat); err != nil {
			t.Fatal(err)
		}
		if err := e.Reload(Config{GeoIPDat: validDat, DisableDiscovery: true, SyncFallback: true}); err == nil {
			t.Errorf("Reload after replacing with FIFO unexpectedly succeeded")
		}
		if got := e.LookupCountry(ip); got != "DE" {
			t.Errorf("LookupCountry after FIFO reload = %q, want DE", got)
		}
	})

	// 3. Symlink pointing to a FIFO must also be rejected promptly without blocking.
	fifoLink := filepath.Join(dir, "link-to-fifo.mmdb")
	if err := os.Symlink(fifoMMDB, fifoLink); err != nil {
		t.Fatal(err)
	}
	runWithinTimeout(t, 2*time.Second, "symlink to FIFO", func() {
		e, err := Open(Config{PrimaryMMDB: fifoLink, DisableDiscovery: true, DisableFallback: true})
		if err == nil {
			t.Errorf("Open on symlink to FIFO unexpectedly succeeded")
		}
		_ = e.Close()
	})

	// 4. Symlinks pointing to regular .dat and MMDB files must load cleanly.
	realDir := t.TempDir()
	linkDir := t.TempDir()
	realDat := writeTestGeoIPDat(t, realDir, "real-geoip.dat", []*geodata.GeoIP{
		{CountryCode: "FR", Cidr: []*geodata.CIDR{mustCIDR("1.1.1.0/24")}},
	}, false)
	realCountry := writeTestMMDB(t, realDir, "real-country.mmdb", "GeoLite2-Country", 4,
		[]testNet{{"1.1.1.0/24", 0}},
		mmdbMap("country", mmdbMap("iso_code", mmdbStr("SG"))),
	)
	realASN := writeTestMMDB(t, realDir, "real-asn.mmdb", "GeoLite2-ASN", 4,
		[]testNet{{"1.1.1.0/24", 0}},
		mmdbMap("autonomous_system_number", mmdbUint(13335), "autonomous_system_organization", mmdbStr("Cloudflare, Inc.")),
	)

	datLink := filepath.Join(linkDir, "geoip.dat")
	countryLink := filepath.Join(linkDir, "GeoLite2-Country.mmdb")
	asnLink := filepath.Join(linkDir, "GeoLite2-ASN.mmdb")
	for _, pair := range [][2]string{
		{realDat, datLink},
		{realCountry, countryLink},
		{realASN, asnLink},
	} {
		if err := os.Symlink(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}

	eDat, err := Open(Config{GeoIPDat: datLink, DisableDiscovery: true, SyncFallback: true})
	if err != nil {
		t.Fatalf("Open symlink geoip.dat: %v", err)
	}
	defer eDat.Close()
	if got := eDat.LookupCountry(ip); got != "FR" {
		t.Fatalf("symlink geoip.dat LookupCountry = %q, want FR", got)
	}

	eMMDB, err := Open(Config{PrimaryMMDB: countryLink, ASNMMDB: asnLink, DisableDiscovery: true, DisableFallback: true})
	if err != nil {
		t.Fatalf("Open symlink MMDB: %v", err)
	}
	defer eMMDB.Close()
	if got := eMMDB.LookupCountry(ip); got != "SG" {
		t.Fatalf("symlink MMDB LookupCountry = %q, want SG", got)
	}
	if asn, org := eMMDB.LookupASN(ip); asn != 13335 || org != "Cloudflare, Inc." {
		t.Fatalf("symlink MMDB LookupASN = (%d, %q), want (13335, Cloudflare, Inc.)", asn, org)
	}
}

func BenchmarkOffsetCacheParallelEvict(b *testing.B) {
	c := newOffsetCache[geoAttribution](64)
	info := geoAttribution{CountryCode: "US"}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var i uintptr
		for pb.Next() {
			off := (i & 255) + 1
			if _, ok := c.Get(off); !ok {
				c.Put(off, info)
			}
			i++
		}
	})
}

func buildBenchCityMMDB(b *testing.B, count int) string {
	b.Helper()
	networks := make([]testNet, count)
	for i := range networks {
		networks[i] = testNet{fmt.Sprintf("%d.%d.0.0/16", (i>>8)&255, i&255), i % 32}
	}
	countries := []string{"US", "CN", "JP", "DE", "GB", "SG", "AU", "FR"}
	records := make([][]byte, 32)
	for i := range records {
		cc := countries[i%len(countries)]
		records[i] = mmdbMap(
			"country", mmdbMap("iso_code", mmdbStr(cc), "names", mmdbMap("en", mmdbStr("Country-"+cc))),
			"continent", mmdbMap("code", mmdbStr("NA")),
			"city", mmdbMap("names", mmdbMap("en", mmdbStr(fmt.Sprintf("City-%d", i)))),
			"location", mmdbMap("latitude", mmdbFloat64(37.0+float64(i)*0.1), "longitude", mmdbFloat64(-122.0)),
		)
	}
	return writeTestMMDB(b, b.TempDir(), "GeoLite2-City.mmdb", "GeoLite2-City", 4, networks, records...)
}

func buildBenchASNMMDB(b *testing.B, count int) string {
	b.Helper()
	networks := make([]testNet, count)
	for i := range networks {
		networks[i] = testNet{fmt.Sprintf("%d.%d.0.0/16", (i>>8)&255, i&255), i % 32}
	}
	records := make([][]byte, 32)
	for i := range records {
		records[i] = mmdbMap(
			"autonomous_system_number", mmdbUint(10000+i),
			"autonomous_system_organization", mmdbStr(fmt.Sprintf("Example ISP %d", i)),
		)
	}
	return writeTestMMDB(b, b.TempDir(), "GeoLite2-ASN.mmdb", "GeoLite2-ASN", 4, networks, records...)
}

func buildBenchGeoIPDat(b *testing.B) string {
	b.Helper()
	dir := b.TempDir()
	countries := []string{"US", "CN", "JP", "DE", "GB", "SG", "AU", "FR"}
	entries := make([]*geodata.GeoIP, 0, len(countries)+2)
	for i, cc := range countries {
		cidrs := make([]*geodata.CIDR, 0, 512)
		for j := range 512 {
			cidrs = append(cidrs, &geodata.CIDR{
				Ip:     []byte{byte(i*32 + (j >> 4)), byte(j & 15), 0, 0},
				Prefix: 16,
			})
		}
		entries = append(entries, &geodata.GeoIP{CountryCode: cc, Cidr: cidrs})
	}
	// Include realistic non-ISO vendor entries that should be skipped in O(1).
	for _, vendor := range []string{"CLOUDFLARE", "GOOGLE"} {
		cidrs := make([]*geodata.CIDR, 0, 512)
		for j := range 512 {
			cidrs = append(cidrs, &geodata.CIDR{
				Ip:     []byte{byte(10 + (j >> 8)), byte(j & 255), 0, 0},
				Prefix: 16,
			})
		}
		entries = append(entries, &geodata.GeoIP{CountryCode: vendor, Cidr: cidrs})
	}
	return writeTestGeoIPDat(b, dir, "geoip.dat", entries, false)
}

func BenchmarkLookupCountry(b *testing.B) {
	cityPath := buildBenchCityMMDB(b, 4096)
	asnPath := buildBenchASNMMDB(b, 4096)
	engine, err := Open(Config{PrimaryMMDB: cityPath, ASNMMDB: asnPath, DisableDiscovery: true, DisableFallback: true})
	if err != nil {
		b.Fatal(err)
	}
	defer engine.Close()

	ips := make([]netip.Addr, 256)
	for i := range ips {
		ips[i] = netip.AddrFrom4([4]byte{byte(i >> 4), byte(i & 15), 1, 1})
		_ = engine.LookupCountry(ips[i])
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink string
	for i := 0; b.Loop(); i++ {
		sink = engine.LookupCountry(ips[i&255])
	}
	if sink == "" {
		b.Fatal("unexpected miss")
	}
}

func BenchmarkLookupASN(b *testing.B) {
	cityPath := buildBenchCityMMDB(b, 4096)
	asnPath := buildBenchASNMMDB(b, 4096)
	engine, err := Open(Config{PrimaryMMDB: cityPath, ASNMMDB: asnPath, DisableDiscovery: true, DisableFallback: true})
	if err != nil {
		b.Fatal(err)
	}
	defer engine.Close()

	ips := make([]netip.Addr, 256)
	for i := range ips {
		ips[i] = netip.AddrFrom4([4]byte{byte(i >> 4), byte(i & 15), 1, 1})
		_, _ = engine.LookupASN(ips[i])
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink uint32
	for i := 0; b.Loop(); i++ {
		sink, _ = engine.LookupASN(ips[i&255])
	}
	if sink == 0 {
		b.Fatal("unexpected miss")
	}
}

func BenchmarkDatLoad(b *testing.B) {
	datPath := buildBenchGeoIPDat(b)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		db, err := loadGeoIPDat(context.Background(), datPath)
		if err != nil || db == nil {
			b.Fatalf("loadGeoIPDat: %v", err)
		}
	}
}

func BenchmarkEngineLookupMMDBHit(b *testing.B) {
	path := buildBenchCityMMDB(b, 4096)
	engine, err := Open(Config{PrimaryMMDB: path, DisableDiscovery: true, DisableFallback: true})
	if err != nil {
		b.Fatal(err)
	}
	defer engine.Close()

	ips := make([]netip.Addr, 256)
	for i := range ips {
		ips[i] = netip.AddrFrom4([4]byte{byte(i >> 4), byte(i & 15), 1, 1})
		_ = engine.Lookup(ips[i]) // warm offset cache
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink GeoInfo
	for i := 0; b.Loop(); i++ {
		sink = engine.Lookup(ips[i&255])
	}
	if !sink.Found() {
		b.Fatal("unexpected miss")
	}
}

func BenchmarkEngineLookupMMDBParallel(b *testing.B) {
	path := buildBenchCityMMDB(b, 4096)
	engine, err := Open(Config{PrimaryMMDB: path, DisableDiscovery: true, DisableFallback: true})
	if err != nil {
		b.Fatal(err)
	}
	defer engine.Close()

	ips := make([]netip.Addr, 256)
	for i := range ips {
		ips[i] = netip.AddrFrom4([4]byte{byte(i >> 4), byte(i & 15), 1, 1})
		_ = engine.LookupCountry(ips[i])
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var i int
		for pb.Next() {
			if engine.LookupCountry(ips[i&255]) == "" {
				b.Error("unexpected miss")
			}
			i++
		}
	})
}

func BenchmarkEngineLookupMMDBDecodeMiss(b *testing.B) {
	path := buildBenchCityMMDB(b, 4096)
	handle, err := openMMDB(b.Context(), path, DefaultOffsetCacheSize, false)
	if err != nil {
		b.Fatal(err)
	}
	defer handle.close()
	handle.cache = nil // force decode on every lookup

	ip := netip.MustParseAddr("1.2.3.4")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		info, ok := handle.lookup(ip)
		if !ok || info.CountryCode == "" {
			b.Fatal("unexpected miss")
		}
	}
}

func BenchmarkEngineLookupGeoIPDat(b *testing.B) {
	datPath := buildBenchGeoIPDat(b)
	engine, err := Open(Config{GeoIPDat: datPath, DisableDiscovery: true, SyncFallback: true})
	if err != nil {
		b.Fatal(err)
	}
	defer engine.Close()

	ips := make([]netip.Addr, 256)
	for i := range ips {
		ips[i] = netip.AddrFrom4([4]byte{byte(i), 1, 2, 3})
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink string
	for i := 0; b.Loop(); i++ {
		sink = engine.LookupCountry(ips[i&255])
	}
	if sink == "" {
		b.Fatal("unexpected miss")
	}
}

func TestSubdivisionFallbackAndBroadCityMMDBDiscovery(t *testing.T) {
	// 1. Subdivision fallback when city.names.en is absent, while preserving real city when present.
	dir := t.TempDir()
	path := writeTestMMDB(t, dir, "GeoLite2-City.mmdb", "GeoLite2-City", 6,
		[]testNet{
			{prefix: "2409:8a1e::/32", record: 0},
			{prefix: "203.0.113.0/24", record: 1},
		},
		// Record 0: CN IPv6 block with subdivisions[0].names.en="Shanghai" and no city.
		mmdbMap(
			"country", mmdbMap("iso_code", mmdbStr("CN"), "names", mmdbMap("en", mmdbStr("China"))),
			"subdivisions", mmdbSlice(
				mmdbMap("names", mmdbMap("en", mmdbStr("Shanghai"))),
				mmdbMap("names", mmdbMap("en", mmdbStr("Pudong"))),
			),
			"location", mmdbMap("latitude", mmdbFloat64(31.2304), "longitude", mmdbFloat64(121.4737)),
		),
		// Record 1: Both subdivisions and city present -> city wins even if subdivisions appears first.
		mmdbMap(
			"country", mmdbMap("iso_code", mmdbStr("US")),
			"subdivisions", mmdbSlice(mmdbMap("names", mmdbMap("en", mmdbStr("California")))),
			"city", mmdbMap("names", mmdbMap("en", mmdbStr("San Jose"))),
			"location", mmdbMap("latitude", mmdbFloat64(37.3382), "longitude", mmdbFloat64(-121.8863)),
		),
	)
	engine, err := Open(Config{PrimaryMMDB: path, IncludeLocation: true, DisableDiscovery: true, DisableFallback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	sh := engine.Lookup(netip.MustParseAddr("2409:8a1e:4d02:ce0d::1"))
	if sh.CountryCode != "CN" || sh.City != "Shanghai" || !sh.HasCoords || sh.Latitude != 31.2304 || sh.Longitude != 121.4737 {
		t.Fatalf("subdivision fallback lookup = %+v, want CN/Shanghai (31.2304, 121.4737)", sh)
	}
	sj := engine.Lookup(netip.MustParseAddr("203.0.113.5"))
	if sj.CountryCode != "US" || sj.City != "San Jose" || !sj.HasCoords {
		t.Fatalf("city precedence lookup = %+v, want US/San Jose", sj)
	}

	// 2. Broad City MMDB auto-discovery takes priority over Country.mmdb.
	for _, filename := range []string{"dbip-city-lite.mmdb", "City.mmdb"} {
		t.Run(filename, func(t *testing.T) {
			d := t.TempDir()
			writeTestMMDB(t, d, "Country.mmdb", "GeoLite2-Country", 4,
				[]testNet{{prefix: "198.51.100.0/24", record: 0}},
				mmdbMap("country", mmdbMap("iso_code", mmdbStr("CN"))),
			)
			writeTestMMDB(t, d, filename, "DBIP-City-Lite", 4,
				[]testNet{{prefix: "198.51.100.0/24", record: 0}},
				mmdbMap(
					"country", mmdbMap("iso_code", mmdbStr("CN")),
					"subdivisions", mmdbSlice(mmdbMap("names", mmdbMap("en", mmdbStr("Shanghai")))),
					"location", mmdbMap("latitude", mmdbFloat64(31.2304), "longitude", mmdbFloat64(121.4737)),
				),
			)
			eng, err := Open(Config{
				LocationFinder:  assets.NewLocationFinder([]string{d}),
				IncludeLocation: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer eng.Close()

			caps := eng.Capabilities()
			if !caps.Primary.Loaded || !caps.HasCity || !caps.HasCoordinates {
				t.Fatalf("%s capabilities = %+v, want loaded city MMDB", filename, caps)
			}
			got := eng.Lookup(netip.MustParseAddr("198.51.100.9"))
			if got.CountryCode != "CN" || got.City != "Shanghai" || got.Latitude != 31.2304 {
				t.Fatalf("%s lookup = %+v, want CN/Shanghai", filename, got)
			}
		})
	}
}

func TestRegionalMMDBDiscoveryIsLimitedToLocationQueries(t *testing.T) {
	dir := t.TempDir()
	writeTestGeoIPDat(t, dir, "geoip.dat", []*geodata.GeoIP{{
		CountryCode: "US", Cidr: []*geodata.CIDR{mustCIDR("1.1.1.0/24")},
	}}, false)
	writeTestMMDB(t, dir, "GeoCN.mmdb", "GeoLite2-City", 4,
		[]testNet{{prefix: "2.2.2.0/24", record: 0}},
		mmdbMap("country", mmdbMap("iso_code", mmdbStr("CN"))),
	)

	cfg := Config{LocationFinder: assets.NewLocationFinder([]string{dir}), SyncFallback: true}
	eng, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	if country := eng.LookupCountry(netip.MustParseAddr("1.1.1.1")); country != "US" {
		t.Fatalf("country-only lookup = %q, want US from geoip.dat", country)
	}

	cfg.IncludeLocation = true
	if err := eng.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	if country := eng.LookupCountry(netip.MustParseAddr("2.2.2.1")); country != "CN" {
		t.Fatalf("location lookup = %q, want CN from GeoCN.mmdb", country)
	}

	writeTestMMDB(t, dir, "Country.mmdb", "GeoLite2-Country", 4,
		[]testNet{{prefix: "1.1.1.0/24", record: 0}},
		mmdbMap("country", mmdbMap("iso_code", mmdbStr("US"))),
	)
	if err := eng.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	if country := eng.LookupCountry(netip.MustParseAddr("1.1.1.1")); country != "US" {
		t.Fatalf("location lookup = %q, want US from global Country.mmdb", country)
	}
}
