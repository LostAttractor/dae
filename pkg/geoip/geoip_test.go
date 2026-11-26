// SPDX-License-Identifier: AGPL-3.0-only

package geoip

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/daeuniverse/dae/pkg/geodata"
	"google.golang.org/protobuf/proto"
)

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

func TestISOAlpha2Integrity(t *testing.T) {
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

func TestOffsetCacheBoundedAndConcurrent(t *testing.T) {
	c := newOffsetCache(64)
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 1000 {
				off := uintptr(id*1000 + i)
				c.Put(off, GeoInfo{CountryCode: "US"})
				_, _ = c.Get(off)
			}
		}(g)
	}
	wg.Wait()
	if len(c.sets)*offsetCacheWays != 64 {
		t.Fatalf("expected bounded 64 slots, got %d", len(c.sets)*offsetCacheWays)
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

func BenchmarkOffsetCacheParallelEvict(b *testing.B) {
	c := newOffsetCache(64)
	info := GeoInfo{CountryCode: "US"}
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
