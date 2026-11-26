// SPDX-License-Identifier: AGPL-3.0-only

package geoip

import (
	"context"
	"fmt"
	"io"
	"net/netip"

	"github.com/daeuniverse/dae/common/fileio"
	"google.golang.org/protobuf/encoding/protowire"
)

type datDB struct {
	path     string
	identity FileIdentity
	trie     *ipTrie
	codes    []string // 1-based: index i -> canonical ISO-3166 alpha-2 code
}

// loadGeoIPDat parses a v2ray/dae geoip.dat protobuf file directly from the
// wire format into a compact in-memory radix trie mapping CIDRs to canonical
// ISO-3166-1 alpha-2 country codes with zero protobuf struct allocations.
// Non-ISO vendor/special tags (such as PRIVATE, CLOUDFLARE, GOOGLE) and
// inverse-match entries are skipped in O(1) without decoding their CIDRs.
func loadGeoIPDat(ctx context.Context, path string) (*datDB, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, info, err := fileio.OpenRegular(path)
	if err != nil {
		return nil, fmt.Errorf("geoip: open %q: %w", path, err)
	}
	defer f.Close()

	id, err := fileIdentityFromInfo(path, info)
	if err != nil {
		return nil, fmt.Errorf("geoip: stat %q: %w", path, err)
	}
	if info.Size() == 0 {
		return nil, fmt.Errorf("geoip: %q is empty", path)
	}
	raw, err := io.ReadAll(fileio.NewContextReader(ctx, f))
	if err != nil {
		return nil, fmt.Errorf("geoip: read %q: %w", path, err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("geoip: %q is empty", path)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Pre-size radix slices from wire size to avoid repeated growth copies.
	v4Cap := min(len(raw)/16, 1<<20)
	v6Cap := min(len(raw)/64, 1<<20)
	trie := newIPTrieWithCap(v4Cap, v6Cap)
	codes := make([]string, 1, 256) // index 0 unused
	codeIndex := make(map[string]uint16, 256)

	remaining := raw
	for len(remaining) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		num, typ, n := protowire.ConsumeTag(remaining)
		if n < 0 {
			return nil, fmt.Errorf("geoip: decode %q: %w", path, protowire.ParseError(n))
		}
		remaining = remaining[n:]
		if num != 1 || typ != protowire.BytesType {
			skip := protowire.ConsumeFieldValue(num, typ, remaining)
			if skip < 0 {
				return nil, fmt.Errorf("geoip: decode %q: %w", path, protowire.ParseError(skip))
			}
			remaining = remaining[skip:]
			continue
		}
		entryBytes, n := protowire.ConsumeBytes(remaining)
		if n < 0 {
			return nil, fmt.Errorf("geoip: decode %q: %w", path, protowire.ParseError(n))
		}
		remaining = remaining[n:]
		if err := decodeGeoIPEntry(ctx, entryBytes, trie, &codes, codeIndex); err != nil {
			return nil, fmt.Errorf("geoip: decode %q: %w", path, err)
		}
	}

	if trie.empty() {
		return nil, fmt.Errorf("geoip: %q contains no valid country CIDR entries", path)
	}
	trie.Tighten()
	return &datDB{
		path:     path,
		identity: id,
		trie:     trie,
		codes:    codes,
	}, nil
}

// decodeGeoIPEntry parses a wire-encoded GeoIP message in two passes:
// Pass 1 reads country_code (field 1) and inverse_match (field 3), skipping
// CIDRs in O(1) so non-ISO vendor tags and inverse entries allocate nothing.
// Pass 2 decodes each CIDR (field 2) directly into the radix trie.
func decodeGeoIPEntry(ctx context.Context, entryBytes []byte, trie *ipTrie, codes *[]string, codeIndex map[string]uint16) error {
	var (
		codeBytes    []byte
		inverseMatch bool
		hasCIDR      bool
	)
	rem := entryBytes
	for i := 0; len(rem) > 0; i++ {
		if i&1023 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		num, typ, n := protowire.ConsumeTag(rem)
		if n < 0 {
			return protowire.ParseError(n)
		}
		rem = rem[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(rem)
			if m < 0 {
				return protowire.ParseError(m)
			}
			codeBytes = v
			rem = rem[m:]
		case num == 2 && typ == protowire.BytesType:
			_, m := protowire.ConsumeBytes(rem)
			if m < 0 {
				return protowire.ParseError(m)
			}
			hasCIDR = true
			rem = rem[m:]
		case num == 3 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(rem)
			if m < 0 {
				return protowire.ParseError(m)
			}
			inverseMatch = v != 0
			rem = rem[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, rem)
			if m < 0 {
				return protowire.ParseError(m)
			}
			rem = rem[m:]
		}
	}

	if inverseMatch || !hasCIDR {
		return nil
	}
	code, ok := isoAlpha2CodeBytes(codeBytes)
	if !ok {
		return nil
	}
	idx, exists := codeIndex[code]
	if !exists {
		if len(*codes) >= 65535 {
			return nil
		}
		idx = uint16(len(*codes))
		*codes = append(*codes, code)
		codeIndex[code] = idx
	}

	rem = entryBytes
	for i := 0; len(rem) > 0; i++ {
		if i&1023 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		num, typ, n := protowire.ConsumeTag(rem)
		rem = rem[n:]
		if num != 2 || typ != protowire.BytesType {
			m := protowire.ConsumeFieldValue(num, typ, rem)
			rem = rem[m:]
			continue
		}
		cidrBytes, m := protowire.ConsumeBytes(rem)
		rem = rem[m:]
		ip, prefix, err := decodeCIDRWire(cidrBytes)
		if err != nil {
			return err
		}
		if len(ip) != 0 {
			trie.insertRaw(ip, prefix, idx)
		}
	}
	return nil
}

func decodeCIDRWire(b []byte) (ip []byte, prefix uint32, err error) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, 0, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, 0, protowire.ParseError(m)
			}
			ip = v
			b = b[m:]
		case num == 2 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return nil, 0, protowire.ParseError(m)
			}
			if v > 128 {
				prefix = ^uint32(0) // sentinel rejected by insertRaw
			} else {
				prefix = uint32(v)
			}
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, 0, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return ip, prefix, nil
}

// lookupCountry resolves an already-valid, already-unmapped IP address.
func (d *datDB) lookupCountry(ip netip.Addr) string {
	if d == nil || d.trie == nil {
		return ""
	}
	idx, ok := d.trie.lookupUnmapped(ip)
	if !ok || int(idx) >= len(d.codes) {
		return ""
	}
	return d.codes[idx]
}
