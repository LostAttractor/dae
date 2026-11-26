// SPDX-License-Identifier: AGPL-3.0-only

package geoip

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
)

type u128 struct {
	hi uint64
	lo uint64
}

type radixNode4 struct {
	child  [2]uint32
	prefix uint32
	value  uint16
	bitLen uint8
}

type radixNode6 struct {
	child  [2]uint32
	prefix u128
	value  uint16
	bitLen uint8
}

// ipTrie is a compact flat-slice path-compressed binary radix trie mapping
// IPv4 and IPv6 CIDR prefixes to uint16 values with longest-prefix-match lookup
// and zero heap allocations on read.
type ipTrie struct {
	v4 []radixNode4
	v6 []radixNode6
}

func newIPTrie() *ipTrie {
	return newIPTrieWithCap(1, 1)
}

func newIPTrieWithCap(v4Cap, v6Cap int) *ipTrie {
	return &ipTrie{
		v4: make([]radixNode4, 1, max(v4Cap, 1)), // index 0 is /0 root
		v6: make([]radixNode6, 1, max(v6Cap, 1)), // index 0 is ::/0 root
	}
}

func addr4ToUint32(addr netip.Addr) uint32 {
	b := addr.As4()
	return binary.BigEndian.Uint32(b[:])
}

func addr6ToU128(addr netip.Addr) u128 {
	b := addr.As16()
	return u128{
		hi: binary.BigEndian.Uint64(b[:8]),
		lo: binary.BigEndian.Uint64(b[8:]),
	}
}

func mask4(ip uint32, n uint8) uint32 {
	if n == 0 {
		return 0
	}
	return ip & (^uint32(0) << (32 - n))
}

func bitAt4(ip uint32, pos uint8) uint8 {
	return uint8((ip >> (31 - pos)) & 1)
}

func lcp4(a uint32, aLen uint8, b uint32, bLen uint8) uint8 {
	minLen := min(aLen, bLen)
	diff := a ^ b
	if diff == 0 {
		return minLen
	}
	lz := uint8(bits.LeadingZeros32(diff))
	return min(minLen, lz)
}

func mask6(ip u128, n uint8) u128 {
	switch {
	case n == 0:
		return u128{}
	case n < 64:
		return u128{hi: ip.hi & (^uint64(0) << (64 - n))}
	case n == 64:
		return u128{hi: ip.hi}
	case n < 128:
		return u128{hi: ip.hi, lo: ip.lo & (^uint64(0) << (128 - n))}
	default:
		return ip
	}
}

func bitAt6(ip u128, pos uint8) uint8 {
	if pos < 64 {
		return uint8((ip.hi >> (63 - pos)) & 1)
	}
	return uint8((ip.lo >> (127 - pos)) & 1)
}

func lcp6(a u128, aLen uint8, b u128, bLen uint8) uint8 {
	minLen := min(aLen, bLen)
	if d := a.hi ^ b.hi; d != 0 {
		return min(minLen, uint8(bits.LeadingZeros64(d)))
	}
	if minLen <= 64 {
		return minLen
	}
	if d := a.lo ^ b.lo; d != 0 {
		return min(minLen, 64+uint8(bits.LeadingZeros64(d)))
	}
	return minLen
}

// Insert adds a CIDR prefix mapped to a non-zero uint16 value.
func (t *ipTrie) Insert(prefix netip.Prefix, value uint16) {
	if !prefix.IsValid() || value == 0 {
		return
	}
	prefix = prefix.Masked()
	addr := prefix.Addr()
	bitLen := prefix.Bits()
	if addr.Is4In6() {
		if bitLen < 96 {
			return
		}
		addr = addr.Unmap()
		bitLen -= 96
	}
	if addr.Is4() {
		if bitLen < 0 || bitLen > 32 {
			return
		}
		t.insert4(mask4(addr4ToUint32(addr), uint8(bitLen)), uint8(bitLen), value)
		return
	}
	if bitLen < 0 || bitLen > 128 {
		return
	}
	t.insert6(mask6(addr6ToU128(addr), uint8(bitLen)), uint8(bitLen), value)
}

// insertRaw adds a wire-encoded 4-byte IPv4 or 16-byte IPv6 CIDR directly
// without allocating or round-tripping through netip.Prefix.
func (t *ipTrie) insertRaw(ip []byte, prefixBits uint32, value uint16) {
	if value == 0 {
		return
	}
	switch len(ip) {
	case 4:
		if prefixBits > 32 {
			return
		}
		b := uint8(prefixBits)
		t.insert4(mask4(binary.BigEndian.Uint32(ip), b), b, value)
	case 16:
		if prefixBits > 128 {
			return
		}
		hi := binary.BigEndian.Uint64(ip[:8])
		lo := binary.BigEndian.Uint64(ip[8:])
		// Unmap IPv4-in-IPv6 prefixes (::ffff:0:0/96) when prefix >= 96,
		// matching netip.Prefix.Masked() + Addr.Is4In6() behavior.
		if hi == 0 && (lo>>32) == 0xffff && prefixBits >= 96 {
			b := uint8(prefixBits - 96)
			t.insert4(mask4(uint32(lo), b), b, value)
			return
		}
		b := uint8(prefixBits)
		t.insert6(mask6(u128{hi: hi, lo: lo}, b), b, value)
	}
}

func (t *ipTrie) insert4(prefix uint32, bitLen uint8, value uint16) {
	if bitLen == 0 {
		t.v4[0].value = value
		return
	}
	cur := uint32(0)
	for {
		side := bitAt4(prefix, t.v4[cur].bitLen)
		childIdx := t.v4[cur].child[side]
		if childIdx == 0 {
			newIdx := uint32(len(t.v4))
			t.v4 = append(t.v4, radixNode4{prefix: prefix, bitLen: bitLen, value: value})
			t.v4[cur].child[side] = newIdx
			return
		}
		child := t.v4[childIdx]
		lcp := lcp4(prefix, bitLen, child.prefix, child.bitLen)
		if lcp == child.bitLen {
			if bitLen == child.bitLen {
				t.v4[childIdx].value = value
				return
			}
			cur = childIdx
			continue
		}
		if lcp == bitLen {
			mid := radixNode4{prefix: prefix, bitLen: bitLen, value: value}
			mid.child[bitAt4(child.prefix, bitLen)] = childIdx
			midIdx := uint32(len(t.v4))
			t.v4 = append(t.v4, mid)
			t.v4[cur].child[side] = midIdx
			return
		}
		leafIdx := uint32(len(t.v4))
		t.v4 = append(t.v4, radixNode4{prefix: prefix, bitLen: bitLen, value: value})
		mid := radixNode4{prefix: mask4(prefix, lcp), bitLen: lcp}
		childSide := bitAt4(child.prefix, lcp)
		mid.child[childSide] = childIdx
		mid.child[1-childSide] = leafIdx
		midIdx := uint32(len(t.v4))
		t.v4 = append(t.v4, mid)
		t.v4[cur].child[side] = midIdx
		return
	}
}

func (t *ipTrie) insert6(prefix u128, bitLen uint8, value uint16) {
	if bitLen == 0 {
		t.v6[0].value = value
		return
	}
	cur := uint32(0)
	for {
		side := bitAt6(prefix, t.v6[cur].bitLen)
		childIdx := t.v6[cur].child[side]
		if childIdx == 0 {
			newIdx := uint32(len(t.v6))
			t.v6 = append(t.v6, radixNode6{prefix: prefix, bitLen: bitLen, value: value})
			t.v6[cur].child[side] = newIdx
			return
		}
		child := t.v6[childIdx]
		lcp := lcp6(prefix, bitLen, child.prefix, child.bitLen)
		if lcp == child.bitLen {
			if bitLen == child.bitLen {
				t.v6[childIdx].value = value
				return
			}
			cur = childIdx
			continue
		}
		if lcp == bitLen {
			mid := radixNode6{prefix: prefix, bitLen: bitLen, value: value}
			mid.child[bitAt6(child.prefix, bitLen)] = childIdx
			midIdx := uint32(len(t.v6))
			t.v6 = append(t.v6, mid)
			t.v6[cur].child[side] = midIdx
			return
		}
		leafIdx := uint32(len(t.v6))
		t.v6 = append(t.v6, radixNode6{prefix: prefix, bitLen: bitLen, value: value})
		mid := radixNode6{prefix: mask6(prefix, lcp), bitLen: lcp}
		childSide := bitAt6(child.prefix, lcp)
		mid.child[childSide] = childIdx
		mid.child[1-childSide] = leafIdx
		midIdx := uint32(len(t.v6))
		t.v6 = append(t.v6, mid)
		t.v6[cur].child[side] = midIdx
		return
	}
}

// empty reports whether no CIDR values have been inserted into the trie.
func (t *ipTrie) empty() bool {
	return len(t.v4) <= 1 && t.v4[0].value == 0 && len(t.v6) <= 1 && t.v6[0].value == 0
}

// Tighten trims significant spare slice capacity after bulk construction.
func (t *ipTrie) Tighten() {
	if cap(t.v4) > len(t.v4)+len(t.v4)/8 {
		trimmed := make([]radixNode4, len(t.v4))
		copy(trimmed, t.v4)
		t.v4 = trimmed
	}
	if cap(t.v6) > len(t.v6)+len(t.v6)/8 {
		trimmed := make([]radixNode6, len(t.v6))
		copy(trimmed, t.v6)
		t.v6 = trimmed
	}
}

// Lookup performs a zero-allocation longest-prefix match for addr.
func (t *ipTrie) Lookup(addr netip.Addr) (uint16, bool) {
	if t == nil || !addr.IsValid() {
		return 0, false
	}
	return t.lookupUnmapped(addr.Unmap())
}

func (t *ipTrie) lookupUnmapped(addr netip.Addr) (uint16, bool) {
	if addr.Is4() {
		v := t.lookup4(addr4ToUint32(addr))
		return v, v != 0
	}
	v := t.lookup6(addr6ToU128(addr))
	return v, v != 0
}

func (t *ipTrie) lookup4(ip uint32) uint16 {
	v4 := t.v4
	root := &v4[0]
	best := root.value
	cur := root.child[ip>>31]
	for cur != 0 {
		node := &v4[cur]
		// Non-root nodes always have bitLen in [1, 32], so (32-bitLen) is in [0, 31].
		if (ip^node.prefix)>>(32-node.bitLen) != 0 {
			break
		}
		if node.value != 0 {
			best = node.value
		}
		if node.bitLen == 32 {
			break
		}
		cur = node.child[(ip>>(31-node.bitLen))&1]
	}
	return best
}

func (t *ipTrie) lookup6(ip u128) uint16 {
	v6 := t.v6
	root := &v6[0]
	best := root.value
	cur := root.child[ip.hi>>63]
	for cur != 0 {
		node := &v6[cur]
		// Non-root nodes always have bitLen in [1, 128].
		bl := node.bitLen
		if bl <= 64 {
			if (ip.hi^node.prefix.hi)>>(64-bl) != 0 {
				break
			}
		} else {
			if ip.hi != node.prefix.hi || (ip.lo^node.prefix.lo)>>(128-bl) != 0 {
				break
			}
		}
		if node.value != 0 {
			best = node.value
		}
		if bl == 128 {
			break
		}
		if bl < 64 {
			cur = node.child[(ip.hi>>(63-bl))&1]
		} else {
			cur = node.child[(ip.lo>>(127-bl))&1]
		}
	}
	return best
}
