// SPDX-License-Identifier: AGPL-3.0-only

package benchfixture

import (
	"net/netip"
	"os"
	"testing"
)

// OriginIP returns the bind address for a configured outbound's test origin.
func OriginIP(t testing.TB) netip.Addr {
	t.Helper()
	value := os.Getenv("DAE_BENCH_ORIGIN_IP")
	if value == "" {
		return netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	address, err := netip.ParseAddr(value)
	address = address.Unmap()
	if err != nil || address.IsUnspecified() || address.IsMulticast() {
		t.Fatal("DAE_BENCH_ORIGIN_IP must be a concrete local IP address")
	}
	return address
}
