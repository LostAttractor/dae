// SPDX-License-Identifier: AGPL-3.0-only

package vision

import "net"

// NewBenchmarkPaddingConn isolates Vision's initial padding from the VLESS
// header, TLS carrier and the subsequent direct forwarding transition.
func NewBenchmarkPaddingConn(carrier net.Conn, download bool) *Conn {
	conn := newPaddedConn(carrier, [16]byte{})
	conn.Conn = carrier
	if download {
		// A live stream has already written its first padded request
		// before any response record is available.
		conn.first.Done(nil)
	}
	return conn
}
