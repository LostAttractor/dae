// SPDX-License-Identifier: AGPL-3.0-only

package proto

import "github.com/daeuniverse/dae/pkg/outbound/protocol/shadowsocks_stream"

// NewBenchmarkAuthConn wraps a memory-only stream with steady-state SSR
// auth_aes128_sha1 records. The startup authentication is outside this workload.
func NewBenchmarkAuthConn(parent *shadowsocks_stream.TcpConn) (*Conn, error) {
	codec := NewAuthAES128SHA1().(*authAES128)
	if err := codec.InitWithServerInfo(&ServerInfo{Key: parent.Cipher().Key(), TcpMss: 1460}); err != nil {
		return nil, err
	}
	codec.hasSentHeader = true
	return &Conn{Conn: parent, codec: codec}, nil
}
