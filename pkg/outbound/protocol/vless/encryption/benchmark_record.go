// SPDX-License-Identifier: AGPL-3.0-only

package encryption

import (
	"crypto/rand"
	"io"
	"net"
)

// NewBenchmarkRecords prepares native-mode record encryption and a reader
// that can replay those records after its in-memory input has been rewound.
func NewBenchmarkRecords(carrier net.Conn) (io.Writer, func() io.Reader) {
	var secret [32]byte
	rand.Read(secret[:])
	seq := newSequence([]byte("dae benchmark"), secret[:])
	writer := &recordConn{Conn: carrier, send: seq}
	reader := &recordConn{Conn: carrier, recv: &sequence{AEAD: seq.AEAD}}
	return writer, func() io.Reader {
		reader.recv.nonce = [12]byte{}
		reader.readErr = nil
		reader.length, reader.used = 0, 0
		reader.plain = nil
		return reader
	}
}
