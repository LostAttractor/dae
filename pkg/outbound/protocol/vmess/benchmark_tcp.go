// SPDX-License-Identifier: AGPL-3.0-only

package vmess

import (
	"bufio"
	"net"
)

// NewBenchmarkRecordConn configures the established body mode for a
// memory-only workload. Each caller supplies synthetic key and IV material.
func NewBenchmarkRecordConn(carrier net.Conn, key, iv [16]byte) (*Conn, error) {
	aead, err := NewAesGcm(key[:])
	if err != nil {
		return nil, err
	}
	c := &Conn{
		Conn: carrier, reader: bufio.NewReaderSize(carrier, MaxChunkSize), responseReady: true,
		writeCipher: aead, writeIV: iv, writeSize: NewShakeSizeParser(iv[:]),
		readCipher: aead, readIV: iv, readSize: NewShakeSizeParser(iv[:]),
	}
	c.first.Done(nil)
	return c, nil
}
