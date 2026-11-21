// SPDX-License-Identifier: AGPL-3.0-only

package shadowsocks_2022

import (
	"bytes"
	"errors"
	"io"
	"net"
	"slices"
	"time"

	"github.com/daeuniverse/dae/pkg/outbound/ciphers"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/internal/aeadframe"
)

// benchmarkRecordCarrier provides the in-memory I/O used by steady-state TCPConn.
type benchmarkRecordCarrier struct {
	input  bytes.Reader
	output io.Writer
}

func (c *benchmarkRecordCarrier) Read(p []byte) (int, error)  { return c.input.Read(p) }
func (c *benchmarkRecordCarrier) Write(p []byte) (int, error) { return c.output.Write(p) }
func (*benchmarkRecordCarrier) Close() error                  { return nil }
func (*benchmarkRecordCarrier) LocalAddr() net.Addr           { return nil }
func (*benchmarkRecordCarrier) RemoteAddr() net.Addr          { return nil }
func (*benchmarkRecordCarrier) SetDeadline(time.Time) error   { return errors.ErrUnsupported }
func (*benchmarkRecordCarrier) SetReadDeadline(time.Time) error {
	return errors.ErrUnsupported
}
func (*benchmarkRecordCarrier) SetWriteDeadline(time.Time) error {
	return errors.ErrUnsupported
}

func newBenchmarkRecordClient(carrier *benchmarkRecordCarrier) (*TCPConn, error) {
	conf := ciphers.Aead2022CiphersConf["2022-blake3-aes-128-gcm"]
	// This synthetic key is used only for records that stay in memory.
	aead, err := CreateCipher(make([]byte, conf.KeyLen), make([]byte, conf.SaltLen), conf)
	if err != nil {
		return nil, err
	}
	client := &TCPConn{Conn: carrier, onceRead: true, cipherWrite: aead, nonceWrite: make([]byte, aead.NonceSize())}
	client.first.Done(nil)
	return client, nil
}

// NewBenchmarkRecordWriter seals steady-state client records into a discard sink.
func NewBenchmarkRecordWriter() (io.Writer, error) {
	return newBenchmarkRecordClient(&benchmarkRecordCarrier{output: io.Discard})
}

// NewBenchmarkRecordReader seals payload once for repeated steady-state reads.
// Rewind starts a fresh record stream. Close releases the reader's pooled buffer.
func NewBenchmarkRecordReader(payload []byte, recordSize int) (rewind func() io.Reader, closeReader func(), err error) {
	if recordSize <= 0 || recordSize > TCPChunkMaxLen {
		return nil, nil, errors.New("invalid Shadowsocks 2022 benchmark record size")
	}
	carrier := &benchmarkRecordCarrier{output: io.Discard}
	client, err := newBenchmarkRecordClient(carrier)
	if err != nil {
		return nil, nil, err
	}
	aead := client.cipherWrite
	nonce := make([]byte, aead.NonceSize())
	records := (len(payload) + recordSize - 1) / recordSize
	wire := make([]byte, 0, len(payload)+records*(2+2*aead.Overhead()))
	for chunk := range slices.Chunk(payload, recordSize) {
		wire = aeadframe.Seal(wire, aead, nonce, [][]byte{chunk}, TCPChunkMaxLen)
	}
	return func() io.Reader {
		client.reader.Close()
		carrier.input.Reset(wire)
		clear(nonce)
		client.reader = aeadframe.Reader{Conn: carrier}
		client.reader.Start(aead, nonce, -1)
		return client
	}, client.reader.Close, nil
}
