// SPDX-License-Identifier: AGPL-3.0-only

package shadowsocks_2022

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/daeuniverse/dae/pkg/outbound/protocol"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/internal/aeadframe"
)

func TestBenchmarkRecordWriterAuthenticatesPayload(t *testing.T) {
	var wire bytes.Buffer
	carrier := &benchmarkRecordCarrier{output: &wire}
	client, err := newBenchmarkRecordClient(carrier)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{1, 2, 3}, TCPChunkMaxLen)
	if n, err := client.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("encrypted %d bytes, %v", n, err)
	}
	read := func(wire []byte) ([]byte, error) {
		carrier.input.Reset(wire)
		var reader = aeadframe.Reader{Conn: carrier}
		defer reader.Close()
		reader.Start(client.cipherWrite, make([]byte, client.cipherWrite.NonceSize()), -1)
		return io.ReadAll(&reader)
	}
	if got, err := read(wire.Bytes()); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("opened %d bytes, %v", len(got), err)
	}
	wire.Bytes()[wire.Len()-1] ^= 1
	if _, err := read(wire.Bytes()); !errors.Is(err, protocol.ErrFailAuth) {
		t.Fatalf("invalid ciphertext authenticated: %v", err)
	}
}
