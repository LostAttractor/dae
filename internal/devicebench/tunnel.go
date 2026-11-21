// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"

	"github.com/daeuniverse/dae/pkg/outbound/protocol/anytls"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/vless/encryption"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/vless/vision"
)

const tunnelPayloadSize = 16 << 10

// NewTunnelFlow supplies ready I/O to one client-side tunnel processing stage.
// AnyTLS uses established data frames. Vision uses its first padded record.
// VLESS Encryption uses established native-mode AEAD records.
func NewTunnelFlow(profile string, download bool) (Operation, func(), error) {
	var encoded bytes.Buffer
	var input bytes.Reader
	carrier := &memoryConn{Reader: &input, Writer: &encoded}
	write, read, release, err := tunnelOperations(profile, carrier)
	if err != nil {
		return nil, nil, err
	}

	// Keep Vision on its ordinary-data path regardless of the random padding.
	payload := bytes.Repeat([]byte("0123456789abcdef"), tunnelPayloadSize/16)
	decoded := make([]byte, len(payload))
	// Exclude setup headers from the replay and encode its records once.
	encoded.Reset()
	if n, err := write(payload); err != nil || n != len(payload) {
		release()
		if err == nil {
			err = io.ErrShortWrite
		}
		return nil, nil, fmt.Errorf("%s benchmark encode: %w", profile, err)
	}
	carrier.Writer = io.Discard
	if profile == "vless-vision" {
		if err := checkVisionRecord(encoded.Bytes(), len(payload)); err != nil {
			release()
			return nil, nil, err
		}
	}
	input.Reset(encoded.Bytes())
	n, err := read(decoded)
	if err != nil || n != len(payload) || !bytes.Equal(decoded, payload) {
		release()
		if err != nil {
			return nil, nil, fmt.Errorf("%s benchmark decode: %w", profile, err)
		}
		return nil, nil, fmt.Errorf("%s benchmark decoded different payload", profile)
	}

	closed := false
	run := func(ctx context.Context) (int64, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if closed {
			return 0, net.ErrClosed
		}
		var n int
		var err error
		if download {
			input.Reset(encoded.Bytes())
			n, err = read(decoded)
		} else {
			n, err = write(payload)
		}
		if err != nil {
			return 0, err
		}
		if n != len(payload) {
			return 0, fmt.Errorf("%s benchmark processed %d of %d payload bytes", profile, n, len(payload))
		}
		return int64(n), ctx.Err()
	}
	closeFlow := func() {
		if !closed {
			closed = true
			release()
		}
	}
	return run, closeFlow, nil
}

// The first Vision record carries a UUID, command, content length and padding length.
func checkVisionRecord(wire []byte, payloadSize int) error {
	const headerSize = 16 + 1 + 2 + 2
	if len(wire) < headerSize {
		return fmt.Errorf("Vision benchmark header: %w", io.ErrUnexpectedEOF)
	}
	content := int(binary.BigEndian.Uint16(wire[17:19]))
	padding := int(binary.BigEndian.Uint16(wire[19:21]))
	if content != payloadSize || len(wire) != headerSize+content+padding {
		return fmt.Errorf("Vision benchmark record has %d bytes for %d content and %d padding bytes (expected %d content bytes)", len(wire), content, padding, payloadSize)
	}
	return nil
}

func tunnelOperations(profile string, carrier net.Conn) (write, read func([]byte) (int, error), release func(), err error) {
	switch profile {
	case "anytls":
		stream, err := anytls.NewBenchmarkStream(carrier)
		if err != nil {
			return nil, nil, nil, err
		}
		return stream.Write, stream.ReadFrame, stream.Close, nil
	case "vless-encryption":
		writer, rewind := encryption.NewBenchmarkRecords(carrier)
		return writer.Write, func(p []byte) (int, error) {
			return io.ReadFull(rewind(), p)
		}, func() {}, nil
	case "vless-vision":
		return func(p []byte) (int, error) {
				return vision.NewBenchmarkPaddingConn(carrier, false).Write(p)
			}, func(p []byte) (int, error) {
				reader := vision.NewBenchmarkPaddingConn(carrier, true)
				n, err := io.ReadFull(reader, p)
				if err != nil {
					return n, err
				}
				// Consume the padding after the final payload bytes.
				var tail [1]byte
				if _, err := reader.Read(tail[:]); err != io.EOF {
					return n, fmt.Errorf("unexpected end of Vision padding: %v", err)
				}
				return n, nil
			}, func() {}, nil
	default:
		return nil, nil, nil, fmt.Errorf("unknown tunnel benchmark profile %q", profile)
	}
}
