// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/daeuniverse/dae/pkg/outbound/ciphers"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/shadowsocks"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/shadowsocks_stream"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/vmess"
	ssr "github.com/daeuniverse/dae/pkg/outbound/transport/shadowsocksr/proto"
)

const (
	legacyBlockSize = 1 << 20
	legacyCopySize  = 32 << 10
	// A 32 KiB VMess write uses three chunks, so 512 blocks fit in one nonce sequence.
	legacyVMessBlocksPerSession = 512
)

type legacySession func(net.Conn) (net.Conn, error)

func newLegacySession(profile string) (legacySession, error) {
	const password = "dae in-memory benchmark"
	switch profile {
	case "ss":
		conf := ciphers.AeadCiphersConf["aes-128-gcm"]
		key := make([]byte, conf.KeyLen)
		rand.Read(key)
		return func(carrier net.Conn) (net.Conn, error) {
			return shadowsocks.NewTCPConn(carrier, conf, key, shadowsocks.RandomSaltGenerator(conf.SaltLen), nil), nil
		}, nil
	case "ss-stream", "ssr":
		cipher, err := ciphers.NewStreamCipher("aes-128-cfb", password)
		if err != nil {
			return nil, err
		}
		return func(carrier net.Conn) (net.Conn, error) {
			stream := shadowsocks_stream.NewTCPConn(carrier, cipher.Clone())
			if profile == "ssr" {
				return ssr.NewBenchmarkAuthConn(stream)
			}
			return stream, nil
		}, nil
	case "vmess":
		var key, iv [16]byte
		rand.Read(key[:])
		rand.Read(iv[:])
		return func(carrier net.Conn) (net.Conn, error) {
			return vmess.NewBenchmarkRecordConn(carrier, key, iv)
		}, nil
	default:
		return nil, fmt.Errorf("unsupported legacy benchmark profile %q", profile)
	}
}

// NewLegacyFlow runs one protocol direction on a memory carrier. Decrypting
// replays the same validated ciphertext, and encrypting discards its output.
func NewLegacyFlow(profile string, download bool) (Operation, func(), error) {
	session, err := newLegacySession(profile)
	if err != nil {
		return nil, nil, err
	}
	payload := make([]byte, legacyBlockSize)
	rand.Read(payload)
	scratch := make([]byte, legacyCopySize)
	wire, err := legacyFixture(session, payload, scratch)
	if err != nil {
		return nil, nil, err
	}
	var input bytes.Reader
	var writer net.Conn
	remaining := legacyVMessBlocksPerSession
	openWriter := func() (net.Conn, error) {
		freshSession, err := newLegacySession(profile)
		if err != nil {
			return nil, err
		}
		client, err := freshSession(&memoryConn{Writer: io.Discard})
		if err != nil {
			return nil, err
		}
		if n, err := client.Write(payload[:1]); err != nil || n != 1 {
			client.Close()
			if err == nil {
				err = io.ErrShortWrite
			}
			return nil, err
		}
		return client, nil
	}
	if download {
		payload = nil
	} else {
		wire = nil
		writer, err = openWriter()
		if err != nil {
			return nil, nil, err
		}
	}

	closed := false
	closeFlow := func() {
		closed = true
		if writer != nil {
			writer.Close()
			writer = nil
		}
	}

	run := func(ctx context.Context) (int64, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if closed {
			return 0, net.ErrClosed
		}
		var n int64
		var err error
		if download {
			input.Reset(wire)
			reader, openErr := session(&memoryConn{Reader: &input, Writer: io.Discard})
			if openErr != nil {
				return 0, openErr
			}
			n, err = copyLegacy(io.Discard, reader, scratch)
			err = errors.Join(err, reader.Close())
		} else {
			if profile == "vmess" && remaining == 0 {
				if old := writer; old != nil {
					writer = nil
					if err := old.Close(); err != nil {
						return 0, err
					}
				}
				writer, err = openWriter()
				if err != nil {
					return 0, err
				}
				remaining = legacyVMessBlocksPerSession
			}
			input.Reset(payload)
			n, err = copyLegacy(writer, &input, scratch)
			if profile == "vmess" {
				remaining--
			}
		}
		if err != nil {
			return 0, err
		}
		if n != legacyBlockSize {
			return 0, fmt.Errorf("%s benchmark processed %d of %d bytes", profile, n, legacyBlockSize)
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		return n, nil
	}
	return run, closeFlow, nil
}

func legacyFixture(session legacySession, payload, scratch []byte) ([]byte, error) {
	var wire bytes.Buffer
	wire.Grow(len(payload) + legacyCopySize)
	writer, err := session(&memoryConn{Writer: &wire})
	if err != nil {
		return nil, err
	}
	if _, err := copyLegacy(writer, bytes.NewReader(payload), scratch); err != nil {
		writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	reader, err := session(&memoryConn{Reader: bytes.NewReader(wire.Bytes()), Writer: io.Discard})
	if err != nil {
		return nil, err
	}
	var decoded bytes.Buffer
	decoded.Grow(len(payload))
	_, err = copyLegacy(&decoded, reader, scratch)
	if err := errors.Join(err, reader.Close()); err != nil {
		return nil, err
	}
	if !bytes.Equal(decoded.Bytes(), payload) {
		return nil, errors.New("legacy benchmark fixture changed the payload")
	}
	return wire.Bytes(), nil
}

func copyLegacy(dst io.Writer, src io.Reader, scratch []byte) (int64, error) {
	// Keep the requested chunk size even for memory endpoints with fast io.Copy paths.
	return io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, scratch)
}
