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
	"net/url"
	"strings"

	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/protocol"
	proxyhttp "github.com/daeuniverse/dae/pkg/outbound/protocol/http"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/socks5"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/trojanc"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/vless"
)

// NewProxyStream runs an established TCP tunnel over an in-memory carrier.
// The fixed success reply is consumed during setup, before measuring bulk I/O.
func NewProxyStream(ctx context.Context, profile string, download bool) (Operation, func(), error) {
	raw := &memoryConn{Writer: io.Discard}
	parent := memoryDialer{raw}
	var layer netproxy.Layer
	var response string
	var err error
	switch profile {
	case "http":
		layer, err = proxyhttp.BuildHTTPProxy(&url.URL{Scheme: "http", Host: "bench.invalid:80"}, nil, parent)
		response = "HTTP/1.1 200 OK\r\n\r\n"
	case "socks5":
		layer.Data, err = socks5.NewSocks5("socks5://bench.invalid:1080", parent)
		response = "\x05\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50"
	case "vless":
		layer.Data, err = vless.NewDialer(parent, protocol.Header{Password: "device-benchmark"})
		response = "\x00\x00"
	case "trojan":
		layer.Data, err = trojanc.NewDialer(parent, protocol.Header{Password: "device-benchmark"})
	default:
		return nil, nil, fmt.Errorf("unknown TCP tunnel benchmark %q", profile)
	}
	if err != nil {
		return nil, nil, err
	}
	raw.Reader = strings.NewReader(response + "x")
	conn, err := layer.Data.DialContext(ctx, "tcp", "192.0.2.1:80")
	if err != nil {
		_ = layer.Close()
		return nil, nil, err
	}
	closeFlow := func() {
		_ = conn.Close()
		_ = layer.Close()
	}
	// A read also flushes deferred request headers on VLESS and Trojan.
	var probe [1]byte
	_, err = io.ReadFull(conn, probe[:])
	if err == nil && probe[0] != 'x' {
		err = fmt.Errorf("unexpected tunnel response byte %x", probe[0])
	}
	if err != nil {
		closeFlow()
		return nil, nil, err
	}

	payload := make([]byte, 1<<20)
	rand.Read(payload)
	var input bytes.Reader
	raw.Reader = &input
	var src io.Reader = &input
	var dst io.Writer = conn
	if download {
		src, dst = conn, io.Discard
	}
	run := func(ctx context.Context) (int64, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		input.Reset(payload)
		n, err := control.BenchmarkCopy(dst, src)
		if err == nil && n != int64(len(payload)) {
			err = io.ErrUnexpectedEOF
		}
		return n, err
	}
	var check bytes.Buffer
	if download {
		dst = &check
	} else {
		raw.Writer = &check
	}
	_, err = run(ctx)
	if err == nil && !bytes.Equal(check.Bytes(), payload) {
		err = fmt.Errorf("%s tunnel changed the payload", profile)
	}
	if err != nil {
		closeFlow()
		return nil, nil, err
	}
	if download {
		dst = io.Discard
	}
	raw.Writer = io.Discard
	return run, closeFlow, nil
}

// memoryPacket carries one prepared SOCKS5 datagram and its outer address.
type memoryPacket struct {
	*memoryConn
	addr *net.UDPAddr
}

func (p memoryPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.addr, err
}

func (p memoryPacket) WriteTo(b []byte, _ net.Addr) (int, error) { return p.Write(b) }

// NewProxyPacket measures the established SOCKS5 and Trojan packet codecs.
func NewProxyPacket(profile string, download bool) (Operation, func(), error) {
	var input bytes.Reader
	var wire bytes.Buffer
	raw := &memoryConn{Reader: &input, Writer: &wire}
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	var conn net.PacketConn
	var closeFlow func()
	switch profile {
	case "socks5":
		control, idle := net.Pipe()
		relay := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 1080}
		conn = socks5.NewPktConn(memoryPacket{raw, relay}, control, relay)
		closeFlow = func() {
			_ = conn.Close()
			_ = idle.Close()
		}
	case "trojan":
		conn = &trojanc.PacketConn{Conn: raw}
		closeFlow = func() { _ = conn.Close() }
	default:
		return nil, nil, fmt.Errorf("unknown UDP tunnel benchmark %q", profile)
	}
	payload := make([]byte, datagramPayloadSize)
	rand.Read(payload)
	n, err := conn.WriteTo(payload, addr)
	if err == nil && n != len(payload) {
		err = io.ErrShortWrite
	}
	if err != nil {
		closeFlow()
		return nil, nil, err
	}
	raw.Writer = io.Discard
	decoded := make([]byte, len(payload))
	input.Reset(wire.Bytes())
	n, from, err := conn.ReadFrom(decoded)
	if err == nil && (n != len(payload) || from == nil || from.String() != addr.String() || !bytes.Equal(decoded, payload)) {
		err = errors.New("UDP round trip changed the address or payload")
	}
	if err != nil {
		closeFlow()
		return nil, nil, err
	}
	return func(ctx context.Context) (int64, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		var n int
		var err error
		if download {
			input.Reset(wire.Bytes())
			n, _, err = conn.ReadFrom(decoded)
		} else {
			n, err = conn.WriteTo(payload, addr)
		}
		if err == nil && n != len(payload) {
			err = io.ErrShortBuffer
		}
		return int64(n), err
	}, closeFlow, nil
}
