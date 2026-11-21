// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"

	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/hysteria2/internal/frag"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/hysteria2/internal/protocol"
)

// AppendBenchmarkDatagrams frames one UDP payload using a known carrier size.
// The returned wire slices alias buf.
func AppendBenchmarkDatagrams(buf *bytes.Buffer, payload []byte, target string, wireLimit int) ([][]byte, error) {
	msg := protocol.UDPMessage{SessionID: 1, PacketID: 1, FragCount: 1, Addr: target, Data: payload}
	fragments := frag.FragUDPMessage(&msg, wireLimit)
	if len(fragments) == 0 {
		return nil, fmt.Errorf("Hysteria2 benchmark payload cannot fit within the fragment limit")
	}
	buf.Reset()
	buf.Grow(len(payload) + len(fragments)*msg.HeaderSize())
	wire := make([][]byte, len(fragments))
	for i := range fragments {
		start := buf.Len()
		fragments[i].AppendTo(buf)
		wire[i] = buf.Bytes()[start:]
	}
	return wire, nil
}

// DecodeBenchmarkDatagrams parses and reassembles one complete UDP payload.
func DecodeBenchmarkDatagrams(p []byte, frames [][]byte) (int, net.Addr, error) {
	var reassembly frag.Defragger
	for i, frame := range frames {
		msg, err := protocol.ParseUDPMessage(frame)
		if err != nil {
			return 0, nil, err
		}
		if packet := reassembly.Feed(msg); packet != nil {
			if i != len(frames)-1 {
				return 0, nil, fmt.Errorf("Hysteria2 benchmark replay contains trailing fragments")
			}
			n := copy(p, packet.Data)
			if n < len(packet.Data) {
				err = io.ErrShortBuffer
			}
			if address, parseErr := netip.ParseAddrPort(packet.Addr); parseErr == nil {
				return n, net.UDPAddrFromAddrPort(address), err
			}
			return n, netproxy.NewAddr("udp", packet.Addr), err
		}
	}
	return 0, nil, io.ErrUnexpectedEOF
}
