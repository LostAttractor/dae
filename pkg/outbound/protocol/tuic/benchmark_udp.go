// SPDX-License-Identifier: AGPL-3.0-only

package tuic

import (
	"bytes"
	"fmt"
	"io"
	"net"

	"github.com/daeuniverse/dae/pkg/outbound/protocol"
)

// AppendBenchmarkDatagrams frames one native UDP payload using a known carrier
// size. The returned wire slices alias buf.
func AppendBenchmarkDatagrams(buf *bytes.Buffer, payload []byte, target string, wireLimit int) ([][]byte, error) {
	metadata, err := protocol.ParseMetadata(target)
	if err != nil {
		return nil, err
	}
	packet := packetFrame{ASSOC_ID: 1, PKT_ID: 1, FRAG_TOTAL: 1, ADDR: addressFromMetadata(&metadata), DATA: payload}
	room := wireLimit - 10 - packet.ADDR.BytesLen()
	if len(payload) <= room {
		buf.Reset()
		if err := packet.appendTo(buf); err != nil {
			return nil, err
		}
		return [][]byte{buf.Bytes()}, nil
	}
	count, err := nativeFragmentCount(len(packet.DATA), room)
	if err != nil {
		return nil, err
	}
	fragments := make([][]byte, count)
	if err := appendNativeFragments(&packet, buf, room, fragments); err != nil {
		return nil, err
	}
	return fragments, nil
}

// DecodeBenchmarkDatagrams parses and reassembles one complete native UDP payload.
func DecodeBenchmarkDatagrams(p []byte, frames [][]byte) (int, net.Addr, error) {
	var reassembly deFragger
	for i, frame := range frames {
		reader := bytes.NewReader(frame)
		packet, err := readPacketCommand(reader)
		if err != nil {
			return 0, nil, err
		}
		if packet == nil || reader.Len() != 0 {
			return 0, nil, fmt.Errorf("invalid TUIC benchmark Packet command")
		}
		if packet.FRAG_TOTAL == 1 {
			if len(frames) != 1 {
				return 0, nil, fmt.Errorf("TUIC benchmark replay contains trailing fragments")
			}
			n := copy(p, packet.DATA)
			if n < len(packet.DATA) {
				err = io.ErrShortBuffer
			}
			return n, packet.ADDR.netAddr(), err
		}
		if n, addr, ready := reassembly.Feed(packet, p); ready {
			if i != len(frames)-1 {
				return 0, nil, fmt.Errorf("TUIC benchmark replay contains trailing fragments")
			}
			if n < reassembly.size {
				err = io.ErrShortBuffer
			}
			return n, addr, err
		}
	}
	return 0, nil, io.ErrUnexpectedEOF
}
