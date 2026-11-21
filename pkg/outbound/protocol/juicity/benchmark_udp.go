// SPDX-License-Identifier: AGPL-3.0-only

package juicity

import (
	"bytes"
	"fmt"
	"net"
)

// AppendBenchmarkDatagrams frames one established UDP-over-stream payload.
// The returned wire slice aliases buf.
func AppendBenchmarkDatagrams(buf *bytes.Buffer, payload []byte, target string, _ int) ([][]byte, error) {
	m, err := udpPacketMetadata(target, len(payload))
	if err != nil {
		return nil, err
	}
	buf.Reset()
	if err := appendUDPPacket(buf, payload, &m); err != nil {
		return nil, err
	}
	return [][]byte{buf.Bytes()}, nil
}

// DecodeBenchmarkDatagrams reads one complete UDP-over-stream payload.
func DecodeBenchmarkDatagrams(p []byte, frames [][]byte) (int, net.Addr, error) {
	if len(frames) != 1 {
		return 0, nil, fmt.Errorf("Juicity benchmark replay requires one stream frame")
	}
	reader := bytes.NewReader(frames[0])
	n, addr, err := readUDPPacket(reader, p)
	if err == nil && reader.Len() != 0 {
		return 0, nil, fmt.Errorf("Juicity benchmark replay contains trailing bytes")
	}
	return n, addr, err
}
