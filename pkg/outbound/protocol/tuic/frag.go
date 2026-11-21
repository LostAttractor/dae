package tuic

import (
	"bytes"
	"net"
	"time"

	"github.com/daeuniverse/quic-go"
)

func fragWriteNative(conn *quic.Conn, packet *packetFrame, buf *bytes.Buffer, size int) error {
	count, err := nativeFragmentCount(len(packet.DATA), size)
	if err != nil {
		return err
	}
	// Keep the fragment slice table local so small batches can stay on the stack.
	fragments := make([][]byte, count)
	if err := appendNativeFragments(packet, buf, size, fragments); err != nil {
		return err
	}
	// A partial set can never be reassembled: queue all fragments or none.
	return conn.TrySendDatagrams(fragments...)
}

func nativeFragmentCount(length, size int) (int, error) {
	if size <= 0 || (length+size-1)/size > 255 {
		return 0, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(max(0, size) * 255)}
	}
	return (length + size - 1) / size, nil
}

func appendNativeFragments(packet *packetFrame, buf *bytes.Buffer, size int, fragments [][]byte) error {
	count := len(fragments)
	buf.Reset()
	ends := make([]int, count)
	for id, offset := 0, 0; offset < len(packet.DATA); id++ {
		fragment := *packet
		fragment.FRAG_ID, fragment.FRAG_TOTAL = uint8(id), uint8(count)
		end := min(len(packet.DATA), offset+size)
		fragment.DATA = packet.DATA[offset:end]
		if id > 0 {
			fragment.ADDR = &address{TYPE: AtypNone}
		}
		if err := fragment.appendTo(buf); err != nil {
			return err
		}
		ends[id] = buf.Len()
		offset = end
	}
	start := 0
	for id, end := range ends {
		fragments[id], start = buf.Bytes()[start:end], end
	}
	return nil
}

type deFragger struct {
	frags   []*packetFrame
	count   int
	size    int
	updated time.Time
}

func (d *deFragger) Feed(packet *packetFrame, p []byte) (int, net.Addr, bool) {
	if packet.FRAG_TOTAL < 2 || packet.FRAG_ID >= packet.FRAG_TOTAL {
		return 0, nil, false
	}
	if len(d.frags) != int(packet.FRAG_TOTAL) {
		d.frags = make([]*packetFrame, packet.FRAG_TOTAL)
		d.count, d.size = 0, 0
	}
	if d.frags[packet.FRAG_ID] != nil {
		return 0, nil, false
	}
	d.size += len(packet.DATA)
	if d.size > 65535 {
		d.frags = nil
		d.count, d.size = 0, 0
		return 0, nil, false
	}
	d.frags[packet.FRAG_ID] = packet
	d.count++
	if d.count != len(d.frags) {
		return 0, nil, false
	}
	n := 0
	for _, fragment := range d.frags {
		n += copy(p[n:], fragment.DATA)
	}
	return n, d.frags[0].ADDR.netAddr(), true
}
