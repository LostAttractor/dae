// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/pkg/membuffer"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

const (
	wsMaxStoredFrames = 256
	wsMaxPreviewBytes = 4096
)

type wsStoredFrame struct {
	summary WSFrameSummary
	mem     membuffer.Reservation
}

type wsTap struct {
	budget       *membuffer.Budget
	captureBody  bool
	previewLimit int

	rxBytes atomic.Uint64
	txBytes atomic.Uint64

	rxMu     sync.Mutex
	rxParser wsDirectionParser

	txMu     sync.Mutex
	txParser wsDirectionParser

	mu       sync.Mutex
	seq      uint64
	rxFrames uint64
	txFrames uint64
	frames   [wsMaxStoredFrames]wsStoredFrame
	head     int
	count    int
	closed   bool
}

func newWSTap(budget *membuffer.Budget, captureBody bool, maxBodyBytes int64) *wsTap {
	limit := 0
	if captureBody {
		limit = wsMaxPreviewBytes
		if maxBodyBytes > 0 && maxBodyBytes < int64(limit) {
			limit = int(maxBodyBytes)
		}
	}
	return &wsTap{
		budget:       budget,
		captureBody:  captureBody,
		previewLimit: limit,
		rxParser:     wsDirectionParser{direction: "rx"},
		txParser:     wsDirectionParser{direction: "tx"},
	}
}

func (t *wsTap) observeRX(p []byte) {
	if len(p) == 0 {
		return
	}
	t.rxBytes.Add(uint64(len(p)))
	t.rxMu.Lock()
	t.rxParser.feed(p, t)
	t.rxMu.Unlock()
}

func (t *wsTap) observeTX(p []byte) {
	if len(p) == 0 {
		return
	}
	t.txBytes.Add(uint64(len(p)))
	t.txMu.Lock()
	t.txParser.feed(p, t)
	t.txMu.Unlock()
}

func (t *wsTap) recordFrame(frame WSFrameSummary) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.seq++
	frame.Seq = t.seq
	if frame.Direction == "rx" {
		t.rxFrames++
	} else {
		t.txFrames++
	}
	if t.count == wsMaxStoredFrames {
		old := &t.frames[t.head]
		old.mem.Close()
		*old = wsStoredFrame{}
		t.head = (t.head + 1) % wsMaxStoredFrames
		t.count--
	}
	var mem membuffer.Reservation
	if len(frame.Preview) > 0 && t.budget != nil {
		res, err := t.budget.Reserve(int64(len(frame.Preview)))
		if err != nil {
			frame.Preview = nil
			frame.Truncated = true
		} else {
			mem = res
		}
	}
	slot := (t.head + t.count) % wsMaxStoredFrames
	t.frames[slot] = wsStoredFrame{summary: frame, mem: mem}
	t.count++
}

func (t *wsTap) snapshot() (rxBytes, txBytes, rxFrames, txFrames uint64, frames []WSFrameSummary) {
	if t == nil {
		return 0, 0, 0, 0, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	frames = t.copyFramesLocked()
	return t.rxBytes.Load(), t.txBytes.Load(), t.rxFrames, t.txFrames, frames
}

func (t *wsTap) snapshotAndClose() (rxBytes, txBytes, rxFrames, txFrames uint64, frames []WSFrameSummary) {
	if t == nil {
		return 0, 0, 0, 0, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	frames = t.copyFramesLocked()
	rxF, txF := t.rxFrames, t.txFrames
	t.releaseLocked()
	return t.rxBytes.Load(), t.txBytes.Load(), rxF, txF, frames
}

func (t *wsTap) close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.releaseLocked()
	t.mu.Unlock()
}

func (t *wsTap) copyFramesLocked() []WSFrameSummary {
	if t.count == 0 {
		return nil
	}
	frames := make([]WSFrameSummary, t.count)
	for i := range t.count {
		f := t.frames[(t.head+i)%wsMaxStoredFrames].summary
		if len(f.Preview) > 0 {
			f.Preview = append([]byte(nil), f.Preview...)
		}
		frames[i] = f
	}
	return frames
}

func (t *wsTap) releaseLocked() {
	for i := range t.count {
		idx := (t.head + i) % wsMaxStoredFrames
		t.frames[idx].mem.Close()
		t.frames[idx] = wsStoredFrame{}
	}
	t.head = 0
	t.count = 0
	t.closed = true
}

type wsParseState uint8

const (
	wsStateHeader0 wsParseState = iota
	wsStateHeader1
	wsStateExtLen
	wsStateMaskKey
	wsStatePayload
)

// wsDirectionParser is a non-blocking incremental RFC 6455 frame header parser.
// If framing desyncs (non-standard upgrade), it silently falls back to raw byte counting.
type wsDirectionParser struct {
	direction string
	desynced  bool
	state     wsParseState

	fin        bool
	opcode     byte
	masked     bool
	extLenNeed int
	extLenHave int
	extLenBuf  [8]byte
	maskHave   int
	maskKey    [4]byte

	payloadLen  int64
	payloadRead int64
	preview     []byte
	truncated   bool
	frameTime   time.Time
}

func wsOpcodeName(op byte) (string, bool) {
	switch op {
	case 0x0:
		return "continuation", true
	case 0x1:
		return "text", true
	case 0x2:
		return "binary", true
	case 0x8:
		return "close", true
	case 0x9:
		return "ping", true
	case 0xA:
		return "pong", true
	default:
		return "", false
	}
}

func (p *wsDirectionParser) feed(data []byte, tap *wsTap) {
	if p.desynced {
		return
	}
	for len(data) > 0 {
		switch p.state {
		case wsStateHeader0:
			b := data[0]
			data = data[1:]
			op := b & 0x0f
			if _, ok := wsOpcodeName(op); !ok {
				p.desynced = true
				return
			}
			p.fin = (b & 0x80) != 0
			p.opcode = op
			p.frameTime = time.Now()
			p.state = wsStateHeader1

		case wsStateHeader1:
			b := data[0]
			data = data[1:]
			p.masked = (b & 0x80) != 0
			len7 := b & 0x7f
			// Control frames (opcode >= 8) must have payload length <= 125 and FIN=1.
			if p.opcode >= 0x8 && (len7 > 125 || !p.fin) {
				p.desynced = true
				return
			}
			switch {
			case len7 < 126:
				p.payloadLen = int64(len7)
				p.enterMaskOrPayload(tap)
			case len7 == 126:
				p.extLenNeed = 2
				p.extLenHave = 0
				p.state = wsStateExtLen
			default:
				p.extLenNeed = 8
				p.extLenHave = 0
				p.state = wsStateExtLen
			}

		case wsStateExtLen:
			take := min(p.extLenNeed-p.extLenHave, len(data))
			copy(p.extLenBuf[p.extLenHave:], data[:take])
			p.extLenHave += take
			data = data[take:]
			if p.extLenHave < p.extLenNeed {
				return
			}
			if p.extLenNeed == 2 {
				p.payloadLen = int64(binary.BigEndian.Uint16(p.extLenBuf[:2]))
			} else {
				raw := binary.BigEndian.Uint64(p.extLenBuf[:8])
				if raw&(1<<63) != 0 {
					p.desynced = true
					return
				}
				p.payloadLen = int64(raw)
			}
			p.enterMaskOrPayload(tap)

		case wsStateMaskKey:
			take := min(4-p.maskHave, len(data))
			copy(p.maskKey[p.maskHave:], data[:take])
			p.maskHave += take
			data = data[take:]
			if p.maskHave < 4 {
				return
			}
			p.enterPayload(tap)

		case wsStatePayload:
			remaining := p.payloadLen - p.payloadRead
			take := min(remaining, int64(len(data)))
			if tap.previewLimit > 0 && len(p.preview) < tap.previewLimit {
				need := min(int64(tap.previewLimit-len(p.preview)), take)
				if !p.masked {
					p.preview = append(p.preview, data[:need]...)
				} else {
					startOffset := p.payloadRead
					for i := int64(0); i < need; i++ {
						p.preview = append(p.preview, data[i]^p.maskKey[(startOffset+i)&3])
					}
				}
				if take > need {
					p.truncated = true
				}
			} else if tap.previewLimit > 0 && take > 0 {
				p.truncated = true
			}
			p.payloadRead += take
			data = data[take:]
			if p.payloadRead == p.payloadLen {
				p.finishFrame(tap)
			}
		}
	}
}

func (p *wsDirectionParser) enterMaskOrPayload(tap *wsTap) {
	if p.masked {
		p.maskHave = 0
		p.state = wsStateMaskKey
		return
	}
	p.enterPayload(tap)
}

func (p *wsDirectionParser) enterPayload(tap *wsTap) {
	p.payloadRead = 0
	p.preview = nil
	p.truncated = false
	if p.payloadLen == 0 {
		p.finishFrame(tap)
		return
	}
	if tap.previewLimit > 0 {
		capHint := min(p.payloadLen, int64(tap.previewLimit))
		p.preview = make([]byte, 0, int(capHint))
	}
	p.state = wsStatePayload
}

func (p *wsDirectionParser) finishFrame(tap *wsTap) {
	opName, _ := wsOpcodeName(p.opcode)
	tap.recordFrame(WSFrameSummary{
		Direction:  p.direction,
		Timestamp:  p.frameTime,
		Opcode:     opName,
		Fin:        p.fin,
		PayloadLen: p.payloadLen,
		Preview:    p.preview,
		Truncated:  p.truncated,
	})
	p.preview = nil
	p.truncated = false
	p.state = wsStateHeader0
}

// wsTapConn wraps an upgraded io.ReadWriteCloser without exposing WriterTo or
// ReaderFrom so io.Copy always routes through Read (rx) and Write (tx).
type wsTapConn struct {
	inner      io.ReadWriteCloser
	tap        *wsTap
	canCapture func() bool
}

func (c *wsTapConn) Read(p []byte) (int, error) {
	n, err := c.inner.Read(p)
	if n > 0 && c.canCapture() {
		c.tap.observeRX(p[:n])
	} else if n > 0 {
		c.tap.close()
	}
	return n, err
}

func (c *wsTapConn) Write(p []byte) (int, error) {
	n, err := c.inner.Write(p)
	if n > 0 && c.canCapture() {
		c.tap.observeTX(p[:n])
	} else if n > 0 {
		c.tap.close()
	}
	return n, err
}

func (c *wsTapConn) Close() error {
	return c.inner.Close()
}

func (c *wsTapConn) CloseWrite() error {
	if cw, ok := c.inner.(netproxy.CloseWriter); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}
