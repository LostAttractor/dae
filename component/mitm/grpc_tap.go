// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"encoding/binary"
	"net/url"
	"strings"
	"sync"
)

const grpcMaxStoredLengths = 256

type grpcDirectionTap struct {
	mu       sync.Mutex
	desynced bool
	hdrHave  int
	hdrBuf   [5]byte
	skipLeft int64
	frames   int
	lengths  []int64
}

func (t *grpcDirectionTap) ObserveBytes(data []byte) {
	if t == nil || len(data) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.desynced {
		return
	}
	for len(data) > 0 {
		if t.skipLeft > 0 {
			skip := min(t.skipLeft, int64(len(data)))
			t.skipLeft -= skip
			data = data[skip:]
			continue
		}
		need := 5 - t.hdrHave
		take := min(need, len(data))
		copy(t.hdrBuf[t.hdrHave:], data[:take])
		t.hdrHave += take
		data = data[take:]
		if t.hdrHave < 5 {
			return
		}
		if t.hdrBuf[0] > 1 {
			// Compression flag must be 0 or 1 per gRPC over HTTP/2 spec.
			t.desynced = true
			return
		}
		frameLen := int64(binary.BigEndian.Uint32(t.hdrBuf[1:5]))
		t.frames++
		if len(t.lengths) < grpcMaxStoredLengths {
			t.lengths = append(t.lengths, frameLen)
		}
		t.hdrHave = 0
		t.skipLeft = frameLen
	}
}

func (t *grpcDirectionTap) snapshot() (int, []int64) {
	if t == nil {
		return 0, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.lengths) == 0 {
		return t.frames, nil
	}
	return t.frames, append([]int64(nil), t.lengths...)
}

func isGRPCContentType(ct string) bool {
	s := strings.TrimSpace(strings.ToLower(ct))
	if !strings.HasPrefix(s, "application/grpc") {
		return false
	}
	rest := s[len("application/grpc"):]
	if rest == "" {
		return true
	}
	switch rest[0] {
	case '+', ';', ' ', '\t':
		return true
	default:
		return false
	}
}

func splitGRPCPath(path string) (service, method string) {
	trimmed := strings.TrimPrefix(path, "/")
	idx := strings.IndexByte(trimmed, '/')
	if idx <= 0 || idx+1 >= len(trimmed) {
		return "", ""
	}
	return trimmed[:idx], trimmed[idx+1:]
}

func decodeGRPCMessage(raw string) string {
	if raw == "" {
		return ""
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return raw
	}
	return decoded
}
