// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/daeuniverse/dae/common/consts"
)

// SNI records carry the name separately from the OPEN/CLOSE/BLOCK records.
const kernelSNIEventSize = 272

func decodeKernelSNI(raw []byte) (cookie uint64, generation uint32, name string, telemetry bool) {
	if len(raw) != kernelSNIEventSize || raw[14] != FlowEventSNI || raw[15] > 1 {
		return
	}
	length := int(binary.NativeEndian.Uint16(raw[12:14]))
	if length == 0 || length > 253 {
		return
	}
	host := string(raw[16 : 16+length])
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return
			}
		}
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return
	}
	return binary.NativeEndian.Uint64(raw[:8]), binary.NativeEndian.Uint32(raw[8:12]), strings.ToLower(host), raw[15] != 0
}

const kernelRouteNameWait = 250 * time.Millisecond

type pendingRouteLog struct {
	event    KernelFlowEvent
	cookie   uint64
	deadline time.Time
}

// Owned by one ring reader and bounded by the existing route log admission budget.
type kernelRouteLogQueue struct {
	pending []pendingRouteLog
	emit    func(KernelFlowEvent, string)
}

func (q *kernelRouteLogQueue) add(event KernelFlowEvent, now time.Time) {
	if event.FlowID != 0 && event.EventType == FlowEventOpen && event.Outbound == uint8(consts.OutboundDirect) &&
		event.L4Proto == uint8(consts.L4ProtoType_TCP) && binary.BigEndian.Uint16(event.Dport[:]) == 443 {
		q.pending = append(q.pending, pendingRouteLog{event, event.FlowID, now.Add(kernelRouteNameWait)})
		return
	}
	q.emit(event, "")
}

func (q *kernelRouteLogQueue) name(cookie uint64, name string, now time.Time) {
	q.flushDue(now)
	for i, p := range q.pending {
		if p.cookie == cookie {
			q.emit(p.event, name)
			q.pending = slices.Delete(q.pending, i, i+1)
			return
		}
	}
}

func (q *kernelRouteLogQueue) flushDue(now time.Time) time.Time {
	for i, p := range q.pending {
		if p.deadline.After(now) {
			q.pending = slices.Delete(q.pending, 0, i)
			return p.deadline
		}
		q.emit(p.event, "")
	}
	q.pending = q.pending[:0]
	return time.Time{}
}

func (q *kernelRouteLogQueue) drain() {
	for _, p := range q.pending {
		q.emit(p.event, "")
	}
	q.pending = nil
}
