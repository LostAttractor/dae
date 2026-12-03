// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"context"
	"sync"

	"github.com/daeuniverse/dae/component/plugin"
)

// IngressMeta carries immutable L3/L4 ingress attributes attached by control
// when handing a TCP connection or UDP association to the MITM host.
type IngressMeta struct {
	FlowID       uint64
	RuleID       uint32
	Generation   uint64
	Pid          uint32
	Pname        string
	Ifindex      uint32
	Physinif     uint32
	Dscp         uint8
	DeviceMAC    [6]byte
	SourceOrigin plugin.SourceOrigin

	// RequestFlowID resolves the active FlowID at request start for UDP associations.
	RequestFlowID func() uint64
}

type ingressMetaKey struct{}

// WithIngressMeta attaches immutable L3/L4 ingress metadata to ctx.
func WithIngressMeta(ctx context.Context, meta IngressMeta) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, ingressMetaKey{}, meta)
}

// IngressMetaFromContext retrieves IngressMeta from ctx if present.
func IngressMetaFromContext(ctx context.Context) (IngressMeta, bool) {
	if ctx == nil {
		return IngressMeta{}, false
	}
	meta, ok := ctx.Value(ingressMetaKey{}).(IngressMeta)
	return meta, ok
}

// UpstreamMeta describes the actual outbound/dialer selection performed by
// control's upstream dialer for an intercepted HTTP exchange.
type UpstreamMeta struct {
	Outbound         string
	Dialer           string
	DialTarget       string
	Mark             uint32
	Direct           bool
	OriginalOutbound string
	Policy           string
}

type upstreamMetaRecorder struct {
	mu   sync.Mutex
	set  bool
	meta UpstreamMeta
}

func (r *upstreamMetaRecorder) record(meta UpstreamMeta) {
	r.mu.Lock()
	r.meta = meta
	r.set = true
	r.mu.Unlock()
}

func (r *upstreamMetaRecorder) snapshot() (UpstreamMeta, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.meta, r.set
}

type upstreamMetaKey struct{}

func withUpstreamMetaRecorder(ctx context.Context, recorder *upstreamMetaRecorder) context.Context {
	if ctx == nil || recorder == nil {
		return ctx
	}
	return context.WithValue(ctx, upstreamMetaKey{}, recorder)
}

// RecordUpstreamDial records outbound/dial attribution on ctx for the active
// L7 observer. It is a no-op when L7 observation is inactive for the request.
func RecordUpstreamDial(ctx context.Context, meta UpstreamMeta) {
	if ctx == nil {
		return
	}
	recorder, _ := ctx.Value(upstreamMetaKey{}).(*upstreamMetaRecorder)
	if recorder == nil {
		return
	}
	recorder.record(meta)
}
