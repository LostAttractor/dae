// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/internal/routingabi"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const (
	ObserveFlagRouteLog   uint32 = routingabi.OBSERVE_ROUTE_LOG
	ObserveFlagFlowEvents uint32 = routingabi.OBSERVE_FLOW_EVENTS

	FlowEventOpen  uint8 = routingabi.FLOW_EVENT_OPEN
	FlowEventClose uint8 = routingabi.FLOW_EVENT_CLOSE
	FlowEventBlock uint8 = routingabi.FLOW_EVENT_BLOCK
	FlowEventSNI   uint8 = routingabi.FLOW_EVENT_SNI

	FlowCloseNone       uint8 = routingabi.FLOW_CLOSE_NONE
	FlowCloseFIN        uint8 = routingabi.FLOW_CLOSE_FIN
	FlowCloseRST        uint8 = routingabi.FLOW_CLOSE_RST
	FlowCloseUDPTimeout uint8 = routingabi.FLOW_CLOSE_UDP_TIMEOUT

	FlowEventFlagWAN      uint8 = routingabi.FLOW_EVENT_FLAG_WAN
	FlowEventFlagIPv6     uint8 = routingabi.FLOW_EVENT_FLAG_IPV6
	FlowEventFlagFallback uint8 = routingabi.FLOW_EVENT_FLAG_FALLBACK
	FlowEventFlagInbound  uint8 = routingabi.FLOW_EVENT_FLAG_INBOUND
	FlowEventFlagDNAT     uint8 = routingabi.FLOW_EVENT_FLAG_DNAT

	InboundProbeNoLocalListener uint8 = routingabi.INBOUND_PROBE_NO_LOCAL_LISTENER
	InboundProbeRateLimited     uint8 = routingabi.INBOUND_PROBE_RATE_LIMITED

	RouteRuleNone uint16 = routingabi.ROUTE_RULE_NONE

	kernelFlowEventSize = 160
	allFlowEventFlags   = FlowEventFlagWAN | FlowEventFlagIPv6 | FlowEventFlagFallback | FlowEventFlagInbound | FlowEventFlagDNAT
	tcpFlowCloseEmitted = uint64(1) << 63
)

// KernelFlowEvent matches struct kernel_flow_event in kern/route_debug.h (160 bytes).
// Addresses and ports remain in network byte order.
type KernelFlowEvent struct {
	FlowID           uint64
	TimestampNS      uint64
	UploadBytes      uint64
	DownloadBytes    uint64
	DurationMS       uint32
	Generation       uint32
	Profile          uint32
	Mark             uint32
	Ifindex          uint32
	Physinif         uint32
	EgressIfindex    uint32
	PID              uint32
	Src              [16]byte
	Dst              [16]byte
	NATDst           [16]byte
	Sport            [2]byte
	Dport            [2]byte
	NATDport         [2]byte
	RuleID           uint16
	MAC              [6]byte
	Pname            [16]byte
	EventType        uint8
	L4Proto          uint8
	DSCP             uint8
	Flags            uint8
	Outbound         uint8
	OriginalOutbound uint8
	Reason           uint8
	CloseReason      uint8
	Reserved         [10]byte
}

// KernelFlowEventSink receives lifecycle events and connection-scoped SNI metadata.
type KernelFlowEventSink func(KernelFlowEvent, string)

func decodeKernelFlowEvent(raw []byte) (KernelFlowEvent, bool) {
	var event KernelFlowEvent
	if len(raw) != kernelFlowEventSize {
		return event, false
	}
	_, err := binary.Decode(raw, binary.NativeEndian, &event)
	return event, err == nil &&
		event.Outbound <= uint8(consts.OutboundBlock) &&
		event.EventType <= FlowEventBlock &&
		event.CloseReason <= FlowCloseUDPTimeout &&
		int(event.Reason) < len(kernelRouteReasons) &&
		event.Flags&^allFlowEventFlags == 0
}

func (e KernelFlowEvent) IsWAN() bool     { return e.Flags&FlowEventFlagWAN != 0 }
func (e KernelFlowEvent) IsIPv6() bool    { return e.Flags&FlowEventFlagIPv6 != 0 }
func (e KernelFlowEvent) IsInbound() bool { return e.Flags&FlowEventFlagInbound != 0 }
func (e KernelFlowEvent) IsDNAT() bool    { return e.Flags&FlowEventFlagDNAT != 0 }

func (e KernelFlowEvent) RouteLogIfindex() uint32 {
	if e.Ifindex != 0 {
		return e.Ifindex
	}
	return e.EgressIfindex
}

func (e KernelFlowEvent) SourceAddrPort() netip.AddrPort {
	addr := netip.AddrFrom16(e.Src)
	if !e.IsIPv6() {
		addr = addr.Unmap()
	}
	return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(e.Sport[:]))
}

func (e KernelFlowEvent) DestAddrPort() netip.AddrPort {
	addr := netip.AddrFrom16(e.Dst)
	if !e.IsIPv6() {
		addr = addr.Unmap()
	}
	return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(e.Dport[:]))
}

func (e KernelFlowEvent) NATDestAddrPort() netip.AddrPort {
	if !e.IsDNAT() {
		return netip.AddrPort{}
	}
	addr := netip.AddrFrom16(e.NATDst)
	if !e.IsIPv6() {
		addr = addr.Unmap()
	}
	return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(e.NATDport[:]))
}

func (e KernelFlowEvent) ProcessName() string {
	n := bytes.IndexByte(e.Pname[:], 0)
	if n < 0 {
		n = len(e.Pname)
	}
	return string(e.Pname[:n])
}

type kernelFlowLookup struct {
	id      uint64
	inbound bool
	key     bpfTuplesKey
}

type kernelFlowState struct {
	active        bool
	uploadBytes   uint64
	downloadBytes uint64
}

// KernelInboundProbeStat aggregates per-CPU inbound WAN probe counters by
// (ifindex, protocol, reason) from the eBPF inbound_probe_stats map.
type KernelInboundProbeStat struct {
	Ifindex  uint32
	Protocol string
	Reason   string
	Packets  uint64
	Bytes    uint64
}

func (c *ControlPlane) ReadInboundProbeStats() []KernelInboundProbeStat {
	if c == nil || c.core == nil || c.core.bpf == nil || c.core.bpf.InboundProbeStats == nil {
		return nil
	}
	m := c.core.bpf.InboundProbeStats
	cpuCount, err := ebpf.PossibleCPU()
	if err != nil || cpuCount <= 0 {
		return nil
	}
	var (
		key  bpfInboundProbeKey
		vals = make([]bpfInboundProbeValue, cpuCount)
		out  []KernelInboundProbeStat
	)
	iter := m.Iterate()
	for iter.Next(&key, &vals) {
		var packets, totalBytes uint64
		for _, cpu := range vals {
			packets += cpu.Packets
			totalBytes += cpu.Bytes
		}
		if packets == 0 && totalBytes == 0 {
			continue
		}
		proto := "tcp"
		if key.L4proto == unix.IPPROTO_UDP {
			proto = "udp"
		}
		var reason string
		switch key.Reason {
		case InboundProbeNoLocalListener:
			reason = "no_local_listener"
		case InboundProbeRateLimited:
			reason = "rate_limited"
		default:
			continue
		}
		out = append(out, KernelInboundProbeStat{
			Ifindex:  key.Ifindex,
			Protocol: proto,
			Reason:   reason,
			Packets:  packets,
			Bytes:    totalBytes,
		})
	}
	return out
}

func kernelFlowLookupFor(flow *api.FlowRecord) kernelFlowLookup {
	if flow.Datapath != "kernel" {
		return kernelFlowLookup{}
	}
	src, srcErr := netip.ParseAddr(flow.SourceIP)
	dst, dstErr := netip.ParseAddr(flow.DestIP)
	if srcErr != nil || dstErr != nil {
		return kernelFlowLookup{}
	}
	var l4proto uint8
	switch flow.Protocol {
	case "tcp":
		l4proto = unix.IPPROTO_TCP
	case "udp":
		l4proto = unix.IPPROTO_UDP
	default:
		return kernelFlowLookup{}
	}
	srcAP := netip.AddrPortFrom(src, uint16(flow.SourcePort))
	dstAP := netip.AddrPortFrom(dst, uint16(flow.DestPort))
	return kernelFlowLookup{
		id:      flow.FlowID,
		inbound: strings.EqualFold(flow.Direction, "inbound"),
		key:     tuplesKey(srcAP, dstAP, l4proto),
	}
}

func reversedTuplesKey(k bpfTuplesKey) bpfTuplesKey {
	return bpfTuplesKey{
		Sip:     k.Dip,
		Dip:     k.Sip,
		Sport:   k.Dport,
		Dport:   k.Sport,
		L4proto: k.L4proto,
	}
}

func (c *ControlPlane) lookupKernelFlow(lookup kernelFlowLookup) (kernelFlowState, error) {
	if c.core == nil || c.core.bpf == nil || c.core.bpf.TcpFlowMap == nil || c.core.bpf.UdpConnStateMap == nil {
		return kernelFlowState{}, errors.New("kernel flow maps are unavailable")
	}
	bpf := c.core.bpf
	switch lookup.key.L4proto {
	case unix.IPPROTO_TCP:
		if lookup.inbound {
			if bpf.InboundTcpFlowMap == nil {
				return kernelFlowState{}, ebpf.ErrKeyNotExist
			}
			rev := reversedTuplesKey(lookup.key)
			var state bpfInboundTcpFlowState
			if err := bpf.InboundTcpFlowMap.Lookup(&rev, &state); err != nil || state.FlowId != lookup.id {
				return kernelFlowState{}, err
			}
			return kernelFlowState{
				active:      state.StartNs&tcpFlowCloseEmitted == 0,
				uploadBytes: state.UploadBytes, downloadBytes: state.DownloadBytes,
			}, nil
		}
		var state bpfTcpFlowState
		if err := bpf.TcpFlowMap.Lookup(&lookup.key, &state); err != nil || state.FlowId != lookup.id {
			if bpf.InboundTcpFlowMap != nil {
				rev := reversedTuplesKey(lookup.key)
				var inb bpfInboundTcpFlowState
				if ierr := bpf.InboundTcpFlowMap.Lookup(&rev, &inb); ierr == nil && inb.FlowId == lookup.id {
					return kernelFlowState{
						active:      inb.StartNs&tcpFlowCloseEmitted == 0,
						uploadBytes: inb.UploadBytes, downloadBytes: inb.DownloadBytes,
					}, nil
				}
			}
			return kernelFlowState{}, err
		}
		return kernelFlowState{
			active:      state.StartNs&tcpFlowCloseEmitted == 0,
			uploadBytes: state.UploadBytes, downloadBytes: state.DownloadBytes,
		}, nil
	case unix.IPPROTO_UDP:
		var state bpfUdpConnState
		key := lookup.key
		if lookup.inbound {
			key = reversedTuplesKey(key)
		}
		if err := bpf.UdpConnStateMap.LookupWithFlags(&key, &state, ebpf.LookupLock); err != nil || state.FlowId != lookup.id {
			if !lookup.inbound {
				rev := reversedTuplesKey(lookup.key)
				if rerr := bpf.UdpConnStateMap.LookupWithFlags(&rev, &state, ebpf.LookupLock); rerr == nil && state.FlowId == lookup.id {
					return kernelFlowState{
						active: true, uploadBytes: state.UploadBytes, downloadBytes: state.DownloadBytes,
					}, nil
				}
			}
			return kernelFlowState{}, err
		}
		return kernelFlowState{
			active: true, uploadBytes: state.UploadBytes, downloadBytes: state.DownloadBytes,
		}, nil
	default:
		return kernelFlowState{}, errors.New("unknown kernel flow transport")
	}
}

// SetFlowEventSink registers (or clears, when nil) the callback receiving decoded
// kernel flow telemetry events from flow_events.
func (c *ControlPlane) SetFlowEventSink(sink KernelFlowEventSink) {
	if c == nil {
		return
	}
	if sink == nil {
		c.flowEventSink.Store(nil)
		return
	}
	c.flowEventSink.Store(&sink)
	c.startKernelFlowEvents()
}

func (c *ControlPlane) detachObserveHub() {
	c.MITMHost().SetObserver(nil)
	c.SetFlowEventSink(nil)
	if err := c.SetObserveFlags(0); err != nil && !errors.Is(err, net.ErrClosed) {
		log.WithError(err).Warn("Disable kernel flow events")
	}

}

// ObserveFlags returns the active eBPF observe_flags bitmask.
func (c *ControlPlane) ObserveFlags() uint32 {
	if c == nil {
		return 0
	}
	flags := c.observeFlags.Load()
	if c.kernelRouteLog {
		flags |= ObserveFlagRouteLog
	}
	return flags
}

// Release incomplete handshakes and the last parse buffer on every CPU when a
// collection session ends, including handshakes that never send another packet.
func (b *BPFState) clearDirectSNISamples() error {
	for _, m := range []*ebpf.Map{b.SniAdmissions, b.SniPartials} {
		if m == nil {
			continue
		}
		if m == b.SniAdmissions {
			err := batchDirectSNIAdmissions(m, true, nil)
			if err == nil {
				continue
			}
			if !directSNIAdmissionBatchFallback(err) {
				return err
			}
		}
		// Partials contain handshake bytes, so enumerate only their keys.
		var id uint64
		// Producers are disabled, but a packet already running can still insert.
		for range m.MaxEntries() {
			err := m.NextKey(nil, &id)
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				break
			}
			if err != nil {
				return err
			}
			if err := m.Delete(id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
		}
	}
	if b.SniScratch != nil {
		cpus, err := ebpf.PossibleCPU()
		if err != nil {
			return err
		}
		return b.SniScratch.Put(uint32(0), make([]bpfSniPrefix, cpus))
	}
	return nil
}

// Expire silent admissions and orphaned partials without reading handshake bytes.
func (b *BPFState) expireDirectSNISamples(maxAge time.Duration) error {
	if b.SniPartials == nil || b.SniAdmissions == nil {
		return nil
	}
	var mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		return err
	}
	cutoff := mono.Nano() - int64(maxAge)
	admissions, err := expiredDirectSNIAdmissions(b.SniAdmissions, cutoff)
	if err != nil {
		return err
	}
	for _, id := range admissions {
		if err := b.SniAdmissions.Delete(id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	var previous any
	var cookie uint64
	var expired []uint64
	for range b.SniPartials.MaxEntries() {
		if err := b.SniPartials.NextKey(previous, &cookie); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				break
			}
			return err
		}
		previous = &cookie
		var admission bpfSniAdmission
		err := b.SniAdmissions.Lookup(cookie, &admission)
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		if err != nil || int64(admission.OpenedNs) < cutoff {
			expired = append(expired, cookie)
		}
	}
	for _, id := range expired {
		for _, m := range []*ebpf.Map{b.SniAdmissions, b.SniPartials} {
			if err := m.Delete(id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
		}
	}
	return nil
}

func expiredDirectSNIAdmissions(m *ebpf.Map, cutoff int64) ([]uint64, error) {
	var expired []uint64
	err := batchDirectSNIAdmissions(m, false, func(id uint64, admission bpfSniAdmission) {
		if int64(admission.OpenedNs) < cutoff {
			expired = append(expired, id)
		}
	})
	if !directSNIAdmissionBatchFallback(err) {
		return expired, err
	}
	// A hash bucket is returned whole and may exceed the batch size.
	expired = expired[:0]
	it := m.Iterate()
	var id uint64
	var admission bpfSniAdmission
	for it.Next(&id, &admission) {
		if int64(admission.OpenedNs) < cutoff {
			expired = append(expired, id)
		}
	}
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return nil, err
	}
	return expired, nil
}

func directSNIAdmissionBatchFallback(err error) bool {
	return errors.Is(err, unix.ENOSPC) || errors.Is(err, ebpf.ErrNotSupported)
}

func batchDirectSNIAdmissions(m *ebpf.Map, remove bool, visit func(uint64, bpfSniAdmission)) error {
	lookup := m.BatchLookup
	if remove {
		lookup = m.BatchLookupAndDelete
	}
	var cursor ebpf.MapBatchCursor
	var keys [128]uint64
	var values [len(keys)]bpfSniAdmission
	for remaining := int(m.MaxEntries()); remaining > 0; {
		size := min(remaining, len(keys))
		n, err := lookup(&cursor, keys[:size], values[:size], nil)
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		if visit != nil {
			for i := range n {
				visit(keys[i], values[i])
			}
		}
		if n == 0 || err != nil {
			break
		}
		remaining -= n
	}
	return nil
}

// SetObserveFlags updates the runtime-mutable eBPF observe_flags global
// without a reload. When kernel route logging is configured for this plane,
// OBSERVE_ROUTE_LOG stays set automatically.
func (c *ControlPlane) SetObserveFlags(flags uint32) error {
	return c.setObserveFlags(flags, 0)
}

func (c *ControlPlane) setObserveFlags(flags uint32, since uint64) error {
	if c == nil {
		return nil
	}
	c.observeMu.Lock()
	defer c.observeMu.Unlock()
	effective := flags
	if c.kernelRouteLog {
		effective |= ObserveFlagRouteLog
	}
	if c.core != nil && c.core.bpf != nil {
		b := c.core.bpf
		b.routeLogMu.Lock()
		defer b.routeLogMu.Unlock()
		if b.routeLogClosed {
			return net.ErrClosed
		}
		// A live coverage interval starts only after both the reader and the
		// admission gate are ready. A failed reader must not enable a producer.
		if flags != 0 {
			if b.ObserveFlags == nil || b.ObserveFlowSinceNs == nil {
				return errors.New("kernel flow telemetry controls unavailable")
			}
			if err := c.ensureKernelEventReaderLocked(b); err != nil {
				return err
			}
			if err := b.ObserveFlowSinceNs.Set(since); err != nil {
				return fmt.Errorf("set kernel flow session boundary: %w", err)
			}
		}
		if b.ObserveFlags != nil {
			if err := b.ObserveFlags.Set(effective); err != nil {
				return fmt.Errorf("update eBPF observe_flags: %w", err)
			}
		}
		if c.observeFlags.Load()&ObserveFlagFlowEvents != 0 && flags&ObserveFlagFlowEvents == 0 {
			if err := b.clearDirectSNISamples(); err != nil {
				return fmt.Errorf("clear kernel SNI buffers: %w", err)
			}
		}
		c.observeFlags.Store(flags)
		if effective == 0 && b.routeLog != nil {
			b.routeLog.stop(true)
			b.routeLog = nil
		} else if effective != 0 && flags == 0 {
			// Text logging remains independent of the last flow consumer.
			return c.ensureKernelEventReaderLocked(b)
		}
		return nil
	}
	c.observeFlags.Store(flags)
	return nil
}

// SetObserveRateLimit sets the per-CPU kernel flow event rate cap. Zero restores
// the automatic kernel default (2048/s when flow events are active, 16/s when
// only route logging is active).
func (c *ControlPlane) SetObserveRateLimit(limit uint32) error {
	if c == nil {
		return nil
	}
	c.observeMu.Lock()
	defer c.observeMu.Unlock()
	c.observeRateLimit.Store(limit)
	if c.core != nil && c.core.bpf != nil {
		b := c.core.bpf
		b.routeLogMu.Lock()
		var err error
		if !b.routeLogClosed && b.ObserveRateLimit != nil {
			err = b.ObserveRateLimit.Set(limit)
		}
		b.routeLogMu.Unlock()
		if err != nil {
			return fmt.Errorf("update eBPF observe_rate_limit: %w", err)
		}
	}
	return nil
}

// Caller holds core.lifecycleMu.
func (c *ControlPlane) publishObserveConfigLocked() error {
	b := c.core.bpf
	if b == nil {
		return nil
	}
	if b.Runtime != nil {
		b.Runtime.kernelLinks.setWanIfindexMap(b.WanIfindexMap)
	}
	if b.ObserveRateLimit != nil {
		if err := b.ObserveRateLimit.Set(c.observeRateLimit.Load()); err != nil {
			return fmt.Errorf("publish observe_rate_limit: %w", err)
		}
	}
	if b.ObserveFlags != nil {
		if err := b.ObserveFlags.Set(c.ObserveFlags()); err != nil {
			return fmt.Errorf("publish observe_flags: %w", err)
		}
	}
	return nil
}

// RuleMetadata resolves a kernel/userspace rule_id back to its compiled rule metadata.
func (c *ControlPlane) RuleMetadata(ruleID uint16) (expression, owner, section string, sources []api.DiagnosticSource, ok bool) {
	if c == nil || c.routingMatcher == nil || ruleID == RouteRuleNone {
		return "", "", "", nil, false
	}
	meta, exists := c.routingMatcher.ruleMetadata[uint32(ruleID)]
	if !exists {
		return "", "", "", nil, false
	}
	return meta.expression, meta.owner, meta.section, slices.Clone(meta.sources), true
}

// HasInspectCapture reports whether this plane compiled the dynamic capture predicate.
func (c *ControlPlane) HasInspectCapture() bool {
	return c != nil && c.routingState != nil && c.routingState.inspectCapture
}

// InspectCaptureEnabled reports whether the current scope can capture candidates.
func (c *ControlPlane) InspectCaptureEnabled() bool {
	if !c.HasInspectCapture() || c.core == nil || c.core.domainRegistry == nil {
		return false
	}
	g := c.core.domainRegistry
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.inspect != nil
}

func (c *ControlPlane) ApplyInspectCapture(cfg InspectCaptureConfig) error {
	if !c.HasInspectCapture() || c.core == nil || c.core.domainRegistry == nil {
		if !cfg.Enabled {
			return nil
		}
		return errors.New("inspect capture is unavailable")
	}
	p, err := compileInspectProjection(cfg)
	if err != nil {
		return err
	}
	c.settingsMu.Lock()
	defer c.settingsMu.Unlock()

	var outer *ebpf.Map
	if c.kernelReady && c.core.bpf != nil {
		outer = c.core.bpf.InspectTargetsMap
	}
	g := c.core.domainRegistry
	if err := g.setInspectProjection(p, outer); err != nil {
		return fmt.Errorf("publish inspect capture: %w", err)
	}
	c.routingState.rulesMu.Lock()
	c.routingState.inspectRegistry = g
	c.routingState.rulesMu.Unlock()
	return nil
}

// Caller holds core.lifecycleMu.
func (c *ControlPlane) publishInspectConfigLocked() error {
	if !c.HasInspectCapture() {
		return nil
	}
	g := c.core.domainRegistry
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inspect == nil {
		return nil
	}
	next := *g.inspect
	return g.installInspectProjection(&next, c.core.bpf.InspectTargetsMap)
}

func (c *ControlPlane) startKernelFlowEvents() {
	if c == nil || c.core == nil || c.core.bpf == nil {
		return
	}
	c.observeMu.Lock()
	defer c.observeMu.Unlock()
	if c.ObserveFlags() == 0 {
		return
	}
	b := c.core.bpf
	b.routeLogMu.Lock()
	defer b.routeLogMu.Unlock()
	if err := c.ensureKernelEventReaderLocked(b); err != nil {
		log.WithError(err).Warn("Open kernel flow event ring")
	}
}

func (c *ControlPlane) kernelEventReaderRunning() bool {
	if c == nil || c.core == nil || c.core.bpf == nil {
		return false
	}
	b := c.core.bpf
	b.routeLogMu.Lock()
	defer b.routeLogMu.Unlock()
	return b.routeLog.running()
}

// The caller holds b.routeLogMu. A reader that exited after a read error can be reopened.
func (c *ControlPlane) ensureKernelEventReaderLocked(b *BPFState) error {
	if b.routeLogClosed {
		return net.ErrClosed
	}
	if b.routeLog.running() {
		return nil
	}
	budgetMap, losses := b.FlowEventBudget, b.FlowEventLosses
	if budgetMap == nil || budgetMap.Type() != ebpf.PerCPUArray || budgetMap.KeySize() != 4 ||
		budgetMap.ValueSize() != 24 || budgetMap.MaxEntries() != 2 || !validKernelEventLosses(losses) {
		return errors.New("kernel flow event maps unavailable or incompatible")
	}
	cpuCount, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("prepare kernel flow event budgets: %w", err)
	}
	budgets := make([]bpfFlowEventWindow, cpuCount)
	var profiles map[uint32]string
	if c.routingMatcher != nil {
		profiles = make(map[uint32]string, len(c.routingMatcher.profileInfo))
		for _, p := range c.routingMatcher.profileInfo {
			profiles[p.ID] = p.Name
		}
	}
	outbounds := make([]string, len(c.outbounds))
	for i, group := range c.outbounds {
		if group != nil {
			outbounds[i] = group.Name
		}
	}
	var lastLimited, lastDropped uint64
	var lastWarning time.Time
	reportLosses := func(now time.Time) {
		dropped, err := readKernelEventLosses(losses)
		var limited uint64
		for slot := range uint32(2) {
			if err != nil {
				break
			}
			if err = budgetMap.Lookup(slot, budgets); err == nil {
				for _, cpu := range budgets {
					limited += cpu.Limited
				}
			}
		}
		if err != nil {
			if lastWarning.IsZero() || now.Sub(lastWarning) >= time.Minute {
				log.WithError(err).Warn("Read kernel flow event losses")
				lastWarning = now
			}
			return
		}
		if limited != lastLimited || dropped != lastDropped {
			if c.kernelRouteLog && log.IsLevelEnabled(routeLogLevel) {
				log.WithFields(log.Fields{"generation": b.routingGeneration,
					"rate_limited": limited - lastLimited, "ring_full": dropped - lastDropped}).Log(routeLogLevel, "kernel route log losses")
			}
			lastLimited, lastDropped = limited, dropped
		}
	}

	var logThrottle kernelRouteLogThrottle
	logs := kernelRouteLogQueue{emit: func(event KernelFlowEvent, sni string) {
		if fields := event.fields(c, c.interfaceName(event.RouteLogIfindex()), profiles[event.Profile], outbounds, sni); fields != nil {
			log.WithFields(fields).Log(routeLogLevel, routeLogMessage)
		}
	}}
	b.routeLog, err = startKernelEvents(b.FlowEvents, 5*time.Second, kernelEventSink{
		flushDue: logs.flushDue,
		sample: func(raw []byte) {
			if len(raw) == kernelSNIEventSize {
				cookie, generation, name, telemetry := decodeKernelSNI(raw)
				if cookie == 0 || generation != b.routingGeneration {
					return
				}
				logs.name(cookie, name, time.Now())
				if sink := c.flowEventSink.Load(); telemetry && sink != nil && *sink != nil {
					(*sink)(KernelFlowEvent{EventType: FlowEventSNI, FlowID: cookie, Generation: generation}, name)
				}
				return
			}
			event, ok := decodeKernelFlowEvent(raw)
			if !ok {
				return
			}
			if sinkPtr := c.flowEventSink.Load(); sinkPtr != nil && *sinkPtr != nil {
				if event.FlowID != 0 {
					(*sinkPtr)(event, "")
				}
			}
			if c.kernelRouteLog && !event.IsInbound() && event.EventType != FlowEventClose &&
				event.Generation == b.routingGeneration && log.IsLevelEnabled(routeLogLevel) {
				if now := time.Now(); logThrottle.allow(now) {
					logs.add(event, now)
				}
			}
		},
		poll: func(now time.Time) {
			reportLosses(now)
			if c.ObserveFlags()&ObserveFlagFlowEvents != 0 {
				if err := b.expireDirectSNISamples(5 * time.Second); err != nil {
					log.WithError(err).Warn("Expire incomplete kernel SNI observations")
				}
			}
		},
		exit: func(err error) {
			logs.drain()
			reportLosses(time.Now())
			if err != nil {
				log.WithError(err).Warn("Read kernel flow event ring; forwarding is unchanged")
			}
		},
	})
	if err != nil {
		return fmt.Errorf("open kernel flow event ring: %w", err)
	}
	return nil
}
