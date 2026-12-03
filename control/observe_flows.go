// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/resource"
)

const maxObserveErrorLen = 256

func redactObserveError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(resource.RedactError(err).Error())
	if len(msg) > maxObserveErrorLen {
		msg = msg[:maxObserveErrorLen] + "..."
	}
	return msg
}

func (h *ObserveHub) ensureFlowIdentity(flow *api.FlowRecord) {
	if flow.FlowID == 0 {
		flow.FlowID = h.NextFlowID()
	}
	if flow.ID == "" {
		flow.ID = strconv.FormatUint(flow.FlowID, 10)
	}
	now := time.Now()
	if flow.StartedAt.IsZero() {
		flow.StartedAt = now
	}
	if flow.UpdatedAt.IsZero() {
		flow.UpdatedAt = flow.StartedAt
	}
}

func flowPeerIP(flow *api.FlowRecord) string {
	if flowDirection(flow) == "inbound" {
		return flow.SourceIP
	}
	return flow.DestIP
}

func (h *ObserveHub) enrichFlow(flow *api.FlowRecord) {
	h.ensureFlowIdentity(flow)
	flow.Direction = flowDirection(flow)
	inbound := flow.Direction == "inbound"

	// The legacy name and index belong to the output device for local traffic.
	index, name := &flow.IngressIfIndex, &flow.IngressInterface
	if localFlowOrigin(flow.Origin) {
		index, name = &flow.EgressIfIndex, &flow.EgressInterface
	}
	*index = cmp.Or(*index, flow.IfIndex)
	if flow.IfIndex == 0 || *index == flow.IfIndex {
		*name = cmp.Or(*name, flow.Interface)
	}
	if flow.IngressInterface == "" && flow.IngressIfIndex > 0 {
		flow.IngressInterface = h.resolveInterfaceName(flow.IngressIfIndex)
	}
	if flow.BridgePortIfIndex == 0 && flow.PhysicalIfIndex > 0 {
		flow.BridgePortIfIndex = flow.PhysicalIfIndex
	}
	if flow.PhysicalIfIndex == 0 && flow.BridgePortIfIndex > 0 {
		flow.PhysicalIfIndex = flow.BridgePortIfIndex
	}
	if flow.BridgePort == "" && flow.BridgePortIfIndex > 0 {
		flow.BridgePort = h.resolveInterfaceName(flow.BridgePortIfIndex)
	}
	if flow.EgressInterface == "" && flow.EgressIfIndex > 0 {
		flow.EgressInterface = h.resolveInterfaceName(flow.EgressIfIndex)
	}

	flow.IfIndex = cmp.Or(flow.IfIndex, *index)
	flow.Interface = cmp.Or(flow.Interface, *name)

	if inbound {
		// Forwarded inbound flows carry the LAN target's device identity.
		if isForwardedInbound(flow) {
			if mac, ok := isValidObservedMAC(flow.MAC); ok {
				if flow.DestIP != "" {
					h.recordIPMAC(flow.DestIP, mac, flow.StartedAt)
				}
			} else {
				flow.MAC = ""
				if flow.DestIP != "" {
					if resolved := h.clientMAC(flow.DestIP, flow.StartedAt, false, 0); resolved != "" {
						flow.MAC = resolved
					}
				}
			}
			flow.Hostname = h.resolveDeviceHostname(flow.Hostname, flow.DestIP, flow.MAC, "lan", flow.DestIP != "", flow.StartedAt)
		}
	} else {
		if mac, ok := isValidObservedMAC(flow.MAC); ok {
			if flow.SourceIP != "" && !localFlowOrigin(flow.Origin) {
				h.recordIPMAC(flow.SourceIP, mac, flow.StartedAt)
			}
		} else {
			flow.MAC = ""
			if flow.SourceIP != "" && !localFlowOrigin(flow.Origin) {
				if resolved := h.clientMAC(flow.SourceIP, flow.StartedAt, false, 0); resolved != "" {
					flow.MAC = resolved
				}
			}
		}
		allowHostLookup := strings.EqualFold(flow.Origin, "lan") || (flow.Origin == "" && flow.MAC != "")
		flow.Hostname = h.resolveDeviceHostname(flow.Hostname, flow.SourceIP, flow.MAC, flow.Origin, allowHostLookup, flow.StartedAt)
	}
	if h.Geo != nil {
		if flow.DestGeo == nil {
			if peerIP := flowPeerIP(flow); peerIP != "" {
				flow.DestGeo = h.Geo.LookupIPString(peerIP)
			}
		}
		if flow.NodeGeo == nil && flow.NodeID != "" {
			flow.NodeGeo = h.Geo.NodeLocation(flow.NodeID)
		}
	}
	if h.DNSStore != nil && flow.DNSCount == 0 {
		if cnt, up, rcode, dnsMS := h.DNSStore.SummarizeFlow(*flow); cnt > 0 {
			flow.DNSCount = cnt
			if flow.DNSUpstream == "" {
				flow.DNSUpstream = up
			}
			if flow.DNSRCode == "" {
				flow.DNSRCode = rcode
			}
			if flow.DNSMS == 0 && dnsMS > 0 {
				flow.DNSMS = dnsMS
			}
		}
	}
}

// SetFlowDialTarget records the effective dial target for flowID so
// FlowDetailResponse.Network can expose it alongside routing metadata.
func (h *ObserveHub) SetFlowDialTarget(flowID uint64, target string) {
	if h == nil || flowID == 0 || target == "" {
		return
	}
	h.flowsMu.Lock()
	if _, ok := h.activeByID[flowID]; ok {
		h.dialTargets[flowID] = target
	} else if slot, ok := h.historySlotByID[flowID]; ok && slot >= 0 && slot < len(h.history) && h.history[slot] != nil && h.history[slot].FlowID == flowID {
		h.dialTargets[flowID] = target
	}
	h.flowsMu.Unlock()
}

// OpenUserspaceFlow registers a newly opened userspace (or blocked) flow.
func (h *ObserveHub) OpenUserspaceFlow(in api.FlowRecord) uint64 {
	return h.openUserspaceFlow(in, nil)
}

func (h *ObserveHub) openUserspaceFlow(in api.FlowRecord, session *time.Time) uint64 {
	return h.openTrackedUserspaceFlow(in, session, nil)
}

func (h *ObserveHub) openTrackedUserspaceFlow(in api.FlowRecord, session *time.Time, udp *udpObservedFlow) uint64 {
	if !h.beginFlowIngest() {
		return 0
	}
	defer h.ingestMu.RUnlock()
	if session != nil && h.flowSession.Load() != session {
		return 0
	}
	flow := cloneFlowRecord(in)
	isBlock := strings.EqualFold(flow.Verdict, "block")
	h.enrichFlow(&flow)
	if flow.Datapath == "" {
		if flow.MITM || strings.EqualFold(flow.Verdict, "mitm") {
			flow.Datapath = "mitm"
		} else {
			flow.Datapath = "userspace"
		}
	}
	if isBlock {
		flow.State = "blocked"
		if flow.ClosedAt.IsZero() {
			flow.ClosedAt = flow.UpdatedAt
		}
		h.flowsMu.Lock()
		h.pushHistoryLocked(&flow)
		h.flowsMu.Unlock()
		if h.Aggregator != nil {
			h.Aggregator.RecordFlowOpen(&flow)
		}
		h.publishFlowEvent("flow_open", &flow)
		return flow.FlowID
	}

	flow.State = "active"
	h.flowsMu.Lock()
	evicted, delta := h.upsertActiveLocked(flow)
	h.activeByID[flow.FlowID].udp = udp
	h.flowsMu.Unlock()

	if evicted != nil {
		if h.Aggregator != nil {
			h.Aggregator.RecordFlowClose(evicted, delta.UploadBytes, delta.DownloadBytes)
		}
		h.publishFlowEvent("flow_close", evicted)
	}
	if h.Aggregator != nil {
		h.Aggregator.RecordFlowOpen(&flow)
		if flow.UploadBytes > 0 || flow.DownloadBytes > 0 {
			h.Aggregator.RecordFlowDelta(&flow, flow.UploadBytes, flow.DownloadBytes)
		}
	}
	h.publishFlowEvent("flow_open", &flow)
	h.requestActiveFlowMAC(&flow)
	return flow.FlowID
}

// recordFailedUserspaceFlow records a userspace connection that failed during
// setup/dial so operators can inspect dial errors and latency in Moon.
func (h *ObserveHub) recordFailedUserspaceFlow(in api.FlowRecord, session *time.Time) uint64 {
	if !h.beginFlowIngest() {
		return 0
	}
	defer h.ingestMu.RUnlock()
	if session != nil && h.flowSession.Load() != session {
		return 0
	}
	flow := cloneFlowRecord(in)
	h.enrichFlow(&flow)
	if flow.Datapath == "" {
		flow.Datapath = "userspace"
	}
	now := time.Now()
	flow.State = "closed"
	if flow.CloseReason == "" {
		flow.CloseReason = "error"
	}
	flow.UpdatedAt = now
	if flow.ClosedAt.IsZero() {
		flow.ClosedAt = now
	}
	h.flowsMu.Lock()
	h.pushHistoryLocked(&flow)
	h.flowsMu.Unlock()
	if h.Aggregator != nil {
		h.Aggregator.RecordFlowOpen(&flow)
		h.Aggregator.RecordFlowClose(&flow, 0, 0)
	}
	h.publishFlowEvent("flow_close", &flow)
	return flow.FlowID
}

// UpdateUserspaceFlow updates byte totals, instantaneous rates, and optional
// fields (SNI, Domain, Node, L7Protocol, etc.) on an active flow.
func (h *ObserveHub) UpdateUserspaceFlow(flowID uint64, uploadBytes, downloadBytes uint64, mutate func(*api.FlowRecord)) {
	h.updateFlow(flowID, uploadBytes, downloadBytes, mutate, false)
}

// updateFlow reports whether the flow is still active.
func (h *ObserveHub) updateFlow(flowID uint64, uploadBytes, downloadBytes uint64, mutate func(*api.FlowRecord), kernelSample bool) bool {
	if flowID == 0 || !h.beginFlowIngest() {
		return false
	}
	defer h.ingestMu.RUnlock()
	h.flowsMu.Lock()
	entry := h.activeByID[flowID]
	if entry == nil {
		h.flowsMu.Unlock()
		return false
	}
	now := time.Now()
	elapsed := now.Sub(entry.flow.UpdatedAt)
	if kernelSample {
		elapsed = now.Sub(cmp.Or(entry.lastKernelSample, entry.flow.UpdatedAt))
		entry.lastKernelSample = now
	}
	if mutate == nil && uploadBytes <= entry.flow.UploadBytes && downloadBytes <= entry.flow.DownloadBytes {
		if kernelSample && uploadBytes == entry.flow.UploadBytes && downloadBytes == entry.flow.DownloadBytes &&
			(entry.flow.UploadRateBPS != 0 || entry.flow.DownloadRateBPS != 0) {
			entry.flow.UploadRateBPS, entry.flow.DownloadRateBPS = 0, 0
			snapshot := entry.flow
			h.flowsMu.Unlock()
			h.publishFlowEvent("flow_update", &snapshot)
			return true
		}
		h.flowsMu.Unlock()
		return true
	}

	var (
		deltaUp    uint64
		deltaDown  uint64
		needPeerIP string
		needNodeID string
	)
	if uploadBytes > entry.flow.UploadBytes {
		deltaUp = uploadBytes - entry.flow.UploadBytes
		entry.flow.UploadBytes = uploadBytes
	}
	if downloadBytes > entry.flow.DownloadBytes {
		deltaDown = downloadBytes - entry.flow.DownloadBytes
		entry.flow.DownloadBytes = downloadBytes
	}
	if elapsed > 0 {
		entry.flow.UploadRateBPS = uint64(float64(deltaUp) / elapsed.Seconds())
		entry.flow.DownloadRateBPS = uint64(float64(deltaDown) / elapsed.Seconds())
	}
	entry.flow.UpdatedAt = now
	entry.flow.DurationMS = max(0, now.Sub(entry.flow.StartedAt).Milliseconds())
	if mutate != nil {
		// Isolate the callback from snapshots and take ownership of its result.
		flow := cloneFlowRecord(entry.flow)
		mutate(&flow)
		entry.flow = cloneFlowRecord(flow)
	}
	if h.Geo != nil {
		if entry.flow.DestGeo == nil {
			needPeerIP = flowPeerIP(&entry.flow)
		}
		if entry.flow.NodeGeo == nil && entry.flow.NodeID != "" {
			needNodeID = entry.flow.NodeID
		}
	}
	h.moveActiveToFrontLocked(entry)
	snapshot := entry.flow
	h.flowsMu.Unlock()

	// Perform GeoIP/NodeGeo lookups outside flowsMu to avoid holding the
	// global flow lock across external map lookups.
	var (
		destGeo *api.GeoLocation
		nodeGeo *api.GeoLocation
	)
	if needPeerIP != "" {
		destGeo = h.Geo.LookupIPString(needPeerIP)
	}
	if needNodeID != "" && h.Geo != nil {
		nodeGeo = h.Geo.NodeLocation(needNodeID)
	}
	if destGeo != nil || nodeGeo != nil {
		h.flowsMu.Lock()
		if entry := h.activeByID[flowID]; entry != nil {
			if destGeo != nil && entry.flow.DestGeo == nil && flowPeerIP(&entry.flow) == needPeerIP {
				g := *destGeo
				entry.flow.DestGeo = &g
			}
			if nodeGeo != nil && entry.flow.NodeGeo == nil {
				g := *nodeGeo
				entry.flow.NodeGeo = &g
			}
		}
		h.flowsMu.Unlock()
		if destGeo != nil && snapshot.DestGeo == nil {
			g := *destGeo
			snapshot.DestGeo = &g
		}
		if nodeGeo != nil && snapshot.NodeGeo == nil {
			g := *nodeGeo
			snapshot.NodeGeo = &g
		}
	}

	if h.Aggregator != nil && (deltaUp > 0 || deltaDown > 0) {
		h.Aggregator.RecordFlowDelta(&snapshot, deltaUp, deltaDown)
	}
	h.publishFlowEvent("flow_update", &snapshot)
	return true
}

// CloseUserspaceFlow transitions an active flow to the completed flow ring.
func (h *ObserveHub) CloseUserspaceFlow(flowID uint64, uploadBytes, downloadBytes uint64, closeReason string) {
	h.CloseUserspaceFlowWithError(flowID, uploadBytes, downloadBytes, closeReason, "")
}

// CloseUserspaceFlowWithError transitions an active flow to the completed flow
// ring, attaching an optional redacted error description.
func (h *ObserveHub) CloseUserspaceFlowWithError(flowID uint64, uploadBytes, downloadBytes uint64, closeReason, errMsg string) {
	if flowID == 0 || !h.beginFlowIngest() {
		return
	}
	defer h.ingestMu.RUnlock()
	now := time.Now()
	var (
		closed    *api.FlowRecord
		deltaUp   uint64
		deltaDown uint64
	)

	h.flowsMu.Lock()
	if entry := h.activeByID[flowID]; entry != nil {
		h.removeActiveLocked(entry)
		if uploadBytes > entry.flow.UploadBytes {
			deltaUp = uploadBytes - entry.flow.UploadBytes
			entry.flow.UploadBytes = uploadBytes
		}
		if downloadBytes > entry.flow.DownloadBytes {
			deltaDown = downloadBytes - entry.flow.DownloadBytes
			entry.flow.DownloadBytes = downloadBytes
		}
		entry.flow.State = "closed"
		entry.flow.UpdatedAt = now
		entry.flow.ClosedAt = now
		entry.flow.DurationMS = max(0, now.Sub(entry.flow.StartedAt).Milliseconds())
		entry.flow.UploadRateBPS = 0
		entry.flow.DownloadRateBPS = 0
		if closeReason != "" {
			entry.flow.CloseReason = closeReason
		}
		if errMsg != "" && entry.flow.Error == "" {
			entry.flow.Error = errMsg
		}
		// Move entry.flow directly into the immutable history ring (zero extra clone).
		rec := entry.flow
		closed = &rec
		h.rememberKernelCloseLocked(closed)
		h.pushHistoryLocked(closed)
	}
	h.flowsMu.Unlock()

	if closed == nil {
		return
	}
	if h.Aggregator != nil {
		h.Aggregator.RecordFlowClose(closed, deltaUp, deltaDown)
	}
	h.publishFlowEvent("flow_close", closed)
}

// recordKernelFlowSNI enriches a retained connection without changing its
// activity time, rate, byte accounting or position in the active/history lists.
func (h *ObserveHub) recordKernelFlowSNI(id uint64, generation uint32, name string) {
	name = normalizeDNSName(name)
	if id == 0 || name == "" || !h.beginFlowIngest() {
		return
	}
	defer h.ingestMu.RUnlock()
	h.flowsMu.Lock()

	entry := h.activeByID[id]
	slot, retained := h.historySlotByID[id]
	var flow *api.FlowRecord
	if entry != nil {
		flow = &entry.flow
	} else if retained {
		flow = h.history[slot]
	}
	if flow == nil || flow.FlowID != id || flow.Datapath != "kernel" || flow.Verdict != "direct" || flow.Protocol != "tcp" || flow.SNI != "" {
		h.flowsMu.Unlock()
		return
	}
	// The cookie encodes only the low generation bits. Match the original OPEN's full generation.
	var openedGeneration uint32
	if flow.Rule != nil {
		openedGeneration = flow.Rule.Generation
	}
	if generation != openedGeneration {
		h.flowsMu.Unlock()
		return
	}
	previous := *flow
	if entry == nil {
		flow = new(*flow) // existing history snapshots are immutable
		h.history[slot] = flow
	}
	// The OPEN can carry a DNS hint for a shared IP. Prefer this connection's ClientHello.
	flow.Domain, flow.SNI = name, name
	updated := *flow
	h.flowsMu.Unlock()
	h.publishFlowEventFor("flow_update", &updated, flowEventContext{previous: &previous})
}

// RecordKernelFlowEvent ingests a kernel ringbuf OPEN, CLOSE, BLOCK, or
// an active-flow counter sample.
func (h *ObserveHub) RecordKernelFlowEvent(in ObserveKernelFlowInput) {
	// Fast path for periodic UPDATE polls: avoid clone/enrich/GeoIP lookups.
	if in.Type == ObserveKernelFlowUpdate {
		h.updateFlow(in.Flow.FlowID, in.Flow.UploadBytes, in.Flow.DownloadBytes, nil, true)
		return
	}
	if !h.beginFlowIngest() {
		return
	}
	defer h.ingestMu.RUnlock()
	if in.session != nil && in.session != h.flowSession.Load() {
		return
	}
	// Ignore kernel OPEN events with FlowID == 0 (e.g. non-observed route logs).
	if in.Type == ObserveKernelFlowOpen && in.Flow.FlowID == 0 {
		return
	}

	switch in.Type {
	case ObserveKernelFlowBlock:
		flow := cloneFlowRecord(in.Flow)
		if flow.Datapath == "" {
			flow.Datapath = "kernel"
		}
		h.enrichFlow(&flow)
		flow.State = "blocked"
		flow.Verdict = "block"
		if flow.ClosedAt.IsZero() {
			flow.ClosedAt = flow.UpdatedAt
		}
		h.flowsMu.Lock()
		h.pushHistoryLocked(&flow)
		h.flowsMu.Unlock()
		if h.Aggregator != nil {
			h.Aggregator.RecordFlowOpen(&flow)
		}
		h.publishFlowEvent("flow_open", &flow)

	case ObserveKernelFlowOpen:
		flow := cloneFlowRecord(in.Flow)
		if flow.Datapath == "" {
			flow.Datapath = "kernel"
		}
		h.enrichFlow(&flow)
		flow.State = "active"
		if flow.Verdict == "" {
			flow.Verdict = "direct"
		}
		h.flowsMu.Lock()
		evicted, delta := h.upsertActiveLocked(flow)
		h.flowsMu.Unlock()
		if evicted != nil {
			if h.Aggregator != nil {
				h.Aggregator.RecordFlowClose(evicted, delta.UploadBytes, delta.DownloadBytes)
			}
			h.publishFlowEvent("flow_close", evicted)
		}
		if h.Aggregator != nil {
			h.Aggregator.RecordFlowOpen(&flow)
		}
		h.publishFlowEvent("flow_open", &flow)
		h.requestActiveFlowMAC(&flow)

	case ObserveKernelFlowClose:
		now := in.Flow.ClosedAt
		if now.IsZero() {
			now = time.Now()
		}
		var (
			closed       *api.FlowRecord
			deltaUp      uint64
			deltaDown    uint64
			hadActive    bool
			hadHistory   bool
			accounted    pendingKernelClose
			hadAccounted bool
		)
		if in.Flow.FlowID != 0 {
			h.flowsMu.Lock()
			accounted, hadAccounted = h.pendingKernelCloses[in.Flow.FlowID]
			if hadAccounted {
				h.pendingKernelCloseIDs[accounted.slot] = 0
				delete(h.pendingKernelCloses, in.Flow.FlowID)
			}
			if entry := h.activeByID[in.Flow.FlowID]; entry != nil {
				hadActive = true
				h.removeActiveLocked(entry)
				if in.Flow.UploadBytes > entry.flow.UploadBytes {
					deltaUp = in.Flow.UploadBytes - entry.flow.UploadBytes
					entry.flow.UploadBytes = in.Flow.UploadBytes
				}
				if in.Flow.DownloadBytes > entry.flow.DownloadBytes {
					deltaDown = in.Flow.DownloadBytes - entry.flow.DownloadBytes
					entry.flow.DownloadBytes = in.Flow.DownloadBytes
				}
				entry.flow.State = "closed"
				entry.flow.UpdatedAt = now
				entry.flow.ClosedAt = now
				if in.Flow.DurationMS > 0 {
					entry.flow.DurationMS = in.Flow.DurationMS
				} else {
					entry.flow.DurationMS = max(0, now.Sub(entry.flow.StartedAt).Milliseconds())
				}
				if in.Flow.CloseReason != "" {
					entry.flow.CloseReason = in.Flow.CloseReason
				}
				entry.flow.UploadRateBPS = 0
				entry.flow.DownloadRateBPS = 0
				rec := entry.flow
				closed = &rec
				h.pushHistoryLocked(closed)
			} else if slot, ok := h.historySlotByID[in.Flow.FlowID]; ok && slot >= 0 && slot < len(h.history) && h.history[slot] != nil && h.history[slot].FlowID == in.Flow.FlowID {
				// Flow was already evicted from activeByID into history; reconcile
				// final counters via copy-on-write without double-counting open/bytes.
				hadHistory = true
				prev := h.history[slot]
				cp := *prev
				if in.Flow.UploadBytes > cp.UploadBytes {
					deltaUp = in.Flow.UploadBytes - cp.UploadBytes
					cp.UploadBytes = in.Flow.UploadBytes
				}
				if in.Flow.DownloadBytes > cp.DownloadBytes {
					deltaDown = in.Flow.DownloadBytes - cp.DownloadBytes
					cp.DownloadBytes = in.Flow.DownloadBytes
				}
				cp.State = "closed"
				cp.UpdatedAt = now
				cp.ClosedAt = now
				if in.Flow.DurationMS > 0 {
					cp.DurationMS = in.Flow.DurationMS
				} else {
					cp.DurationMS = max(0, now.Sub(cp.StartedAt).Milliseconds())
				}
				if in.Flow.CloseReason != "" {
					cp.CloseReason = in.Flow.CloseReason
				}
				cp.UploadRateBPS = 0
				cp.DownloadRateBPS = 0
				h.history[slot] = &cp
				closed = &cp
			}
			h.flowsMu.Unlock()
		}

		if !hadActive && !hadHistory {
			// CLOSE arrived without a prior OPEN (e.g. ringbuf loss or pre-existing flow).
			flow := cloneFlowRecord(in.Flow)
			if flow.Datapath == "" {
				flow.Datapath = "kernel"
			}
			h.enrichFlow(&flow)
			flow.State = "closed"
			flow.UpdatedAt = now
			flow.ClosedAt = now
			deltaUp = flow.UploadBytes
			deltaDown = flow.DownloadBytes
			if hadAccounted {
				deltaUp -= min(deltaUp, accounted.UploadBytes)
				deltaDown -= min(deltaDown, accounted.DownloadBytes)
				flow.UploadBytes = max(flow.UploadBytes, accounted.UploadBytes)
				flow.DownloadBytes = max(flow.DownloadBytes, accounted.DownloadBytes)
			}
			rec := flow
			closed = &rec
			h.flowsMu.Lock()
			h.pushHistoryLocked(closed)
			h.flowsMu.Unlock()
		}

		if h.Aggregator != nil {
			if !hadActive && !hadHistory && !hadAccounted {
				h.Aggregator.RecordFlowOpen(closed)
			}
			h.Aggregator.RecordFlowClose(closed, deltaUp, deltaDown)
		}
		h.publishFlowEvent("flow_close", closed)
	}
}

// RecordL7Exchange publishes an observed exchange and correlates its parent flow.
func (h *ObserveHub) RecordL7Exchange(in ObserveL7RecordInput) {
	if !h.beginIngest() {
		return
	}
	defer h.ingestMu.RUnlock()
	h.recordL7Exchange(in)
}

// Caller holds the ingest read lock across the authorization check and publication.
func (h *ObserveHub) recordL7Exchange(in ObserveL7RecordInput) {
	diagnostic := !in.metadataOnly && h.inspectActive.Load()
	if h.l7Session.Load() == nil && !diagnostic {
		return
	}
	if in.Detail.Exchange.Client != nil {
		cl := *in.Detail.Exchange.Client
		if mac, ok := isValidObservedMAC(cl.MAC); ok {
			if cl.SourceIP != "" {
				h.recordIPMAC(cl.SourceIP, mac, in.Detail.Exchange.StartedAt)
			}
		} else {
			cl.MAC = ""
			if cl.SourceIP != "" {
				if resolved := h.lookupIPMAC(cl.SourceIP, in.Detail.Exchange.StartedAt); resolved != "" {
					cl.MAC = resolved
				}
			}
		}
		cl.Hostname = h.resolveDeviceHostname(cl.Hostname, cl.SourceIP, cl.MAC, "", cl.MAC != "", in.Detail.Exchange.StartedAt)
		in.Detail.Exchange.Client = &cl
	}
	retain := h.histCapAtomic.Load() > 0 || diagnostic
	var ex api.L7Exchange
	if h.L7Store != nil {
		ex = h.L7Store.record(in, retain)
	} else {
		ex = cloneL7Exchange(in.Detail.Exchange)
	}
	if ex.FlowID != 0 {
		var updatedFlow *api.FlowRecord
		var evidence []flowL7Evidence
		h.flowsMu.Lock()
		updateParent := func(f *api.FlowRecord) {
			f.L7Count++
			f.MITM = true
			if f.L7Protocol == "" {
				f.L7Protocol = normalizeL7Proto(firstNonEmpty(ex.Kind, ex.Protocol))
			}
			if f.ALPN == "" && ex.ALPN != "" {
				f.ALPN = ex.ALPN
			}
			if f.TLSVersion == "" && in.TLSVersion != "" {
				f.TLSVersion = in.TLSVersion
			}
			if f.TLSCipher == "" && in.TLSCipher != "" {
				f.TLSCipher = in.TLSCipher
			}
			if in.Detail.Timings.TTFBMS > 0 {
				f.TTFBMS = in.Detail.Timings.TTFBMS
			}
			if f.DialMS == 0 && in.Detail.Timings.DialMS > 0 {
				f.DialMS = in.Detail.Timings.DialMS
			}
			if ex.Upstream != nil {
				if f.Outbound == "" {
					if ex.Upstream.Outbound != "" {
						f.Outbound = ex.Upstream.Outbound
					} else if ex.Upstream.Direct {
						f.Outbound = "direct"
					}
				}
				if f.OriginalOutbound == "" && ex.Upstream.OriginalOutbound != "" {
					f.OriginalOutbound = ex.Upstream.OriginalOutbound
				}
				if f.NodeName == "" && ex.Upstream.Dialer != "" {
					f.NodeName = ex.Upstream.Dialer
				}
				if ex.Upstream.Target != "" && h.dialTargets[ex.FlowID] == "" {
					h.dialTargets[ex.FlowID] = ex.Upstream.Target
				}
			}
		}
		if entry := h.activeByID[ex.FlowID]; entry != nil {
			updateParent(&entry.flow)
			if h.L7Store != nil && h.histCapAtomic.Load() == 0 {
				evidence = h.L7Store.rememberLiveEvidence(ex.FlowID, l7Evidence(&ex))
			}
			updatedFlow = new(entry.flow)
		} else if slot, ok := h.historySlotByID[ex.FlowID]; ok && slot >= 0 && slot < len(h.history) && h.history[slot] != nil && h.history[slot].FlowID == ex.FlowID {
			// Copy-on-write so immutable history pointers stay race-free for readers.
			cp := *h.history[slot]
			updateParent(&cp)
			h.history[slot] = &cp
			updatedFlow = &cp
		}
		h.flowsMu.Unlock()
		if updatedFlow != nil {
			ctx := flowEventContext{evidence: evidence}
			h.publishFlowEventFor("flow_update", updatedFlow, ctx)
		}
	}
	h.publishL7Event(&ex, &in.Detail)
}

// RecordDNSQuery publishes DNS observations and retains them when history is enabled.
func (h *ObserveHub) RecordDNSQuery(in api.DNSQueryRecord, answerTTLs map[netip.Addr]uint32) api.DNSQueryRecord {
	if h == nil {
		return in
	}
	return h.recordDNSQuery(in, answerTTLs, h.dnsSession.Load())
}

func (h *ObserveHub) recordDNSQuery(in api.DNSQueryRecord, answerTTLs map[netip.Addr]uint32, session *time.Time) api.DNSQueryRecord {
	if session == nil || !h.beginIngest() {
		return in
	}
	defer h.ingestMu.RUnlock()
	if h.dnsSession.Load() != session {
		return in
	}
	if mac, ok := isValidObservedMAC(in.ClientMAC); ok {
		if in.ClientIP != "" {
			h.recordIPMAC(in.ClientIP, mac, in.Timestamp)
		}
	} else {
		in.ClientMAC = ""
		if in.ClientIP != "" {
			if resolved := h.lookupIPMAC(in.ClientIP, in.Timestamp); resolved != "" {
				in.ClientMAC = resolved
			}
		}
	}
	in.Hostname = h.resolveDeviceHostname(in.Hostname, in.ClientIP, in.ClientMAC, "", in.ClientMAC != "", in.Timestamp)
	var rec api.DNSQueryRecord
	if h.DNSStore != nil {
		rec = h.DNSStore.record(in, answerTTLs, h.histCapAtomic.Load() > 0)
	} else {
		rec = cloneDNSQueryRecord(in)
	}
	h.publishDNSEvent(&rec)
	return rec
}

// ClearFlows drops completed flow history and retained DNS records while
// preserving active connections.
func (h *ObserveHub) ClearFlows(ctx context.Context) (api.FlowClearResponse, error) {
	if err := ctx.Err(); err != nil {
		return api.FlowClearResponse{}, err
	}
	var clearedFlows int
	h.flowsMu.Lock()
	clearedFlows = h.histCount
	if h.histCap > 0 {
		for flowID := range h.historySlotByID {
			if _, active := h.activeByID[flowID]; !active {
				delete(h.dialTargets, flowID)
			}
		}
		clear(h.history)
		clear(h.historySlotByID)
		h.histHead = 0
		h.histCount = 0
	}
	h.discardedHistory = discardedFlowHistory{}
	h.flowsMu.Unlock()
	h.topologySticky.Clear()

	var clearedDNS int
	if h.DNSStore != nil {
		clearedDNS = h.DNSStore.Len()
		h.DNSStore.Clear()
	}
	h.flowRevision.Add(1)
	return api.FlowClearResponse{
		Schema:       api.ObserveSchemaVersion,
		ClearedFlows: clearedFlows,
		ClearedDNS:   clearedDNS,
	}, nil
}

// ClearL7 clears all retained L7 exchanges and returns the updated inspect status.
func (h *ObserveHub) ClearL7(ctx context.Context) (api.InspectStatus, error) {
	if err := ctx.Err(); err != nil {
		return api.InspectStatus{}, err
	}
	if h.L7Store != nil {
		h.L7Store.Clear()
	}
	return h.InspectStatus(ctx)
}

func (h *ObserveHub) upsertActiveLocked(flow api.FlowRecord) (evicted *api.FlowRecord, delta api.TrafficCounters) {
	if existing := h.activeByID[flow.FlowID]; existing != nil {
		existing.flow = flow
		h.moveActiveToFrontLocked(existing)
		return nil, delta
	}
	if len(h.activeByID) >= h.maxActiveFlows && h.activeTail != nil {
		victim := h.activeTail
		h.removeActiveLocked(victim)
		if udp := victim.udp; udp != nil {
			// Retired counters are final even when eviction falls between poll ticks.
			delta.UploadBytes = udp.upload - min(udp.upload, victim.flow.UploadBytes)
			delta.DownloadBytes = udp.download - min(udp.download, victim.flow.DownloadBytes)
			victim.flow.UploadBytes += delta.UploadBytes
			victim.flow.DownloadBytes += delta.DownloadBytes
		}
		now := time.Now()
		victim.flow.State = "closed"
		victim.flow.UpdatedAt = now
		victim.flow.ClosedAt = now
		victim.flow.CloseReason = "evicted"
		victim.flow.UploadRateBPS = 0
		victim.flow.DownloadRateBPS = 0
		rec := victim.flow
		evicted = &rec
		h.rememberKernelCloseLocked(evicted)
		h.pushHistoryLocked(evicted)
	}
	entry := &hubFlowEntry{flow: flow, kernel: kernelFlowLookupFor(&flow)}
	h.activeByID[flow.FlowID] = entry
	h.pushActiveFrontLocked(entry)
	return evicted, delta
}

func (h *ObserveHub) pushActiveFrontLocked(e *hubFlowEntry) {
	e.prev = nil
	e.next = h.activeHead
	if h.activeHead != nil {
		h.activeHead.prev = e
	} else {
		h.activeTail = e
	}
	h.activeHead = e
}

func (h *ObserveHub) moveActiveToFrontLocked(e *hubFlowEntry) {
	if h.activeHead == e {
		return
	}
	h.unlinkActiveLocked(e)
	h.pushActiveFrontLocked(e)
}

func (h *ObserveHub) removeActiveLocked(e *hubFlowEntry) {
	if e.udp != nil {
		e.udp.mu.Lock()
		e.udp.retired = true
		e.udp.mu.Unlock()
	}
	delete(h.activeByID, e.flow.FlowID)
	h.unlinkActiveLocked(e)
}

func (h *ObserveHub) unlinkActiveLocked(e *hubFlowEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		h.activeHead = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		h.activeTail = e.prev
	}
	e.prev, e.next = nil, nil
}

// Browser history can outlive a hub recreated by a Moon configuration reload.
var flowCompletionSeq atomic.Uint64

// pushHistoryLocked commits a terminal record. Callers must not mutate it afterward.
func (h *ObserveHub) pushHistoryLocked(rec *api.FlowRecord) {
	if rec == nil {
		return
	}
	rec.CompletionSeq = flowCompletionSeq.Add(1)
	if h.histCap <= 0 {
		h.noteDiscardedHistoryLocked(rec)
		if rec.FlowID != 0 {
			delete(h.dialTargets, rec.FlowID)
		}
		return
	}
	if h.histCount == h.histCap {
		oldest := h.history[h.histHead]
		h.noteDiscardedHistoryLocked(oldest)
		if oldest != nil && h.historySlotByID[oldest.FlowID] == h.histHead {
			delete(h.historySlotByID, oldest.FlowID)
			delete(h.dialTargets, oldest.FlowID)
		}
		h.history[h.histHead] = nil
		h.histHead = (h.histHead + 1) % h.histCap
		h.histCount--
	}
	slot := (h.histHead + h.histCount) % h.histCap
	h.history[slot] = rec
	h.histCount++
	if rec.FlowID != 0 {
		h.historySlotByID[rec.FlowID] = slot
	}
}

func (h *ObserveHub) noteDiscardedHistoryLocked(flow *api.FlowRecord) {
	if flow == nil {
		return
	}
	if start := cmp.Or(flow.StartedAt, flow.UpdatedAt); h.discardedHistory.earliestStart.IsZero() || start.Before(h.discardedHistory.earliestStart) {
		h.discardedHistory.earliestStart = start
	}
	if end := cmp.Or(flow.ClosedAt, flow.UpdatedAt, flow.StartedAt); end.After(h.discardedHistory.latestEnd) {
		h.discardedHistory.latestEnd = end
	}
}

type pendingKernelClose struct {
	api.TrafficCounters
	slot int
}

// Keep only the counters already settled by polling or active-LRU eviction.
// A delayed kernel CLOSE can supply the remaining bytes without opening the flow again.
func (h *ObserveHub) rememberKernelCloseLocked(flow *api.FlowRecord) {
	if flow.Datapath != "kernel" || flow.FlowID == 0 {
		return
	}
	if h.pendingKernelCloses == nil {
		h.pendingKernelCloses = make(map[uint64]pendingKernelClose)
	}
	prev, exists := h.pendingKernelCloses[flow.FlowID]
	if !exists {
		if len(h.pendingKernelCloseIDs) < h.maxActiveFlows {
			prev.slot = len(h.pendingKernelCloseIDs)
			h.pendingKernelCloseIDs = append(h.pendingKernelCloseIDs, flow.FlowID)
		} else {
			prev.slot = h.pendingKernelCloseNext
			delete(h.pendingKernelCloses, h.pendingKernelCloseIDs[prev.slot])
			h.pendingKernelCloseIDs[prev.slot] = flow.FlowID
			h.pendingKernelCloseNext = (prev.slot + 1) % len(h.pendingKernelCloseIDs)
		}
	}
	prev.UploadBytes = max(prev.UploadBytes, flow.UploadBytes)
	prev.DownloadBytes = max(prev.DownloadBytes, flow.DownloadBytes)
	h.pendingKernelCloses[flow.FlowID] = prev
}

// snapshotFlows copies active flow values and shares immutable metadata and history.
// Callers must treat all returned records as read-only.
func (h *ObserveHub) snapshotFlows() (active []*api.FlowRecord, recent []*api.FlowRecord) {
	snapshot := h.snapshotFlowsWithCoverage()
	return snapshot.active, snapshot.recent
}

type observeFlowSnapshot struct {
	active, recent   []*api.FlowRecord
	discarded        discardedFlowHistory
	observedAt       time.Time
	completedThrough *uint64
}

func (h *ObserveHub) snapshotFlowsWithCoverage() observeFlowSnapshot {
	h.flowsMu.RLock()
	defer h.flowsMu.RUnlock()
	snapshot := observeFlowSnapshot{discarded: h.discardedHistory, observedAt: time.Now()}
	if h.histCap == 0 {
		snapshot.completedThrough = new(flowCompletionSeq.Load())
	}
	records := make([]api.FlowRecord, len(h.activeByID))
	snapshot.active = make([]*api.FlowRecord, len(records))
	i := 0
	for e := h.activeHead; e != nil; e = e.next {
		records[i] = e.flow
		snapshot.active[i] = &records[i]
		i++
	}
	if h.histCap > 0 && h.histCount > 0 {
		snapshot.recent = make([]*api.FlowRecord, 0, h.histCount)
		for i := h.histCount - 1; i >= 0; i-- {
			if f := h.history[(h.histHead+i)%h.histCap]; f != nil {
				snapshot.recent = append(snapshot.recent, f)
			}
		}
	}
	return snapshot
}

func cloneFlowRecord(f api.FlowRecord) api.FlowRecord {
	f.ClientSets = slices.Clone(f.ClientSets)
	f.Rule = cloneRuleAttribution(f.Rule)
	if f.DestGeo != nil {
		g := *f.DestGeo
		f.DestGeo = &g
	}
	if f.NodeGeo != nil {
		g := *f.NodeGeo
		f.NodeGeo = &g
	}
	return f
}

func cloneRuleAttribution(r *api.FlowRuleAttribution) *api.FlowRuleAttribution {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Sources = slices.Clone(r.Sources)
	return &cp
}
