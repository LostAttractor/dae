// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/keylog"
)

type observeSubscriber struct {
	id               uint64
	sendMu           sync.RWMutex
	closed           bool
	ch               chan api.ObserveStreamEvent
	wantFlows        bool
	wantTopo         bool
	wantStats        bool
	wantL7           bool
	wantDNS          bool
	wantKeylogStatus bool
	flowFilter       *CompiledFlowFilter
	l7Filter         *CompiledL7Filter
	dnsFilter        *CompiledDNSFilter
	window           string
	topK             int
	topology         *observeTopologyStream
	throttle         time.Duration
	batchDur         time.Duration
	refreshFlows     atomic.Bool
	flowMu           sync.Mutex
	activeFlows      map[uint64]struct{}
	// Non-nil only while building a snapshot. Live closes and name corrections supersede snapshot rows.
	supersededDuringSnapshot map[uint64]struct{}
	pendingRemovals          map[string]struct{} // guarded by flowMu
	batchOrder               []uint64
	batchFlows               map[uint64]*api.FlowRecord
	stop                     context.CancelFunc
	dropped                  atomic.Uint64
}

type observeTopologyStream struct {
	key           string
	request       api.TopologyRequest
	filter        *CompiledFlowFilter
	subscribers   int // guarded by ObserveHub.subsMu
	mu            sync.Mutex
	revision      uint64
	timeSensitive bool
	nodeHealth    map[string]ObserveNodeHealth
	interfaces    []api.TopologyInterface
	snapshot      *api.TopologyResponse
}

func isTerminalFlowState(state string) bool {
	return state == "closed" || state == "blocked"
}

func shouldReplaceBatchFlow(existing, incoming *api.FlowRecord) bool {
	if existing == nil {
		return true
	}
	if incoming == nil {
		return false
	}
	existingTerminal := isTerminalFlowState(existing.State)
	incomingTerminal := isTerminalFlowState(incoming.State)
	if existingTerminal && !incomingTerminal {
		return false
	}
	if incoming.UpdatedAt.Before(existing.UpdatedAt) {
		return false
	}
	return true
}

func (sub *observeSubscriber) trySend(ev api.ObserveStreamEvent) bool {
	sub.sendMu.RLock()
	defer sub.sendMu.RUnlock()
	if sub.closed {
		return false
	}
	select {
	case sub.ch <- ev:
		return true
	default:
		sub.dropped.Add(1)
		return false
	}
}

func (sub *observeSubscriber) trySendExact(ev api.ObserveStreamEvent) bool {
	sub.sendMu.RLock()
	defer sub.sendMu.RUnlock()
	if sub.closed {
		return false
	}
	select {
	case sub.ch <- ev:
		return true
	default:
		return false
	}
}

func (sub *observeSubscriber) closeChannel(discard bool) {
	sub.sendMu.Lock()
	defer sub.sendMu.Unlock()
	if sub.closed {
		return
	}
	sub.closed = true
	close(sub.ch)
	if discard {
		// A closed buffered channel still yields queued events.
		for range sub.ch {
		}
	}
}

// Reuse the ordinary update/removal path for retained flows whose keylog
// availability changed without any network traffic. Handshake writers never wait on subscribers.
func (h *ObserveHub) syncKeylogFlows() {
	h.keylogIndexMu.Lock()
	defer h.keylogIndexMu.Unlock()
	version, ids, complete := h.Keylog.ChangedFlows(h.keylogVersion)
	if !complete {
		// The writer lapped the change log. Snapshot just IDs under the hub lock.
		h.flowsMu.RLock()
		ids = make(map[uint64]struct{}, len(h.activeByID)+len(h.historySlotByID))
		for id := range h.activeByID {
			ids[id] = struct{}{}
		}
		for id := range h.historySlotByID {
			ids[id] = struct{}{}
		}
		h.flowsMu.RUnlock()
	}
	for id := range ids {
		if flow, ok := h.flowByID(id); ok {
			previous := flow
			previous.HasKeylog = !flow.HasKeylog
			h.publishFlowEventFor("flow_update", &flow, flowEventContext{previous: &previous})
		}
	}
	h.keylogVersion = version
}

func (h *ObserveHub) publishFlowEvent(eventType string, flow *api.FlowRecord) {
	h.publishFlowEventFor(eventType, flow, flowEventContext{})
}

type flowEventContext struct {
	previous *api.FlowRecord
	evidence []flowL7Evidence
}

// Called with sub.flowMu held, so a later matching update supersedes a pending removal.
func (h *ObserveHub) sendFlowRemoval(sub *observeSubscriber, id string, now time.Time, gen uint32) bool {
	return sub.trySendExact(api.ObserveStreamEvent{
		Seq: h.nextEventSeq.Add(1), Type: "flow_remove", Timestamp: now, Generation: gen, FlowID: id,
	})
}

func (h *ObserveHub) queueFlowRemoval(sub *observeSubscriber, id string) {
	if _, queued := sub.pendingRemovals[id]; queued {
		return
	}
	if len(sub.pendingRemovals) >= h.maxActiveFlows+int(h.histCapAtomic.Load()) {
		// A perpetually stalled consumer must not retain unlimited corrections.
		sub.stop()
		return
	}
	if sub.pendingRemovals == nil {
		sub.pendingRemovals = make(map[string]struct{})
	}
	sub.pendingRemovals[id] = struct{}{}
}

// Give queued removals priority over ordinary updates. Limit work on the ingest path.
func (h *ObserveHub) flushFlowRemovals(sub *observeSubscriber, now time.Time, gen uint32, limit int) {
	for id := range sub.pendingRemovals {
		if !h.sendFlowRemoval(sub, id, now, gen) {
			break
		}
		delete(sub.pendingRemovals, id)
		limit--
		if limit == 0 {
			break
		}
	}
}

// Called under the publication lock for this ID. Return the latest metadata
// and discard updates overtaken by a close or by a new use of a kernel ID.
func (h *ObserveHub) flowForPublication(flow *api.FlowRecord, rename bool) (api.FlowRecord, bool) {
	h.flowsMu.RLock()
	defer h.flowsMu.RUnlock()
	if entry := h.activeByID[flow.FlowID]; entry != nil {
		if flow.State == "active" && flow.StartedAt.Equal(entry.flow.StartedAt) {
			return entry.flow, true
		}
		return api.FlowRecord{}, false
	}
	if flow.State != "active" || rename {
		if slot, ok := h.historySlotByID[flow.FlowID]; ok {
			record := h.history[slot]
			return *record, record.StartedAt.Equal(flow.StartedAt)
		}
	}
	return *flow, flow.State != "active" // terminal events are also delivered with history disabled
}

func (h *ObserveHub) publishFlowEventFor(eventType string, flow *api.FlowRecord, ctx flowEventContext) {
	if eventType == "flow_close" && flow.L7Count > 0 && h.L7Store != nil {
		ctx.evidence = h.L7Store.takeLiveEvidence(flow.FlowID)
	}
	subsPtr := h.subsSnapshot.Load()
	if subsPtr == nil || len(*subsPtr) == 0 {
		return
	}
	h.flowRevision.Add(1)
	if !slices.ContainsFunc(*subsPtr, func(sub *observeSubscriber) bool { return sub.wantFlows }) {
		return // topology and stats subscribers refresh from the revision
	}
	h.deliverFlowEvent(*subsPtr, eventType, flow, ctx, new(api.FlowRecord))
}

// flow belongs to the publisher and can be reused across a batch. Subscribers
// receive a separate immutable copy only when their filter matches.
func (h *ObserveHub) deliverFlowEvent(subs []*observeSubscriber, eventType string, event *api.FlowRecord, ctx flowEventContext, flow *api.FlowRecord) {
	mu := &h.flowPublishMu[event.FlowID%uint64(len(h.flowPublishMu))]
	mu.Lock()
	defer mu.Unlock()
	var ok bool
	*flow, ok = h.flowForPublication(event, ctx.previous != nil)
	if !ok {
		return
	}
	now := time.Now()
	gen := h.generation.Load()
	var sharedCopy *api.FlowRecord
	hasKeylog := false
	keylogChecked := false
	ensureHasKeylog := func(f *api.FlowRecord) *api.FlowRecord {
		if !keylogChecked {
			hasKeylog = h.Keylog.HasFlow(f.FlowID)
			keylogChecked = true
		}
		if f.HasKeylog == hasKeylog {
			return f
		}
		cp := *f
		cp.HasKeylog = hasKeylog
		return &cp
	}

	for _, sub := range subs {
		if !sub.wantFlows {
			continue
		}
		matchFlow := flow
		if sub.flowFilter.HasKeylogPredicates() {
			matchFlow = ensureHasKeylog(flow)
		}
		sub.flowMu.Lock()
		matches := sub.flowFilter.matchFlowWithEvidence(matchFlow, h.L7Store, ctx.evidence, now)
		remove := !matches && ctx.previous != nil && sub.flowFilter.MatchFlowWithStoreAt(ctx.previous, h.L7Store, now)
		if sub.supersededDuringSnapshot != nil && (flow.State != "active" || ctx.previous != nil && (matches || remove)) {
			sub.supersededDuringSnapshot[flow.FlowID] = struct{}{}
		}
		if !matches {
			if _, displayed := sub.activeFlows[flow.FlowID]; remove || displayed {
				delete(sub.activeFlows, flow.FlowID)
				switch {
				case sub.batchDur > 0:
					if _, queued := sub.batchFlows[flow.FlowID]; queued {
						sub.batchFlows[flow.FlowID] = nil // keep the existing position if this flow matches again
					}
					h.queueFlowRemoval(sub, flow.ID)
				case remove:
					if h.sendFlowRemoval(sub, flow.ID, now, gen) {
						delete(sub.pendingRemovals, flow.ID)
					} else {
						h.queueFlowRemoval(sub, flow.ID)
					}
				default:
					sub.refreshFlows.Store(true)
				}
			}
			sub.flowMu.Unlock()
			continue
		}
		if sharedCopy == nil {
			cp := cloneFlowRecord(*flow)
			cp.DurationMS = flowDurationAt(flow, now)
			if !keylogChecked {
				hasKeylog = h.Keylog.HasFlow(cp.FlowID)
				keylogChecked = true
			}
			cp.HasKeylog = hasKeylog
			sharedCopy = &cp
		}
		if sub.batchDur > 0 {
			if sub.batchFlows == nil {
				sub.batchFlows = make(map[uint64]*api.FlowRecord, 64)
			}
			existing, exists := sub.batchFlows[flow.FlowID]
			if !exists {
				if len(sub.batchFlows) >= maxObserveBatchFlows {
					sub.dropped.Add(1)
					sub.flowMu.Unlock()
					continue
				}
				sub.batchOrder = append(sub.batchOrder, flow.FlowID)
			}
			if shouldReplaceBatchFlow(existing, sharedCopy) {
				delete(sub.pendingRemovals, flow.ID)
				sub.batchFlows[flow.FlowID] = sharedCopy
				if sharedCopy.State == "active" && sub.activeFlows != nil {
					sub.activeFlows[flow.FlowID] = struct{}{}
				} else {
					delete(sub.activeFlows, flow.FlowID)
				}
			}
			sub.flowMu.Unlock()
			continue
		}

		delete(sub.pendingRemovals, flow.ID)
		h.flushFlowRemovals(sub, now, gen, 1)
		h.flushDroppedNotice(sub, now, gen)
		if !sub.trySend(api.ObserveStreamEvent{
			Seq:        h.nextEventSeq.Add(1),
			Type:       eventType,
			Timestamp:  now,
			Generation: gen,
			Flow:       sharedCopy,
		}) {
			sub.refreshFlows.Store(true)
		} else if flow.State == "active" && sub.activeFlows != nil {
			sub.activeFlows[flow.FlowID] = struct{}{}
		} else {
			delete(sub.activeFlows, flow.FlowID)
		}
		sub.flowMu.Unlock()
	}
}

func (h *ObserveHub) flushFlowBatch(sub *observeSubscriber, now time.Time, gen uint32) {
	sub.flowMu.Lock()
	defer sub.flowMu.Unlock()
	if len(sub.batchFlows) == 0 && len(sub.pendingRemovals) == 0 {
		return
	}
	flows := make([]api.FlowRecord, 0, len(sub.batchFlows))
	for _, id := range sub.batchOrder {
		if f := sub.batchFlows[id]; f != nil {
			row := *f
			row.DurationMS = flowDurationAt(f, now)
			flows = append(flows, row)
		}
	}
	var removed []string
	if len(sub.pendingRemovals) > 0 {
		removed = make([]string, 0, min(len(sub.pendingRemovals), observeBatchFrameMaxFlows))
		for id := range sub.pendingRemovals {
			removed = append(removed, id)
			if len(removed) == observeBatchFrameMaxFlows {
				break
			}
		}
		slices.Sort(removed)
	}
	clear(sub.batchFlows)
	sub.batchOrder = sub.batchOrder[:0]

	for {
		n := min(len(flows), observeBatchFrameMaxFlows)
		if !sub.trySend(api.ObserveStreamEvent{
			Seq:            h.nextEventSeq.Add(1),
			Type:           "flow_batch",
			Timestamp:      now,
			Generation:     gen,
			Flows:          flows[:n],
			RemovedFlowIDs: removed,
		}) {
			sub.refreshFlows.Store(true)
			return
		}
		for _, id := range removed {
			delete(sub.pendingRemovals, id)
		}
		flows, removed = flows[n:], nil
		if len(flows) == 0 {
			h.flushDroppedNotice(sub, now, gen)
			return
		}
	}
}

func (h *ObserveHub) publishL7Event(ex *api.L7Exchange, detail *api.L7ExchangeDetail) {
	subsPtr := h.subsSnapshot.Load()
	if subsPtr == nil || len(*subsPtr) == 0 {
		return
	}
	now := time.Now()
	gen := h.generation.Load()
	var sharedCopy *api.L7Exchange
	for _, sub := range *subsPtr {
		if !sub.wantL7 {
			continue
		}
		if sub.l7Filter != nil && !sub.l7Filter.MatchAt(ex, detail, now) {
			continue
		}
		h.flushDroppedNotice(sub, now, gen)
		if sharedCopy == nil {
			cp := cloneL7Exchange(*ex)
			h.projectExchangeKeylog(&cp)
			sharedCopy = &cp
		}
		sub.trySend(api.ObserveStreamEvent{
			Seq:        h.nextEventSeq.Add(1),
			Type:       "l7",
			Timestamp:  now,
			Generation: gen,
			L7:         sharedCopy,
		})
	}
}

func (h *ObserveHub) publishDNSEvent(rec *api.DNSQueryRecord) {
	subsPtr := h.subsSnapshot.Load()
	if subsPtr == nil || len(*subsPtr) == 0 {
		return
	}
	now := time.Now()
	gen := h.generation.Load()
	var sharedCopy *api.DNSQueryRecord
	for _, sub := range *subsPtr {
		if !sub.wantDNS {
			continue
		}
		if sub.dnsFilter != nil && !sub.dnsFilter.MatchAt(rec, now) {
			continue
		}
		h.flushDroppedNotice(sub, now, gen)
		if sharedCopy == nil {
			cp := cloneDNSQueryRecord(*rec)
			sharedCopy = &cp
		}
		sub.trySend(api.ObserveStreamEvent{
			Seq:        h.nextEventSeq.Add(1),
			Type:       "dns",
			Timestamp:  now,
			Generation: gen,
			DNS:        sharedCopy,
		})
	}
}

func (h *ObserveHub) flushDroppedNotice(sub *observeSubscriber, now time.Time, gen uint32) {
	if dropped := sub.dropped.Swap(0); dropped > 0 {
		if !sub.trySendExact(api.ObserveStreamEvent{
			Seq:        h.nextEventSeq.Add(1),
			Type:       "dropped",
			Timestamp:  now,
			Generation: gen,
			Dropped:    dropped,
		}) {
			sub.dropped.Add(dropped)
		} else if sub.wantFlows {
			// A dropped notice invalidates the subscriber's active-flow count.
			sub.refreshFlows.Store(true)
		}
	}
}

func (h *ObserveHub) Subscribe(ctx context.Context, req api.ObserveStreamRequest, lastEventID string) (<-chan api.ObserveStreamEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if lastEventID != "" {
		req.Snapshot = true
	}
	channels := req.Channels
	if len(channels) == 0 {
		channels = []string{"flows"}
	}
	sub := &observeSubscriber{}
	for _, chName := range channels {
		switch strings.ToLower(strings.TrimSpace(chName)) {
		case "flows":
			sub.wantFlows = true
		case "topology":
			sub.wantTopo = true
		case "stats":
			sub.wantStats = true
		case "l7":
			sub.wantL7 = true
		case "dns":
			sub.wantDNS = true
		case "keylog_status":
			sub.wantKeylogStatus = true
		default:
			return nil, fmt.Errorf("%w: unknown stream channel %q", ErrObserveInvalid, chName)
		}
	}
	window := strings.TrimSpace(req.Window)
	if strings.TrimSpace(req.Filter.Window) == "" {
		req.Filter.Window = window
	}
	var compiler filterCompiler
	flowFilter, err := compiler.compileFlowFilter(req.Filter)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}
	sub.flowFilter = flowFilter
	if sub.wantFlows && flowFilter.HasScopeConstraints() {
		sub.activeFlows = make(map[uint64]struct{})
	}
	if req.L7Filter != nil || (sub.wantL7 && window != "") {
		var filter api.L7Filter
		if req.L7Filter != nil {
			filter = *req.L7Filter
		}
		if strings.TrimSpace(filter.Window) == "" {
			filter.Window = window
		}
		l7Filter, err := compiler.compileL7Filter(filter)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
		}
		sub.l7Filter = l7Filter
	}
	if req.DNSFilter != nil || (sub.wantDNS && window != "") {
		var filter api.DNSFilter
		if req.DNSFilter != nil {
			filter = *req.DNSFilter
		}
		if strings.TrimSpace(filter.Window) == "" {
			filter.Window = window
		}
		dnsFilter, err := compiler.compileDNSFilter(filter)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
		}
		sub.dnsFilter = dnsFilter
	}
	rawWin := cmp.Or(window, flowFilter.Window())
	win, _, _, _, err := api.NormalizeObserveWindow(rawWin)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}
	sub.window = win
	sub.topK = req.TopK
	var topologyRequest api.TopologyRequest
	var topologyKey string
	if sub.wantTopo {
		topologyRequest = api.TopologyRequest{
			Window:       win,
			Filter:       req.Filter,
			MaxNodes:     req.TopologyMaxNodes,
			ColumnLimits: normalizeTopologyColumnLimits(req.TopologyColumnLimits),
		}
		key, err := topologyRequestKey(topologyRequest, win)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
		}
		topologyKey = key
	}

	throttleMS := req.ThrottleMS
	if throttleMS <= 0 {
		throttleMS = defaultObserveStreamThrottleMS
	}
	throttleMS = max(minObserveStreamThrottleMS, min(throttleMS, maxObserveStreamThrottleMS))
	sub.throttle = time.Duration(throttleMS) * time.Millisecond

	if req.BatchMS > 0 {
		batchMS := max(minObserveStreamBatchMS, min(req.BatchMS, maxObserveStreamBatchMS))
		sub.batchDur = time.Duration(batchMS) * time.Millisecond
	}

	if sub.wantFlows || sub.wantStats || sub.wantTopo {
		h.syncKeylogFlows()
	}
	h.ingestMu.Lock()
	h.subsMu.Lock()
	if err := ctx.Err(); err != nil {
		h.subsMu.Unlock()
		h.ingestMu.Unlock()
		return nil, err
	}
	if h.closed {
		h.subsMu.Unlock()
		h.ingestMu.Unlock()
		return nil, fmt.Errorf("%w: observability hub closed", ErrObserveUnavailable)
	}
	ctx, sub.stop = context.WithCancel(ctx)
	sub.id = h.nextSubID.Add(1)
	sub.ch = make(chan api.ObserveStreamEvent, defaultObserveSubBuffer)
	h.subs[sub.id] = sub
	if sub.wantTopo {
		stream := h.topologyStreams[topologyKey]
		if stream == nil {
			stream = &observeTopologyStream{key: topologyKey, request: topologyRequest, filter: flowFilter}
			h.topologyStreams[topologyKey] = stream
		}
		stream.subscribers++
		sub.topology = stream
	}
	h.publishSubsSnapshotLocked()
	h.syncCollectionLocked()
	h.bgWG.Add(1)
	h.subsMu.Unlock()
	h.ingestMu.Unlock()
	_ = h.reconcileKernelObserve(false)

	go h.runSubscriberLoop(ctx, sub, req)
	return sub.ch, nil
}

func keylogStatusEqual(a, b api.KeylogStatus) bool {
	return a.Enabled == b.Enabled &&
		a.FileConfigured == b.FileConfigured &&
		a.FileActive == b.FileActive &&
		a.FilePath == b.FilePath &&
		a.RingCapacity == b.RingCapacity &&
		a.RingUsed == b.RingUsed &&
		a.RingBytes == b.RingBytes &&
		a.RingMaxBytes == b.RingMaxBytes &&
		a.HandshakesTotal == b.HandshakesTotal &&
		a.LinesTotal == b.LinesTotal &&
		a.DroppedTotal == b.DroppedTotal &&
		a.FileDroppedTotal == b.FileDroppedTotal &&
		a.FileErrorsTotal == b.FileErrorsTotal &&
		a.ActiveStreams == b.ActiveStreams &&
		a.ActiveLeases == b.ActiveLeases &&
		a.LastError == b.LastError &&
		slices.Equal(a.Legs, b.Legs)
}

func keylogStatusForStream(status api.KeylogStatus) api.KeylogStatus {
	if status.LastError != "" {
		status.LastError = "Keylog file error. See keylog status for details."
	}
	return status
}

func (h *ObserveHub) runSubscriberLoop(ctx context.Context, sub *observeSubscriber, req api.ObserveStreamRequest) {
	defer sub.stop()
	defer func() {
		h.ingestMu.Lock()
		h.subsMu.Lock()
		delete(h.subs, sub.id)
		if stream := sub.topology; stream != nil {
			stream.subscribers--
			if stream.subscribers == 0 {
				delete(h.topologyStreams, stream.key)
			}
		}
		h.publishSubsSnapshotLocked()
		h.syncCollectionLocked()
		h.subsMu.Unlock()
		h.ingestMu.Unlock()
		_ = h.reconcileKernelObserve(false)
		sub.closeChannel(false)
		h.bgWG.Done()
	}()

	var lastBuild time.Time
	var lastRevision uint64
	var lastGen uint32
	var lastTopology *api.TopologyResponse
	var lastKeylog *api.KeylogStatus
	var retryFlowSnapshotAt time.Time
	emitPeriodic := func(now time.Time, gen uint32, includeFlowSnapshot bool) {
		if sub.wantKeylogStatus {
			// Status is also available when capture is off. Subscribing never enables recording.
			if status, err := h.KeylogStatus(ctx); err == nil {
				status = keylogStatusForStream(status)
				if lastKeylog == nil || !keylogStatusEqual(*lastKeylog, status) {
					cp := status
					if sub.trySend(api.ObserveStreamEvent{Seq: h.nextEventSeq.Add(1), Type: "keylog_status", Timestamp: now, Generation: gen, KeylogStatus: &cp}) {
						lastKeylog = &cp
					}
				}
			}
		}
		revision := h.flowRevision.Load()
		// Idle connections lose their rates and rolling windows advance even without new events.
		timeChanged := now.Sub(lastBuild) >= api.TrafficHistoryInterval
		changed := lastBuild.IsZero() || revision != lastRevision || gen != lastGen || timeChanged
		refresh := sub.refreshFlows.Swap(false)
		retryDue := !retryFlowSnapshotAt.IsZero() && !now.Before(retryFlowSnapshotAt)
		timeAffectsFilter := sub.flowFilter.windowDur > 0 || sub.flowFilter.minDurationMS > 0
		includeFlowSnapshot = sub.wantFlows && (includeFlowSnapshot || refresh || retryDue || (timeChanged && timeAffectsFilter))
		needFlowSnapshot := includeFlowSnapshot || (changed && sub.wantStats)
		var (
			sharedSnapshot observeFlowSnapshot
			haveSnapshot   bool
		)
		getSnapshot := func() observeFlowSnapshot {
			if !haveSnapshot {
				if includeFlowSnapshot {
					sub.flowMu.Lock()
					sub.supersededDuringSnapshot = make(map[uint64]struct{})
					sub.flowMu.Unlock()
				}
				sharedSnapshot = h.snapshotFlowsWithCoverage()
				haveSnapshot = true
			}
			return sharedSnapshot
		}
		if stream := sub.topology; stream != nil {
			var snapFn func() ([]*api.FlowRecord, []*api.FlowRecord)
			if needFlowSnapshot {
				snapFn = func() ([]*api.FlowRecord, []*api.FlowRecord) {
					s := getSnapshot()
					return s.active, s.recent
				}
			}
			if next := h.topologyForStream(stream, snapFn); next != nil && next != lastTopology {
				if sub.trySend(api.ObserveStreamEvent{
					Seq:        h.nextEventSeq.Add(1),
					Type:       "topology",
					Timestamp:  next.ObservedAt,
					Generation: next.Generation,
					Topology:   next,
				}) {
					lastTopology = next
				}
			}
		}
		if !needFlowSnapshot {
			return
		}
		if changed {
			lastBuild, lastRevision, lastGen = now, revision, gen
		}
		snapshot := getSnapshot()
		now = snapshot.observedAt
		if includeFlowSnapshot && sub.wantFlows {
			matched := make([]api.FlowRecord, 0, min(len(snapshot.active)+len(snapshot.recent), maxObserveFlowQueryLimit))
			activeTruncated := false
			needKeylog := sub.flowFilter.HasKeylogPredicates()
			for _, f := range snapshot.active {
				cand := f
				if needKeylog {
					cp := *f
					cp.HasKeylog = h.Keylog.HasFlow(cp.FlowID)
					cand = &cp
				}
				if sub.flowFilter.MatchFlowWithStoreAt(cand, h.L7Store, now) {
					if len(matched) >= maxObserveFlowQueryLimit {
						activeTruncated = true
						break
					}
					row := cloneFlowRecord(*cand)
					row.DurationMS = flowDurationAt(cand, now)
					if !needKeylog {
						row.HasKeylog = h.Keylog.HasFlow(row.FlowID)
					}
					matched = append(matched, row)
				}
			}
			for _, f := range snapshot.recent {
				if len(matched) >= maxObserveFlowQueryLimit {
					break
				}
				cand := f
				if needKeylog {
					cp := *f
					cp.HasKeylog = h.Keylog.HasFlow(cp.FlowID)
					cand = &cp
				}
				if sub.flowFilter.MatchFlowWithStoreAt(cand, h.L7Store, now) {
					row := cloneFlowRecord(*cand)
					if !needKeylog {
						row.HasKeylog = h.Keylog.HasFlow(row.FlowID)
					}
					matched = append(matched, row)
				}
			}
			sub.flowMu.Lock()
			hadReplacements := len(sub.supersededDuringSnapshot) > 0
			if hadReplacements {
				matched = slices.DeleteFunc(matched, func(row api.FlowRecord) bool {
					_, changed := sub.supersededDuringSnapshot[row.FlowID]
					return changed
				})
			}
			sub.supersededDuringSnapshot = nil
			changedDuringSnapshot := hadReplacements || revision != h.flowRevision.Load()
			activeComplete := !activeTruncated && !changedDuringSnapshot
			if !sub.trySend(api.ObserveStreamEvent{
				Seq:            h.nextEventSeq.Add(1),
				Type:           "flow_snapshot",
				Timestamp:      now,
				Generation:     gen,
				Flows:          matched,
				ActiveComplete: activeComplete,
			}) {
				sub.refreshFlows.Store(true)
			} else {
				if activeComplete {
					clear(sub.activeFlows)
				}
				for _, f := range matched {
					if sub.activeFlows == nil || f.State != "active" {
						break
					}
					sub.activeFlows[f.FlowID] = struct{}{}
				}
			}
			retryFlowSnapshotAt = time.Time{}
			if changedDuringSnapshot && !activeTruncated {
				// Retry an interrupted snapshot with the normal history interval.
				retryFlowSnapshotAt = now.Add(api.TrafficHistoryInterval)
			}
			sub.flowMu.Unlock()
		}
		if sub.wantStats && changed {
			var nodeLocs []api.NodeGeo
			if h.Geo != nil {
				nodeLocs = h.Geo.NodeLocations()
			}
			if st, err := h.Aggregator.buildStatsWithFilter(api.ObserveStatsRequest{Window: sub.window, TopK: sub.topK}, sub.flowFilter, h.L7Store, h.DNSStore, h.Keylog, snapshot.active, snapshot.recent, snapshot.discarded, nodeLocs, gen, now); err == nil {
				st.CompletedThrough = snapshot.completedThrough
				st.KernelFlowEventsSince = h.kernelCoverageStart()
				st.InboundProbes = h.readInboundProbes()
				sub.trySend(api.ObserveStreamEvent{
					Seq:        h.nextEventSeq.Add(1),
					Type:       "stats",
					Timestamp:  now,
					Generation: gen,
					Stats:      &st,
				})
			}
		}
	}

	emitPeriodic(time.Now(), h.generation.Load(), req.Snapshot)

	ticker := time.NewTicker(sub.throttle)
	defer ticker.Stop()

	var batchC <-chan time.Time
	if sub.batchDur > 0 && sub.wantFlows {
		batchTicker := time.NewTicker(sub.batchDur)
		defer batchTicker.Stop()
		batchC = batchTicker.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-h.closeCh:
			return
		case batchNow := <-batchC:
			h.flushFlowBatch(sub, batchNow, h.generation.Load())
		case tickNow := <-ticker.C:
			if sub.wantFlows || sub.wantStats || sub.wantTopo {
				h.syncKeylogFlows()
			}
			tickGen := h.generation.Load()
			if sub.batchDur > 0 && sub.wantFlows {
				h.flushFlowBatch(sub, tickNow, tickGen)
			} else {
				sub.flowMu.Lock()
				h.flushFlowRemovals(sub, tickNow, tickGen, cap(sub.ch))
				sub.flowMu.Unlock()
			}
			h.flushDroppedNotice(sub, tickNow, tickGen)
			emitPeriodic(tickNow, tickGen, false)
		}
	}
}

func inboundProbesEqual(a, b *api.InboundProbeSummary) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if a.TCPSYNNoLocalListener != b.TCPSYNNoLocalListener || a.UDPNoLocalListener != b.UDPNoLocalListener || a.BudgetDropped != b.BudgetDropped {
		return false
	}
	if len(a.ByInterface) != len(b.ByInterface) {
		return false
	}
	for k, v := range a.ByInterface {
		if b.ByInterface[k] != v {
			return false
		}
	}
	return true
}

func topologyStreamHealthChanged(previous *api.TopologyResponse, prevHealth, nextHealth map[string]ObserveNodeHealth) bool {
	if previous == nil {
		return false
	}
	for i := range previous.Nodes {
		n := &previous.Nodes[i]
		if n.Column != "outbound" {
			continue
		}
		newH := nextHealth[n.ID]
		if prevHealth[n.ID] != newH || n.Health != newH.Health {
			return true
		}
	}
	return false
}

func (h *ObserveHub) topologyForStream(stream *observeTopologyStream, snapFn func() ([]*api.FlowRecord, []*api.FlowRecord)) *api.TopologyResponse {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	now := time.Now()
	generation := h.generation.Load()
	revision := h.flowRevision.Load()
	var nodeHealth map[string]ObserveNodeHealth
	previous := stream.snapshot
	sameGeneration := previous != nil && previous.Generation == generation
	if sameGeneration && now.Sub(previous.ObservedAt) < observeTopologyRefreshInterval {
		return previous
	}
	if hooks := h.hooks.Load(); hooks != nil && hooks.NodeHealth != nil {
		nodeHealth = hooks.NodeHealth()
	}
	inboundProbes := h.readInboundProbes()
	baseInterfaces := h.readInterfaceSnapshot()
	if sameGeneration && revision == stream.revision &&
		!topologyStreamHealthChanged(previous, stream.nodeHealth, nodeHealth) &&
		inboundProbesEqual(previous.InboundProbes, inboundProbes) &&
		reflect.DeepEqual(stream.interfaces, baseInterfaces) {
		historyCanExpire := len(previous.Nodes) > 0 && previous.Window != api.ObserveWindowAll && !stream.filter.HasExplicitTimeRange()
		if (!stream.timeSensitive && !historyCanExpire) || now.Sub(previous.ObservedAt) < api.TrafficHistoryInterval {
			return previous
		}
	}
	var active, recent []*api.FlowRecord
	if snapFn != nil {
		active, recent = snapFn()
	} else {
		active, recent = h.snapshotFlows()
	}
	sticky := h.topologySticky.Get(stream.key, now)
	topology, ranksCanChange, err := buildObserveTopologyWithFilter(stream.request, stream.filter, h.L7Store, h.Keylog, sticky, nodeHealth, baseInterfaces, inboundProbes, active, recent, generation, now)
	if err == nil {
		stream.snapshot = &topology
		stream.revision = revision
		stream.timeSensitive = len(active) > 0 || ranksCanChange
		stream.nodeHealth = nodeHealth
		stream.interfaces = baseInterfaces
	}
	return stream.snapshot
}

// SubscribeKeylog opens a live NSS TLS keylog subscription isolated from the
// general observability event bus. Read-only by default unless req.AutoEnable
// requests a daemon-managed stream-scoped capture lease.
func (h *ObserveHub) SubscribeKeylog(ctx context.Context, req api.KeylogStreamRequest, lastEventID string) (<-chan api.KeylogStreamRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h.Keylog == nil {
		return nil, fmt.Errorf("%w: keylog manager unavailable", ErrObserveUnavailable)
	}
	filter := keylog.StreamFilter{
		FlowID:       req.FlowID,
		ConnID:       req.ConnID,
		ClientRandom: req.ClientRandom,
		Hosts:        req.Hosts,
		Backfill:     req.Backfill == nil || *req.Backfill,
		Since:        req.Since,
		AutoEnable:   req.AutoEnable,
		PurgeOnExit:  req.PurgeOnExit,
	}
	if len(req.Legs) > 0 {
		mask, err := keylog.ParseLegs(req.Legs)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
		}
		filter.Leg = mask
	}
	if s := strings.TrimSpace(lastEventID); s != "" {
		epoch, afterSeq, err := keylog.ParseCursor(s)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
		}
		filter.AfterEpoch = epoch
		filter.AfterSeq = afterSeq
	}

	h.subsMu.Lock()
	if h.closed {
		h.subsMu.Unlock()
		return nil, fmt.Errorf("%w: observability hub closed", ErrObserveUnavailable)
	}
	// Close also waits for subscriptions that are still opening their keylog sink.
	h.bgWG.Add(1)
	h.subsMu.Unlock()

	sub, err := h.Keylog.Subscribe(ctx, filter)
	if err != nil {
		h.bgWG.Done()
		return nil, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}
	if h.closedAtomic.Load() {
		sub.Close()
		h.bgWG.Done()
		return nil, fmt.Errorf("%w: observability hub closed", ErrObserveUnavailable)
	}

	// The manager already buffers events. An unbuffered handoff gives exactly one
	// goroutine ownership of each secret, including when the reader disconnects.
	out := make(chan api.KeylogStreamRecord)
	go func() {
		defer h.bgWG.Done()
		defer close(out)
		defer sub.Close()
		for {
			select {
			case <-ctx.Done():
				return
			case <-h.closeCh:
				return
			case ev, open := <-sub.Events():
				if !open {
					return
				}
				apiEv := convertKeylogStreamEvent(ev)
				clear(ev.ClientRandom[:])
				select {
				case out <- apiEv:
				case <-ctx.Done():
					clear(apiEv.Line)
					return
				case <-h.closeCh:
					clear(apiEv.Line)
					return
				}
			}
		}
	}()
	return out, nil
}

func convertKeylogStreamEvent(ev keylog.StreamEvent) api.KeylogStreamRecord {
	out := api.KeylogStreamRecord{
		Seq:       ev.Seq,
		Epoch:     ev.Epoch,
		Timestamp: ev.Timestamp,
	}
	switch ev.Type {
	case keylog.StreamEventLine:
		out.Type = "keylog"
		if names := ev.Leg.Names(); len(names) > 0 {
			out.Leg = names[0]
		}
		out.FlowID = ev.Meta.FlowID
		out.ConnID = ev.Meta.ConnID
		out.Host = ev.Meta.Host
		out.ClientRandom = keylog.FormatClientRandomHex(ev.ClientRandom)
		out.Line = ev.Line
	case keylog.StreamEventStatus:
		out.Type = "keylog_status"
		if ev.Status != nil {
			st := keylogStatusForStream(keylogStatusToAPI(*ev.Status))
			out.KeylogStatus = &st
		}
	case keylog.StreamEventDropped:
		out.Type = "dropped"
		out.Dropped = ev.Dropped
		out.Reason = ev.Reason
	}
	return out
}
