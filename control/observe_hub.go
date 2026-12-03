// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/common/stats"
	"github.com/daeuniverse/dae/config"
	log "github.com/sirupsen/logrus"
)

const (
	defaultObserveMaxActiveFlows   = 16384
	defaultObserveFlowQueryLimit   = 200
	maxObserveFlowQueryLimit       = 2000
	defaultObserveSubBuffer        = 1024
	defaultObserveStreamThrottleMS = 1000
	minObserveStreamThrottleMS     = 250
	maxObserveStreamThrottleMS     = 30000
	minObserveStreamBatchMS        = 25
	maxObserveStreamBatchMS        = 5000
	maxObserveBatchFlows           = 2048
	observeBatchFrameMaxFlows      = 512
	observeTopologyRefreshInterval = time.Second
	observeIfNameCacheTTL          = 30 * time.Second
	observeIPToMACMaxEntries       = 4096
	observeIPToMACNegTTL           = 5 * time.Second
	observeIPToMACPosTTL           = 30 * time.Second
	observeMACToHostTTL            = 10 * time.Minute
	observeIPToMACQueueSize        = 32
)

// Sentinel errors returned by ObserveHub (adapted to apiserver HTTP statuses
// by internal/daemon without violating package boundaries).
var (
	ErrObserveNotFound    = api.ErrObserveNotFound
	ErrObserveInvalid     = api.ErrObserveInvalid
	ErrObserveConflict    = api.ErrObserveConflict
	ErrObserveUnavailable = api.ErrObserveUnavailable
)

// ObserveControlPlaneHooks supplies reload-scoped callbacks from the active
// ControlPlane generation to the process-lifetime ObserveHub.
type ObserveControlPlaneHooks struct {
	Generation                uint32
	KernelFlowEventsSupported bool
	MITMEnabled               bool
	SetKernelFlowEvents       func(admit bool, session *time.Time) error // A session without admission drains existing cookies.
	KernelReaderRunning       func() bool
	LookupKernelFlow          func(kernelFlowLookup) (kernelFlowState, error)
	HasPolicy                 func(name string) bool
	Explain                   func(ctx context.Context, req api.ExplainRequest) (api.ExplainResponse, error)
	InspectStatus             func(ctx context.Context) (api.InspectStatus, error)
	UpdateInspect             func(ctx context.Context, cfg api.InspectUpdateRequest) (api.InspectStatus, error)
	DomainEvidence            func(ip netip.Addr) []api.DomainEvidenceRecord
	InterfaceName             func(ifindex uint32) string
	ResolveClientMAC          func(ip string) string
	ResolveClientHostname     func(ip string) string
	TrimHostname              func(host string) string
	NodeHealth                func() map[string]ObserveNodeHealth
	InterfaceSnapshot         func() []api.TopologyInterface
	InboundProbes             func() api.InboundProbeSummary
}

// ObserveHubOptions configures ObserveHub at creation time.
type ObserveHubOptions struct {
	Stats           *stats.Store
	Geo             *ObserveGeoManager
	Keylog          *keylog.Manager
	L7Store         *ObserveL7Store
	DNSStore        *ObserveDNSStore
	MaxActiveFlows  int
	FlowHistorySize int
}

// ObserveKernelFlowEventType identifies kernel telemetry event types ingested
// into ObserveHub.
type ObserveKernelFlowEventType uint8

const (
	ObserveKernelFlowOpen ObserveKernelFlowEventType = iota
	ObserveKernelFlowUpdate
	ObserveKernelFlowClose
	ObserveKernelFlowBlock
)

// ObserveKernelFlowInput carries a decoded kernel flow event for ObserveHub.
type ObserveKernelFlowInput struct {
	Type    ObserveKernelFlowEventType
	Flow    api.FlowRecord
	session *time.Time // session that admitted a decoded kernel ring event
}

type hubFlowEntry struct {
	// Readers share referenced metadata. Writers replace metadata instead of editing it in place.
	flow             api.FlowRecord
	kernel           kernelFlowLookup
	lastKernelSample time.Time
	udp              *udpObservedFlow
	prev             *hubFlowEntry // MRU direction
	next             *hubFlowEntry // LRU direction
}

type ifNameCacheEntry struct {
	name      string
	expiresAt time.Time
}

type ipMACCacheEntry struct {
	mac       string
	since     time.Time
	seenAt    time.Time
	expiresAt time.Time
}

type ipMACLookup struct {
	since time.Time
	flows []uint64
}

type macHostCacheEntry struct {
	hostname  string
	seenAt    time.Time
	expiresAt time.Time
}

type discardedFlowHistory struct {
	earliestStart time.Time
	latestEnd     time.Time
}

// ObserveHub is the Moon observability coordinator owned by Runtime while enabled.
// It survives config reloads, tracks bounded active and completed flows,
// enriches flows with GeoIP/NodeGeo, feeds ObserveStatsAggregator, manages L7
// exchanges and TLS keylogs, and multiplexes reload-safe SSE subscriptions.
type ObserveHub struct {
	keylogIndexMu sync.Mutex
	keylogVersion uint64

	Aggregator *ObserveStatsAggregator
	Geo        *ObserveGeoManager
	Keylog     *keylog.Manager
	L7Store    *ObserveL7Store
	DNSStore   *ObserveDNSStore

	hooks             atomic.Pointer[ObserveControlPlaneHooks]
	generation        atomic.Uint32
	flowRevision      atomic.Uint64
	nextFlowID        *atomic.Uint64
	nextEventSeq      atomic.Uint64
	nextSubID         atomic.Uint64
	kernelEventsCfg   atomic.Bool
	kernelObsMu       sync.Mutex
	kernelClock       domainDirectClock // guarded by kernelObsMu, shared by all generations
	kernelObserveLive bool
	kernelEventsSince time.Time
	kernelSession     *time.Time
	kernelIssue       string
	kernelRetry       *time.Timer
	settingsMu        sync.Mutex
	histCapAtomic     atomic.Int64
	inspectActive     atomic.Bool
	closedAtomic      atomic.Bool
	borrowKeylog      bool
	ingestMu          sync.RWMutex
	flowSession       atomic.Pointer[time.Time]
	dnsSession        atomic.Pointer[time.Time]
	l7Session         atomic.Pointer[time.Time]

	flowsMu                sync.RWMutex
	flowPublishMu          [64]sync.Mutex // serialize delivery for each flow without holding flowsMu
	maxActiveFlows         int
	activeByID             map[uint64]*hubFlowEntry
	udpEndpoints           map[*UdpEndpoint]struct{} // per-destination accounting owned by this session
	activeHead             *hubFlowEntry             // most recently updated
	activeTail             *hubFlowEntry             // least recently updated
	history                []*api.FlowRecord
	histHead               int
	histCount              int
	histCap                int
	historySlotByID        map[uint64]int
	discardedHistory       discardedFlowHistory
	dialTargets            map[uint64]string
	pendingKernelCloses    map[uint64]pendingKernelClose
	pendingKernelCloseIDs  []uint64
	pendingKernelCloseNext int

	ifNameMu     sync.RWMutex
	ifNameCache  map[uint32]ifNameCacheEntry
	ifNameLookup func(int) (*net.Interface, error)

	ipToMACMu      sync.RWMutex
	ipToMAC        map[string]ipMACCacheEntry
	macToHost      map[string]macHostCacheEntry
	ipToMACQueue   chan string
	ipToMACPending map[string]*ipMACLookup
	ipToMACWorker  bool

	subsMu          sync.Mutex
	subs            map[uint64]*observeSubscriber
	subsSnapshot    atomic.Pointer[[]*observeSubscriber]
	topologyStreams map[string]*observeTopologyStream
	topologySticky  *topologyStickyStore
	pollerStop      chan struct{}
	bgWG            sync.WaitGroup
	closed          bool
	closeCh         chan struct{}
}

// NewObserveHub constructs a process-lifetime ObserveHub.
func NewObserveHub(opts ObserveHubOptions) *ObserveHub {
	maxActive := opts.MaxActiveFlows
	if maxActive <= 0 {
		maxActive = defaultObserveMaxActiveFlows
	}
	histSize := max(0, min(opts.FlowHistorySize, config.MaxFlowHistorySize))
	l7 := opts.L7Store
	if l7 == nil {
		l7 = NewObserveL7Store(ObserveL7StoreConfig{})
	}
	dnsStore := opts.DNSStore
	if dnsStore == nil {
		dnsStore = NewObserveDNSStore(ObserveDNSStoreConfig{})
	}
	kl := opts.Keylog
	if kl == nil {
		kl = keylog.New()
	}
	var history []*api.FlowRecord
	var historySlotByID map[uint64]int
	if histSize > 0 {
		history = make([]*api.FlowRecord, histSize)
		historySlotByID = make(map[uint64]int, min(histSize, 256))
	}
	h := &ObserveHub{
		Aggregator:      NewObserveStatsAggregator(opts.Stats),
		Geo:             opts.Geo,
		Keylog:          kl,
		L7Store:         l7,
		DNSStore:        dnsStore,
		maxActiveFlows:  maxActive,
		history:         history,
		histCap:         histSize,
		historySlotByID: historySlotByID,
		ifNameCache:     make(map[uint32]ifNameCacheEntry, 16),
		ifNameLookup:    net.InterfaceByIndex,
		ipToMAC:         make(map[string]ipMACCacheEntry, 128),
		macToHost:       make(map[string]macHostCacheEntry, 128),
		ipToMACQueue:    make(chan string, observeIPToMACQueueSize),
		ipToMACPending:  make(map[string]*ipMACLookup, observeIPToMACQueueSize),
		subs:            make(map[uint64]*observeSubscriber),
		topologyStreams: make(map[string]*observeTopologyStream),
		topologySticky:  newTopologyStickyStore(),
		closeCh:         make(chan struct{}),
		nextFlowID:      new(atomic.Uint64),
	}
	h.histCapAtomic.Store(int64(histSize))
	if histSize > 0 {
		h.startFlowSession()
		h.dnsSession.Store(h.flowSession.Load())
		h.l7Session.Store(h.flowSession.Load())
	}
	emptySubs := make([]*observeSubscriber, 0)
	h.subsSnapshot.Store(&emptySubs)
	return h
}

func (h *ObserveHub) publishSubsSnapshotLocked() {
	snap := make([]*observeSubscriber, 0, len(h.subs))
	for _, sub := range h.subs {
		snap = append(snap, sub)
	}
	h.subsSnapshot.Store(&snap)
}

// NextFlowID allocates a process-unique monotonic flow identifier.
func (h *ObserveHub) NextFlowID() uint64 {
	if h == nil || h.closedAtomic.Load() {
		return 0
	}
	return h.nextFlowID.Add(1)
}

// SetInspectActive updates the lock-free cached MITM inspect-active flag used by
// hubMITMObserver.Active().
func (h *ObserveHub) SetInspectActive(active bool) {
	if h == nil {
		return
	}
	h.ingestMu.Lock()
	if h.inspectActive.Swap(active) && !active && h.histCapAtomic.Load() == 0 {
		h.L7Store.Clear()
		h.clearIdleClientIdentity()
	}
	h.ingestMu.Unlock()
}

// SetControlPlaneHooks atomically installs the active ControlPlane's callbacks
// and reconciles kernel flow telemetry flags with the configured policy.
func (h *ObserveHub) SetControlPlaneHooks(hooks *ObserveControlPlaneHooks) {
	if h == nil {
		return
	}
	h.kernelObsMu.Lock()
	previous := h.hooks.Swap(hooks)
	if previous != nil && previous != hooks && (h.kernelSession != nil || h.kernelIssue != "") && previous.SetKernelFlowEvents != nil {
		if err := previous.SetKernelFlowEvents(false, nil); err != nil && !errors.Is(err, net.ErrClosed) {
			log.WithError(err).Warn("Stop previous kernel flow telemetry")
		}
		h.kernelObserveLive = false
		h.kernelEventsSince = time.Time{}
		h.kernelSession = nil
	}
	_ = h.applyKernelObserveLocked(true)
	h.kernelObsMu.Unlock()
	if hooks != nil {
		h.generation.Store(hooks.Generation)
		if h.Aggregator != nil && h.Aggregator.store != nil {
			h.Aggregator.store.SetInboundProbeReader(hooks.InboundProbes)
		}
		if hooks.InspectStatus != nil {
			if st, err := hooks.InspectStatus(context.Background()); err == nil {
				h.SetInspectActive(st.Active)
			}
		} else {
			h.SetInspectActive(false)
		}
	} else {
		if h.Aggregator != nil && h.Aggregator.store != nil {
			h.Aggregator.store.SetInboundProbeReader(nil)
		}
		h.SetInspectActive(false)
	}
	h.subsMu.Lock()
	h.syncFlowPollerLocked()
	h.subsMu.Unlock()
}

// A flow poller exists only while there is a collection session and a control plane.
func (h *ObserveHub) syncFlowPollerLocked() {
	want := !h.closed && h.flowSession.Load() != nil && h.hooks.Load() != nil
	if want && h.pollerStop == nil {
		stop := make(chan struct{})
		h.pollerStop = stop
		h.bgWG.Go(func() { h.pollFlows(stop) })
	} else if !want && h.pollerStop != nil {
		close(h.pollerStop)
		h.pollerStop = nil
	}
}

func (h *ObserveHub) pollFlows(stop <-chan struct{}) {
	ticker := time.NewTicker(directTCPPollInterval)
	defer ticker.Stop()
	var after uint64
	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			h.expireFlowRates(now)
			if hooks := h.hooks.Load(); hooks != nil && hooks.KernelFlowEventsSupported && hooks.LookupKernelFlow != nil {
				after = h.pollKernelFlows(hooks.LookupKernelFlow, after)
			}
			_ = h.reconcileKernelObserve(false)
		}
	}
}

// Reconcile published IDs against the connection maps shared by all generations.
// A dropped close event, silent UDP expiry or replaced tuple cannot keep a row active.
func (h *ObserveHub) pollKernelFlows(lookup func(kernelFlowLookup) (kernelFlowState, error), after uint64) uint64 {
	const maxLookups = 1024
	h.flowsMu.RLock()
	var ids []uint64
	for entry := h.activeHead; entry != nil; entry = entry.next {
		if entry.kernel.id != 0 {
			if ids == nil {
				ids = make([]uint64, 0, len(h.activeByID))
			}
			ids = append(ids, entry.kernel.id)
		}
	}
	h.flowsMu.RUnlock()
	if len(ids) == 0 {
		return after
	}
	slices.Sort(ids)
	start, _ := slices.BinarySearch(ids, after+1)
	count := min(len(ids), maxLookups)
	flows := make([]kernelFlowLookup, 0, count)
	h.flowsMu.RLock()
	for i := range count {
		after = ids[(start+i)%len(ids)]
		if entry := h.activeByID[after]; entry != nil && entry.kernel.id == after {
			flows = append(flows, entry.kernel)
		}
	}
	h.flowsMu.RUnlock()
	for _, flow := range flows {
		state, err := lookup(flow)
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			continue
		}
		if state.active {
			h.updateFlow(flow.id, state.uploadBytes, state.downloadBytes, nil, true)
		} else {
			h.CloseUserspaceFlow(flow.id, state.uploadBytes, state.downloadBytes, "state_lost")
		}
	}
	return after
}

func (h *ObserveHub) expireFlowRates(now time.Time) {
	type flowRef struct {
		id        uint64
		startedAt time.Time
	}
	var expired []flowRef
	type udpSample struct{ id, up, down uint64 }
	var pending []udpSample
	h.flowsMu.Lock()
	subs := h.subsSnapshot.Load()
	sendUpdates := subs != nil && slices.ContainsFunc(*subs, func(s *observeSubscriber) bool { return s.wantFlows })
	changed := false
	for entry := h.activeHead; entry != nil; entry = entry.next {
		// Kernel samples arrive on a bounded rotation and settle their own idle rates.
		if entry.kernel.id != 0 {
			continue
		}
		flow := &entry.flow
		if udp := entry.udp; udp != nil {
			udp.mu.Lock()
			up, down := udp.upload, udp.download
			udp.mu.Unlock()
			if up > flow.UploadBytes || down > flow.DownloadBytes {
				pending = append(pending, udpSample{flow.FlowID, up, down})
				continue
			}
		}
		if (flow.UploadRateBPS == 0 && flow.DownloadRateBPS == 0) || now.Sub(flow.UpdatedAt) < 2*directTCPPollInterval {
			continue
		}
		flow.UploadRateBPS, flow.DownloadRateBPS = 0, 0
		changed = true
		if sendUpdates {
			expired = append(expired, flowRef{flow.FlowID, flow.StartedAt})
		}
	}
	if changed {
		h.flowRevision.Add(1) // topology and stats refresh from the revision
	}
	h.flowsMu.Unlock()
	for _, sample := range pending {
		h.updateFlow(sample.id, sample.up, sample.down, nil, false)
	}
	if len(expired) == 0 {
		return
	}
	// Publication re-reads each active row under its per-ID lock.
	active := api.FlowRecord{State: "active"}
	var current api.FlowRecord
	for _, ref := range expired {
		active.FlowID, active.StartedAt = ref.id, ref.startedAt
		h.deliverFlowEvent(*subs, "flow_update", &active, flowEventContext{}, &current)
	}
}

// FlowCollectionActive is the datapath fast path before building a flow record.
func (h *ObserveHub) FlowCollectionActive() bool {
	return h.currentFlowSession() != nil
}

func (h *ObserveHub) currentFlowSession() *time.Time {
	if h == nil {
		return nil
	}
	return h.flowSession.Load()
}

// The ingest writer serializes transitions. Overlapping consumers share a token.
func setSessionDemand(session *atomic.Pointer[time.Time], active bool) {
	if !active {
		session.Store(nil)
	} else if session.Load() == nil {
		session.Store(new(time.Now()))
	}
}

func (h *ObserveHub) startFlowSession() {
	h.flowsMu.Lock()
	h.activeByID = make(map[uint64]*hubFlowEntry)
	h.dialTargets = make(map[uint64]string)
	h.markFlowSessionStart()
	h.flowsMu.Unlock()
}

func (h *ObserveHub) markFlowSessionStart() {
	now := time.Now()
	h.Aggregator.mu.Lock()
	h.Aggregator.coverageStart = now
	h.Aggregator.mu.Unlock()
	h.flowSession.Store(&now)
}

// The ingest writer lock fences data from the previous session. subsMu serializes
// membership changes and poller lifetime; acquire it after ingestMu.
func (h *ObserveHub) syncCollectionLocked() {
	retain := !h.closed && h.histCapAtomic.Load() > 0
	flows, dns, l7 := retain, retain, retain
	for _, sub := range h.subs {
		wantsFlow := sub.wantFlows || sub.wantStats || sub.wantTopo
		flows = flows || wantsFlow
		dns = dns || sub.wantDNS || sub.wantStats
		l7 = l7 || sub.wantL7 || (wantsFlow && sub.flowFilter.HasL7Predicates())
	}
	setSessionDemand(&h.dnsSession, dns)
	setSessionDemand(&h.l7Session, l7)
	if flows && h.flowSession.Load() == nil {
		h.startFlowSession()
	} else if !flows && h.flowSession.Swap(nil) != nil {
		h.flowsMu.Lock()
		for endpoint := range h.udpEndpoints {
			endpoint.observe.Store(nil)
		}
		h.udpEndpoints = nil
		h.activeByID, h.dialTargets = nil, nil
		h.activeHead, h.activeTail = nil, nil
		h.pendingKernelCloses, h.pendingKernelCloseIDs, h.pendingKernelCloseNext = nil, nil, 0
		h.discardedHistory = discardedFlowHistory{}
		h.flowsMu.Unlock()
		h.Aggregator.clearFlowSamples()
		h.L7Store.clearLiveEvidence()
		h.flowRevision.Add(1)
	}
	h.clearIdleClientIdentity()
	h.syncFlowPollerLocked()
}

// Called under the ingest writer at every transition that can end collection.
func (h *ObserveHub) clearIdleClientIdentity() {
	if !h.clientIdentityActive() {
		h.ipToMACMu.Lock()
		clear(h.ipToMAC)
		clear(h.macToHost)
		clear(h.ipToMACPending)
		for len(h.ipToMACQueue) > 0 {
			<-h.ipToMACQueue
		}
		h.ipToMACMu.Unlock()
	}
}

func (h *ObserveHub) clientIdentityActive() bool {
	return h.flowSession.Load() != nil || h.dnsSession.Load() != nil || h.l7Session.Load() != nil || h.inspectActive.Load()
}

// ConfigureHistorySize resizes the completed flow ring while retaining the
// newest completed flows. Size 0 enables pure live-stream mode (zero completed
// flow history stored on the daemon).
func (h *ObserveHub) ConfigureHistorySize(size int) {
	if h != nil && size >= 0 {
		h.configureCollection(&size, nil)
	}
}

func (h *ObserveHub) configureCollection(history *int, kernel *bool) {
	h.ingestMu.Lock()
	h.subsMu.Lock()
	if !h.closed {
		if kernel != nil {
			h.kernelEventsCfg.Store(*kernel)
		}
		if history != nil && *history >= 0 {
			size := min(*history, config.MaxFlowHistorySize)
			if size != int(h.histCapAtomic.Load()) {
				h.resizeHistory(size)
				if size == 0 {
					h.DNSStore.Clear()
					if h.inspectActive.Load() {
						h.L7Store.clearMetadata()
					} else {
						h.L7Store.Clear()
					}
				}
				h.syncCollectionLocked()
			}
		}
	}
	h.subsMu.Unlock()
	h.ingestMu.Unlock()
	_ = h.reconcileKernelObserve(false)
}

func (h *ObserveHub) resizeHistory(size int) {
	h.flowsMu.Lock()
	defer h.flowsMu.Unlock()
	if size == h.histCap {
		return
	}
	if size == 0 {
		for flowID := range h.historySlotByID {
			h.noteDiscardedHistoryLocked(h.history[h.historySlotByID[flowID]])
			if _, active := h.activeByID[flowID]; !active {
				delete(h.dialTargets, flowID)
			}
		}
		h.history = nil
		h.histHead = 0
		h.histCount = 0
		h.histCap = 0
		h.historySlotByID = nil
		h.histCapAtomic.Store(0)
		return
	}
	keep := min(h.histCount, size)
	for i := range h.histCount - keep {
		h.noteDiscardedHistoryLocked(h.history[(h.histHead+i)%h.histCap])
	}
	nextRing := make([]*api.FlowRecord, size)
	nextSlot := make(map[uint64]int, min(size, 256))
	if keep > 0 && h.histCap > 0 {
		start := (h.histHead + h.histCount - keep) % h.histCap
		for i := range keep {
			rec := h.history[(start+i)%h.histCap]
			nextRing[i] = rec
			if rec != nil && rec.FlowID != 0 {
				nextSlot[rec.FlowID] = i
			}
		}
	}
	for flowID := range h.historySlotByID {
		if _, kept := nextSlot[flowID]; !kept {
			if _, active := h.activeByID[flowID]; !active {
				delete(h.dialTargets, flowID)
			}
		}
	}
	h.history = nextRing
	h.histHead = 0
	h.histCount = keep
	h.histCap = size
	h.historySlotByID = nextSlot
	h.histCapAtomic.Store(int64(size))
}

// EmitReload broadcasts a reload notification to all active SSE subscribers
// without closing their streams.
func (h *ObserveHub) EmitReload(generation uint32) {
	if h == nil {
		return
	}
	h.generation.Store(generation)
	subsPtr := h.subsSnapshot.Load()
	if subsPtr == nil || len(*subsPtr) == 0 {
		return
	}
	ev := api.ObserveStreamEvent{
		Seq:        h.nextEventSeq.Add(1),
		Type:       "reload",
		Timestamp:  time.Now(),
		Generation: generation,
	}
	for _, sub := range *subsPtr {
		sub.trySend(ev)
	}
}

// Close shuts down the hub, waits for all subscriber and poller goroutines to
// exit, and releases aggregator, GeoIP, and keylog resources.
func (h *ObserveHub) Close() error {
	if h == nil {
		return nil
	}
	h.ingestMu.Lock()
	h.subsMu.Lock()
	if !h.closed {
		h.closed = true
		h.closedAtomic.Store(true)
		close(h.closeCh)
		for _, sub := range h.subs {
			sub.closeChannel(true)
		}
		clear(h.subs)
		h.publishSubsSnapshotLocked()
		h.syncCollectionLocked()
	}
	h.subsMu.Unlock()
	h.ingestMu.Unlock()
	kernelErr := h.reconcileKernelObserve(false)

	h.bgWG.Wait()

	// A surviving TCP relay or UDP endpoint can still hold this hub.
	h.ingestMu.Lock()
	defer h.ingestMu.Unlock()
	h.flowsMu.Lock()
	h.activeByID, h.activeHead, h.activeTail = nil, nil, nil
	h.history, h.historySlotByID, h.histHead, h.histCount, h.histCap = nil, nil, 0, 0, 0
	h.dialTargets, h.pendingKernelCloses, h.pendingKernelCloseIDs = nil, nil, nil
	h.histCapAtomic.Store(0)
	h.flowsMu.Unlock()
	h.L7Store.Clear()
	h.DNSStore.Clear()
	h.topologySticky.Clear()
	if h.Aggregator != nil {
		h.Aggregator.Close()
	}
	err := kernelErr
	if h.Geo != nil {
		err = errors.Join(err, h.Geo.Close())
	}
	if !h.borrowKeylog && h.Keylog != nil {
		err = errors.Join(err, h.Keylog.Close())
	}
	return err
}

func (h *ObserveHub) beginIngest() bool {
	if h == nil || h.closedAtomic.Load() {
		return false
	}
	h.ingestMu.RLock()
	if h.closedAtomic.Load() {
		h.ingestMu.RUnlock()
		return false
	}
	return true
}

func (h *ObserveHub) beginFlowIngest() bool {
	if h == nil {
		return false
	}
	session := h.flowSession.Load()
	if session == nil || !h.beginIngest() {
		return false
	}
	if h.flowSession.Load() != session {
		h.ingestMu.RUnlock()
		return false
	}
	return true
}

func (h *ObserveHub) kernelCoverageStart() time.Time {
	h.kernelObsMu.Lock()
	defer h.kernelObsMu.Unlock()
	if h.kernelEventsSince.IsZero() || !h.kernelReaderReadyLocked() {
		return time.Time{}
	}
	return h.kernelEventsSince
}

func (h *ObserveHub) reconcileKernelObserve(force bool) error {
	h.kernelObsMu.Lock()
	defer h.kernelObsMu.Unlock()
	return h.applyKernelObserveLocked(force)
}

func (h *ObserveHub) kernelReaderReadyLocked() bool {
	hooks := h.hooks.Load()
	return hooks == nil || hooks.KernelReaderRunning == nil || hooks.KernelReaderRunning()
}

func (h *ObserveHub) applyKernelObserveLocked(force bool) error {
	hooks := h.hooks.Load()
	session := h.currentFlowSession()
	want := h.kernelEventsCfg.Load() && session != nil
	prev := h.kernelObserveLive
	if !want && session != nil {
		drain := false
		if h.kernelSession == session || h.kernelIssue != "" {
			h.flowsMu.RLock()
			for entry := h.activeHead; entry != nil; entry = entry.next {
				if entry.kernel.id != 0 {
					drain = true
					break
				}
			}
			h.flowsMu.RUnlock()
		}
		if !drain {
			session = nil
		}
	}
	if hooks == nil || hooks.SetKernelFlowEvents == nil || !hooks.KernelFlowEventsSupported {
		want, session = false, nil
	} else {
		healthy := session == nil || h.kernelReaderReadyLocked()
		if !force && prev == want && h.kernelSession == session && h.kernelIssue == "" && healthy {
			return nil
		}
		if err := hooks.SetKernelFlowEvents(want, session); err != nil {
			// Disabling kernel telemetry against an already-closed BPFState is
			// idempotent: the plane's maps and ringbuf reader are already torn down.
			if want || session != nil || !errors.Is(err, net.ErrClosed) {
				if msg := err.Error(); h.kernelIssue != msg {
					h.kernelIssue = msg
					log.WithError(err).Warn("Apply kernel flow telemetry")
				}
				h.kernelEventsSince = time.Time{}
				h.kernelObserveLive = false
				// The flow poller stops with the last subscriber. An unsuccessful
				// disable must still be retried while the hub is idle.
				if h.currentFlowSession() == nil && h.kernelRetry == nil && !h.closedAtomic.Load() {
					h.kernelRetry = time.AfterFunc(directTCPPollInterval, h.retryKernelObserve)
				}
				return err
			}
		}
		if !healthy {
			prev = false // Reader recovery starts a new coverage interval.
		}
	}
	if h.kernelRetry != nil && h.kernelRetry.Stop() {
		h.kernelRetry = nil
	}
	h.kernelIssue = ""
	if !want {
		h.kernelEventsSince = time.Time{}
	} else if !prev || force || h.kernelSession != session {
		h.kernelEventsSince = time.Now()
	}
	h.kernelSession = session
	h.kernelObserveLive = want
	return nil
}

func (h *ObserveHub) retryKernelObserve() {
	h.kernelObsMu.Lock()
	defer h.kernelObsMu.Unlock()
	h.kernelRetry = nil
	if h.kernelIssue != "" && !h.closedAtomic.Load() {
		_ = h.applyKernelObserveLocked(false)
	}
}

// --- Client Identity & Interface Caches ---

func isValidObservedMAC(raw string) (string, bool) {
	mac := normalizeMACFilter(raw)
	if mac == "" || mac == "00:00:00:00:00:00" {
		return "", false
	}
	return mac, true
}

func (h *ObserveHub) recordIPMAC(rawIP, rawMAC string, at time.Time) {
	ip := normalizeIPString(rawIP)
	mac, ok := isValidObservedMAC(rawMAC)
	if ip == "" || !ok {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}
	h.ipToMACMu.Lock()
	h.storeIPMACLocked(ip, mac, at)
	h.ipToMACMu.Unlock()
}

// Sample old entries to bound eviction work under the identity cache lock.
func evictIdentityEntry[T any](entries map[string]T, seenAt func(T) time.Time) {
	var oldest string
	var at time.Time
	n := 0
	for key, entry := range entries {
		if t := seenAt(entry); n == 0 || t.Before(at) {
			oldest, at = key, t
		}
		n++
		if n == 16 {
			break
		}
	}
	delete(entries, oldest)
}

func (h *ObserveHub) storeIPMACLocked(ip, mac string, at time.Time) {
	entry, exists := h.ipToMAC[ip]
	if exists && at.Before(entry.seenAt) {
		return
	}
	if !exists && len(h.ipToMAC) >= observeIPToMACMaxEntries {
		evictIdentityEntry(h.ipToMAC, func(e ipMACCacheEntry) time.Time { return e.seenAt })
	}
	since := at
	if exists && entry.mac == mac && !at.After(entry.expiresAt) {
		since = entry.since
	}
	ttl := observeIPToMACPosTTL
	if mac == "" {
		ttl = observeIPToMACNegTTL
	}
	h.ipToMAC[ip] = ipMACCacheEntry{mac: mac, since: since, seenAt: at, expiresAt: at.Add(ttl)}
}

func (h *ObserveHub) clientMAC(rawIP string, at time.Time, enqueue bool, flowID uint64) string {
	ip := normalizeIPString(rawIP)
	if ip == "" || h.closedAtomic.Load() {
		return ""
	}
	now := time.Now()
	if at.IsZero() {
		at = now
	}
	h.ipToMACMu.Lock()
	defer h.ipToMACMu.Unlock()
	if entry, ok := h.ipToMAC[ip]; ok && now.Before(entry.expiresAt) {
		if !at.Before(entry.since) {
			return entry.mac
		}
		return ""
	}
	if hooks := h.hooks.Load(); enqueue && hooks != nil && hooks.ResolveClientMAC != nil && now.Sub(at) < observeIPToMACPosTTL {
		request := h.ipToMACPending[ip]
		if request == nil {
			if !h.ipToMACWorker {
				// The ingest read lock prevents Close from waiting before this Add.
				h.ipToMACWorker = true
				h.bgWG.Go(h.resolveObservedClientMACs)
			}
			select {
			case h.ipToMACQueue <- ip:
				request = &ipMACLookup{since: at}
				h.ipToMACPending[ip] = request
			default:
				return ""
			}
		}
		if at.Before(request.since) {
			request.since = at
		}
		if flowID != 0 && len(request.flows) < h.maxActiveFlows {
			request.flows = append(request.flows, flowID)
		}
	}
	return ""
}

func (h *ObserveHub) lookupIPMAC(rawIP string, at time.Time) string {
	return h.clientMAC(rawIP, at, true, 0)
}

func (h *ObserveHub) requestActiveFlowMAC(flow *api.FlowRecord) {
	if flow.MAC != "" || flow.SourceIP == "" ||
		strings.EqualFold(flow.Origin, "local") || strings.EqualFold(flow.Origin, "daemon") ||
		strings.EqualFold(flow.Origin, "wan") || strings.EqualFold(flow.Direction, "inbound") {
		return
	}
	if mac := h.clientMAC(flow.SourceIP, flow.StartedAt, true, flow.FlowID); mac != "" {
		h.setActiveFlowMAC(flow.FlowID, mac, time.Time{})
	}
}

func (h *ObserveHub) setActiveFlowMAC(id uint64, mac string, since time.Time) {
	hostByMAC := h.clientHostnameByMAC(mac, time.Now())
	h.flowsMu.Lock()
	entry := h.activeByID[id]
	if entry == nil || entry.flow.MAC != "" || entry.flow.StartedAt.Before(since) {
		h.flowsMu.Unlock()
		return
	}
	entry.flow.MAC = mac
	if entry.flow.Hostname == "" && hostByMAC != "" {
		entry.flow.Hostname = hostByMAC
	}
	flow := entry.flow
	h.flowsMu.Unlock()
	if flow.Hostname != "" {
		h.recordMACHostname(mac, flow.Hostname, flow.StartedAt)
	}
	h.publishFlowEvent("flow_update", &flow)
}

func (h *ObserveHub) resolveObservedClientMACs() {
	for !h.closedAtomic.Load() {
		var ip string
		h.ipToMACMu.Lock()
		select {
		case ip = <-h.ipToMACQueue:
		default:
			h.ipToMACWorker = false
			h.ipToMACMu.Unlock()
			return
		}
		request := h.ipToMACPending[ip]
		hooks := h.hooks.Load()
		at := time.Now()
		refresh := !at.Before(h.ipToMAC[ip].expiresAt)
		h.ipToMACMu.Unlock()
		var mac string
		if refresh && hooks != nil && hooks.ResolveClientMAC != nil {
			mac, _ = isValidObservedMAC(hooks.ResolveClientMAC(ip))
		}
		h.ipToMACMu.Lock()
		if request == nil || request != h.ipToMACPending[ip] {
			h.ipToMACMu.Unlock()
			continue
		}
		entry := h.ipToMAC[ip]
		if refresh && hooks == h.hooks.Load() && !at.Before(entry.seenAt) {
			h.storeIPMACLocked(ip, mac, at)
			if mac != "" && request.since.Before(at) && (entry.mac == "" || entry.mac == mac) {
				cached := h.ipToMAC[ip]
				cached.since = request.since
				h.ipToMAC[ip] = cached
			}
		}
		entry = h.ipToMAC[ip]
		delete(h.ipToMACPending, ip)
		h.ipToMACMu.Unlock()
		if entry.mac != "" && time.Now().Before(entry.expiresAt) {
			for _, id := range request.flows {
				h.setActiveFlowMAC(id, entry.mac, entry.since)
			}
		}
	}
}

func isUsableDeviceHostname(host, mac string) bool {
	if host == "" {
		return false
	}
	if mac != "" && strings.EqualFold(normalizeMACFilter(host), normalizeMACFilter(mac)) {
		return false
	}
	return true
}

func (h *ObserveHub) recordMACHostname(rawMAC, rawHost string, at time.Time) {
	mac, ok := isValidObservedMAC(rawMAC)
	host := strings.TrimSpace(rawHost)
	if !ok || !isUsableDeviceHostname(host, mac) {
		return
	}
	now := time.Now()
	if at.IsZero() {
		at = now
	}
	h.ipToMACMu.Lock()
	if h.macToHost == nil {
		h.macToHost = make(map[string]macHostCacheEntry, 128)
	}
	if entry, exists := h.macToHost[mac]; exists && at.Before(entry.seenAt) && now.Before(entry.expiresAt) {
		h.ipToMACMu.Unlock()
		return
	}
	if _, exists := h.macToHost[mac]; !exists && len(h.macToHost) >= observeIPToMACMaxEntries {
		evictIdentityEntry(h.macToHost, func(e macHostCacheEntry) time.Time { return e.seenAt })
	}
	h.macToHost[mac] = macHostCacheEntry{
		hostname:  host,
		seenAt:    at,
		expiresAt: now.Add(observeMACToHostTTL),
	}
	h.ipToMACMu.Unlock()
}

func (h *ObserveHub) clientHostnameByMAC(rawMAC string, at time.Time) string {
	mac, ok := isValidObservedMAC(rawMAC)
	if !ok || h.closedAtomic.Load() {
		return ""
	}
	now := time.Now()
	h.ipToMACMu.RLock()
	entry, exists := h.macToHost[mac]
	h.ipToMACMu.RUnlock()
	if !exists || !now.Before(entry.expiresAt) {
		return ""
	}
	return entry.hostname
}

func (h *ObserveHub) resolveDeviceHostname(rawHost, rawIP, rawMAC, origin string, allowLookup bool, at time.Time) string {
	host := h.normalizeHostname(rawHost, rawIP, origin, allowLookup)
	if rawMAC == "" {
		return host
	}
	if isUsableDeviceHostname(host, rawMAC) {
		h.recordMACHostname(rawMAC, host, at)
		return host
	}
	if cached := h.clientHostnameByMAC(rawMAC, at); cached != "" {
		return cached
	}
	return host
}

func (h *ObserveHub) normalizeHostname(rawHost, rawIP, origin string, allowLookup bool) string {
	host := strings.TrimSpace(rawHost)
	hooks := h.hooks.Load()
	if host == "" && allowLookup && rawIP != "" && !strings.EqualFold(origin, "local") && !strings.EqualFold(origin, "daemon") {
		if hooks != nil && hooks.ResolveClientHostname != nil {
			host = strings.TrimSpace(hooks.ResolveClientHostname(rawIP))
		}
	}
	if host == "" {
		return ""
	}
	if hooks != nil && hooks.TrimHostname != nil {
		return hooks.TrimHostname(host)
	}
	return strings.TrimSuffix(host, ".")
}

func (h *ObserveHub) resolveInterfaceName(ifindex uint32) string {
	if h == nil || ifindex == 0 {
		return ""
	}
	if hooks := h.hooks.Load(); hooks != nil && hooks.InterfaceName != nil {
		if name := hooks.InterfaceName(ifindex); name != "" {
			return name
		}
	}
	now := time.Now()
	h.ifNameMu.RLock()
	if entry, ok := h.ifNameCache[ifindex]; ok && now.Before(entry.expiresAt) {
		h.ifNameMu.RUnlock()
		return entry.name
	}
	h.ifNameMu.RUnlock()

	lookup := h.ifNameLookup
	if lookup == nil {
		lookup = net.InterfaceByIndex
	}
	var name string
	if iface, err := lookup(int(ifindex)); err == nil && iface != nil {
		name = iface.Name
	}
	h.ifNameMu.Lock()
	if len(h.ifNameCache) >= 512 {
		clear(h.ifNameCache)
	}
	h.ifNameCache[ifindex] = ifNameCacheEntry{
		name:      name,
		expiresAt: now.Add(observeIfNameCacheTTL),
	}
	h.ifNameMu.Unlock()
	return name
}

func (h *ObserveHub) readInterfaceSnapshot() []api.TopologyInterface {
	if h == nil {
		return nil
	}
	hooks := h.hooks.Load()
	if hooks == nil || hooks.InterfaceSnapshot == nil {
		return nil
	}
	return hooks.InterfaceSnapshot()
}

func (h *ObserveHub) readInboundProbes() *api.InboundProbeSummary {
	if h == nil {
		return nil
	}
	hooks := h.hooks.Load()
	if hooks == nil || hooks.InboundProbes == nil {
		return nil
	}
	p := hooks.InboundProbes()
	if p.TCPSYNNoLocalListener == 0 && p.UDPNoLocalListener == 0 && p.BudgetDropped == 0 && len(p.ByInterface) == 0 {
		return nil
	}
	return &p
}
