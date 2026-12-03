// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	apiclient "github.com/daeuniverse/dae/api/client"
)

const (
	maxBufferedFlows = 2000
	maxBufferedL7    = 2000
	maxBufferedDNS   = 2000
	maxPausedEvents  = 2000
	maxFilterHistory = 50
)

// ViewMode selects the primary TUI workspace tab.
type ViewMode uint8

const (
	ViewFlows ViewMode = iota
	ViewL7
	ViewDNS
	ViewStats
)

func (v ViewMode) Name() string {
	switch v {
	case ViewFlows:
		return "Flows"
	case ViewL7:
		return "L7 HTTP"
	case ViewDNS:
		return "DNS"
	case ViewStats:
		return "Stats"
	default:
		return "Flows"
	}
}

// SplitMode controls inspector pane layout.
type SplitMode uint8

const (
	SplitNone SplitMode = iota
	SplitBottom
	SplitRight
	SplitFull
)

// FocusPane identifies which pane receives scroll/navigation keys.
type FocusPane uint8

const (
	FocusList FocusPane = iota
	FocusInspector
)

// InputMode identifies whether a prompt/overlay is capturing keystrokes.
type InputMode uint8

const (
	InputNormal InputMode = iota
	InputQuickFilter
	InputExprFilter
	InputExportPrompt
	InputHelp
)

// StreamState describes live SSE connectivity.
type StreamState uint8

const (
	StreamConnecting StreamState = iota
	StreamLive
	StreamPaused
	StreamReconnecting
	StreamFailed
)

// Config configures a Moon interactive TUI session.
type Config struct {
	Endpoint       string
	InitialView    ViewMode
	FlowFilter     api.FlowFilter
	FlowQueryLimit int
	L7Filter       api.L7Filter
	DNSFilter      api.DNSFilter
	Window         string
	SortBy         string
	Order          string
	Color          bool
}

// Backend abstracts the Moon HTTP/SSE client so the TUI is testable without a daemon.
type Backend interface {
	StreamObserve(ctx context.Context, req api.ObserveStreamRequest, lastEventID string) (EventStream, error)
	QueryFlows(ctx context.Context, req api.FlowQueryRequest) (*api.FlowQueryResponse, error)
	Flow(ctx context.Context, id string) (*api.FlowDetailResponse, error)
	ExplainFlow(ctx context.Context, id string, req *api.FlowExplainRequest) (*api.FlowExplainResponse, error)
	QueryL7(ctx context.Context, req api.L7QueryRequest) (*api.L7QueryResponse, error)
	L7Exchange(ctx context.Context, id string) (*api.L7ExchangeDetail, error)
	L7Body(ctx context.Context, id string) (*api.L7BodyResponse, error)
	QueryDNS(ctx context.Context, req api.DNSQueryRequest) (*api.DNSQueryResponse, error)
	ObserveStats(ctx context.Context, req api.ObserveStatsRequest) (*api.ObserveStatsResponse, error)
	InspectStatus(ctx context.Context) (*api.InspectStatus, error)
	UpdateInspect(ctx context.Context, cfg api.InspectUpdateRequest) (*api.InspectStatus, error)
	KeylogStatus(ctx context.Context) (*api.KeylogStatus, error)
	UpdateKeylog(ctx context.Context, req api.KeylogUpdateRequest) (*api.KeylogStatus, error)
	ObserveCapabilities(ctx context.Context) (*api.ObserveCapabilities, error)
	ExportL7(ctx context.Context, req *api.L7ExportRequest, out io.Writer) error
}

// EventStream reads ObserveStreamEvents from an SSE stream.
type EventStream interface {
	Next() (api.ObserveStreamEvent, error)
	LastEventID() string
	Close() error
}

// ClientBackend adapts *apiclient.Client to Backend.
type ClientBackend struct {
	Client *apiclient.Client
}

func (b ClientBackend) StreamObserve(ctx context.Context, req api.ObserveStreamRequest, lastEventID string) (EventStream, error) {
	return b.Client.StreamObserveWithLastID(ctx, req, lastEventID)
}
func (b ClientBackend) QueryFlows(ctx context.Context, req api.FlowQueryRequest) (*api.FlowQueryResponse, error) {
	return b.Client.QueryFlows(ctx, req)
}
func (b ClientBackend) Flow(ctx context.Context, id string) (*api.FlowDetailResponse, error) {
	return b.Client.Flow(ctx, id)
}
func (b ClientBackend) ExplainFlow(ctx context.Context, id string, req *api.FlowExplainRequest) (*api.FlowExplainResponse, error) {
	return b.Client.ExplainFlow(ctx, id, req)
}
func (b ClientBackend) QueryL7(ctx context.Context, req api.L7QueryRequest) (*api.L7QueryResponse, error) {
	return b.Client.QueryL7(ctx, req)
}
func (b ClientBackend) L7Exchange(ctx context.Context, id string) (*api.L7ExchangeDetail, error) {
	return b.Client.L7Exchange(ctx, id)
}
func (b ClientBackend) L7Body(ctx context.Context, id string) (*api.L7BodyResponse, error) {
	return b.Client.L7Body(ctx, id)
}
func (b ClientBackend) QueryDNS(ctx context.Context, req api.DNSQueryRequest) (*api.DNSQueryResponse, error) {
	return b.Client.QueryDNS(ctx, req)
}
func (b ClientBackend) ObserveStats(ctx context.Context, req api.ObserveStatsRequest) (*api.ObserveStatsResponse, error) {
	return b.Client.ObserveStats(ctx, req)
}
func (b ClientBackend) InspectStatus(ctx context.Context) (*api.InspectStatus, error) {
	return b.Client.InspectStatus(ctx)
}
func (b ClientBackend) UpdateInspect(ctx context.Context, cfg api.InspectUpdateRequest) (*api.InspectStatus, error) {
	return b.Client.UpdateInspect(ctx, cfg)
}
func (b ClientBackend) KeylogStatus(ctx context.Context) (*api.KeylogStatus, error) {
	return b.Client.KeylogStatus(ctx)
}
func (b ClientBackend) UpdateKeylog(ctx context.Context, req api.KeylogUpdateRequest) (*api.KeylogStatus, error) {
	return b.Client.UpdateKeylog(ctx, req)
}
func (b ClientBackend) ObserveCapabilities(ctx context.Context) (*api.ObserveCapabilities, error) {
	return b.Client.ObserveCapabilities(ctx)
}
func (b ClientBackend) ExportL7(ctx context.Context, req *api.L7ExportRequest, out io.Writer) error {
	return b.Client.ExportL7(ctx, req, out)
}

// ActionKind tells the event loop what async side-effect a keypress requested.
type ActionKind uint8

const (
	ActionNone ActionKind = iota
	ActionQuit
	ActionResubscribe
	ActionLoadFlowDetail
	ActionLoadFlowExplain
	ActionLoadL7Detail
	ActionLoadL7Body
	ActionToggleInspect
	ActionToggleKeylog
	ActionInspectHost
	ActionExport
	ActionRefreshAll
)

// ExportSnapshot freezes the active view, filters, and local records at the
// exact moment the user confirms an export so subsequent tab switches or edits
// cannot race with or corrupt the in-flight export.
type ExportSnapshot struct {
	Path  string
	View  ViewMode
	Flows []api.FlowRecord
	L7Req *api.L7ExportRequest
	DNS   []api.DNSQueryRecord
	Stats *api.ObserveStatsResponse
}

// Action describes a requested async side effect from App.HandleKey.
type Action struct {
	Kind   ActionKind
	Target string
	Export *ExportSnapshot
}

var (
	sortFields = []string{"updated_at", "started_at", "bytes", "download_bytes", "upload_bytes", "duration_ms"}
	windows    = []string{"1m", "15m", "1h", "24h", "all"}
)

// App holds the full interactive state of the Moon TUI.
type App struct {
	cfg Config

	view         ViewMode
	split        SplitMode
	focus        FocusPane
	inputMode    InputMode
	streamState  StreamState
	requestError string

	// Data stores
	filterGen        uint64
	generation       uint32
	flows            []api.FlowRecord
	flowIndex        map[string]int
	windowStart      time.Time
	activeSnapshotAt time.Time
	liveFlowAt       map[string]time.Time
	removedFlows     map[string]time.Time
	l7               recentRows[api.L7Exchange]
	dns              recentRows[api.DNSQueryRecord]
	stats            *api.ObserveStatsResponse
	inspectSt        *api.InspectStatus
	keylogSt         *api.KeylogStatus
	capabilities     *api.ObserveCapabilities

	// Pause queue
	paused        bool
	pausedEvents  []api.ObserveStreamEvent
	pausedDropped uint64
	droppedTotal  uint64

	// Selection & scrolling per view
	flowSel    int
	flowScroll int
	l7Sel      int
	l7Scroll   int
	dnsSel     int
	dnsScroll  int
	statsTab   int
	autoFollow bool

	// Filters & sorting
	baseFlowFilter  api.FlowFilter
	l7Filter        api.L7Filter
	baseDNSFilter   api.DNSFilter
	flowQuickFilter string
	l7QuickFilter   string
	dnsQuickFilter  string
	exprFilter      string
	activeOnly      bool
	mitmOnly        bool
	inboundOnly     bool
	sortBy          string
	order           string
	window          string

	// Prompt editor
	inputBuf     []rune
	inputCursor  int
	filterHist   []string
	histPos      int
	promptLabel  string
	promptError  string
	exportBodies bool

	// Inspector state
	inspFlowID  string
	inspFlow    *api.FlowDetailResponse
	inspExplain *api.FlowExplainResponse
	inspL7ID    string
	inspL7      *api.L7ExchangeDetail
	inspBody    *api.L7BodyResponse
	inspTab     int
	inspScroll  int
	inspLoading bool
	inspErr     string

	// Toast / status notification
	toast     string
	toastWarn bool
	toastExp  time.Time

	lastListRows int
}

// NewApp constructs a new Moon TUI state machine.
func NewApp(cfg Config) *App {
	win := cmp.Or(cfg.Window, "15m")
	sortBy := cmp.Or(cfg.SortBy, "updated_at")
	order := cmp.Or(cfg.Order, "desc")
	a := &App{
		cfg:            cfg,
		view:           cfg.InitialView,
		split:          SplitNone,
		focus:          FocusList,
		streamState:    StreamConnecting,
		filterGen:      1,
		flowIndex:      make(map[string]int),
		liveFlowAt:     make(map[string]time.Time),
		removedFlows:   make(map[string]time.Time),
		l7:             newRecentRows(maxBufferedL7, func(row api.L7Exchange) string { return row.ID }, func(row api.L7Exchange) time.Time { return row.StartedAt }),
		dns:            newRecentRows(maxBufferedDNS, func(row api.DNSQueryRecord) string { return row.ID }, func(row api.DNSQueryRecord) time.Time { return row.Timestamp }),
		autoFollow:     true,
		baseFlowFilter: cfg.FlowFilter,
		l7Filter:       cfg.L7Filter,
		baseDNSFilter:  cfg.DNSFilter,
		exprFilter:     cfg.FlowFilter.Expr,
		activeOnly:     cfg.FlowFilter.ActiveOnly,
		mitmOnly:       cfg.FlowFilter.MITMOnly,
		sortBy:         sortBy,
		order:          order,
		window:         win,
		histPos:        -1,
		lastListRows:   20,
	}
	a.setHistoryWindows()
	return a
}

func (a *App) activeQuickFilter() string {
	switch a.view {
	case ViewL7:
		return a.l7QuickFilter
	case ViewDNS:
		return a.dnsQuickFilter
	default:
		return a.flowQuickFilter
	}
}

func (a *App) setActiveQuickFilter(val string) error {
	switch a.view {
	case ViewL7:
		f, err := ParseL7QuickFilter(val, a.cfg.L7Filter)
		if err != nil {
			return err
		}
		a.l7Filter = f
		a.l7QuickFilter = val
	case ViewDNS:
		a.dnsQuickFilter = val
	default:
		a.flowQuickFilter = val
	}
	return nil
}

// EffectiveFlowFilter builds the active server-side FlowFilter from base + interactive edits.
func (a *App) EffectiveFlowFilter() api.FlowFilter {
	base := a.baseFlowFilter
	base.Window = a.window
	base.ActiveOnly = a.activeOnly
	base.MITMOnly = a.mitmOnly
	base.Expr = a.exprFilter
	f := ParseQuickFilter(a.flowQuickFilter, base)
	if a.inboundOnly {
		f.Directions = []string{"inbound"}
	}
	return f
}

// EffectiveL7Filter builds the active server-side L7Filter.
func (a *App) EffectiveL7Filter() api.L7Filter {
	f := a.l7Filter
	f.Window = a.window
	return f
}

// EffectiveDNSFilter builds the active server-side DNSFilter.
func (a *App) EffectiveDNSFilter() api.DNSFilter {
	base := a.baseDNSFilter
	base.Window = a.window
	return ParseDNSQuickFilter(a.dnsQuickFilter, base)
}

// StreamRequest builds the multiplexed SSE ObserveStreamRequest for all TUI panels.
func (a *App) StreamRequest() api.ObserveStreamRequest {
	l7f := a.EffectiveL7Filter()
	dnsf := a.EffectiveDNSFilter()
	return api.ObserveStreamRequest{
		Channels:   []string{"flows", "l7", "dns", "stats", "keylog_status"},
		Filter:     a.EffectiveFlowFilter(),
		L7Filter:   &l7f,
		DNSFilter:  &dnsf,
		Window:     a.window,
		ThrottleMS: 150,
		BatchMS:    150,
		Snapshot:   true,
	}
}

// SetToast displays a transient status message in the bottom bar.
func (a *App) SetToast(msg string, warn bool) {
	a.toast = msg
	a.toastWarn = warn
	a.toastExp = time.Now().Add(3500 * time.Millisecond)
}

// SetStreamState updates the live stream indicator.
func (a *App) SetStreamState(st StreamState) {
	if a.paused && st == StreamLive {
		a.streamState = StreamPaused
		return
	}
	a.streamState = st
}

func liveEventTime(evTS, recTS time.Time) time.Time {
	if !evTS.IsZero() && !recTS.IsZero() {
		if evTS.After(recTS) {
			return evTS
		}
		return recTS
	}
	if !evTS.IsZero() {
		return evTS
	}
	return recTS
}

func (a *App) isFlowRemovedForSnapshot(id string, recTS, snapTS time.Time) bool {
	remTS, removed := a.removedFlows[id]
	if !removed {
		return false
	}
	if remTS.IsZero() {
		return true
	}
	if !recTS.IsZero() && recTS.After(remTS) {
		return false
	}
	if !snapTS.IsZero() && snapTS.After(remTS) && recTS.IsZero() {
		return false
	}
	return true
}

func preferExistingFlow(existing, snap api.FlowRecord, isLive bool, liveTS, snapTS time.Time) bool {
	if existing.UpdatedAt.After(snap.UpdatedAt) {
		return true
	}
	if snap.UpdatedAt.After(existing.UpdatedAt) {
		return false
	}
	if existing.State == "closed" && snap.State != "closed" {
		return true
	}
	if isLive && !snapTS.IsZero() && (liveTS.IsZero() || liveTS.After(snapTS)) {
		return true
	}
	return false
}

// ApplyFlowQuery merges a REST flow snapshot using resp.ObservedAt so newer
// live SSE updates and deletions from the same generation are preserved.
func (a *App) ApplyFlowQuery(resp *api.FlowQueryResponse) {
	if resp == nil {
		return
	}
	if resp.Generation != 0 {
		a.generation = resp.Generation
	}
	snapTS := resp.ObservedAt
	a.advanceWindow(snapTS)
	olderThanSnapshot := !a.activeSnapshotAt.IsZero() && !snapTS.After(a.activeSnapshotAt)
	merged := make(map[string]api.FlowRecord, len(resp.Flows)+len(a.flows))
	for _, f := range resp.Flows {
		// The current index already reflects the complete SSE snapshot and subsequent events.
		if f.State == "active" && olderThanSnapshot {
			continue
		}
		if a.isFlowRemovedForSnapshot(f.ID, f.UpdatedAt, snapTS) {
			continue
		}
		merged[f.ID] = f
	}
	for _, existing := range a.flows {
		liveTS, isLive := a.liveFlowAt[existing.ID]
		if snapFlow, inSnap := merged[existing.ID]; inSnap {
			if preferExistingFlow(existing, snapFlow, isLive, liveTS, snapTS) {
				merged[existing.ID] = existing
			}
			continue
		}
		if olderThanSnapshot || (existing.State == "active" && resp.NextCursor != "") {
			merged[existing.ID] = existing
			continue
		}
		if snapTS.IsZero() {
			if isLive {
				merged[existing.ID] = existing
			}
			continue
		}
		if existing.UpdatedAt.After(snapTS) || (isLive && (liveTS.IsZero() || liveTS.After(snapTS))) {
			merged[existing.ID] = existing
		}
	}

	selected := a.selectedFlowID()
	a.flows = slices.Collect(maps.Values(merged))
	a.sortFlows(selected)
	a.clampSelection()
}

// ApplyL7Query merges a REST L7 snapshot using resp.ObservedAt so newer live
// SSE exchanges from the same generation are not wiped by a late query.
func (a *App) ApplyL7Query(resp *api.L7QueryResponse) {
	if resp == nil {
		return
	}
	a.advanceWindow(resp.ObservedAt)
	a.l7.merge(resp.Exchanges, resp.ObservedAt, &a.l7Sel, a.followNewest(ViewL7))
	a.clampSelection()
}

// ApplyDNSQuery merges a REST DNS snapshot using resp.ObservedAt so newer live
// SSE queries from the same generation are not wiped by a late query.
func (a *App) ApplyDNSQuery(resp *api.DNSQueryResponse) {
	if resp == nil {
		return
	}
	a.advanceWindow(resp.ObservedAt)
	a.dns.merge(resp.Queries, resp.ObservedAt, &a.dnsSel, a.followNewest(ViewDNS))
	a.clampSelection()
}

// ApplyStats updates the current stats snapshot, ignoring older late snapshots.
func (a *App) ApplyStats(resp *api.ObserveStatsResponse) {
	if resp == nil {
		return
	}
	if a.stats != nil && !a.stats.ObservedAt.IsZero() && !resp.ObservedAt.IsZero() && resp.ObservedAt.Before(a.stats.ObservedAt) {
		return
	}
	a.stats = resp
	if !a.paused {
		a.advanceWindow(resp.ObservedAt)
		a.clampSelection()
	}
	if resp.Generation != 0 {
		a.generation = resp.Generation
	}
}

// ApplyInspectStatus updates cached MITM L7 inspect status.
func (a *App) ApplyInspectStatus(st *api.InspectStatus) {
	if st != nil {
		a.inspectSt = st
	}
}

// ApplyKeylogStatus updates cached TLS keylog status.
func (a *App) ApplyKeylogStatus(st *api.KeylogStatus) {
	if st != nil {
		a.keylogSt = st
	}
}

// ApplyCapabilities updates cached daemon capabilities.
func (a *App) ApplyCapabilities(caps *api.ObserveCapabilities) {
	if caps != nil {
		a.capabilities = caps
		if caps.Generation != 0 {
			a.generation = caps.Generation
		}
	}
}

// ApplyFlowDetail updates the inspector with a fetched FlowDetailResponse.
func (a *App) ApplyFlowDetail(id string, detail *api.FlowDetailResponse, err error) {
	if a.inspFlowID != id {
		return
	}
	a.inspLoading = false
	if err != nil {
		a.inspErr = err.Error()
		return
	}
	a.inspErr = ""
	a.inspFlow = detail
}

// ApplyFlowExplain updates the inspector with a fetched FlowExplainResponse.
func (a *App) ApplyFlowExplain(id string, explain *api.FlowExplainResponse, err error) {
	if a.inspFlowID != id {
		return
	}
	a.inspLoading = false
	if err != nil {
		a.SetToast("Explain failed: "+err.Error(), true)
		return
	}
	a.inspExplain = explain
	a.inspTab = 1 // Jump to Network & Rule tab to show result immediately.
	a.SetToast("Loaded live routing explain for "+id, false)
}

// ApplyL7Detail updates the inspector with a fetched L7ExchangeDetail.
func (a *App) ApplyL7Detail(id string, detail *api.L7ExchangeDetail, err error) {
	if a.inspL7ID != id {
		return
	}
	a.inspLoading = false
	if err != nil {
		a.inspErr = err.Error()
		return
	}
	a.inspErr = ""
	a.inspL7 = detail
}

// ApplyL7Body updates the inspector with a fetched L7BodyResponse.
func (a *App) ApplyL7Body(id string, body *api.L7BodyResponse, err error) {
	if a.inspL7ID != id {
		return
	}
	a.inspLoading = false
	if err != nil {
		a.SetToast("Body fetch failed: "+err.Error(), true)
		return
	}
	a.inspBody = body
	a.SetToast("Loaded captured bodies for "+id, false)
}

// FilterGen returns the current filter/stream generation ID.
func (a *App) FilterGen() uint64 { return a.filterGen }

// NextFilterGen advances the filter generation ID and resets buffered tables,
// live/tombstone tracking, and pause queues from previous generations.
func (a *App) NextFilterGen() uint64 {
	a.filterGen++
	a.windowStart, a.activeSnapshotAt = time.Time{}, time.Time{}
	a.closeInspector()
	a.requestError = ""
	a.flows = nil
	clear(a.flowIndex)
	clear(a.liveFlowAt)
	clear(a.removedFlows)
	a.l7.reset(nil)
	a.dns.reset(nil)
	a.setHistoryWindows()
	a.stats = nil
	a.pausedEvents = nil
	a.pausedDropped = 0
	a.clampSelection()
	return a.filterGen
}

// AcceptGen reports whether gen matches the active filter generation (0 = untagged).
func (a *App) AcceptGen(gen uint64) bool {
	return gen == 0 || gen == a.filterGen
}

// SetStreamStateForGen updates stream state only if gen matches the active filter generation.
func (a *App) SetStreamStateForGen(gen uint64, st StreamState) bool {
	if !a.AcceptGen(gen) {
		return false
	}
	a.SetStreamState(st)
	return true
}

// ApplyStreamEventForGen applies an SSE event only if gen matches the active filter generation.
func (a *App) ApplyStreamEventForGen(gen uint64, ev api.ObserveStreamEvent) bool {
	if !a.AcceptGen(gen) {
		return false
	}
	a.ApplyStreamEvent(ev)
	return true
}

// ApplyStreamEvent ingests an SSE event (or buffers it while paused).
func (a *App) ApplyStreamEvent(ev api.ObserveStreamEvent) {
	if a.paused {
		// Always update status indicators even while paused.
		if ev.Type == "keylog_status" && ev.KeylogStatus != nil {
			a.keylogSt = ev.KeylogStatus
			return
		}
		if len(a.pausedEvents) < maxPausedEvents {
			a.pausedEvents = append(a.pausedEvents, ev)
		} else {
			a.pausedDropped++
		}
		return
	}
	a.applyEventNow(ev)
}

func (a *App) applyEventNow(ev api.ObserveStreamEvent) {
	if ev.Generation != 0 {
		a.generation = ev.Generation
	}
	switch ev.Type {
	case "flow_open", "flow_update", "flow_close":
		if ev.Flow != nil {
			a.markFlowLive(ev.Flow.ID, liveEventTime(ev.Timestamp, ev.Flow.UpdatedAt))
			a.upsertFlow(*ev.Flow)
			a.sortFlows(a.selectedFlowID())
		}
	case "flow_snapshot":
		if !a.activeSnapshotAt.IsZero() && ev.Timestamp.Before(a.activeSnapshotAt) {
			return
		}
		a.advanceWindow(ev.Timestamp)
		selected := a.selectedFlowID()
		snapIDs := make(map[string]struct{}, len(ev.Flows))
		for _, f := range ev.Flows {
			if a.isFlowRemovedForSnapshot(f.ID, f.UpdatedAt, ev.Timestamp) {
				continue
			}
			snapIDs[f.ID] = struct{}{}
			if idx, ok := a.flowIndex[f.ID]; ok && idx < len(a.flows) && a.flows[idx].ID == f.ID {
				// Preserve newer live updates that arrived after this snapshot record.
				liveTS, isLive := a.liveFlowAt[f.ID]
				if preferExistingFlow(a.flows[idx], f, isLive, liveTS, ev.Timestamp) {
					continue
				}
				a.flows[idx] = f
				continue
			}
			a.flows = append(a.flows, f)
		}
		if ev.ActiveComplete {
			a.activeSnapshotAt = ev.Timestamp
			a.flows = slices.DeleteFunc(a.flows, func(f api.FlowRecord) bool {
				if f.State != "active" {
					return false
				}
				if _, inSnap := snapIDs[f.ID]; inSnap {
					return false
				}
				// Preserve active flows whose updates are strictly newer than the snapshot.
				if !ev.Timestamp.IsZero() {
					if f.UpdatedAt.After(ev.Timestamp) {
						return false
					}
					if liveTS, ok := a.liveFlowAt[f.ID]; ok && liveTS.After(ev.Timestamp) {
						return false
					}
				}
				return true
			})
		}
		a.sortFlows(selected)
	case "flow_batch":
		selected := a.selectedFlowID()
		for _, f := range ev.Flows {
			a.markFlowLive(f.ID, liveEventTime(ev.Timestamp, f.UpdatedAt))
			a.upsertFlow(f)
		}
		for _, id := range ev.RemovedFlowIDs {
			a.markFlowRemoved(id, ev.Timestamp)
			delete(a.flowIndex, id)
		}
		if len(ev.RemovedFlowIDs) > 0 {
			a.flows = slices.DeleteFunc(a.flows, func(f api.FlowRecord) bool {
				_, keep := a.flowIndex[f.ID]
				return !keep
			})
		}
		a.sortFlows(selected)
	case "flow_remove":
		if ev.FlowID != "" {
			a.markFlowRemoved(ev.FlowID, ev.Timestamp)
			if idx, ok := a.flowIndex[ev.FlowID]; ok {
				selected := a.selectedFlowID()
				a.flows = slices.Delete(a.flows, idx, idx+1)
				a.rebuildFlowIndex(selected)
			}
		}
	case "l7":
		if ev.L7 != nil {
			if a.l7.put(*ev.L7, ev.Timestamp) && !a.followNewest(ViewL7) {
				a.l7Sel++
			}
		}
	case "dns":
		if ev.DNS != nil {
			if a.dns.put(*ev.DNS, ev.Timestamp) && !a.followNewest(ViewDNS) {
				a.dnsSel++
			}
		}
	case "stats":
		if ev.Stats != nil {
			a.ApplyStats(ev.Stats)
		}
	case "keylog_status":
		if ev.KeylogStatus != nil {
			a.keylogSt = ev.KeylogStatus
		}
	case "reload":
		a.SetToast(fmt.Sprintf("Daemon reloaded (gen %d)", ev.Generation), false)
	case "dropped":
		a.droppedTotal += ev.Dropped
		a.SetToast(fmt.Sprintf("Stream dropped %d events under load", ev.Dropped), true)
	}
	a.clampSelection()
}

func (a *App) markFlowLive(id string, at time.Time) {
	delete(a.removedFlows, id)
	if prev, ok := a.liveFlowAt[id]; ok && !prev.IsZero() && (at.IsZero() || prev.After(at)) {
		return
	}
	a.liveFlowAt[id] = at
}

func (a *App) markFlowRemoved(id string, at time.Time) {
	delete(a.liveFlowAt, id)
	if len(a.removedFlows) >= maxBufferedFlows {
		clear(a.removedFlows)
	}
	a.removedFlows[id] = at
}

func (a *App) upsertFlow(f api.FlowRecord) {
	if idx, ok := a.flowIndex[f.ID]; ok && idx < len(a.flows) && a.flows[idx].ID == f.ID {
		a.flows[idx] = f
		return
	}
	a.flowIndex[f.ID] = len(a.flows)
	a.flows = append(a.flows, f)
}

func (a *App) followNewest(view ViewMode) bool {
	return a.autoFollow && (a.split == SplitNone || a.view != view)
}

func (a *App) selectedFlowID() string {
	if !a.followNewest(ViewFlows) && a.flowSel >= 0 && a.flowSel < len(a.flows) {
		return a.flows[a.flowSel].ID
	}
	return ""
}

// Reconcile late REST pages and SSE updates against the newest server snapshot.
func (a *App) advanceWindow(at time.Time) {
	if at.IsZero() {
		return
	}
	_, duration, _, _, _ := api.NormalizeObserveWindow(a.window)
	if start := at.Add(-duration); duration > 0 && start.After(a.windowStart) {
		a.windowStart = start
		a.setHistoryWindows()
	}
}

func (a *App) setHistoryWindows() {
	since := func(start, end time.Time) time.Time {
		if start.IsZero() && end.IsZero() {
			return a.windowStart
		}
		return start
	}
	a.l7.setWindow(since(a.l7Filter.Since, a.l7Filter.Until), a.l7Filter.Until, &a.l7Sel, a.followNewest(ViewL7))
	a.dns.setWindow(since(a.baseDNSFilter.Since, a.baseDNSFilter.Until), a.baseDNSFilter.Until, &a.dnsSel, a.followNewest(ViewDNS))
}

func (a *App) sortFlows(selectedID string) {
	if !a.windowStart.IsZero() && a.baseFlowFilter.Since.IsZero() && a.baseFlowFilter.Until.IsZero() {
		a.flows = slices.DeleteFunc(a.flows, func(f api.FlowRecord) bool {
			last := cmp.Or(f.UpdatedAt, f.StartedAt)
			return f.State != "active" && !last.IsZero() && last.Before(a.windowStart)
		})
	}
	desc := a.order != "asc"
	slices.SortStableFunc(a.flows, func(x, y api.FlowRecord) int {
		var c int
		switch a.sortBy {
		case "started_at":
			c = x.StartedAt.Compare(y.StartedAt)
		case "bytes":
			c = cmp.Compare(x.UploadBytes+x.DownloadBytes, y.UploadBytes+y.DownloadBytes)
		case "upload_bytes":
			c = cmp.Compare(x.UploadBytes, y.UploadBytes)
		case "download_bytes":
			c = cmp.Compare(x.DownloadBytes, y.DownloadBytes)
		case "duration_ms":
			c = cmp.Compare(x.DurationMS, y.DurationMS)
		default:
			c = x.UpdatedAt.Compare(y.UpdatedAt)
		}
		if c == 0 {
			c = cmp.Compare(x.FlowID, y.FlowID)
		}
		if desc {
			return -c
		}
		return c
	})
	if len(a.flows) > maxBufferedFlows {
		a.flows = a.flows[:maxBufferedFlows]
	}
	a.rebuildFlowIndex(selectedID)
}

func (a *App) rebuildFlowIndex(selectedID string) {
	clear(a.flowIndex)
	for i, f := range a.flows {
		a.flowIndex[f.ID] = i
	}
	if idx, ok := a.flowIndex[selectedID]; selectedID != "" && ok {
		a.flowSel = idx
	} else if a.followNewest(ViewFlows) {
		a.flowSel, a.flowScroll = 0, 0
	}
	for id := range a.liveFlowAt {
		if _, ok := a.flowIndex[id]; !ok {
			delete(a.liveFlowAt, id)
		}
	}
}

func (a *App) currentListLen() int {
	switch a.view {
	case ViewFlows:
		return len(a.flows)
	case ViewL7:
		return len(a.l7.rows)
	case ViewDNS:
		return len(a.dns.rows)
	default:
		return 0
	}
}

func (a *App) selectedPtr() (*int, *int) {
	switch a.view {
	case ViewFlows:
		return &a.flowSel, &a.flowScroll
	case ViewL7:
		return &a.l7Sel, &a.l7Scroll
	case ViewDNS:
		return &a.dnsSel, &a.dnsScroll
	default:
		return nil, nil
	}
}

func (a *App) clampSelection() {
	if a.inspFlowID != "" || a.inspL7ID != "" {
		_, flowVisible := a.flowIndex[a.inspFlowID]
		_, exchangeVisible := a.l7.slots[a.inspL7ID]
		if !flowVisible && !exchangeVisible {
			a.closeInspector()
		}
	}
	n := a.currentListLen()
	sel, scroll := a.selectedPtr()
	if sel == nil {
		return
	}
	if n == 0 {
		a.closeInspector()
		*sel, *scroll = 0, 0
		return
	}
	*sel = min(max(*sel, 0), n-1)
	page := max(a.lastListRows, 1)
	if *sel < *scroll {
		*scroll = *sel
	} else if *sel >= *scroll+page {
		*scroll = *sel - page + 1
	}
	maxScroll := max(0, n-page)
	*scroll = min(max(*scroll, 0), maxScroll)
}

// HandleKey processes one keyboard event and returns an optional async Action.
func (a *App) HandleKey(ev KeyEvent) Action {
	if ev.Key == KeyCtrlC {
		return Action{Kind: ActionQuit}
	}
	switch a.inputMode {
	case InputHelp:
		if ev.Key == KeyEsc || ev.Key == KeyEnter || (ev.Key == KeyRune && (ev.Rune == '?' || ev.Rune == 'q')) {
			a.inputMode = InputNormal
		}
		return Action{}
	case InputQuickFilter, InputExprFilter, InputExportPrompt:
		return a.handlePromptKey(ev)
	}

	// Normal mode
	switch ev.Key {
	case KeyEsc:
		if a.split != SplitNone {
			a.closeInspector()
			return Action{}
		}
		return Action{}
	case KeyTab, KeyBackTab:
		if a.split != SplitNone {
			if a.focus == FocusList {
				a.focus = FocusInspector
			} else {
				a.focus = FocusList
			}
		}
		return Action{}
	case KeyEnter:
		return a.openInspector()
	case KeyUp:
		return a.moveCursor(-1)
	case KeyDown:
		return a.moveCursor(1)
	case KeyPgUp, KeyCtrlU:
		return a.moveCursor(-max(a.lastListRows/2, 5))
	case KeyPgDn, KeyCtrlD:
		return a.moveCursor(max(a.lastListRows/2, 5))
	case KeyHome:
		return a.jumpTop()
	case KeyEnd:
		return a.jumpBottom()
	case KeyLeft:
		if a.split != SplitNone {
			a.inspTab = (a.inspTab + 3) % 4
			a.inspScroll = 0
		}
		return Action{}
	case KeyRight:
		if a.split != SplitNone {
			a.inspTab = (a.inspTab + 1) % 4
			a.inspScroll = 0
		}
		return Action{}
	case KeyCtrlL:
		return Action{Kind: ActionRefreshAll}
	case KeyRune:
		return a.handleNormalRune(ev.Rune)
	}
	return Action{}
}

func (a *App) handleNormalRune(r rune) Action {
	switch r {
	case 'q':
		return Action{Kind: ActionQuit}
	case '?':
		a.inputMode = InputHelp
		return Action{}
	case '1':
		return a.switchView(ViewFlows)
	case '2':
		return a.switchView(ViewL7)
	case '3':
		return a.switchView(ViewDNS)
	case '4':
		return a.switchView(ViewStats)
	case 'j':
		return a.moveCursor(1)
	case 'k':
		return a.moveCursor(-1)
	case 'g':
		return a.jumpTop()
	case 'G':
		return a.jumpBottom()
	case 'h', '[':
		if a.split != SplitNone {
			a.inspTab = (a.inspTab + 3) % 4
			a.inspScroll = 0
		} else if a.view == ViewStats {
			a.statsTab = (a.statsTab + 5) % 6
		}
		return Action{}
	case 'l', ']':
		if a.split != SplitNone {
			a.inspTab = (a.inspTab + 1) % 4
			a.inspScroll = 0
		} else if a.view == ViewStats {
			a.statsTab = (a.statsTab + 1) % 6
		}
		return Action{}
	case 'v':
		switch a.split {
		case SplitNone:
			return a.openInspector()
		case SplitBottom:
			a.split = SplitRight
		case SplitRight:
			a.split = SplitFull
			a.focus = FocusInspector
		case SplitFull:
			a.split = SplitBottom
			a.focus = FocusList
		}
		return Action{}
	case '/':
		label := "Flows filter"
		switch a.view {
		case ViewL7:
			label = "L7 filter"
		case ViewDNS:
			label = "DNS filter"
		}
		a.startPrompt(InputQuickFilter, label, a.activeQuickFilter())
		return Action{}
	case 'f':
		if a.view == ViewL7 || a.view == ViewDNS {
			a.SetToast("Expr (-e) filter applies to Flows/Stats; use / for "+a.view.Name(), false)
			return Action{}
		}
		a.startPrompt(InputExprFilter, "Expr (-e)", a.exprFilter)
		return Action{}
	case 'c':
		switch a.view {
		case ViewL7:
			a.l7QuickFilter = ""
			a.l7Filter = a.cfg.L7Filter
		case ViewDNS:
			a.dnsQuickFilter = ""
		default:
			a.flowQuickFilter = ""
			a.exprFilter = ""
			a.activeOnly = false
			a.mitmOnly = false
			a.inboundOnly = false
		}
		a.SetToast("Cleared "+a.view.Name()+" filters", false)
		return Action{Kind: ActionResubscribe}
	case 'i':
		if a.view == ViewL7 || a.view == ViewDNS {
			a.SetToast("Inbound-only filter applies to Flows/Stats", false)
			return Action{}
		}
		a.inboundOnly = !a.inboundOnly
		state := "off"
		if a.inboundOnly {
			state = "on"
		}
		a.SetToast("Inbound-only filter: "+state, false)
		return Action{Kind: ActionResubscribe}
	case 'a':
		if a.view == ViewL7 || a.view == ViewDNS {
			a.SetToast("Active-only filter applies to Flows/Stats", false)
			return Action{}
		}
		a.activeOnly = !a.activeOnly
		state := "off"
		if a.activeOnly {
			state = "on"
		}
		a.SetToast("Active-only filter: "+state, false)
		return Action{Kind: ActionResubscribe}
	case 'm':
		if a.view == ViewL7 || a.view == ViewDNS {
			a.SetToast("MITM-only filter applies to Flows/Stats", false)
			return Action{}
		}
		a.mitmOnly = !a.mitmOnly
		state := "off"
		if a.mitmOnly {
			state = "on"
		}
		a.SetToast("MITM-only filter: "+state, false)
		return Action{Kind: ActionResubscribe}
	case 's':
		idx := slices.Index(sortFields, a.sortBy)
		a.sortBy = sortFields[(idx+1)%len(sortFields)]
		a.sortFlows(a.selectedFlowID())
		a.SetToast("Sort: "+a.sortBy+" ("+a.order+")", false)
		return Action{}
	case 'S':
		if a.order == "asc" {
			a.order = "desc"
		} else {
			a.order = "asc"
		}
		a.sortFlows(a.selectedFlowID())
		a.SetToast("Sort: "+a.sortBy+" ("+a.order+")", false)
		return Action{}
	case 'w':
		idx := slices.Index(windows, a.window)
		a.window = windows[(idx+1)%len(windows)]
		a.SetToast("Window: "+a.window, false)
		return Action{Kind: ActionResubscribe}
	case ' ', 'p':
		return a.togglePause()
	case 'x':
		switch a.view {
		case ViewFlows:
			a.flows = nil
			clear(a.flowIndex)
			clear(a.liveFlowAt)
			clear(a.removedFlows)
		case ViewL7:
			a.l7.reset(nil)
		case ViewDNS:
			a.dns.reset(nil)
		}
		a.clampSelection()
		a.closeInspector()
		a.SetToast("Cleared local "+a.view.Name()+" buffer", false)
		return Action{}
	case 'e':
		if f, ok := a.selectedFlow(); ok {
			a.openInspector()
			a.inspLoading = true
			return Action{Kind: ActionLoadFlowExplain, Target: f.ID}
		}
		return Action{}
	case 'b':
		if ex, ok := a.selectedL7(); ok {
			a.openInspector()
			a.inspLoading = true
			return Action{Kind: ActionLoadL7Body, Target: ex.ID}
		}
		return Action{}
	case 'I':
		return Action{Kind: ActionToggleInspect}
	case 'H':
		if f, ok := a.selectedFlow(); ok {
			host := cmp.Or(f.Domain, f.SNI, f.DestIP)
			if host != "" {
				return Action{Kind: ActionInspectHost, Target: host}
			}
		}
		return Action{}
	case 'K':
		return Action{Kind: ActionToggleKeylog}
	case 'W':
		a.exportBodies = false
		ts := time.Now().Format("20060102-150405")
		ext := "jsonl"
		prompt := "Export (.jsonl)"
		switch a.view {
		case ViewFlows:
			prompt = "Export (.jsonl/.csv)"
		case ViewL7:
			ext = "har"
			prompt = "Export (.har/.jsonl)"
		}
		defaultPath := fmt.Sprintf("moon-%s-%s.%s", strings.ToLower(strings.ReplaceAll(a.view.Name(), " ", "-")), ts, ext)
		a.startPrompt(InputExportPrompt, prompt, defaultPath)
		return Action{}
	case 'r':
		a.SetToast("Refreshing...", false)
		return Action{Kind: ActionRefreshAll}
	}
	return Action{}
}

func (a *App) switchView(v ViewMode) Action {
	if a.view == v {
		return Action{}
	}
	a.view = v
	a.focus = FocusList
	if v == ViewStats {
		a.closeInspector()
	}
	a.clampSelection()
	if a.split != SplitNone {
		return a.loadSelectedForInspector()
	}
	return Action{}
}

func (a *App) togglePause() Action {
	a.paused = !a.paused
	if a.paused {
		if a.streamState == StreamLive {
			a.streamState = StreamPaused
		}
		a.SetToast("Paused live updates (Space to resume)", false)
		return Action{}
	}
	queued := a.pausedEvents
	dropped := a.pausedDropped
	a.pausedEvents = nil
	a.pausedDropped = 0
	if dropped > 0 {
		a.streamState = StreamConnecting
		a.SetToast(
			fmt.Sprintf("Pause buffer overflowed (%d event(s) dropped, unrecoverable history gap); resyncing...", dropped),
			true,
		)
		return Action{Kind: ActionRefreshAll}
	}
	if a.streamState == StreamPaused {
		a.streamState = StreamLive
	}
	for _, ev := range queued {
		a.applyEventNow(ev)
	}
	a.SetToast(fmt.Sprintf("Resumed (%d queued events applied)", len(queued)), false)
	return Action{}
}

func (a *App) moveCursor(delta int) Action {
	if a.focus == FocusInspector && a.split != SplitNone {
		a.inspScroll = max(0, a.inspScroll+delta)
		return Action{}
	}
	sel, _ := a.selectedPtr()
	if sel == nil {
		return Action{}
	}
	n := a.currentListLen()
	if n == 0 {
		return Action{}
	}
	next := min(max(*sel+delta, 0), n-1)
	if next == *sel {
		return Action{}
	}
	*sel = next
	a.autoFollow = (*sel == 0)
	a.clampSelection()
	if a.split != SplitNone {
		return a.loadSelectedForInspector()
	}
	return Action{}
}

func (a *App) jumpTop() Action {
	if a.focus == FocusInspector && a.split != SplitNone {
		a.inspScroll = 0
		return Action{}
	}
	sel, scroll := a.selectedPtr()
	if sel == nil {
		return Action{}
	}
	*sel, *scroll = 0, 0
	a.autoFollow = true
	if a.split != SplitNone {
		return a.loadSelectedForInspector()
	}
	return Action{}
}

func (a *App) jumpBottom() Action {
	if a.focus == FocusInspector && a.split != SplitNone {
		a.inspScroll += 50
		return Action{}
	}
	sel, _ := a.selectedPtr()
	if sel == nil {
		return Action{}
	}
	n := a.currentListLen()
	if n == 0 {
		return Action{}
	}
	*sel = n - 1
	a.autoFollow = false
	a.clampSelection()
	if a.split != SplitNone {
		return a.loadSelectedForInspector()
	}
	return Action{}
}

func (a *App) openInspector() Action {
	if a.currentListLen() == 0 {
		return Action{}
	}
	if a.split == SplitNone {
		a.split = SplitBottom
	}
	a.inspScroll = 0
	return a.loadSelectedForInspector()
}

func (a *App) resetInspector(flowID, l7ID string) {
	a.inspFlowID, a.inspL7ID = flowID, l7ID
	a.inspFlow, a.inspExplain = nil, nil
	a.inspL7, a.inspBody = nil, nil
	a.inspErr, a.inspLoading = "", false
	a.inspScroll = 0
}

func (a *App) closeInspector() {
	a.split = SplitNone
	a.focus = FocusList
	a.resetInspector("", "")
}

func (a *App) loadSelectedForInspector() Action {
	if f, ok := a.selectedFlow(); ok {
		if a.inspFlowID != f.ID {
			a.resetInspector(f.ID, "")
		}
		if a.inspFlow == nil {
			a.inspLoading = true
			return Action{Kind: ActionLoadFlowDetail, Target: f.ID}
		}
	} else if ex, ok := a.selectedL7(); ok {
		if a.inspL7ID != ex.ID {
			a.resetInspector("", ex.ID)
		}
		if a.inspL7 == nil {
			a.inspLoading = true
			return Action{Kind: ActionLoadL7Detail, Target: ex.ID}
		}
	} else {
		a.resetInspector("", "")
	}
	return Action{}
}

func (a *App) selectedFlow() (api.FlowRecord, bool) {
	if a.view != ViewFlows || a.flowSel < 0 || a.flowSel >= len(a.flows) {
		return api.FlowRecord{}, false
	}
	return a.flows[a.flowSel], true
}

func (a *App) selectedL7() (api.L7Exchange, bool) {
	if a.view != ViewL7 || a.l7Sel < 0 || a.l7Sel >= len(a.l7.rows) {
		return api.L7Exchange{}, false
	}
	return a.l7.at(a.l7Sel), true
}

func (a *App) selectedDNS() (api.DNSQueryRecord, bool) {
	if a.dnsSel < 0 || a.dnsSel >= len(a.dns.rows) {
		return api.DNSQueryRecord{}, false
	}
	return a.dns.at(a.dnsSel), true
}

func (a *App) startPrompt(mode InputMode, label, initial string) {
	a.inputMode = mode
	a.promptLabel = label
	a.inputBuf = []rune(initial)
	a.inputCursor = len(a.inputBuf)
	a.histPos = len(a.filterHist)
}

func (a *App) handlePromptKey(ev KeyEvent) Action {
	a.promptError = ""
	switch ev.Key {
	case KeyEsc:
		a.inputMode = InputNormal
		return Action{}
	case KeyTab:
		if a.inputMode == InputExportPrompt && a.view == ViewL7 {
			a.exportBodies = !a.exportBodies
		}
	case KeyEnter:
		val := strings.TrimSpace(string(a.inputBuf))
		mode := a.inputMode
		if mode == InputQuickFilter {
			if err := a.setActiveQuickFilter(val); err != nil {
				a.promptError = err.Error()
				return Action{}
			}
		}
		a.inputMode = InputNormal
		if val != "" && mode != InputExportPrompt {
			if len(a.filterHist) == 0 || a.filterHist[len(a.filterHist)-1] != val {
				a.filterHist = append(a.filterHist, val)
				if len(a.filterHist) > maxFilterHistory {
					a.filterHist = a.filterHist[1:]
				}
			}
		}
		switch mode {
		case InputQuickFilter:
			a.SetToast("Applied "+a.view.Name()+" filter", false)
			return Action{Kind: ActionResubscribe}
		case InputExprFilter:
			a.exprFilter = val
			a.SetToast("Applied expression filter", false)
			return Action{Kind: ActionResubscribe}
		case InputExportPrompt:
			if val == "" {
				return Action{}
			}
			snap := a.snapshotExport(val)
			return Action{Kind: ActionExport, Target: val, Export: snap}
		}
		return Action{}
	case KeyBackspace:
		if a.inputCursor > 0 {
			a.inputBuf = slices.Delete(a.inputBuf, a.inputCursor-1, a.inputCursor)
			a.inputCursor--
		}
	case KeyDelete:
		if a.inputCursor < len(a.inputBuf) {
			a.inputBuf = slices.Delete(a.inputBuf, a.inputCursor, a.inputCursor+1)
		}
	case KeyLeft:
		if a.inputCursor > 0 {
			a.inputCursor--
		}
	case KeyRight:
		if a.inputCursor < len(a.inputBuf) {
			a.inputCursor++
		}
	case KeyHome, KeyCtrlA:
		a.inputCursor = 0
	case KeyEnd, KeyCtrlE:
		a.inputCursor = len(a.inputBuf)
	case KeyCtrlU:
		a.inputBuf = a.inputBuf[a.inputCursor:]
		a.inputCursor = 0
	case KeyCtrlW:
		if a.inputCursor > 0 {
			i := a.inputCursor
			for i > 0 && a.inputBuf[i-1] == ' ' {
				i--
			}
			for i > 0 && a.inputBuf[i-1] != ' ' {
				i--
			}
			a.inputBuf = slices.Delete(a.inputBuf, i, a.inputCursor)
			a.inputCursor = i
		}
	case KeyUp:
		if a.inputMode != InputExportPrompt && len(a.filterHist) > 0 && a.histPos > 0 {
			a.histPos--
			a.inputBuf = []rune(a.filterHist[a.histPos])
			a.inputCursor = len(a.inputBuf)
		}
	case KeyDown:
		if a.inputMode != InputExportPrompt && len(a.filterHist) > 0 {
			if a.histPos < len(a.filterHist)-1 {
				a.histPos++
				a.inputBuf = []rune(a.filterHist[a.histPos])
			} else {
				a.histPos = len(a.filterHist)
				a.inputBuf = nil
			}
			a.inputCursor = len(a.inputBuf)
		}
	case KeyRune:
		a.inputBuf = slices.Insert(a.inputBuf, a.inputCursor, ev.Rune)
		a.inputCursor++
	}
	return Action{}
}

func (a *App) snapshotExport(path string) *ExportSnapshot {
	snap := &ExportSnapshot{
		Path: path,
		View: a.view,
	}
	switch a.view {
	case ViewFlows:
		snap.Flows = slices.Clone(a.flows)
	case ViewL7:
		format := "har"
		if strings.HasSuffix(strings.ToLower(path), ".jsonl") {
			format = "jsonl"
		}
		ids := make([]string, len(a.l7.rows))
		for i := range ids {
			ids[i] = a.l7.at(i).ID
		}
		snap.L7Req = &api.L7ExportRequest{
			ExchangeIDs:   ids,
			IncludeBodies: a.exportBodies,
			Format:        format,
		}
	case ViewDNS:
		snap.DNS = make([]api.DNSQueryRecord, len(a.dns.rows))
		for i := range snap.DNS {
			snap.DNS[i] = a.dns.at(i)
		}
	case ViewStats:
		if a.stats != nil {
			cp := *a.stats
			snap.Stats = &cp
		}
	}
	return snap
}
