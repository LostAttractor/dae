// SPDX-License-Identifier: AGPL-3.0-only

package keylog

import (
	"bytes"
	"container/heap"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	defaultStreamBuffer     = 2048
	maxLiveBytesPerStream   = 1 << 20
	maxLiveBytesTotal       = 4 << 20
	maxReplayBytesPerStream = DefaultRingMaxBytes
	maxReplayBytesTotal     = 2 * maxReplayBytesPerStream
)

// StreamEventType classifies live events emitted by Manager.Subscribe.
type StreamEventType uint8

const (
	StreamEventLine StreamEventType = iota
	StreamEventStatus
	StreamEventDropped
)

const (
	DropReasonOverflow      = "overflow"
	DropReasonEvicted       = "evicted"
	DropReasonEpochMismatch = "epoch_mismatch"
)

// FormatCursor encodes an epoch-scoped keylog stream cursor ("<epoch>:<seq>").
// Returns "" when seq == 0 (control events never advance Last-Event-ID).
func FormatCursor(epoch string, seq uint64) string {
	if seq == 0 {
		return ""
	}
	if epoch == "" {
		return strconv.FormatUint(seq, 10)
	}
	return epoch + ":" + strconv.FormatUint(seq, 10)
}

// ParseCursor parses an epoch-scoped Last-Event-ID cursor ("<epoch>:<seq>").
// An empty or whitespace-only input returns ("", 0, nil).
func ParseCursor(raw string) (epoch string, seq uint64, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, nil
	}
	ep, seqStr, ok := strings.Cut(s, ":")
	if !ok || !isValidEpoch(ep) || seqStr == "" {
		return "", 0, fmt.Errorf("invalid keylog cursor %q (expected <epoch>:<seq>)", raw)
	}
	n, err := strconv.ParseUint(seqStr, 10, 64)
	if err != nil || n == 0 {
		return "", 0, fmt.Errorf("invalid keylog cursor %q (expected <epoch>:<seq>)", raw)
	}
	return ep, n, nil
}

func isValidEpoch(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// StreamEvent represents a single live keylog line, status update, or drop notice.
// For StreamEventLine, Line holds a freshly copied NSS keylog line without the
// trailing newline; callers should clear(ev.Line) once written.
// Non-line control events (StreamEventStatus, StreamEventDropped) always carry
// Seq == 0 so SSE Last-Event-ID only advances on delivered keylog lines.
type StreamEvent struct {
	Seq          uint64
	Epoch        string
	Type         StreamEventType
	Timestamp    time.Time
	Leg          Leg
	Meta         ConnMeta
	ClientRandom [32]byte
	Line         []byte
	Status       *Status
	Dropped      uint64
	Reason       string
}

// StreamFilter scopes a live keylog Subscription.
type StreamFilter struct {
	FlowID       uint64
	ConnID       string
	ClientRandom string
	Leg          Leg      // 0 matches all legs
	Hosts        []string // domain or *.domain (subdomains only)
	Backfill     bool
	Since        time.Time
	AfterEpoch   string // from Last-Event-ID (<epoch>:<seq>); mismatch triggers resync + full replay
	AfterSeq     uint64 // from Last-Event-ID: only deliver lines with seq > AfterSeq within matching epoch
	AutoEnable   bool   // acquire a stream-scoped capture lease released automatically on disconnect
	PurgeOnExit  bool   // with AutoEnable, clear the in-memory ring if releasing this lease disables capture
}

type compiledStreamFilter struct {
	flowID       uint64
	connID       string
	hasRandom    bool
	clientRandom [32]byte
	leg          Leg
	hosts        []streamHostFilter
	since        time.Time
	afterEpoch   string
	afterSeq     uint64
}

type streamHostFilter struct {
	domain         string
	subdomainsOnly bool
}

func compileStreamFilter(f StreamFilter) (compiledStreamFilter, error) {
	cf := compiledStreamFilter{
		flowID:     f.FlowID,
		connID:     strings.TrimSpace(f.ConnID),
		leg:        f.Leg,
		since:      f.Since,
		afterEpoch: strings.TrimSpace(f.AfterEpoch),
		afterSeq:   f.AfterSeq,
	}
	if raw := strings.TrimSpace(f.ClientRandom); raw != "" {
		cr, err := decodeClientRandomHex(raw)
		if err != nil {
			return compiledStreamFilter{}, fmt.Errorf("invalid client_random %q: %w", f.ClientRandom, err)
		}
		cf.hasRandom = true
		cf.clientRandom = cr
	}
	for _, raw := range f.Hosts {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		domain, wildcard := strings.CutPrefix(host, "*.")
		if !wildcard {
			domain = strings.TrimPrefix(domain, ".")
		}
		if domain == "" || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.ContainsAny(domain, "*?[]") {
			return compiledStreamFilter{}, fmt.Errorf("invalid keylog host %q: expected domain or *.domain", raw)
		}
		cf.hosts = append(cf.hosts, streamHostFilter{domain: domain, subdomainsOnly: wildcard})
	}
	return cf, nil
}

func (f *compiledStreamFilter) matches(leg Leg, meta ConnMeta, cr [32]byte, ts time.Time) bool {
	if f.hasRandom && cr != f.clientRandom {
		return false
	}
	if f.flowID != 0 && meta.FlowID != f.flowID {
		return false
	}
	if f.connID != "" && meta.ConnID != f.connID {
		return false
	}
	if f.leg != 0 && leg&f.leg == 0 {
		return false
	}
	if !f.since.IsZero() && !ts.IsZero() && ts.Before(f.since) {
		return false
	}
	if len(f.hosts) > 0 {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(meta.Host), "."))
		if host == "" {
			return false
		}
		matched := false
		for _, want := range f.hosts {
			if (!want.subdomainsOnly && host == want.domain) || strings.HasSuffix(host, "."+want.domain) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// Subscription delivers buffered and live NSS TLS keylog lines. A slow reader
// cannot stall handshakes. Close releases buffers and zeroes unread secrets.
type Subscription struct {
	mgr        *Manager
	id         uint64
	hasLease   bool
	filter     compiledStreamFilter
	ch         chan StreamEvent
	live       chan StreamEvent
	dropNotify chan struct{}
	dropped    atomic.Uint64
	liveBytes  atomic.Int64

	ctx      context.Context
	cancel   context.CancelFunc
	pumpDone chan struct{}
	stop     func() bool // initialized before publishing to Manager.subs
}

// Events returns the read-only event channel for this subscription.
func (s *Subscription) Events() <-chan StreamEvent {
	if s == nil {
		return nil
	}
	return s.ch
}

// Close unregisters the subscription, closes its channel, and zeroes any unread secret bytes.
func (s *Subscription) Close() {
	if s == nil {
		return
	}
	if s.stop != nil {
		s.stop()
	}
	s.mgr.unsubscribe(s)
	<-s.pumpDone
}

func zeroStreamEvent(ev *StreamEvent) {
	clear(ev.Line)
	ev.Line = nil
	clear(ev.ClientRandom[:])
}

func (s *Subscription) noteDrop() {
	s.dropped.Add(1)
	select {
	case s.dropNotify <- struct{}{}:
	default:
	}
}

// Producers hold mgr.mu. Removal under that same lock precedes stopping the
// pump, so no producer can acquire bytes or enqueue after the final drain.
func (s *Subscription) enqueueLive(ev StreamEvent) {
	if len(s.live) == cap(s.live) {
		if ev.Type == StreamEventLine {
			s.noteDrop()
		}
		return
	}
	if ev.Type == StreamEventLine {
		n := int64(len(ev.Line))
		if n+s.liveBytes.Load() > maxLiveBytesPerStream || n+s.mgr.liveBytes.Load() > maxLiveBytesTotal {
			s.noteDrop()
			return
		}
		s.liveBytes.Add(n)
		s.mgr.liveBytes.Add(n)
		ev.Line = bytes.Clone(ev.Line)
	}
	s.live <- ev // only the consumer can change the queue length here
}

func (s *Subscription) releaseLive(n int) {
	if n > 0 {
		s.liveBytes.Add(-int64(n))
		s.mgr.liveBytes.Add(-int64(n))
	}
}

// Each handshake has monotonically increasing sequences. A snapshot retains
// just one cursor per matching handshake, even when many lines share a key.
type replayHandshake struct {
	event  StreamEvent
	record *HandshakeRecord
	index  int
	seqs   []uint64
	lines  [][]byte // owned copies, or nil for on-demand replay under pressure
}

type replayHeap []*replayHandshake

func (h replayHeap) Len() int           { return len(h) }
func (h replayHeap) Less(i, j int) bool { return h[i].seqs[0] < h[j].seqs[0] }
func (h replayHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *replayHeap) Push(v any)        { *h = append(*h, v.(*replayHandshake)) }
func (h *replayHeap) Pop() any {
	i := len(*h) - 1
	record := (*h)[i]
	(*h)[i] = nil
	*h = (*h)[:i]
	return record
}

func (m *Manager) snapshotReplayLocked(filter *compiledStreamFilter, after uint64) replayHeap {
	var records replayHeap
	var size int64
	for rec := m.head; rec != nil; rec = rec.next {
		if !filter.matches(rec.Leg, rec.Meta, rec.ClientRandom, rec.UpdatedAt) {
			continue
		}
		i, found := slices.BinarySearch(rec.lineSeqs, after)
		if found {
			i++
		}
		if i == len(rec.Lines) {
			continue
		}
		records = append(records, &replayHandshake{
			event: StreamEvent{
				Epoch: m.epoch, Type: StreamEventLine, Timestamp: rec.UpdatedAt,
				Leg: rec.Leg, Meta: rec.Meta, ClientRandom: rec.ClientRandom,
			},
			record: rec, index: i, seqs: rec.lineSeqs[i:],
		})
		for _, line := range rec.Lines[i:] {
			size += int64(len(line) - 1) // validated NSS lines end in a newline
		}
	}
	if size > 0 && size <= maxReplayBytesPerStream && m.replayBudget.TryAcquire(size) {
		for _, r := range records {
			r.lines = make([][]byte, len(r.seqs))
			for i, raw := range r.record.Lines[r.index:] {
				r.lines[i] = bytes.Clone(raw[:len(raw)-1])
			}
			r.record = nil
		}
	}
	return records
}

// When a snapshot cannot fit, retain its sequence bounds and metadata. Copy
// each line only after its turn and byte reservation. Eviction or Clear may
// scrub a handshake while waiting; verify ownership again before copying.
func (r *replayHandshake) takeLine(s *Subscription) ([]byte, error) {
	if r.lines != nil {
		line := r.lines[0]
		r.lines[0] = nil
		r.lines = r.lines[1:]
		return line, nil
	}
	m := s.mgr
	m.mu.RLock()
	if len(r.record.Lines) == 0 {
		m.mu.RUnlock()
		return nil, nil
	}
	n := len(r.record.Lines[r.index]) - 1
	m.mu.RUnlock()
	if err := m.replayBudget.Acquire(s.ctx, int64(n)); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(r.record.Lines) == 0 {
		m.replayBudget.Release(int64(n))
		return nil, nil
	}
	return bytes.Clone(r.record.Lines[r.index][:n]), nil
}

func (s *Subscription) pump(initial []StreamEvent, replay replayHeap) {
	defer func() {
		var released int64
		for _, r := range replay {
			for _, line := range r.lines {
				clear(line)
				released += int64(len(line))
			}
		}
		s.mgr.replayBudget.Release(released)
		for {
			select {
			case ev := <-s.live:
				s.releaseLive(len(ev.Line))
				zeroStreamEvent(&ev)
			default:
				close(s.ch)
				close(s.pumpDone)
				return
			}
		}
	}()

	emit := func(ev StreamEvent) bool {
		select {
		case <-s.ctx.Done():
			zeroStreamEvent(&ev)
			return false
		case s.ch <- ev:
			return true
		}
	}
	for _, ev := range initial {
		if !emit(ev) {
			return
		}
	}

	// Merge the frozen ranges by sequence before draining any newer live line.
	heap.Init(&replay)
	var evicted uint64
	for len(replay) > 0 {
		r := replay[0]
		line, err := r.takeLine(s)
		if err != nil {
			return
		}
		ev := r.event
		ev.Seq, ev.Line = r.seqs[0], line
		r.index++
		r.seqs = r.seqs[1:]
		if len(r.seqs) == 0 {
			heap.Pop(&replay)
		} else {
			heap.Fix(&replay, 0)
		}
		if line == nil {
			evicted++
		}
		if evicted > 0 && (line != nil || len(replay) == 0) {
			if !emit(StreamEvent{Epoch: s.mgr.epoch, Type: StreamEventDropped,
				Timestamp: time.Now(), Dropped: evicted, Reason: DropReasonEvicted}) {
				clear(line)
				s.mgr.replayBudget.Release(int64(len(line)))
				return
			}
			evicted = 0
		}
		if line != nil {
			ok := emit(ev)
			s.mgr.replayBudget.Release(int64(len(line)))
			if !ok {
				return
			}
		}
	}

	flushDropped := func() bool {
		if n := s.dropped.Swap(0); n > 0 {
			return emit(StreamEvent{
				Epoch:     s.mgr.epoch,
				Type:      StreamEventDropped,
				Timestamp: time.Now(),
				Dropped:   n,
				Reason:    DropReasonOverflow,
			})
		}
		return true
	}

	// Phase 2: Deliver live events and immediate overflow drop notices.
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}
		if !flushDropped() {
			return
		}
		select {
		case <-s.ctx.Done():
			return
		case <-s.dropNotify:
			if !flushDropped() {
				return
			}
		case ev := <-s.live:
			if ev.Type == StreamEventLine {
				if !flushDropped() {
					s.releaseLive(len(ev.Line))
					zeroStreamEvent(&ev)
					return
				}
			}
			ok := emit(ev)
			s.releaseLive(len(ev.Line))
			if !ok {
				return
			}
		}
	}
}

// StatusVersion returns a monotonic counter incremented on every configuration,
// clear, stream count, or close transition.
func (m *Manager) StatusVersion() uint64 {
	if m == nil {
		return 0
	}
	return m.statusVersion.Load()
}

// ActiveStreams returns the number of currently open live keylog subscriptions.
func (m *Manager) ActiveStreams() int {
	if m == nil {
		return 0
	}
	return int(m.activeSubs.Load())
}

// Subscribe registers the live queue and snapshots matching history under the
// same lock. Slow consumers receive an overflow notice when their live queue
// fills. Replay waits for capacity and reports any intervening eviction.
func (m *Manager) Subscribe(ctx context.Context, filter StreamFilter) (*Subscription, error) {
	if m == nil {
		return nil, errors.New("keylog: nil manager")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cf, err := compileStreamFilter(filter)
	if err != nil {
		return nil, err
	}

	// Only unregistering the producer may stop the pump and drain its queue.
	pumpCtx, cancel := context.WithCancel(context.Background())
	sub := &Subscription{
		mgr:        m,
		id:         m.nextSubID.Add(1),
		hasLease:   filter.AutoEnable,
		filter:     cf,
		ch:         make(chan StreamEvent),
		live:       make(chan StreamEvent, defaultStreamBuffer),
		dropNotify: make(chan struct{}, 1),
		ctx:        pumpCtx, cancel: cancel,
		pumpDone: make(chan struct{}),
	}
	// Initialize sub.stop BEFORE acquiring m.mu / publishing to m.subs so
	// Manager.Close() and Subscription.Close() never race on sub.stop.
	sub.stop = context.AfterFunc(ctx, func() {
		m.unsubscribe(sub)
	})

	var (
		nextSink *secureRotatingSink
		ownsSink bool
	)
	if filter.AutoEnable {
		m.configMu.Lock()
		m.mu.RLock()
		closed, filePath := m.closed, m.baseCfg.FilePath
		m.mu.RUnlock()
		if !closed && filePath != "" {
			var sinkErr error
			nextSink, sinkErr = m.prepareFileSink(filePath, true)
			ownsSink = nextSink != nil && nextSink != m.sink
			if sinkErr != nil {
				m.mu.Lock()
				m.lastError = sinkErr.Error()
				m.mu.Unlock()
				m.configMu.Unlock()
				sub.stop()
				sub.cancel()
				close(sub.ch)
				close(sub.pumpDone)
				return nil, sinkErr
			}
		}
	}

	m.mu.Lock()
	if m.closed || ctx.Err() != nil {
		closed := m.closed
		m.mu.Unlock()
		if ownsSink {
			_ = nextSink.Close()
		}
		if filter.AutoEnable {
			m.configMu.Unlock()
		}
		sub.stop()
		sub.cancel()
		close(sub.ch)
		close(sub.pumpDone)
		if closed {
			return nil, errors.New("keylog: manager is closed")
		}
		return nil, ctx.Err()
	}

	now := time.Now()
	var fileDone <-chan error
	if filter.AutoEnable {
		if m.leases == nil {
			m.leases = make(map[uint64]streamLease)
		}
		m.leases[sub.id] = streamLease{
			legs:        cf.leg,
			purgeOnExit: filter.PurgeOnExit,
		}
		eff := m.effectiveConfigLocked(m.baseCfg)
		changed := eff.Enabled != m.cfg.Enabled || eff.Legs != m.cfg.Legs
		fileDone = m.updateFileSinkLocked(nextSink, eff)
		m.cfg = eff
		m.legs.Store(uint32(eff.Legs))
		m.enabled.Store(eff.Enabled)
		if changed {
			m.statusVersion.Add(1)
			m.broadcastStatusLocked(now)
		}
	}

	if m.subs == nil {
		m.subs = make(map[uint64]*Subscription)
	}
	m.subs[sub.id] = sub
	m.activeSubs.Add(1)
	m.statusVersion.Add(1)

	st := m.statusLocked()
	initial := make([]StreamEvent, 0, 2)
	// Control frames intentionally leave Seq == 0 so SSE Last-Event-ID is never
	// advanced past undelivered backfill lines.
	initial = append(initial, StreamEvent{
		Epoch:     m.epoch,
		Type:      StreamEventStatus,
		Timestamp: now,
		Status:    &st,
	})

	epochMismatch := cf.afterEpoch != "" && cf.afterEpoch != m.epoch
	effectiveAfterSeq := cf.afterSeq
	if epochMismatch {
		effectiveAfterSeq = 0
		initial = append(initial, StreamEvent{
			Epoch:     m.epoch,
			Type:      StreamEventDropped,
			Timestamp: now,
			Dropped:   1,
			Reason:    DropReasonEpochMismatch,
		})
	} else if effectiveAfterSeq > 0 && effectiveAfterSeq < m.evictedThrough {
		initial = append(initial, StreamEvent{
			Epoch:     m.epoch,
			Type:      StreamEventDropped,
			Timestamp: now,
			Dropped:   1,
			Reason:    DropReasonEvicted,
		})
	}

	var replay replayHeap
	if filter.Backfill || effectiveAfterSeq > 0 || epochMismatch {
		replay = m.snapshotReplayLocked(&cf, effectiveAfterSeq)
	}
	m.mu.Unlock()
	go sub.pump(initial, replay)
	if fileDone != nil {
		<-fileDone
	}
	if filter.AutoEnable {
		m.configMu.Unlock()
	}

	return sub, nil
}

func (m *Manager) unsubscribe(sub *Subscription) {
	if m == nil || sub == nil {
		return
	}
	if sub.hasLease {
		m.configMu.Lock()
		defer m.configMu.Unlock()
	}
	m.mu.Lock()
	var fileDone <-chan error
	_, existed := m.subs[sub.id]
	if existed {
		delete(m.subs, sub.id)
		m.activeSubs.Add(-1)
		m.statusVersion.Add(1)
		if sub.hasLease {
			lease, hadLease := m.leases[sub.id]
			delete(m.leases, sub.id)
			if hadLease && !m.closed {
				wasEnabled := m.cfg.Enabled
				eff := m.effectiveConfigLocked(m.baseCfg)
				fileDone = m.updateFileSinkLocked(m.sink, eff)
				m.cfg = eff
				m.legs.Store(uint32(eff.Legs))
				m.enabled.Store(eff.Enabled)
				if wasEnabled && !eff.Enabled && (lease.purgeOnExit || m.baseCfg.PurgeOnDisable) {
					m.clearLocked()
				}
				m.broadcastStatusLocked(time.Now())
			}
		}
	}
	m.mu.Unlock()
	if fileDone != nil {
		<-fileDone
	}
	sub.cancel()
}

func (m *Manager) broadcastLineLocked(seq uint64, leg Leg, meta ConnMeta, cr [32]byte, rawLine []byte, now time.Time) {
	if len(m.subs) == 0 {
		return
	}
	trimmed := bytes.TrimSuffix(rawLine, []byte{'\n'})
	for _, sub := range m.subs {
		if !sub.filter.matches(leg, meta, cr, now) {
			continue
		}
		sub.enqueueLive(StreamEvent{
			Seq:          seq,
			Epoch:        m.epoch,
			Type:         StreamEventLine,
			Timestamp:    now,
			Leg:          leg,
			Meta:         meta,
			ClientRandom: cr,
			Line:         trimmed,
		})
	}
}

func (m *Manager) broadcastStatusLocked(now time.Time) {
	if len(m.subs) == 0 {
		return
	}
	st := m.statusLocked()
	for _, sub := range m.subs {
		cp := st
		sub.enqueueLive(StreamEvent{
			Epoch:     m.epoch,
			Type:      StreamEventStatus,
			Timestamp: now,
			Status:    &cp,
		})
	}
}

// FormatClientRandomHex encodes a 32-byte TLS ClientRandom to lowercase hex.
func FormatClientRandomHex(cr [32]byte) string {
	return hex.EncodeToString(cr[:])
}
