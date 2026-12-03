// SPDX-License-Identifier: AGPL-3.0-only

// Package keylog provides a runtime-toggleable, security-hardened NSS TLS
// keylog manager with dual sinks: an optional 0600 rotating file sink and a
// bounded, indexed in-memory ring buffer with explicit secret zeroing.
package keylog

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"
)

// Leg identifies a TLS handshake capture point in dae.
type Leg uint32

const (
	LegMITMDownstream Leg = 1 << iota
	LegMITMUpstream
	LegProxyOutbound
	LegDNSUpstream
)

// DefaultLegs is the set of legs selected by the default configuration.
const DefaultLegs = LegMITMDownstream | LegMITMUpstream | LegProxyOutbound

// AllLegs enables every supported TLS keylog capture leg.
const AllLegs = LegMITMDownstream | LegMITMUpstream | LegProxyOutbound | LegDNSUpstream

const (
	DefaultMaxFileMB    = 32
	DefaultMaxBackups   = 2
	DefaultMaxAgeDays   = 1
	DefaultRingCapacity = 4096
	DefaultRingMaxBytes = 8 << 20 // 8 MiB
)

const exportHeader = "# dae keylog export\n"

// String returns the canonical name(s) of the leg bitmask.
func (l Leg) String() string {
	names := l.Names()
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ",")
}

// Names returns the canonical leg names set in l in deterministic order.
func (l Leg) Names() []string {
	var out []string
	if l&LegMITMDownstream != 0 {
		out = append(out, "mitm_downstream")
	}
	if l&LegMITMUpstream != 0 {
		out = append(out, "mitm_upstream")
	}
	if l&LegProxyOutbound != 0 {
		out = append(out, "proxy_outbound")
	}
	if l&LegDNSUpstream != 0 {
		out = append(out, "dns_upstream")
	}
	return out
}

// ParseLeg parses a single leg name (case-insensitive; underscores or hyphens).
func ParseLeg(name string) (Leg, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "mitm_downstream", "mitm-downstream":
		return LegMITMDownstream, true
	case "mitm_upstream", "mitm-upstream":
		return LegMITMUpstream, true
	case "proxy_outbound", "proxy-outbound":
		return LegProxyOutbound, true
	case "dns_upstream", "dns-upstream":
		return LegDNSUpstream, true
	case "all":
		return AllLegs, true
	default:
		return 0, false
	}
}

// ParseLegs parses a list of leg names into a combined Leg bitmask.
func ParseLegs(names []string) (Leg, error) {
	var mask Leg
	for _, name := range names {
		leg, ok := ParseLeg(name)
		if !ok {
			return 0, fmt.Errorf("unknown keylog leg %q", name)
		}
		mask |= leg
	}
	return mask, nil
}

// Config configures a Manager.
type Config struct {
	Enabled        bool
	Legs           Leg    // zero disables all capture points
	FilePath       string // optional; empty disables the file sink
	MaxFileMB      int    // rotation size in MiB; default 32
	MaxBackups     int    // rotated backups to retain; zero retains none
	MaxAgeDays     int    // rotated backup max age in days; zero disables age pruning
	RingCapacity   int    // max handshakes in memory; zero disables the ring
	RingMaxBytes   int64  // max secret bytes in memory; default 8 MiB
	PurgeOnDisable bool   // when true and Enabled is false, zero and clear the in-memory ring
}

func normalizeConfig(cfg Config) Config {
	cfg.Legs &= AllLegs
	if cfg.MaxFileMB <= 0 {
		cfg.MaxFileMB = DefaultMaxFileMB
	}
	cfg.MaxBackups = max(0, cfg.MaxBackups)
	cfg.MaxAgeDays = max(0, cfg.MaxAgeDays)
	cfg.RingCapacity = max(0, cfg.RingCapacity)
	if cfg.RingMaxBytes <= 0 {
		cfg.RingMaxBytes = DefaultRingMaxBytes
	}
	cfg.FilePath = strings.TrimSpace(cfg.FilePath)
	return cfg
}

// ConnMeta correlates TLS keylog lines with L3/L4/L7 flow metadata.
type ConnMeta struct {
	FlowID   uint64
	ConnID   string
	Host     string // SNI / target host
	Peer     string // remote address
	Outbound string // dialer / outbound name
}

// HandshakeRecord holds all NSS keylog lines captured for one TLS ClientRandom.
type HandshakeRecord struct {
	ClientRandom [32]byte
	Leg          Leg
	Meta         ConnMeta
	CreatedAt    time.Time
	UpdatedAt    time.Time
	Lines        [][]byte
	lineSeqs     []uint64 // append-only; streams can retain a sequence prefix across eviction

	prev *HandshakeRecord
	next *HandshakeRecord
}

// Status reports live configuration, ring usage, and diagnostics for a Manager.
type Status struct {
	Enabled        bool     `json:"enabled"`
	Legs           []string `json:"legs"`
	LegMask        Leg      `json:"-"`
	FilePath       string   `json:"file_path,omitempty"`
	FileActive     bool     `json:"file_active"`
	MaxFileMB      int      `json:"max_file_mb"`
	MaxBackups     int      `json:"max_backups"`
	MaxAgeDays     int      `json:"max_age_days"`
	RingCapacity   int      `json:"ring_capacity"`
	RingMaxBytes   int64    `json:"ring_max_bytes"`
	Handshakes     int      `json:"handshakes"`
	Lines          int      `json:"lines"`
	RingBytes      int64    `json:"ring_bytes"`
	HandshakesSeen uint64   `json:"handshakes_seen"` // Records admitted to the ring over the manager lifetime.
	TotalLines     uint64   `json:"total_lines"`
	DroppedInvalid uint64   `json:"dropped_invalid"`
	Evicted        uint64   `json:"evicted"`
	FileErrors     uint64   `json:"file_errors"`
	FileDropped    uint64   `json:"file_dropped"`
	ActiveStreams  int      `json:"active_streams"`
	ActiveLeases   int      `json:"active_leases,omitempty"`
	LastError      string   `json:"last_error,omitempty"`
}

type streamLease struct {
	legs        Leg
	purgeOnExit bool
}

func newManagerEpoch() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ExportFilter selects which captured handshakes to include in an NSS keylog export.
type ExportFilter struct {
	FlowID       uint64
	ConnID       string
	ClientRandom string // optional 64-char hex string
	Leg          Leg    // 0 matches all legs
	Since        time.Time
}

// Manager coordinates runtime-toggleable TLS keylogging across all capture legs.
// A nil *Manager is safe to query (always disabled).
type Manager struct {
	epoch         string
	enabled       atomic.Bool
	legs          atomic.Uint32
	ringCount     atomic.Int64
	activeSubs    atomic.Int32
	liveBytes     atomic.Int64
	replayBudget  *semaphore.Weighted
	nextSubID     atomic.Uint64
	statusVersion atomic.Uint64

	flowChangeSeq atomic.Uint64
	flowChanges   []uint64 // Recent membership transitions, indexed by sequence under mu.
	legWriters    [4]connWriter

	configMu       sync.Mutex
	mu             sync.RWMutex
	baseCfg        Config
	cfg            Config
	closed         bool
	sink           *secureRotatingSink
	fileQueue      chan fileJob
	fileWorkerDone chan struct{}
	head           *HandshakeRecord
	tail           *HandshakeRecord
	count          int
	lineCount      int
	ringBytes      int64
	nextSeq        uint64
	evictedThrough uint64
	byRandom       map[[32]byte]*HandshakeRecord
	byFlowID       map[uint64][]*HandshakeRecord
	byConnID       map[string][]*HandshakeRecord
	subs           map[uint64]*Subscription
	leases         map[uint64]streamLease
	handshakesSeen uint64
	totalLines     uint64
	droppedInvalid uint64
	evicted        uint64
	fileErrors     uint64
	fileDropped    uint64
	lastError      string
}

// New creates a disabled-by-default Manager with default ring and rotation limits.
func New() *Manager {
	cfg := normalizeConfig(Config{
		Legs:         DefaultLegs,
		MaxBackups:   DefaultMaxBackups,
		MaxAgeDays:   DefaultMaxAgeDays,
		RingCapacity: DefaultRingCapacity,
	})
	m := &Manager{
		replayBudget: semaphore.NewWeighted(maxReplayBytesTotal),
		epoch:        newManagerEpoch(),
		baseCfg:      cfg,
		cfg:          cfg,
		byRandom:     make(map[[32]byte]*HandshakeRecord),
		byFlowID:     make(map[uint64][]*HandshakeRecord),
		byConnID:     make(map[string][]*HandshakeRecord),
	}
	m.legWriters = [4]connWriter{
		{mgr: m, leg: LegMITMDownstream},
		{mgr: m, leg: LegMITMUpstream},
		{mgr: m, leg: LegProxyOutbound},
		{mgr: m, leg: LegDNSUpstream},
	}
	m.legs.Store(uint32(cfg.Legs))
	return m
}

// Epoch returns the process-unique generation identifier for this Manager's
// keylog sequence space.
func (m *Manager) Epoch() string {
	if m == nil {
		return ""
	}
	return m.epoch
}

// BaseConfig returns the persistent/admin base configuration without active
// ephemeral auto-enable stream leases overlaid.
func (m *Manager) BaseConfig() Config {
	if m == nil {
		return Config{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.baseCfg
}

func (m *Manager) effectiveConfigLocked(base Config) Config {
	eff := base
	if len(m.leases) == 0 {
		return eff
	}
	eff.Enabled = true
	for _, lease := range m.leases {
		if lease.legs != 0 {
			eff.Legs |= lease.legs
		}
	}
	if eff.Legs == 0 {
		eff.Legs = DefaultLegs
	}
	return eff
}

// NewManager creates a Manager and applies cfg immediately.
func NewManager(cfg Config) (*Manager, error) {
	m := New()
	if err := m.Configure(cfg); err != nil {
		return nil, err
	}
	return m, nil
}

// Enabled reports whether keylogging is currently active.
func (m *Manager) Enabled() bool {
	if m == nil {
		return false
	}
	return m.enabled.Load()
}

// LegEnabled reports whether keylogging is currently active for leg using only atomic loads.
func (m *Manager) LegEnabled(leg Leg) bool {
	if m == nil || leg == 0 {
		return false
	}
	return m.enabled.Load() && (m.legs.Load()&uint32(leg)) != 0
}

// Configure updates keylog settings atomically. When enabling with a FilePath,
// the file sink is validated (0700 parent dir, O_NOFOLLOW symlink rejection,
// 0600 permissions) before the configuration takes effect.
func (m *Manager) Configure(cfg Config) error {
	return m.configure(cfg, false)
}

// Disable revokes current stream capture leases as part of an explicit admin stop.
func (m *Manager) Disable(cfg Config) error {
	cfg.Enabled = false
	return m.configure(cfg, true)
}

func (m *Manager) configure(cfg Config, revokeLeases bool) error {
	prepared, err := m.prepareConfig(cfg, revokeLeases)
	if err != nil {
		return err
	}
	prepared.Commit()
	return nil
}

// PreparedConfig owns a validated settings update until Commit or Discard.
type PreparedConfig struct {
	manager      *Manager
	config       Config
	sink         *secureRotatingSink
	owns         bool
	revokeLeases bool
}

// PrepareConfig validates a file sink without changing active capture or retention.
// The caller must commit or discard a successful preparation.
func (m *Manager) PrepareConfig(cfg Config) (*PreparedConfig, error) {
	return m.prepareConfig(cfg, false)
}

func (m *Manager) prepareConfig(cfg Config, revokeLeases bool) (*PreparedConfig, error) {
	if m == nil {
		return nil, errors.New("keylog: nil manager")
	}
	next := normalizeConfig(cfg)
	m.configMu.Lock()
	m.mu.RLock()
	closed := m.closed
	effective := next
	if !revokeLeases {
		effective = m.effectiveConfigLocked(next)
	}
	m.mu.RUnlock()
	if closed {
		m.configMu.Unlock()
		return nil, errors.New("keylog: manager is closed")
	}

	active := effective.Enabled && effective.Legs != 0
	sink, err := m.prepareFileSink(next.FilePath, active)
	if err != nil {
		m.mu.Lock()
		m.lastError = err.Error()
		m.mu.Unlock()
		m.configMu.Unlock()
		return nil, err
	}
	return &PreparedConfig{manager: m, config: next, sink: sink, owns: sink != m.sink, revokeLeases: revokeLeases}, nil
}

func (p *PreparedConfig) Commit() {
	if p == nil || p.manager == nil {
		return
	}
	m, next := p.manager, p.config
	m.mu.Lock()
	m.baseCfg = next
	purge := next.PurgeOnDisable
	if p.revokeLeases {
		for _, lease := range m.leases {
			purge = purge || lease.purgeOnExit
		}
		clear(m.leases)
	}
	effective := m.effectiveConfigLocked(next)
	done := m.updateFileSinkLocked(p.sink, effective)
	m.cfg = effective
	m.lastError = ""
	m.legs.Store(uint32(effective.Legs))
	m.enabled.Store(effective.Enabled)

	if !effective.Enabled && purge {
		m.clearLocked()
	} else {
		m.evictToBudgetLocked()
	}
	m.statusVersion.Add(1)
	m.broadcastStatusLocked(time.Now())
	m.mu.Unlock()
	if done != nil {
		<-done
	}
	p.owns = false
	p.Discard()
}

func (p *PreparedConfig) Discard() {
	if p == nil || p.manager == nil {
		return
	}
	if p.owns && p.sink != nil {
		_ = p.sink.Close()
	}
	p.manager.configMu.Unlock()
	p.manager = nil
}

// ConnWriter returns an io.Writer suitable for crypto/tls.Config.KeyLogWriter
// bound to leg and meta. Its Write hot path performs a single atomic load when
// keylogging is disabled so long-lived dialers can retain it across toggles.
func (m *Manager) ConnWriter(leg Leg, meta ConnMeta) io.Writer {
	if m == nil || leg == 0 {
		return nil
	}
	return &connWriter{mgr: m, leg: leg, meta: meta}
}

// LegWriter returns an io.Writer for leg without per-connection metadata.
func (m *Manager) LegWriter(leg Leg) io.Writer {
	if m == nil || leg == 0 {
		return nil
	}
	switch leg {
	case LegMITMDownstream:
		return &m.legWriters[0]
	case LegMITMUpstream:
		return &m.legWriters[1]
	case LegProxyOutbound:
		return &m.legWriters[2]
	case LegDNSUpstream:
		return &m.legWriters[3]
	default:
		return m.ConnWriter(leg, ConnMeta{})
	}
}

// ProxyWriter returns an io.Writer for LegProxyOutbound tagged with outbound.
func (m *Manager) ProxyWriter(outbound string) io.Writer {
	return m.ConnWriter(LegProxyOutbound, ConnMeta{Outbound: outbound})
}

// PluginKeyLogFunc adapts Manager to plugin.RuntimeServices.TLSKeyLog.
// Returns nil immediately when the requested leg is inactive so callers avoid
// allocating writers or enabling crypto/tls keylog formatting on disabled legs.
func (m *Manager) PluginKeyLogFunc() func(leg string) io.Writer {
	if m == nil {
		return nil
	}
	return func(leg string) io.Writer {
		parsed, ok := ParseLeg(leg)
		if !ok || !m.LegEnabled(parsed) {
			return nil
		}
		return m.LegWriter(parsed)
	}
}

// FlowSummary holds metadata about TLS handshakes buffered for a flow without
// exposing any secret key material.
type FlowSummary struct {
	Available      bool
	HandshakeCount int
	Legs           []string
	ClientRandoms  []string
}

// HasFlow reports whether the in-memory ring contains at least one handshake for flowID.
func (m *Manager) HasFlow(flowID uint64) bool {
	if m == nil || flowID == 0 || m.ringCount.Load() == 0 {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.byFlowID[flowID]) > 0
}

// HasClientRandom reports whether a handshake is currently retained for export.
func (m *Manager) HasClientRandom(random string) bool {
	if m == nil || m.ringCount.Load() == 0 {
		return false
	}
	id, err := decodeClientRandomHex(random)
	if err != nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.byRandom[id] != nil
}

// FlowSummary returns metadata about buffered TLS handshakes for flowID without
// exposing raw secrets.
func (m *Manager) FlowSummary(flowID uint64) FlowSummary {
	if m == nil || flowID == 0 || m.ringCount.Load() == 0 {
		return FlowSummary{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	recs := m.byFlowID[flowID]
	if len(recs) == 0 {
		return FlowSummary{}
	}
	var legMask Leg
	randoms := make([]string, 0, len(recs))
	seen := make(map[[32]byte]struct{}, len(recs))
	for _, rec := range recs {
		legMask |= rec.Leg
		if _, dup := seen[rec.ClientRandom]; !dup {
			seen[rec.ClientRandom] = struct{}{}
			randoms = append(randoms, hex.EncodeToString(rec.ClientRandom[:]))
		}
	}
	return FlowSummary{
		Available:      true,
		HandshakeCount: len(recs),
		Legs:           legMask.Names(),
		ClientRandoms:  randoms,
	}
}

// ClientRandomForConn returns the 64-char lowercase hex ClientRandom for the
// most recent handshake recorded under connID, or "" if none is present.
func (m *Manager) ClientRandomForConn(connID string) string {
	return m.ClientRandomForConnLeg(connID, 0)
}

// ClientRandomForConnLeg returns the 64-char lowercase hex ClientRandom for the
// most recent handshake recorded under connID matching leg (falling back to the
// most recent handshake of any leg under connID when leg != 0 has no match).
func (m *Manager) ClientRandomForConnLeg(connID string, leg Leg) string {
	if m == nil || connID == "" || m.ringCount.Load() == 0 {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	recs := m.byConnID[connID]
	if len(recs) == 0 {
		return ""
	}
	if leg != 0 {
		for i := len(recs) - 1; i >= 0; i-- {
			if recs[i].Leg&leg != 0 {
				return hex.EncodeToString(recs[i].ClientRandom[:])
			}
		}
	}
	return hex.EncodeToString(recs[len(recs)-1].ClientRandom[:])
}

// ClientRandomForFlow returns the 64-char lowercase hex ClientRandom for the
// most recent handshake recorded under flowID, or "" if none is present.
func (m *Manager) ClientRandomForFlow(flowID uint64) string {
	if m == nil || flowID == 0 || m.ringCount.Load() == 0 {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	recs := m.byFlowID[flowID]
	if len(recs) == 0 {
		return ""
	}
	return hex.EncodeToString(recs[len(recs)-1].ClientRandom[:])
}

// Export returns matching keylog lines formatted as valid NSS Key Log text.
func (m *Manager) Export(filter ExportFilter) []byte {
	if m == nil {
		return []byte(exportHeader)
	}

	var (
		hasRandom    bool
		targetRandom [32]byte
	)
	if filter.ClientRandom != "" {
		decoded, err := decodeClientRandomHex(strings.TrimSpace(filter.ClientRandom))
		if err != nil {
			return []byte(exportHeader)
		}
		hasRandom = true
		targetRandom = decoded
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	var records []*HandshakeRecord
	size := len(exportHeader)

	selectMatching := func(rec *HandshakeRecord) {
		if rec == nil {
			return
		}
		if hasRandom && rec.ClientRandom != targetRandom {
			return
		}
		if filter.FlowID != 0 && rec.Meta.FlowID != filter.FlowID {
			return
		}
		if filter.ConnID != "" && rec.Meta.ConnID != filter.ConnID {
			return
		}
		if filter.Leg != 0 && rec.Leg&filter.Leg == 0 {
			return
		}
		if !filter.Since.IsZero() && rec.UpdatedAt.Before(filter.Since) {
			return
		}
		records = append(records, rec)
		for _, line := range rec.Lines {
			size += len(line)
		}
	}

	switch {
	case hasRandom:
		selectMatching(m.byRandom[targetRandom])
	case filter.ConnID != "":
		for _, rec := range m.byConnID[filter.ConnID] {
			selectMatching(rec)
		}
	case filter.FlowID != 0:
		for _, rec := range m.byFlowID[filter.FlowID] {
			selectMatching(rec)
		}
	default:
		for rec := m.head; rec != nil; rec = rec.next {
			selectMatching(rec)
		}
	}
	// Allocate the secret-bearing array once so growth cannot abandon an
	// unwiped copy. Keep the sizing pass scoped to the same indexed selection.
	out := make([]byte, 0, size)
	out = append(out, exportHeader...)
	for _, rec := range records {
		for _, line := range rec.Lines {
			out = append(out, line...)
		}
	}
	return out
}

// Status returns a snapshot of the Manager's configuration and counters.
func (m *Manager) Status() Status {
	if m == nil {
		return Status{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.statusLocked()
}

func (m *Manager) statusLocked() Status {
	lastError := m.lastError
	if m.sink != nil && lastError == "" {
		if pruneErr := m.sink.pruneErr.Load(); pruneErr != nil {
			lastError = *pruneErr
		}
	}
	return Status{
		Enabled:        m.enabled.Load(),
		Legs:           m.cfg.Legs.Names(),
		LegMask:        m.cfg.Legs,
		FilePath:       m.cfg.FilePath,
		FileActive:     m.sink != nil && m.cfg.Enabled && m.cfg.Legs != 0,
		MaxFileMB:      m.cfg.MaxFileMB,
		MaxBackups:     m.cfg.MaxBackups,
		MaxAgeDays:     m.cfg.MaxAgeDays,
		RingCapacity:   m.cfg.RingCapacity,
		RingMaxBytes:   m.cfg.RingMaxBytes,
		Handshakes:     m.count,
		Lines:          m.lineCount,
		RingBytes:      m.ringBytes,
		TotalLines:     m.totalLines,
		HandshakesSeen: m.handshakesSeen,
		DroppedInvalid: m.droppedInvalid,
		Evicted:        m.evicted,
		FileErrors:     m.fileErrors,
		FileDropped:    m.fileDropped,
		ActiveStreams:  int(m.activeSubs.Load()),
		ActiveLeases:   len(m.leases),
		LastError:      lastError,
	}
}

// Clear zeroes secrets retained in the in-memory ring and clears its indices.
func (m *Manager) Clear() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clearLocked()
	m.statusVersion.Add(1)
	m.broadcastStatusLocked(time.Now())
}

// Close disables keylogging, closes any open file sink, and zeroes all in-memory secrets.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.configMu.Lock()
	m.mu.Lock()
	m.enabled.Store(false)
	m.closed = true
	m.clearLocked()
	clear(m.leases)
	var subs []*Subscription
	if len(m.subs) > 0 {
		subs = make([]*Subscription, 0, len(m.subs))
		for _, sub := range m.subs {
			subs = append(subs, sub)
		}
		clear(m.subs)
		m.activeSubs.Store(0)
	}
	m.statusVersion.Add(1)
	done := m.updateFileSinkLocked(nil, Config{})
	workerDone := m.fileWorkerDone
	if m.fileQueue != nil {
		close(m.fileQueue)
		m.fileQueue = nil
		m.fileWorkerDone = nil
	}
	m.mu.Unlock()
	var err error
	if done != nil {
		err = <-done
	}
	if workerDone != nil {
		<-workerDone
	}
	// Release configMu before stopping subscriptions so any in-flight
	// context.AfterFunc -> unsubscribe(sub) for a leased stream cannot deadlock.
	m.configMu.Unlock()
	for _, sub := range subs {
		if sub.stop != nil {
			sub.stop()
		}
		sub.cancel()
	}
	for _, sub := range subs {
		<-sub.pumpDone
	}
	return err
}

type connWriter struct {
	mgr  *Manager
	leg  Leg
	meta ConnMeta
}

func (w *connWriter) KeyLogEnabled() bool { return w.mgr.LegEnabled(w.leg) }

func (w *connWriter) KeyLogWriterForHost(host string) io.Writer {
	if host == "" || host == w.meta.Host {
		return w
	}
	bound := *w
	bound.meta.Host = host
	return &bound
}

func (w *connWriter) Write(p []byte) (int, error) {
	// Fast path: single atomic load when disabled.
	if !w.mgr.enabled.Load() || w.mgr.legs.Load()&uint32(w.leg) == 0 {
		return len(p), nil
	}
	if len(p) == 0 {
		return 0, nil
	}
	w.mgr.writeBytes(w.leg, w.meta, p)
	// Keylog failures must never abort a live TLS handshake.
	return len(p), nil
}

func (m *Manager) writeBytes(leg Leg, meta ConnMeta, p []byte) {
	remaining := p
	for len(remaining) > 0 {
		nl := bytes.IndexByte(remaining, '\n')
		if nl < 0 {
			// Incomplete line without trailing '\n': reject as invalid.
			m.mu.Lock()
			m.droppedInvalid++
			m.mu.Unlock()
			return
		}
		rawLine := remaining[:nl+1]
		remaining = remaining[nl+1:]
		m.writeLine(leg, meta, rawLine)
	}
}

func (m *Manager) writeLine(leg Leg, meta ConnMeta, rawLine []byte) {
	clientRandom, ok := parseNSSLine(rawLine)
	if !ok {
		m.mu.Lock()
		m.droppedInvalid++
		m.mu.Unlock()
		return
	}

	lineCopy := make([]byte, len(rawLine))
	copy(lineCopy, rawLine)
	now := time.Now()

	m.mu.Lock()
	if m.closed || !m.enabled.Load() || m.legs.Load()&uint32(leg) == 0 {
		m.mu.Unlock()
		clear(lineCopy)
		return
	}

	m.enqueueFileLocked(rawLine)

	m.totalLines++

	if m.cfg.RingCapacity == 0 || int64(len(lineCopy)) > m.cfg.RingMaxBytes {
		m.nextSeq++
		seq := m.nextSeq
		m.evictedThrough = max(m.evictedThrough, seq)
		m.broadcastLineLocked(seq, leg, meta, clientRandom, lineCopy, now)
		m.mu.Unlock()
		clear(lineCopy)
		return
	}

	rec := m.byRandom[clientRandom]
	if rec != nil {
		duplicate := false
		for _, existing := range rec.Lines {
			if bytes.Equal(existing, lineCopy) {
				duplicate = true
				break
			}
		}
		if duplicate {
			m.mu.Unlock()
			clear(lineCopy)
			return
		}
		m.nextSeq++
		seq := m.nextSeq
		rec.Lines = append(rec.Lines, lineCopy)
		rec.lineSeqs = append(rec.lineSeqs, seq)
		rec.Leg |= leg
		rec.UpdatedAt = now
		m.mergeMetaLocked(rec, meta)
		m.lineCount++
		m.ringBytes += int64(len(lineCopy))
		m.broadcastLineLocked(seq, leg, rec.Meta, clientRandom, lineCopy, now)
		m.evictToBudgetLocked()
		m.mu.Unlock()
		return
	}

	m.nextSeq++
	seq := m.nextSeq
	rec = &HandshakeRecord{
		ClientRandom: clientRandom,
		Leg:          leg,
		Meta:         meta,
		CreatedAt:    now,
		UpdatedAt:    now,
		Lines:        [][]byte{lineCopy},
		lineSeqs:     []uint64{seq},
	}
	m.appendRecordLocked(rec)
	m.byRandom[clientRandom] = rec
	if meta.FlowID != 0 {
		m.indexFlowLocked(meta.FlowID, rec)
	}
	if meta.ConnID != "" {
		m.byConnID[meta.ConnID] = append(m.byConnID[meta.ConnID], rec)
	}
	m.count++
	m.handshakesSeen++
	m.ringCount.Store(int64(m.count))
	m.lineCount++
	m.ringBytes += int64(len(lineCopy))
	m.broadcastLineLocked(seq, leg, rec.Meta, clientRandom, lineCopy, now)
	m.evictToBudgetLocked()
	m.mu.Unlock()

}

func (m *Manager) mergeMetaLocked(rec *HandshakeRecord, meta ConnMeta) {
	if rec.Meta.FlowID == 0 && meta.FlowID != 0 {
		rec.Meta.FlowID = meta.FlowID
		m.indexFlowLocked(meta.FlowID, rec)
	}
	if rec.Meta.ConnID == "" && meta.ConnID != "" {
		rec.Meta.ConnID = meta.ConnID
		m.byConnID[meta.ConnID] = append(m.byConnID[meta.ConnID], rec)
	}
	if rec.Meta.Host == "" && meta.Host != "" {
		rec.Meta.Host = meta.Host
	}
	if rec.Meta.Peer == "" && meta.Peer != "" {
		rec.Meta.Peer = meta.Peer
	}
	if rec.Meta.Outbound == "" && meta.Outbound != "" {
		rec.Meta.Outbound = meta.Outbound
	}
}

func (m *Manager) appendRecordLocked(rec *HandshakeRecord) {
	rec.prev = m.tail
	rec.next = nil
	if m.tail != nil {
		m.tail.next = rec
	} else {
		m.head = rec
	}
	m.tail = rec
}

func (m *Manager) evictToBudgetLocked() {
	for m.head != nil && (m.count > m.cfg.RingCapacity || m.ringBytes > m.cfg.RingMaxBytes) {
		m.evictRecordLocked(m.head)
	}
}

func (m *Manager) evictRecordLocked(rec *HandshakeRecord) {
	if rec.prev != nil {
		rec.prev.next = rec.next
	} else {
		m.head = rec.next
	}
	if rec.next != nil {
		rec.next.prev = rec.prev
	} else {
		m.tail = rec.prev
	}
	rec.prev = nil
	rec.next = nil

	delete(m.byRandom, rec.ClientRandom)
	if rec.Meta.FlowID != 0 {
		m.removeFromFlowIndexLocked(rec.Meta.FlowID, rec)
	}
	if rec.Meta.ConnID != "" {
		m.removeFromConnIndexLocked(rec.Meta.ConnID, rec)
	}

	m.count--
	m.ringCount.Store(int64(m.count))
	m.lineCount -= len(rec.Lines)
	for _, seq := range rec.lineSeqs {
		m.evictedThrough = max(m.evictedThrough, seq)
	}
	rec.lineSeqs = nil
	for i, line := range rec.Lines {
		m.ringBytes -= int64(len(line))
		clear(line)
		rec.Lines[i] = nil
	}
	rec.Lines = nil
	clear(rec.ClientRandom[:])
	m.evicted++
}

func (m *Manager) indexFlowLocked(id uint64, rec *HandshakeRecord) {
	if len(m.byFlowID[id]) == 0 {
		m.noteFlowChangeLocked(id)
	}
	m.byFlowID[id] = append(m.byFlowID[id], rec)
}

// Keep both sides of transient changes observable between stream ticks.
func (m *Manager) noteFlowChangeLocked(id uint64) {
	seq := m.flowChangeSeq.Add(1) - 1
	if len(m.flowChanges) < DefaultRingCapacity {
		m.flowChanges = append(m.flowChanges, id)
	} else {
		m.flowChanges[seq%DefaultRingCapacity] = id
	}
}

// ChangedFlows returns IDs whose key availability may have changed since after.
// complete is false when the caller must reconcile all retained flows.
func (m *Manager) ChangedFlows(after uint64) (seq uint64, ids map[uint64]struct{}, complete bool) {
	if m == nil || m.flowChangeSeq.Load() == after {
		return after, nil, true
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	seq = m.flowChangeSeq.Load()
	if seq-after > uint64(len(m.flowChanges)) {
		return seq, nil, false
	}
	ids = make(map[uint64]struct{}, seq-after)
	for n := after; n < seq; n++ {
		ids[m.flowChanges[n%DefaultRingCapacity]] = struct{}{}
	}
	return seq, ids, true
}

func (m *Manager) removeFromFlowIndexLocked(flowID uint64, target *HandshakeRecord) {
	recs := m.byFlowID[flowID]
	for i, rec := range recs {
		if rec == target {
			copy(recs[i:], recs[i+1:])
			recs[len(recs)-1] = nil
			recs = recs[:len(recs)-1]
			if len(recs) == 0 {
				delete(m.byFlowID, flowID)
				m.noteFlowChangeLocked(flowID)
			} else {
				m.byFlowID[flowID] = recs
			}
			return
		}
	}
}

func (m *Manager) removeFromConnIndexLocked(connID string, target *HandshakeRecord) {
	recs := m.byConnID[connID]
	for i, rec := range recs {
		if rec == target {
			copy(recs[i:], recs[i+1:])
			recs[len(recs)-1] = nil
			recs = recs[:len(recs)-1]
			if len(recs) == 0 {
				delete(m.byConnID, connID)
			} else {
				m.byConnID[connID] = recs
			}
			return
		}
	}
}

func (m *Manager) clearLocked() {
	for rec := m.head; rec != nil; {
		next := rec.next
		rec.prev = nil
		rec.next = nil
		for i, line := range rec.Lines {
			clear(line)
			rec.Lines[i] = nil
		}
		rec.Lines = nil
		clear(rec.ClientRandom[:])
		rec = next
	}
	m.head = nil
	m.tail = nil
	m.count = 0
	m.ringCount.Store(0)
	m.lineCount = 0
	m.ringBytes = 0
	m.evictedThrough = max(m.evictedThrough, m.nextSeq)
	clear(m.byRandom)
	for id := range m.byFlowID {
		m.noteFlowChangeLocked(id)
	}
	clear(m.byFlowID)
	clear(m.byConnID)
}

// ValidateLine reports whether rawLine is a valid NSS Key Log line of the form
// "<LABEL> <64-hex ClientRandom> <hex Secret>\n".
func ValidateLine(rawLine []byte) bool {
	_, ok := parseNSSLine(rawLine)
	return ok
}

// parseNSSLine validates "<LABEL> <64-hex ClientRandom> <hex Secret>\n"
// without heap allocations and decodes the 32-byte ClientRandom.
func parseNSSLine(rawLine []byte) ([32]byte, bool) {
	var cr [32]byte
	if len(rawLine) < 70 || rawLine[len(rawLine)-1] != '\n' {
		return cr, false
	}
	body := rawLine[:len(rawLine)-1]
	sp1 := bytes.IndexByte(body, ' ')
	if sp1 <= 0 || sp1 > 64 {
		return cr, false
	}
	label := body[:sp1]
	if !isValidLabel(label) {
		return cr, false
	}
	rest := body[sp1+1:]
	sp2 := bytes.IndexByte(rest, ' ')
	if sp2 != 64 {
		return cr, false
	}
	randomHex := rest[:sp2]
	secretHex := rest[sp2+1:]
	if len(secretHex) < 2 || len(secretHex) > 1024 || len(secretHex)%2 != 0 {
		return cr, false
	}
	if !isAllHex(randomHex) || !isAllHex(secretHex) {
		return cr, false
	}
	if _, err := hex.Decode(cr[:], randomHex); err != nil {
		return cr, false
	}
	return cr, true
}

func decodeClientRandomHex(s string) ([32]byte, error) {
	var cr [32]byte
	if len(s) != 64 || !isAllHex([]byte(s)) {
		return cr, errors.New("invalid client random hex")
	}
	_, err := hex.Decode(cr[:], []byte(s))
	return cr, err
}

func isValidLabel(label []byte) bool {
	if len(label) == 0 || label[0] < 'A' || label[0] > 'Z' {
		return false
	}
	for _, b := range label[1:] {
		if (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' {
			continue
		}
		return false
	}
	return true
}

func isAllHex(b []byte) bool {
	for _, c := range b {
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return true
}
