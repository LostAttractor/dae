// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/api"
)

const (
	defaultDNSMaxRecords  = 4096
	maxDNSAnswers         = 64
	maxDNSAnswerTextBytes = 8192
	defaultDNSQueryLimit  = 100
	maxDNSQueryLimit      = 1000
)

// ObserveDNSStoreConfig configures capacity bounds for ObserveDNSStore.
type ObserveDNSStoreConfig struct {
	MaxRecords int
}

type dnsStoredRecord struct {
	seq      uint64
	id       string
	rec      api.DNSQueryRecord
	qnameKey string
}

// A MAC identifies a client across address changes. Source-IP buckets are split
// by presence of a recorded MAC so an IP fallback never overrides a known MAC.
type dnsIdentityKind uint8

const (
	dnsClientMAC dnsIdentityKind = iota
	dnsClientIPWithMAC
	dnsClientIPWithoutMAC
)

type dnsClientKey struct {
	client string
	kind   dnsIdentityKind
}

func (r *dnsStoredRecord) forEachClientKey(visit func(dnsClientKey)) {
	if len(r.rec.CorrelationTTLs) == 0 {
		return
	}
	ipKind := dnsClientIPWithoutMAC
	if r.rec.ClientMAC != "" {
		visit(dnsClientKey{r.rec.ClientMAC, dnsClientMAC})
		ipKind = dnsClientIPWithMAC
	}
	if r.rec.ClientIP != "" {
		visit(dnsClientKey{r.rec.ClientIP, ipKind})
	}
}

func (r *dnsStoredRecord) matchesClient(mac, ip string) bool {
	if mac != "" && r.rec.ClientMAC != "" {
		return mac == r.rec.ClientMAC
	}
	return ip != "" && ip == r.rec.ClientIP
}

type dnsRecordIndex[K comparable] map[K][]*dnsStoredRecord

func (index dnsRecordIndex[K]) add(key K, rec *dnsStoredRecord) {
	index[key] = append(index[key], rec)
}

func (index dnsRecordIndex[K]) evict(key K) {
	// Both the ring and each index bucket are in insertion order.
	list := index[key]
	if len(list) == 1 {
		delete(index, key)
	} else {
		list[0] = nil
		index[key] = list[1:]
	}
}

// ObserveDNSStore is a bounded FIFO ring of observed DNS queries, indexed by
// answer IP and client identity for flow correlation.
type ObserveDNSStore struct {
	size atomic.Int64

	mu         sync.RWMutex
	maxRecords int
	ring       []*dnsStoredRecord
	head       int
	count      int
	nextSeq    uint64

	byAnswerIP dnsRecordIndex[string]
	byClient   dnsRecordIndex[dnsClientKey]
}

// NewObserveDNSStore constructs a bounded DNS query ring buffer.
func NewObserveDNSStore(cfg ObserveDNSStoreConfig) *ObserveDNSStore {
	maxRec := cfg.MaxRecords
	if maxRec <= 0 {
		maxRec = defaultDNSMaxRecords
	}
	return &ObserveDNSStore{maxRecords: maxRec}
}

func normalizeDNSName(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

func normalizeIPString(raw string) string {
	return canonicalIPString(strings.TrimSpace(raw))
}

func canonicalIPString(s string) string {
	// Valid dotted-decimal IPv4 addresses already have a unique spelling.
	if !strings.Contains(s, ":") {
		return s
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return s
}

func cloneDNSQueryRecord(in api.DNSQueryRecord) api.DNSQueryRecord {
	in.CNAMEs = slices.Clone(in.CNAMEs)
	in.Answers = slices.Clone(in.Answers)
	in.AnswerIPs = slices.Clone(in.AnswerIPs)
	in.CorrelationTTLs = maps.Clone(in.CorrelationTTLs)
	return in
}

// Record retains the normalized display record and copies the bounded, validated correlation evidence.
func (s *ObserveDNSStore) Record(in api.DNSQueryRecord, answerTTLs map[netip.Addr]uint32) api.DNSQueryRecord {
	return s.record(in, answerTTLs, true)
}

func (s *ObserveDNSStore) record(in api.DNSQueryRecord, answerTTLs map[netip.Addr]uint32, retain bool) api.DNSQueryRecord {
	rec := in
	rec.CorrelationTTLs = nil
	rec.AnswersTruncated = rec.AnswersTruncated || max(len(in.Answers), len(in.AnswerIPs), len(in.CNAMEs)) > maxDNSAnswers
	rec.AnswerIPs = nil
	rec.CNAMEs = slices.Clone(in.CNAMEs[:min(len(in.CNAMEs), maxDNSAnswers)])
	answers := in.Answers[:min(len(in.Answers), maxDNSAnswers)]
	remaining := maxDNSAnswerTextBytes
	for i, answer := range answers {
		if len(answer.Value) > remaining {
			answers = answers[:i]
			rec.AnswersTruncated = true
			break
		}
		remaining -= len(answer.Value)
	}
	rec.Answers = slices.Clone(answers)
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now()
	}
	rec.QName = strings.TrimSuffix(strings.TrimSpace(rec.QName), ".")
	if rec.ClientIP != "" {
		rec.ClientIP = normalizeIPString(rec.ClientIP)
	}
	if rec.ClientMAC != "" {
		rec.ClientMAC = normalizeMACFilter(rec.ClientMAC)
	}
	if len(rec.CNAMEs) > 0 {
		for i, c := range rec.CNAMEs {
			rec.CNAMEs[i] = strings.TrimSuffix(strings.TrimSpace(c), ".")
		}
	}
	seen := make(map[netip.Addr]bool)
	for _, raw := range in.AnswerIPs {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		ip = ip.Unmap()
		if err != nil || seen[ip] {
			continue
		}
		if len(seen) == maxDNSAnswers {
			break
		}
		seen[ip] = true
		key := ip.String()
		rec.AnswerIPs = append(rec.AnswerIPs, key)
		if ttl := answerTTLs[ip]; ttl > 0 {
			if rec.CorrelationTTLs == nil {
				rec.CorrelationTTLs = make(map[string]uint32)
			}
			rec.CorrelationTTLs[key] = ttl
		}
	}
	if s == nil {
		return rec
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextSeq++
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("dns-%d", s.nextSeq)
	}
	if !retain {
		return rec
	}
	if s.ring == nil {
		s.ring = make([]*dnsStoredRecord, s.maxRecords)
		s.byAnswerIP = make(dnsRecordIndex[string])
		s.byClient = make(dnsRecordIndex[dnsClientKey])
	}
	if s.count >= s.maxRecords {
		s.evictOldestLocked()
	}
	slot := (s.head + s.count) % s.maxRecords
	stored := &dnsStoredRecord{
		seq:      s.nextSeq,
		id:       rec.ID,
		rec:      rec,
		qnameKey: normalizeDNSName(rec.QName),
	}
	s.ring[slot] = stored
	s.count++
	s.size.Store(int64(s.count))

	for answer := range rec.CorrelationTTLs {
		s.byAnswerIP.add(answer, stored)
	}
	stored.forEachClientKey(func(key dnsClientKey) { s.byClient.add(key, stored) })
	return cloneDNSQueryRecord(stored.rec)
}

func (s *ObserveDNSStore) evictOldestLocked() {
	for s.count > 0 {
		oldest := s.ring[s.head]
		s.ring[s.head] = nil
		s.head = (s.head + 1) % s.maxRecords
		s.count--
		if oldest == nil {
			continue
		}
		for answer := range oldest.rec.CorrelationTTLs {
			s.byAnswerIP.evict(answer)
		}
		oldest.forEachClientKey(s.byClient.evict)
		s.size.Store(int64(s.count))
		return
	}
	s.size.Store(0)
}

// A correlated response must belong to the client and contain a still-valid
// address answer at the time the flow opened. Prefer a matching name, then recency.
type dnsCorrelationCandidate struct {
	stored    *dnsStoredRecord
	nameMatch bool
}

func compareDNSCandidate(a, b dnsCorrelationCandidate) int {
	if a.nameMatch != b.nameMatch {
		if a.nameMatch {
			return -1
		}
		return 1
	}
	return cmp.Or(b.stored.rec.Timestamp.Compare(a.stored.rec.Timestamp), cmp.Compare(b.stored.seq, a.stored.seq))
}

func (s *ObserveDNSStore) visitMatchesLocked(flow api.FlowRecord, visit func(dnsCorrelationCandidate)) {
	if flow.StartedAt.IsZero() {
		return
	}
	// Only validated answers are indexed, so an invalid destination has no bucket.
	key := canonicalIPString(flow.DestIP)
	answers := s.byAnswerIP[key]
	if len(answers) == 0 {
		return
	}
	mac, src := normalizeMACFilter(flow.MAC), normalizeIPString(flow.SourceIP)
	known := dnsClientKey{src, dnsClientIPWithMAC}
	if mac != "" {
		known = dnsClientKey{mac, dnsClientMAC}
	}
	buckets := [2][]*dnsStoredRecord{s.byClient[known], s.byClient[dnsClientKey{src, dnsClientIPWithoutMAC}]}
	// Scan the more selective index. Keeping the indexes independent avoids
	// one client index entry per answer in large DNS responses.
	checkClient := len(answers) < len(buckets[0])+len(buckets[1])
	if checkClient {
		buckets = [2][]*dnsStoredRecord{answers}
	}
	domain, sni := normalizeDNSName(flow.Domain), normalizeDNSName(flow.SNI)
	for _, bucket := range buckets {
		for _, stored := range bucket {
			r := &stored.rec
			if checkClient && !stored.matchesClient(mac, src) {
				continue
			}
			ttl := r.CorrelationTTLs[key]
			if ttl == 0 || r.Error != "" || r.RCode != "NOERROR" {
				continue
			}
			answeredAt := r.Timestamp.Add(time.Duration(r.DurationMS * float64(time.Millisecond)))
			if age := flow.StartedAt.Sub(answeredAt); age >= 0 && age < time.Duration(ttl)*time.Second {
				visit(dnsCorrelationCandidate{stored, stored.qnameKey != "" && (domain == stored.qnameKey || sni == stored.qnameKey)})
			}
		}
	}
}

// CorrelateFlow returns the best matching retained DNS responses first.
func (s *ObserveDNSStore) CorrelateFlow(flow api.FlowRecord, limit int) []api.DNSQueryRecord {
	if s == nil || s.size.Load() == 0 {
		return nil
	}
	if limit <= 0 {
		limit = 8
	}
	var matches []dnsCorrelationCandidate
	s.mu.RLock()
	s.visitMatchesLocked(flow, func(c dnsCorrelationCandidate) { matches = append(matches, c) })
	s.mu.RUnlock()
	slices.SortFunc(matches, compareDNSCandidate)
	var out []api.DNSQueryRecord
	for _, c := range matches[:min(limit, len(matches))] {
		out = append(out, cloneDNSQueryRecord(c.stored.rec))
	}
	return out
}

// SummarizeFlow counts matches without allocating or sorting the candidate list.
func (s *ObserveDNSStore) SummarizeFlow(flow api.FlowRecord) (count int, upstream, rcode string, durationMS float64) {
	if s == nil || s.size.Load() == 0 {
		return
	}
	var best dnsCorrelationCandidate
	s.mu.RLock()
	s.visitMatchesLocked(flow, func(c dnsCorrelationCandidate) {
		count++
		if best.stored == nil || compareDNSCandidate(c, best) < 0 {
			best = c
		}
	})
	s.mu.RUnlock()
	if best.stored != nil {
		upstream, rcode, durationMS = best.stored.rec.Upstream, best.stored.rec.RCode, best.stored.rec.DurationMS
	}
	return
}

// SummarizeWindow aggregates DNS metrics over retained queries within [start, end].
// Returns nil when no retained DNS records match.
func (s *ObserveDNSStore) SummarizeWindow(start, end time.Time, filter *CompiledFlowFilter) *api.ObserveDNSSummary {
	if s == nil || s.size.Load() == 0 {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.count == 0 {
		return nil
	}
	var (
		summary    api.ObserveDNSSummary
		totalMS    float64
		durations  []float64
		byRCode    map[string]uint64
		byUpstream map[string]uint64
	)
	for i := range s.count {
		stored := s.ring[(s.head+i)%s.maxRecords]
		if stored == nil {
			continue
		}
		rec := &stored.rec
		if !start.IsZero() && !rec.Timestamp.IsZero() && rec.Timestamp.Before(start) {
			continue
		}
		if !end.IsZero() && !rec.Timestamp.IsZero() && rec.Timestamp.After(end) {
			continue
		}
		if filter != nil && !dnsMatchesFlowFilterScope(rec, filter) {
			continue
		}
		summary.Queries++
		if rec.Error != "" || (rec.RCode != "" && !strings.EqualFold(rec.RCode, "NOERROR")) {
			summary.Errors++
		}
		if rec.CacheHit {
			summary.CacheHits++
		}
		if rec.DurationMS >= 0 {
			totalMS += rec.DurationMS
			durations = append(durations, rec.DurationMS)
		}
		if rec.RCode != "" {
			if byRCode == nil {
				byRCode = make(map[string]uint64, 4)
			}
			byRCode[rec.RCode]++
		}
		if rec.Upstream != "" {
			if byUpstream == nil {
				byUpstream = make(map[string]uint64, 4)
			}
			byUpstream[rec.Upstream]++
		}
	}
	if summary.Queries == 0 {
		return nil
	}
	if len(durations) > 0 {
		summary.AvgMS = totalMS / float64(len(durations))
		slices.Sort(durations)
		p95Idx := min(len(durations)-1, int(float64(len(durations)-1)*0.95))
		summary.P95MS = durations[p95Idx]
	}
	summary.ByRCode = byRCode
	summary.ByUpstream = byUpstream
	return &summary
}

func dnsMatchesFlowFilterScope(rec *api.DNSQueryRecord, filter *CompiledFlowFilter) bool {
	if filter == nil || !filter.HasScopeConstraints() {
		return true
	}
	inc := &filter.include
	if len(inc.macs) > 0 {
		if _, ok := inc.macs[normalizeMACFilter(rec.ClientMAC)]; !ok {
			return false
		}
	}
	if len(inc.deviceIDs) > 0 {
		_, okMAC := inc.deviceIDs[normalizeMACFilter(rec.ClientMAC)]
		_, okIP := inc.deviceIDs[normalizeIPString(rec.ClientIP)]
		if !okMAC && !okIP {
			return false
		}
	}
	if len(inc.sourceIPs) > 0 && !matchIPPrefixes(rec.ClientIP, inc.sourceIPs) {
		return false
	}
	if inc.hasMAC != nil && (rec.ClientMAC != "") != *inc.hasMAC {
		return false
	}
	if len(inc.domains) > 0 && !dnsMatchesDomainExprs(rec, inc.domains) {
		return false
	}
	if filter.exclude != nil && dnsMatchesExcludeAny(rec, filter.exclude) {
		return false
	}
	for i := range filter.excludePaths {
		if dnsMatchesExcludePath(rec, &filter.excludePaths[i]) {
			return false
		}
	}
	return true
}

func dnsMatchesDomainExprs(rec *api.DNSQueryRecord, domains []domainMatcherExpr) bool {
	for _, m := range domains {
		if m.match(rec.QName) {
			return true
		}
		for _, cname := range rec.CNAMEs {
			if m.match(cname) {
				return true
			}
		}
	}
	return false
}

func dnsMatchesExcludeAny(rec *api.DNSQueryRecord, exc *compiledFlowDimensions) bool {
	if len(exc.macs) > 0 {
		if _, ok := exc.macs[normalizeMACFilter(rec.ClientMAC)]; ok {
			return true
		}
	}
	if len(exc.deviceIDs) > 0 {
		if _, ok := exc.deviceIDs[normalizeMACFilter(rec.ClientMAC)]; ok {
			return true
		}
		if _, ok := exc.deviceIDs[normalizeIPString(rec.ClientIP)]; ok {
			return true
		}
	}
	if len(exc.sourceIPs) > 0 && matchIPPrefixes(rec.ClientIP, exc.sourceIPs) {
		return true
	}
	if exc.hasMAC != nil && (rec.ClientMAC != "") == *exc.hasMAC {
		return true
	}
	if len(exc.domains) > 0 && dnsMatchesDomainExprs(rec, exc.domains) {
		return true
	}
	return false
}

func dnsMatchesExcludePath(rec *api.DNSQueryRecord, path *compiledFlowDimensions) bool {
	// Only evaluate paths constrained purely by DNS-expressible dimensions so
	// L4-specific path exclusions (e.g. specific port/outbound) never drop DNS records.
	if len(path.verdicts) > 0 || len(path.datapaths) > 0 || len(path.protocols) > 0 ||
		len(path.outbounds) > 0 || len(path.effectiveOutbounds) > 0 || len(path.nodes) > 0 ||
		len(path.destIPs) > 0 || len(path.ports) > 0 || len(path.destPorts) > 0 ||
		len(path.processes) > 0 || len(path.countries) > 0 || len(path.asns) > 0 ||
		len(path.l7Protocols) > 0 || len(path.closeReasons) > 0 || len(path.searchTerms) > 0 ||
		len(path.directions) > 0 || len(path.ingressInterfaces) > 0 || len(path.bridgePorts) > 0 || len(path.egressInterfaces) > 0 ||
		path.hasDomain != nil || path.hasError != nil || path.hasKeylog != nil ||
		path.mitmOnly || path.rule != nil {
		return false
	}
	constrained := false
	if len(path.macs) > 0 {
		constrained = true
		if _, ok := path.macs[normalizeMACFilter(rec.ClientMAC)]; !ok {
			return false
		}
	}
	if len(path.deviceIDs) > 0 {
		constrained = true
		_, okMAC := path.deviceIDs[normalizeMACFilter(rec.ClientMAC)]
		_, okIP := path.deviceIDs[normalizeIPString(rec.ClientIP)]
		if !okMAC && !okIP {
			return false
		}
	}
	if len(path.sourceIPs) > 0 {
		constrained = true
		if !matchIPPrefixes(rec.ClientIP, path.sourceIPs) {
			return false
		}
	}
	if path.hasMAC != nil {
		constrained = true
		if (rec.ClientMAC != "") != *path.hasMAC {
			return false
		}
	}
	if len(path.domains) > 0 {
		constrained = true
		if !dnsMatchesDomainExprs(rec, path.domains) {
			return false
		}
	}
	return constrained
}

// CompiledDNSFilter evaluates api.DNSFilter against observed DNSQueryRecords.
type CompiledDNSFilter struct {
	empty        bool
	qnameMatcher *domainMatcherExpr
	qnameSubstr  string
	ipPrefix     *netip.Prefix
	mac          string
	rcode        string
	qtype        string
	upstream     string
	protocol     string
	outbound     string
	search       string
	window       string
	windowDur    time.Duration
	windowAll    bool
	since        time.Time
	until        time.Time
}

// CompileDNSFilter validates and compiles an api.DNSFilter.
func CompileDNSFilter(filter api.DNSFilter) (*CompiledDNSFilter, error) {
	return new(filterCompiler).compileDNSFilter(filter)
}

func (c *filterCompiler) compileDNSFilter(filter api.DNSFilter) (*CompiledDNSFilter, error) {
	cf := &CompiledDNSFilter{
		mac:      normalizeMACFilter(filter.MAC),
		rcode:    strings.ToUpper(strings.TrimSpace(filter.RCode)),
		qtype:    strings.ToUpper(strings.TrimSpace(filter.QType)),
		upstream: strings.ToLower(strings.TrimSpace(filter.Upstream)),
		protocol: strings.ToLower(strings.TrimSpace(filter.Protocol)),
		outbound: strings.ToLower(strings.TrimSpace(filter.Outbound)),
		search:   strings.ToLower(strings.TrimSpace(filter.Search)),
		since:    filter.Since,
		until:    filter.Until,
	}
	if rawWin := strings.TrimSpace(filter.Window); rawWin != "" {
		win, dur, _, all, err := api.NormalizeObserveWindow(rawWin)
		if err != nil {
			return nil, fmt.Errorf("dns_filter.window: %w", err)
		}
		cf.window = win
		cf.windowDur = dur
		cf.windowAll = all
	}
	if q := strings.TrimSpace(filter.QName); q != "" {
		if strings.Contains(q, ":") {
			m, err := c.parseDomainMatcher(q)
			if err != nil {
				return nil, fmt.Errorf("dns_filter.qname: %w", err)
			}
			cf.qnameMatcher = &m
		} else {
			cf.qnameSubstr = normalizeDNSName(q)
		}
	}
	if ipRaw := strings.TrimSpace(filter.IP); ipRaw != "" {
		p, err := parseIPOrPrefix(ipRaw)
		if err != nil {
			return nil, fmt.Errorf("dns_filter.ip: %w", err)
		}
		cf.ipPrefix = &p
	}
	cf.empty = cf.qnameMatcher == nil && cf.qnameSubstr == "" && cf.ipPrefix == nil &&
		cf.mac == "" && cf.rcode == "" && cf.qtype == "" && cf.upstream == "" &&
		cf.protocol == "" && cf.outbound == "" && cf.search == "" &&
		cf.since.IsZero() && cf.until.IsZero() && (cf.window == "" || cf.windowAll)
	return cf, nil
}

// Match evaluates the compiled filter against a DNSQueryRecord at the current time.
func (f *CompiledDNSFilter) Match(rec *api.DNSQueryRecord) bool {
	return f.MatchAt(rec, time.Now())
}

// MatchAt evaluates the compiled filter against a DNSQueryRecord using now for
// rolling window evaluation. Explicit Since/Until always take precedence over Window.
func (f *CompiledDNSFilter) MatchAt(rec *api.DNSQueryRecord, now time.Time) bool {
	if rec == nil {
		return false
	}
	if f == nil || f.empty {
		return true
	}
	if f.qnameMatcher != nil {
		matched := f.qnameMatcher.match(rec.QName)
		if !matched {
			for _, cname := range rec.CNAMEs {
				if f.qnameMatcher.match(cname) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	} else if f.qnameSubstr != "" {
		qn := normalizeDNSName(rec.QName)
		matched := strings.Contains(qn, f.qnameSubstr)
		if !matched {
			for _, cname := range rec.CNAMEs {
				if strings.Contains(normalizeDNSName(cname), f.qnameSubstr) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}
	if f.ipPrefix != nil {
		matched := false
		if rec.ClientIP != "" && matchIPPrefixes(rec.ClientIP, []netip.Prefix{*f.ipPrefix}) {
			matched = true
		}
		if !matched {
			for _, ip := range rec.AnswerIPs {
				if matchIPPrefixes(ip, []netip.Prefix{*f.ipPrefix}) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}
	if f.mac != "" && normalizeMACFilter(rec.ClientMAC) != f.mac {
		return false
	}
	if f.rcode != "" && !strings.EqualFold(rec.RCode, f.rcode) {
		return false
	}
	if f.qtype != "" && !strings.EqualFold(rec.QType, f.qtype) {
		return false
	}
	if f.upstream != "" && !strings.Contains(strings.ToLower(rec.Upstream), f.upstream) {
		return false
	}
	if f.protocol != "" && !strings.EqualFold(rec.Protocol, f.protocol) {
		return false
	}
	if f.outbound != "" && !strings.EqualFold(rec.Outbound, f.outbound) {
		return false
	}
	if !f.since.IsZero() {
		if !rec.Timestamp.IsZero() && rec.Timestamp.Before(f.since) {
			return false
		}
	} else if f.until.IsZero() && f.windowDur > 0 && !f.windowAll {
		if now.IsZero() {
			now = time.Now()
		}
		if !rec.Timestamp.IsZero() && rec.Timestamp.Before(now.Add(-f.windowDur)) {
			return false
		}
	}
	if !f.until.IsZero() && !rec.Timestamp.IsZero() && rec.Timestamp.After(f.until) {
		return false
	}
	if f.search != "" && !matchDNSSearch(rec, f.search) {
		return false
	}
	return true
}

func matchDNSSearch(rec *api.DNSQueryRecord, q string) bool {
	fields := []string{
		rec.ID, rec.QName, rec.QType, rec.RCode, rec.Protocol,
		rec.Upstream, rec.Outbound, rec.ClientIP, rec.ClientMAC,
		rec.Hostname, rec.RuleSummary, rec.Error,
	}
	for _, field := range fields {
		if field != "" && strings.Contains(strings.ToLower(field), q) {
			return true
		}
	}
	for _, ip := range rec.AnswerIPs {
		if strings.Contains(strings.ToLower(ip), q) {
			return true
		}
	}
	for _, cname := range rec.CNAMEs {
		if strings.Contains(strings.ToLower(cname), q) {
			return true
		}
	}
	for _, ans := range rec.Answers {
		if strings.Contains(strings.ToLower(ans.Value), q) {
			return true
		}
	}
	return false
}

// Both stores page newest-first by insertion sequence, independent of record IDs.
func parseRecordCursor(cursor string) (uint64, error) {
	if cursor == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(cursor, 10, 64)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid record cursor %q", cursor)
	}
	return n, nil
}

// Query filters retained DNS query records newest-first with optional cursor pagination.
func (s *ObserveDNSStore) Query(req api.DNSQueryRequest, now time.Time) (api.DNSQueryResponse, error) {
	if now.IsZero() {
		now = time.Now()
	}
	filter, err := CompileDNSFilter(req.Filter)
	if err != nil {
		return api.DNSQueryResponse{}, err
	}
	limit := req.Limit
	if limit <= 0 {
		limit = defaultDNSQueryLimit
	}
	if limit > maxDNSQueryLimit {
		limit = maxDNSQueryLimit
	}
	if s == nil {
		return api.DNSQueryResponse{
			Schema:     api.ObserveSchemaVersion,
			ObservedAt: now,
			Queries:    []api.DNSQueryRecord{},
		}, nil
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	queries := make([]api.DNSQueryRecord, 0, min(limit, s.count))
	total := 0
	before, err := parseRecordCursor(req.Cursor)
	if err != nil {
		return api.DNSQueryResponse{}, err
	}
	var lastSeq uint64
	var nextCursor string

	for i := s.count - 1; i >= 0; i-- {
		rec := s.ring[(s.head+i)%s.maxRecords]
		if rec == nil {
			continue
		}
		if !filter.MatchAt(&rec.rec, now) {
			continue
		}
		total++
		if before != 0 && rec.seq >= before {
			continue
		}
		if len(queries) < limit {
			queries = append(queries, cloneDNSQueryRecord(rec.rec))
			lastSeq = rec.seq
		} else if nextCursor == "" {
			nextCursor = strconv.FormatUint(lastSeq, 10)
		}
	}

	return api.DNSQueryResponse{
		Schema:     api.ObserveSchemaVersion,
		ObservedAt: now,
		Queries:    queries,
		Total:      total,
		NextCursor: nextCursor,
	}, nil
}

// Len returns the number of currently retained DNS query records.
func (s *ObserveDNSStore) Len() int {
	if s == nil {
		return 0
	}
	return int(s.size.Load())
}

// Clear drops all retained DNS query records and index entries.
func (s *ObserveDNSStore) Clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.ring = nil
	s.head = 0
	s.count = 0
	s.size.Store(0)
	s.byAnswerIP = nil
	s.byClient = nil
	s.mu.Unlock()
}
