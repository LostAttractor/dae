// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"context"
	"math"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/component/network"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/geoip"
)

const (
	defaultNodeGeoTTL          = 30 * time.Minute
	defaultNodeGeoErrorBackoff = 2 * time.Minute
	defaultNodeGeoMinInterval  = 100 * time.Millisecond
)

// ObserveNodeEndpoint describes an outbound proxy node whose server address
// should be geolocated asynchronously for World Map / topology display.
type ObserveNodeEndpoint struct {
	NodeID   string
	NodeName string
	Outbound string
	Address  string
}

// ObserveGeoOption customizes ObserveGeoManager (primarily for testing or
// injecting a bootstrap DNS resolver).
type ObserveGeoOption func(*ObserveGeoManager)

// WithObserveGeoLookupIP overrides the DNS resolver used for lazy node-IP
// hostname resolution.
func WithObserveGeoLookupIP(fn func(ctx context.Context, host string) ([]netip.Addr, error)) ObserveGeoOption {
	return func(m *ObserveGeoManager) {
		if fn != nil {
			m.lookupIP = fn
		}
	}
}

// WithObserveGeoResolveInterval sets the minimum spacing between background DNS
// lookups for outbound node hostnames.
func WithObserveGeoResolveInterval(d time.Duration) ObserveGeoOption {
	return func(m *ObserveGeoManager) {
		m.minInterval = d
	}
}

// WithObserveGeoTTL sets the positive cache TTL for resolved node hostnames.
func WithObserveGeoTTL(d time.Duration) ObserveGeoOption {
	return func(m *ObserveGeoManager) {
		if d > 0 {
			m.ttl = d
		}
	}
}

type nodeGeoCacheEntry struct {
	endpoint   ObserveNodeEndpoint
	host       string
	resolvedIP netip.Addr
	expiresAt  time.Time
	pending    bool
}

// ObserveGeoManager wraps pkg/geoip.Engine and provides a non-blocking,
// rate-limited background resolver for outbound proxy node hostnames.
type ObserveGeoManager struct {
	engine      *geoip.Engine
	lookupIP    func(ctx context.Context, host string) ([]netip.Addr, error)
	ttl         time.Duration
	errBackoff  time.Duration
	minInterval time.Duration

	mu           sync.RWMutex
	nodes        map[string]*nodeGeoCacheEntry // keyed by NodeID
	pendingQueue []string                      // NodeID FIFO queue for background DNS resolution
	pendingHead  int
	inFlight     int
	idleCh       chan struct{}
	closed       bool

	wake   chan struct{}
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

// NewObserveGeoManager initializes the GeoIP engine from cfg and starts a
// lightweight background worker for lazy outbound node hostname geolocation.
// A database load error leaves a usable manager that the caller must still close.
func NewObserveGeoManager(cfg config.ObservabilityGeoIP, finder *assets.LocationFinder, opts ...ObserveGeoOption) (*ObserveGeoManager, error) {
	geoCfg := buildGeoIPConfig(cfg, finder)
	engine, err := geoip.Open(geoCfg)

	ctx, cancel := context.WithCancel(context.Background())
	m := &ObserveGeoManager{
		engine:      engine,
		lookupIP:    defaultLookupNetIP,
		ttl:         defaultNodeGeoTTL,
		errBackoff:  defaultNodeGeoErrorBackoff,
		minInterval: defaultNodeGeoMinInterval,
		nodes:       make(map[string]*nodeGeoCacheEntry),
		wake:        make(chan struct{}, 1),
		ctx:         ctx,
		cancel:      cancel,
		done:        make(chan struct{}),
	}
	for _, opt := range opts {
		opt(m)
	}
	go m.worker()
	return m, err
}

func defaultLookupNetIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func buildGeoIPConfig(cfg config.ObservabilityGeoIP, finder *assets.LocationFinder) geoip.Config {
	return geoip.Config{
		PrimaryMMDB: cfg.MMDB, ASNMMDB: cfg.ASNMMDB,
		LocationFinder: finder, IncludeLocation: true,
		DisableDiscovery: !cfg.AutoDiscover, DisableFallback: !cfg.AutoDiscover,
	}
}

// Reload hot-reloads the underlying MMDB / geoip.dat handles atomically.
func (m *ObserveGeoManager) Reload(cfg config.ObservabilityGeoIP, finder *assets.LocationFinder) error {
	if m == nil || m.engine == nil {
		return nil
	}
	next := buildGeoIPConfig(cfg, finder)
	// Reload keeps geolocation projections on one snapshot. Initial fallback stays asynchronous.
	next.SyncFallback = true
	return m.engine.Reload(next)
}

// WaitGeoReady waits until any background geoip.dat fallback load finishes.
func (m *ObserveGeoManager) WaitGeoReady(ctx context.Context) error {
	if m == nil || m.engine == nil {
		return nil
	}
	return m.engine.WaitReady(ctx)
}

// LookupIP resolves ip using the active GeoIP databases.
func (m *ObserveGeoManager) LookupIP(ip netip.Addr) *api.GeoLocation {
	if m == nil || m.engine == nil || !ip.IsValid() {
		return nil
	}
	info := m.engine.Lookup(ip)
	if !info.Found() {
		return nil
	}
	loc := geoInfoToAPI(info)
	return &loc
}

// LookupIPString parses raw and resolves its geolocation.
func (m *ObserveGeoManager) LookupIPString(raw string) *api.GeoLocation {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return nil
	}
	return m.LookupIP(addr)
}

// Capability converts pkg/geoip.Capabilities into the public API capability DTO.
func (m *ObserveGeoManager) Capability() api.ObserveGeoIPCapability {
	if m == nil || m.engine == nil {
		return api.ObserveGeoIPCapability{Source: "none"}
	}
	caps := m.engine.Capabilities()
	out := api.ObserveGeoIPCapability{
		Available: caps.Available,
		Source:    "none",
		HasCity:   caps.HasCity,
		HasCoords: caps.HasCoordinates,
		HasASN:    caps.HasASN,
	}
	switch {
	case caps.Primary.Loaded:
		out.Source = "mmdb"
		out.DatabaseType = caps.Primary.DatabaseType
		out.BuildEpoch = uint64(caps.Primary.BuildEpoch)
	case caps.ASN.Loaded:
		out.Source = "mmdb"
		out.DatabaseType = caps.ASN.DatabaseType
		out.BuildEpoch = uint64(caps.ASN.BuildEpoch)
	case caps.GeoIPDat.Loaded:
		out.Source = "geoip_dat"
		out.DatabaseType = "geoip.dat"
	}
	return out
}

// SyncNodes updates the active outbound node set. Hostname nodes are queued for async resolution
// so startup and config reload never block on DNS.
func (m *ObserveGeoManager) SyncNodes(endpoints []ObserveNodeEndpoint) {
	if m == nil {
		return
	}
	now := time.Now()
	seen := make(map[string]struct{}, len(endpoints))
	var hasNew bool

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	for _, ep := range endpoints {
		if ep.NodeID == "" {
			continue
		}
		seen[ep.NodeID] = struct{}{}
		host := extractHost(ep.Address)
		entry, exists := m.nodes[ep.NodeID]
		if !exists || entry.host != host {
			entry = &nodeGeoCacheEntry{endpoint: ep, host: host}
			m.nodes[ep.NodeID] = entry
		} else {
			entry.endpoint = ep
		}

		if addr, err := netip.ParseAddr(host); err == nil {
			addr = addr.Unmap()
			entry.resolvedIP = addr
			entry.expiresAt = time.Time{} // literal IP never expires
			continue
		}

		if host == "" {
			continue
		}
		if !entry.pending && (entry.expiresAt.IsZero() || now.After(entry.expiresAt)) {
			entry.pending = true
			m.inFlight++
			m.pendingQueue = append(m.pendingQueue, ep.NodeID)
			hasNew = true
		}
	}
	// Remove nodes that are no longer configured.
	for id := range m.nodes {
		if _, ok := seen[id]; !ok {
			delete(m.nodes, id)
		}
	}
	m.mu.Unlock()

	if hasNew {
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}
}

// NodeLocation geolocates a node's current address against the active database.
func (m *ObserveGeoManager) NodeLocation(nodeID string) *api.GeoLocation {
	if m == nil || nodeID == "" {
		return nil
	}
	m.mu.RLock()
	entry := m.nodes[nodeID]
	var ip netip.Addr
	if entry != nil {
		ip = entry.resolvedIP
	}
	m.mu.RUnlock()
	return m.LookupIP(ip)
}

// NodeLocations returns a deterministically sorted snapshot of all tracked
// outbound nodes with their resolved IP and geographic location.
func (m *ObserveGeoManager) NodeLocations() []api.NodeGeo {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	out := make([]api.NodeGeo, 0, len(m.nodes))
	for _, entry := range m.nodes {
		ng := api.NodeGeo{
			NodeID:   entry.endpoint.NodeID,
			NodeName: entry.endpoint.NodeName,
			Outbound: entry.endpoint.Outbound,
			Address:  entry.endpoint.Address,
		}
		if entry.resolvedIP.IsValid() {
			ng.ResolvedIP = entry.resolvedIP.String()
			if loc := m.LookupIP(entry.resolvedIP); loc != nil {
				ng.Location = *loc
			}
		}
		out = append(out, ng)
	}
	m.mu.RUnlock()
	slices.SortFunc(out, func(a, b api.NodeGeo) int {
		return cmp.Or(cmp.Compare(a.Outbound, b.Outbound), cmp.Compare(a.NodeName, b.NodeName), cmp.Compare(a.NodeID, b.NodeID))
	})
	return out
}

// WaitNodeGeo waits until all currently queued background node resolutions
// finish or ctx expires.
func (m *ObserveGeoManager) WaitNodeGeo(ctx context.Context) error {
	if m == nil {
		return nil
	}
	for {
		m.mu.Lock()
		if m.inFlight == 0 || m.closed {
			m.mu.Unlock()
			return nil
		}
		if m.idleCh == nil {
			m.idleCh = make(chan struct{})
		}
		ch := m.idleCh
		m.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Close stops the background node-IP worker and closes the GeoIP engine.
func (m *ObserveGeoManager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	if m.idleCh != nil {
		close(m.idleCh)
		m.idleCh = nil
	}
	m.mu.Unlock()

	m.cancel()
	<-m.done
	if m.engine != nil {
		return m.engine.Close()
	}
	return nil
}

func (m *ObserveGeoManager) dequeueNode() (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pendingHead >= len(m.pendingQueue) {
		return "", false
	}
	id := m.pendingQueue[m.pendingHead]
	m.pendingQueue[m.pendingHead] = ""
	m.pendingHead++
	if m.pendingHead == len(m.pendingQueue) {
		m.pendingQueue = m.pendingQueue[:0]
		m.pendingHead = 0
	}
	return id, true
}

func (m *ObserveGeoManager) worker() {
	defer close(m.done)
	var lastLookup time.Time
	for {
		if m.ctx.Err() != nil {
			return
		}
		nodeID, ok := m.dequeueNode()
		if !ok {
			next := m.scheduleNodeRefresh(time.Now())
			if !next.IsZero() && !next.After(time.Now()) {
				continue
			}
			var timer *time.Timer
			var refresh <-chan time.Time
			if !next.IsZero() {
				timer = time.NewTimer(time.Until(next))
				refresh = timer.C
			}
			select {
			case <-m.ctx.Done():
			case <-m.wake:
			case <-refresh:
			}
			if timer != nil {
				timer.Stop()
			}
			continue
		}
		if m.minInterval > 0 && !lastLookup.IsZero() {
			if wait := m.minInterval - time.Since(lastLookup); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-m.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}
		lastLookup = time.Now()
		m.resolveOneNode(nodeID)
	}
}

func (m *ObserveGeoManager) scheduleNodeRefresh(now time.Time) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	var next time.Time
	for id, entry := range m.nodes {
		if entry.pending || entry.expiresAt.IsZero() {
			continue
		}
		if !entry.expiresAt.After(now) {
			entry.pending = true
			m.inFlight++
			m.pendingQueue = append(m.pendingQueue, id)
			next = now
		} else if next.IsZero() || entry.expiresAt.Before(next) {
			next = entry.expiresAt
		}
	}
	return next
}

func (m *ObserveGeoManager) resolveOneNode(nodeID string) {
	m.mu.RLock()
	entry := m.nodes[nodeID]
	var host string
	if entry != nil {
		host = entry.host
	}
	m.mu.RUnlock()

	var resolved netip.Addr
	var lookupErr error

	if host != "" {
		reqCtx, cancel := context.WithTimeout(m.ctx, 3*time.Second)
		addrs, err := m.lookupIP(reqCtx, host)
		cancel()
		lookupErr = err
		if err == nil {
			for _, a := range addrs {
				a = a.Unmap()
				if a.IsValid() {
					resolved = a
					break
				}
			}
		}
	}

	now := time.Now()
	m.mu.Lock()
	if cur, ok := m.nodes[nodeID]; ok && cur.host == host {
		cur.pending = false
		if lookupErr == nil && resolved.IsValid() {
			cur.resolvedIP = resolved
			cur.expiresAt = now.Add(m.ttl)
		} else {
			cur.expiresAt = now.Add(m.errBackoff)
		}
	}
	m.decrementInFlightLocked()
	m.mu.Unlock()
}

func (m *ObserveGeoManager) decrementInFlightLocked() {
	if m.inFlight > 0 {
		m.inFlight--
	}
	if m.inFlight == 0 && m.idleCh != nil {
		close(m.idleCh)
		m.idleCh = nil
	}
}

func geoInfoToAPI(info geoip.GeoInfo) api.GeoLocation {
	return api.GeoLocation{
		CountryCode:   info.CountryCode,
		CountryName:   info.CountryName,
		ContinentCode: info.ContinentCode,
		City:          info.City,
		Latitude:      info.Latitude,
		Longitude:     info.Longitude,
		ASN:           info.ASN,
		ASOrg:         info.ASOrg,
	}
}

func extractHost(address string) string {
	s := strings.TrimSpace(address)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		return strings.Trim(u.Hostname(), "[]")
	}
	if _, after, ok := strings.Cut(s, "@"); ok {
		s = after
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(s, "[]")
}

var (
	originCGNATPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	originBenchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

func hasValidGeoCoords(lat, lon float64) bool {
	return !math.IsNaN(lat) && !math.IsNaN(lon) &&
		!math.IsInf(lat, 0) && !math.IsInf(lon, 0) &&
		lat >= -90 && lat <= 90 &&
		lon >= -180 && lon <= 180 &&
		(math.Abs(lat) > 0.001 || math.Abs(lon) > 0.001)
}

func enrichGeoLocationCentroid(loc *api.GeoLocation) {
	if loc == nil || loc.CountryCode == "" {
		return
	}
	cc := strings.ToUpper(strings.TrimSpace(loc.CountryCode))
	loc.CountryCode = cc
	c, ok := geoip.LookupCountryCentroid(cc)
	if !ok {
		return
	}
	if loc.CountryName == "" {
		loc.CountryName = c.Name
	}
	if loc.ContinentCode == "" {
		loc.ContinentCode = c.Continent
	}
	if !hasValidGeoCoords(loc.Latitude, loc.Longitude) {
		loc.Latitude = c.Lat
		loc.Longitude = c.Lon
	}
}

func hasNonCentroidGeoCoords(loc *api.GeoLocation) bool {
	if loc == nil || !hasValidGeoCoords(loc.Latitude, loc.Longitude) {
		return false
	}
	cc := strings.ToUpper(strings.TrimSpace(loc.CountryCode))
	if cc == "" {
		return true
	}
	c, ok := geoip.LookupCountryCentroid(cc)
	if !ok {
		return true
	}
	return math.Abs(loc.Latitude-c.Lat) > 0.05 || math.Abs(loc.Longitude-c.Lon) > 0.05
}

func isPublicOriginIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip.Is4() && (originCGNATPrefix.Contains(ip) || originBenchmarkPrefix.Contains(ip)) {
		return false
	}
	return true
}

// ResolveRouterOriginFromSnapshot geolocates the router's own public WAN or
// host interface IP (preferring main default-route IPv4, then other default
// IPv4, then IPv6 GUA, then other public local addresses) without any external
// network calls.
func (m *ObserveGeoManager) ResolveRouterOriginFromSnapshot(snapshot network.HostNetworkSnapshot) *api.GeoLocation {
	if m == nil {
		return nil
	}
	candidates := make([]netip.Addr, 0, len(snapshot.Interfaces)*2+len(snapshot.LocalAddresses))
	seen := make(map[netip.Addr]struct{}, len(snapshot.Interfaces)*2+len(snapshot.LocalAddresses))
	addCandidate := func(ip netip.Addr) {
		if !isPublicOriginIP(ip) {
			return
		}
		ip = ip.Unmap()
		if _, dup := seen[ip]; dup {
			return
		}
		seen[ip] = struct{}{}
		candidates = append(candidates, ip)
	}
	addString := func(raw string) {
		if raw == "" {
			return
		}
		if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			addCandidate(ip)
		}
	}

	// 1. Default-route IPv4 sources (main table first).
	for _, intf := range snapshot.Interfaces {
		if intf.MainDefault {
			addString(intf.IPv4Source)
		}
	}
	for _, intf := range snapshot.Interfaces {
		if !intf.MainDefault {
			addString(intf.IPv4Source)
		}
	}
	// 2. Default-route IPv6 sources (main table first).
	for _, intf := range snapshot.Interfaces {
		if intf.MainDefault {
			addString(intf.IPv6Source)
		}
	}
	for _, intf := range snapshot.Interfaces {
		if !intf.MainDefault {
			addString(intf.IPv6Source)
		}
	}
	// 3. Any remaining public local addresses (IPv4 before IPv6).
	for _, ip := range snapshot.LocalAddresses {
		if ip.Unmap().Is4() {
			addCandidate(ip)
		}
	}
	for _, ip := range snapshot.LocalAddresses {
		if ip.Unmap().Is6() {
			addCandidate(ip)
		}
	}

	var fallback *api.GeoLocation
	for _, ip := range candidates {
		loc := m.LookupIP(ip)
		if loc == nil {
			continue
		}
		hasSpecificLocation := strings.TrimSpace(loc.City) != "" || hasNonCentroidGeoCoords(loc)
		enrichGeoLocationCentroid(loc)
		if !hasValidGeoCoords(loc.Latitude, loc.Longitude) {
			continue
		}
		if hasSpecificLocation {
			return loc
		}
		if fallback == nil {
			fallback = loc
		}
	}
	return fallback
}
