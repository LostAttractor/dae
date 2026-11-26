// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/geoip"
	log "github.com/sirupsen/logrus"
)

var (
	// Non-globally-reachable IANA Special-Purpose IPv4 prefixes not already
	// excluded by netip.Addr stdlib predicates (IsPrivate, IsLoopback,
	// IsLinkLocalUnicast, IsMulticast, IsUnspecified).
	// See IANA IPv4 Special-Purpose Address Registry (RFC 6890 / RFC 8190).
	nonPublicIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // "This network" (RFC 1122)
		netip.MustParsePrefix("100.64.0.0/10"),   // Shared Address Space / CGNAT (RFC 6598)
		netip.MustParsePrefix("192.0.2.0/24"),    // Documentation TEST-NET-1 (RFC 5737)
		netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking (RFC 2544)
		netip.MustParsePrefix("198.51.100.0/24"), // Documentation TEST-NET-2 (RFC 5737)
		netip.MustParsePrefix("203.0.113.0/24"),  // Documentation TEST-NET-3 (RFC 5737)
		netip.MustParsePrefix("240.0.0.0/4"),     // Reserved for Future Use & Limited Broadcast (RFC 1112 / RFC 919)
	}
	ietfProtocolV4Prefix = netip.MustParsePrefix("192.0.0.0/24") // IETF Protocol Assignments (RFC 6890)
	pcpAnycastV4         = netip.AddrFrom4([4]byte{192, 0, 0, 9})
	turnAnycastV4        = netip.AddrFrom4([4]byte{192, 0, 0, 10})

	// Non-globally-reachable IANA Special-Purpose IPv6 prefixes not already
	// excluded by netip.Addr stdlib predicates (IsPrivate, IsLoopback,
	// IsLinkLocalUnicast, IsMulticast, IsUnspecified) or Is4In6.
	// See IANA IPv6 Special-Purpose Address Registry (RFC 6890 / RFC 9637).
	nonPublicIPv6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("64:ff9b:1::/48"), // IPv4-IPv6 Translation Local-Use (RFC 8215)
		netip.MustParsePrefix("100::/64"),       // Discard-Only Address Block (RFC 6666)
		netip.MustParsePrefix("100:0:0:1::/64"), // Dummy IPv6 Prefix (RFC 9780)
		netip.MustParsePrefix("2001:db8::/32"),  // Documentation (RFC 3849)
		netip.MustParsePrefix("3fff::/20"),      // Documentation (RFC 9637)
		netip.MustParsePrefix("5f00::/16"),      // Segment Routing (SRv6) SIDs (RFC 9602)
	}
	ietfProtocolV6Prefix = netip.MustParsePrefix("2001::/23") // IETF Protocol Assignments (RFC 2928)
	// Globally reachable sub-allocations inside 2001::/23 per IANA registry.
	publicIETFProtocolV6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("2001:1::1/128"),   // Port Control Protocol Anycast (RFC 7723)
		netip.MustParsePrefix("2001:1::2/128"),   // Traversal Using Relays around NAT Anycast (RFC 8155)
		netip.MustParsePrefix("2001:1::3/128"),   // DNS-SD / Anycast (IANA)
		netip.MustParsePrefix("2001:3::/32"),     // AMT (RFC 7450)
		netip.MustParsePrefix("2001:4:112::/48"), // AS112-v6 (RFC 7535)
		netip.MustParsePrefix("2001:20::/28"),    // ORCHIDv2 (RFC 7343)
		netip.MustParsePrefix("2001:30::/28"),    // Drone Remote ID Protocol Entity Tags (RFC 9374)
	}
)

func isPublicGeoIPAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	if addr.Is4() {
		if ietfProtocolV4Prefix.Contains(addr) {
			return addr == pcpAnycastV4 || addr == turnAnycastV4
		}
		for _, p := range nonPublicIPv4Prefixes {
			if p.Contains(addr) {
				return false
			}
		}
		return true
	}
	if addr.Is4In6() {
		return false
	}
	if ietfProtocolV6Prefix.Contains(addr) {
		for _, p := range publicIETFProtocolV6Prefixes {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, p := range nonPublicIPv6Prefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// pluginGeoIPService provides a lazy, reload-stable plugin.GeoIPService backed
// by a hot-reloadable pkg/geoip.Engine. No files are probed, mmap'd, or parsed
// until the first lookup of a public IP address.
type pluginGeoIPService struct {
	engine atomic.Pointer[geoip.Engine]

	mu         sync.Mutex
	geoDirs    []string
	closed     bool
	loadDone   chan struct{}
	loadCancel context.CancelFunc
	openEngine func(context.Context, geoip.Config) (*geoip.Engine, error) // optional test hook
}

var _ plugin.GeoIPService = (*pluginGeoIPService)(nil)

func newPluginGeoIPService(geoDirs []string) *pluginGeoIPService {
	return &pluginGeoIPService{
		geoDirs: slices.Clone(geoDirs),
	}
}

func (s *pluginGeoIPService) ensureEngine(ctx context.Context) *geoip.Engine {
	if ctx.Err() != nil {
		return nil
	}
	if eng := s.engine.Load(); eng != nil {
		return eng
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	if s.loadDone == nil {
		loadCtx, cancel := context.WithCancel(context.Background())
		s.loadDone = make(chan struct{})
		s.loadCancel = cancel
		go s.loadEngine(loadCtx, s.loadDone, geoip.Config{
			LocationFinder: assets.NewLocationFinder(s.geoDirs),
			SyncFallback:   true,
		})
	}
	done := s.loadDone
	s.mu.Unlock()
	select {
	case <-done:
		if ctx.Err() == nil {
			return s.engine.Load()
		}
	case <-ctx.Done():
	}
	return nil
}

func (s *pluginGeoIPService) loadEngine(ctx context.Context, done chan struct{}, cfg geoip.Config) {
	defer close(done)
	open := s.openEngine
	if open == nil {
		open = geoip.OpenContext
	}
	eng, err := open(ctx, cfg)
	if err != nil && ctx.Err() == nil {
		log.WithError(err).Warn("Could not initialize GeoIP databases for plugins")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadCancel()
	s.loadCancel = nil
	if s.closed {
		_ = eng.Close()
		return
	}
	if eng == nil {
		s.loadDone = nil
		return
	}
	s.engine.Store(eng)
}

func (s *pluginGeoIPService) Reload(geoDirs []string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	for s.loadCancel != nil {
		done := s.loadDone
		s.mu.Unlock()
		<-done
		s.mu.Lock()
	}
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.geoDirs = slices.Clone(geoDirs)
	eng := s.engine.Load()
	if eng == nil {
		return nil
	}
	err := eng.Reload(geoip.Config{
		LocationFinder: assets.NewLocationFinder(s.geoDirs),
	})
	if err != nil {
		log.WithError(err).Warn("Could not reload GeoIP databases for plugins")
	}
	return err
}

func (s *pluginGeoIPService) WaitReady(ctx context.Context) error {
	if s == nil {
		return nil
	}
	eng := s.engine.Load()
	if eng == nil {
		return nil
	}
	return eng.WaitReady(ctx)
}

func (s *pluginGeoIPService) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	if s.loadCancel != nil {
		s.loadCancel()
	}
	eng := s.engine.Swap(nil)
	done := s.loadDone
	s.mu.Unlock()
	if done != nil {
		<-done
	}
	return eng.Close()
}

func (s *pluginGeoIPService) LookupCountry(ctx context.Context, addr netip.Addr) string {
	if s == nil {
		return ""
	}
	addr = addr.Unmap()
	if !isPublicGeoIPAddr(addr) {
		return ""
	}
	eng := s.ensureEngine(ctx)
	if eng == nil {
		return ""
	}
	code := eng.LookupCountry(addr)
	if !geoip.IsValidCountryCode(code) {
		return ""
	}
	return code
}

func (s *pluginGeoIPService) LookupASN(ctx context.Context, addr netip.Addr) (uint32, string) {
	if s == nil {
		return 0, ""
	}
	addr = addr.Unmap()
	if !isPublicGeoIPAddr(addr) {
		return 0, ""
	}
	eng := s.ensureEngine(ctx)
	if eng == nil {
		return 0, ""
	}
	return eng.LookupASN(addr)
}
