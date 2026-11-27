// SPDX-License-Identifier: AGPL-3.0-only

package geoip

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/daeuniverse/dae/common/assets"
)

var (
	countryMMDBCandidates = []string{
		"GeoLite2-Country.mmdb",
		"GeoIP2-Country.mmdb",
		"Country.mmdb",
		"geoip.mmdb",
	}
	cityMMDBCandidates = []string{
		"GeoLite2-City.mmdb",
		"GeoIP2-City.mmdb",
		"dbip-city.mmdb",
		"geoip-city.mmdb",
	}
	primaryMMDBCandidates  = slices.Concat(countryMMDBCandidates, cityMMDBCandidates)
	locationMMDBCandidates = slices.Concat(
		cityMMDBCandidates, []string{"dbip-city-lite.mmdb", "City.mmdb"},
		countryMMDBCandidates, []string{"GeoCN.mmdb"},
	)
	asnMMDBCandidates = []string{
		"GeoLite2-ASN.mmdb",
		"GeoIP2-ASN.mmdb",
		"dbip-asn.mmdb",
		"asn.mmdb",
	}
)

// Engine is a concurrency-safe, hot-reloadable GeoIP/ASN resolver backed by
// zero-copy mmap MMDB handles and an optional geoip.dat radix-trie fallback.
type Engine struct {
	// rw guards primary, asn, and dat pointers. Lookups take RLock; Reload and
	// Close perform all I/O outside rw and hold Lock only for pointer swaps.
	rw      sync.RWMutex
	primary *mmdbHandle
	asn     *mmdbHandle
	dat     *datDB

	// mu serializes Reload, Close, and background geoip.dat publication.
	// Lock ordering: always acquire mu before rw.
	mu           sync.Mutex
	closed       bool
	bgCancel     context.CancelFunc
	bgDone       chan struct{}
	bgErr        error
	bgPendingASN *mmdbHandle
	bgWG         sync.WaitGroup
}

// Open creates a new GeoIP Engine and loads the configured or discovered databases.
// When explicit paths are provided and fail to open, an error is returned while
// still initializing any other successfully opened databases. When no databases
// exist at all during auto-discovery, Open returns a valid empty Engine and a nil error.
func Open(cfg Config) (*Engine, error) {
	return OpenContext(context.Background(), cfg)
}

// OpenContext is Open with cancellation during discovery and initial loading.
// An asynchronous fallback load is owned by the returned Engine.
func OpenContext(ctx context.Context, cfg Config) (*Engine, error) {
	e := &Engine{}
	return e, e.reload(ctx, cfg)
}

// LookupCountry resolves the canonical uppercase ISO-3166-1 alpha-2 country
// code for ip using only the primary MMDB or geoip.dat (skipping ASN lookups).
func (e *Engine) LookupCountry(ip netip.Addr) string {
	if e == nil || !ip.IsValid() {
		return ""
	}
	ip = ip.Unmap()
	e.rw.RLock()
	var country string
	if e.primary != nil {
		info, _ := e.primary.lookup(ip)
		country = info.CountryCode
	} else if e.dat != nil {
		country = e.dat.lookupCountry(ip)
	}
	e.rw.RUnlock()
	return country
}

// mergeSecondaryASN fills missing ASN/ASOrg from secondary onto primary.
// When primary already has an ASN without ASOrg, secondary's ASOrg is adopted
// only if both databases report the same ASN; conflicting ASNs preserve primary's
// attribution rather than mixing organizations across autonomous systems.
func mergeSecondaryASN(info *geoRecord, asnInfo geoRecord) {
	if info.ASN == 0 {
		info.ASN = asnInfo.ASN
		if info.ASOrg == "" {
			info.ASOrg = asnInfo.ASOrg
		}
		return
	}
	if info.ASOrg == "" && asnInfo.ASN == info.ASN && asnInfo.ASOrg != "" {
		info.ASOrg = asnInfo.ASOrg
	}
}

// LookupASN resolves the ASN and AS organization for ip. Queries the dedicated
// ASN MMDB directly when the primary database cannot contain ASN fields; for
// hybrid primary databases, preserves primary ASN attribution and fills missing
// ASOrg from the secondary ASN MMDB only when both report the same ASN.
func (e *Engine) LookupASN(ip netip.Addr) (uint32, string) {
	if e == nil || !ip.IsValid() {
		return 0, ""
	}
	ip = ip.Unmap()
	e.rw.RLock()
	var info geoRecord
	if e.asn != nil && (e.primary == nil || !e.primary.mayHaveASN) {
		info, _ = e.asn.lookup(ip)
	} else {
		if e.primary != nil {
			info, _ = e.primary.lookup(ip)
		}
		if e.asn != nil && (info.ASN == 0 || info.ASOrg == "") {
			if asnInfo, ok := e.asn.lookup(ip); ok {
				mergeSecondaryASN(&info, asnInfo)
			}
		}
	}
	e.rw.RUnlock()
	return info.ASN, info.ASOrg
}

// Lookup resolves attribution and location for ip from the active databases.
func (e *Engine) Lookup(ip netip.Addr) GeoInfo {
	if e == nil || !ip.IsValid() {
		return GeoInfo{}
	}
	ip = ip.Unmap()
	e.rw.RLock()
	var info geoRecord
	if e.primary != nil {
		info, _ = e.primary.lookup(ip)
	} else if e.dat != nil {
		info.CountryCode = e.dat.lookupCountry(ip)
	}
	if e.asn != nil && (info.ASN == 0 || info.ASOrg == "") {
		if asnInfo, ok := e.asn.lookup(ip); ok {
			mergeSecondaryASN(&info, asnInfo)
		}
	}
	e.rw.RUnlock()
	return info.info()
}

// Capabilities describes the active database snapshot.
func (e *Engine) Capabilities() Capabilities {
	if e == nil {
		return Capabilities{}
	}
	e.rw.RLock()
	defer e.rw.RUnlock()

	caps := Capabilities{
		Primary: e.primary.status(),
		ASN:     e.asn.status(),
		HasASN:  e.asn != nil,
	}
	if primary := e.primary; primary != nil {
		caps.HasCity = primary.hasCity
		caps.HasCoordinates = primary.hasCoordinates || primary.hasCountry
		caps.HasASN = caps.HasASN || primary.hasASN
	}
	if e.dat != nil {
		caps.GeoIPDat = DBStatus{Loaded: true, DatabaseType: "geoip.dat"}
		caps.HasCoordinates = true
	}
	caps.Available = caps.HasCity || caps.HasCoordinates || caps.HasASN
	return caps
}

// WaitReady blocks until any background geoip.dat fallback load completes or
// ctx is canceled. Returns nil immediately if no background load is active.
func (e *Engine) WaitReady(ctx context.Context) error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	done := e.bgDone
	e.mu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		e.mu.Lock()
		var err error
		if e.bgDone == done {
			err = e.bgErr
		}
		e.mu.Unlock()
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Reload atomically refreshes the Engine's databases according to cfg. Unchanged
// files (matching path and FileIdentity) reuse their existing mmap handle and
// warm offset cache without re-opening.
func (e *Engine) Reload(cfg Config) error {
	return e.reload(context.Background(), cfg)
}

func (e *Engine) reload(ctx context.Context, cfg Config) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return os.ErrClosed
	}

	// Safe to read without rw.Lock because mu is the sole writer.
	oldPrimary, oldASN, oldDat := e.primary, e.asn, e.dat
	hasExisting := oldPrimary != nil || oldASN != nil || oldDat != nil

	candidates := primaryMMDBCandidates
	if cfg.IncludeLocation {
		candidates = locationMMDBCandidates
	}
	primaryPath, primaryErr := resolveMMDB(ctx, cfg, cfg.PrimaryMMDB, candidates)
	asnPath, asnErr := resolveMMDB(ctx, cfg, cfg.ASNMMDB, asnMMDBCandidates)

	var (
		primary *mmdbHandle
		asn     *mmdbHandle
		dat     *datDB
		datErr  error
		loadErr = errors.Join(primaryErr, asnErr)
	)

	if primaryErr == nil && primaryPath != "" {
		primary, primaryErr = openOrReuseHandle(ctx, primaryPath, cfg.CacheSize, cfg.IncludeLocation, oldPrimary)
		if primaryErr != nil && (cfg.PrimaryMMDB != "" || oldPrimary != nil) {
			loadErr = errors.Join(loadErr, primaryErr)
		}
	}
	if asnErr == nil && asnPath != "" && asnPath != primaryPath {
		asn, asnErr = openOrReuseHandle(ctx, asnPath, cfg.CacheSize, false, oldASN)
		if asnErr != nil && (cfg.ASNMMDB != "" || oldASN != nil) {
			loadErr = errors.Join(loadErr, asnErr)
		}
	}

	var datPath string
	var startBGDat bool
	if primary == nil && !cfg.DisableFallback {
		datPath, datErr = resolveGeoIPDat(ctx, cfg)
		loadErr = errors.Join(loadErr, datErr)
		if datPath != "" {
			if oldDat != nil && oldDat.path == datPath {
				if id, err := statFileIdentity(datPath); err == nil && id == oldDat.identity {
					dat = oldDat
				}
			}
			if dat == nil {
				if cfg.SyncFallback {
					dat, datErr = loadGeoIPDat(ctx, datPath)
					if datErr != nil && (cfg.GeoIPDat != "" || hasExisting) {
						loadErr = errors.Join(loadErr, datErr)
					}
				} else {
					startBGDat = true
				}
			}
		}
	}

	if ctxErr := ctx.Err(); ctxErr != nil || loadErr != nil && hasExisting {
		if primary != nil && primary != oldPrimary {
			primary.close()
		}
		if asn != nil && asn != oldASN {
			asn.close()
		}
		e.mu.Unlock()
		return cmp.Or(ctxErr, loadErr)
	}

	e.cancelBackgroundLocked()
	if startBGDat {
		// Keep usable active data until the background geoip.dat succeeds.
		// If currently empty, publish any opened ASN handle immediately.
		if !hasExisting && asn != nil {
			e.rw.Lock()
			e.asn = asn
			e.rw.Unlock()
		}
		bgCtx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		e.bgCancel = cancel
		e.bgDone = done
		e.bgErr = nil
		e.bgPendingASN = asn
		e.bgWG.Add(1)
		go e.loadDatBackground(bgCtx, done, datPath)
		e.mu.Unlock()
		return loadErr
	}

	e.rw.Lock()
	e.primary = primary
	e.asn = asn
	e.dat = dat
	e.rw.Unlock()

	if oldPrimary != nil && oldPrimary != primary {
		oldPrimary.close()
	}
	if oldASN != nil && oldASN != asn {
		oldASN.close()
	}
	e.mu.Unlock()
	return loadErr
}

func (e *Engine) loadDatBackground(ctx context.Context, done chan struct{}, datPath string) {
	defer e.bgWG.Done()
	defer close(done)
	loaded, err := loadGeoIPDat(ctx, datPath)

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || ctx.Err() != nil || e.bgDone != done {
		return
	}
	e.bgErr = err
	pendingASN := e.bgPendingASN
	e.bgPendingASN = nil
	if err != nil {
		if pendingASN != nil && pendingASN != e.asn {
			pendingASN.close()
		}
		return
	}

	oldPrimary, oldASN := e.primary, e.asn
	e.rw.Lock()
	e.primary = nil
	e.asn = pendingASN
	e.dat = loaded
	e.rw.Unlock()

	if oldPrimary != nil {
		oldPrimary.close()
	}
	if oldASN != nil && oldASN != pendingASN {
		oldASN.close()
	}
}

func (e *Engine) cancelBackgroundLocked() {
	if e.bgCancel != nil {
		e.bgCancel()
		e.bgCancel = nil
	}
	if e.bgPendingASN != nil && e.bgPendingASN != e.asn {
		e.bgPendingASN.close()
	}
	e.bgPendingASN = nil
	e.bgDone = nil
	e.bgErr = nil
}

// Close stops any background loader and closes all active mmap'd handles once
// in-flight lookups complete.
func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		e.bgWG.Wait()
		return nil
	}
	e.closed = true
	e.cancelBackgroundLocked()

	oldPrimary, oldASN := e.primary, e.asn
	e.rw.Lock()
	e.primary = nil
	e.asn = nil
	e.dat = nil
	e.rw.Unlock()

	if oldPrimary != nil {
		oldPrimary.close()
	}
	if oldASN != nil {
		oldASN.close()
	}
	e.mu.Unlock()

	e.bgWG.Wait()
	return nil
}

func openOrReuseHandle(ctx context.Context, path string, cacheSize int, includeLocation bool, prev *mmdbHandle) (*mmdbHandle, error) {
	id, err := statFileIdentity(path)
	if err != nil {
		return nil, err
	}
	if prev != nil && prev.path == path && prev.identity == id && (prev.locationCache != nil) == includeLocation {
		return prev, nil
	}
	return openMMDB(ctx, path, cacheSize, includeLocation)
}

func resolveMMDB(ctx context.Context, cfg Config, path string, candidates []string) (string, error) {
	if path != "" {
		if cfg.LocationFinder == nil || filepath.IsAbs(path) {
			return path, nil
		}
		resolved, err := cfg.LocationFinder.GetLocationAssetContext(ctx, path)
		if err != nil {
			return path, err
		}
		return resolved, nil
	}
	if cfg.DisableDiscovery {
		return "", nil
	}
	return findFirstAsset(ctx, cfg.LocationFinder, candidates)
}

func resolveGeoIPDat(ctx context.Context, cfg Config) (string, error) {
	if cfg.GeoIPDat != "" {
		return cfg.GeoIPDat, nil
	}
	return findFirstAsset(ctx, cfg.LocationFinder, []string{"geoip.dat"})
}

func findFirstAsset(ctx context.Context, finder *assets.LocationFinder, names []string) (string, error) {
	if finder == nil {
		return "", nil
	}
	for _, name := range names {
		path, err := finder.GetLocationAssetContext(ctx, name)
		if !errors.Is(err, os.ErrNotExist) {
			return path, err
		}
	}
	return "", nil
}
