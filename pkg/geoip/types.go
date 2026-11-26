// SPDX-License-Identifier: AGPL-3.0-only

// Package geoip provides a zero-copy mmap MaxMind DB (MMDB) and geoip.dat
// geolocation engine with lock-free offset caching, zero-reflection decoding,
// and atomic hot-reload.
package geoip

import "github.com/daeuniverse/dae/common/assets"

// GeoInfo contains resolved country and ASN metadata for an IP address.
type GeoInfo struct {
	CountryCode string
	ASOrg       string
	ASN         uint32
}

// Empty reports whether no country or ASN fields are populated.
func (g GeoInfo) Empty() bool {
	return g.CountryCode == "" && g.ASN == 0 && g.ASOrg == ""
}

// Found reports whether at least one country or ASN field is populated.
func (g GeoInfo) Found() bool {
	return !g.Empty()
}

// Config configures which GeoIP/ASN databases an Engine opens or discovers.
// Publish MMDB updates by atomically replacing the file, then reload. An
// active mapping still reads its original inode until the Engine releases it.
type Config struct {
	// PrimaryMMDB is an explicit path to a Country, City, or simple GeoIP MMDB.
	// If empty and discovery is enabled (with a non-nil LocationFinder), common
	// filenames are searched via LocationFinder.
	PrimaryMMDB string

	// ASNMMDB is an explicit path to an optional secondary ASN MMDB.
	ASNMMDB string

	// GeoIPDat is an explicit path to a geoip.dat fallback database.
	GeoIPDat string

	// LocationFinder is used to discover database files in DAE_LOCATION_ASSET
	// and standard asset directories when explicit paths are empty.
	LocationFinder *assets.LocationFinder

	// DisableDiscovery restricts MMDB lookup to explicitly configured names.
	DisableDiscovery bool

	// DisableFallback skips loading geoip.dat when no primary MMDB is present.
	DisableFallback bool

	// SyncFallback loads geoip.dat synchronously during Open/Reload instead
	// of in a background goroutine.
	SyncFallback bool

	// CacheSize sets the per-DB offset cache capacity (rounded up to a power
	// of two; defaults to DefaultOffsetCacheSize = 4096).
	CacheSize int
}

// FileIdentity uniquely identifies a file version on disk for hot-reload reuse.
type FileIdentity struct {
	Dev         uint64
	Ino         uint64
	Size        int64
	ModTimeNano int64
}
