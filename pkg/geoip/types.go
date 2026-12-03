// SPDX-License-Identifier: AGPL-3.0-only

// Package geoip provides a zero-copy mmap MaxMind DB (MMDB) and geoip.dat
// geolocation engine with lock-free offset caching, zero-reflection decoding,
// and atomic hot-reload.
package geoip

import "github.com/daeuniverse/dae/common/assets"

// GeoInfo contains resolved country and ASN metadata and optional location details.
type GeoInfo struct {
	CountryCode   string
	ASOrg         string
	ASN           uint32
	CountryName   string
	ContinentCode string
	City          string
	Latitude      float64
	Longitude     float64
	HasCoords     bool
}

// Empty reports whether neither attribution nor location was found.
func (g GeoInfo) Empty() bool {
	return g.CountryCode == "" && g.ASN == 0 && g.ASOrg == "" && g.City == "" && !g.HasCoords
}

// Found reports whether attribution or a location was found.
func (g GeoInfo) Found() bool {
	return !g.Empty()
}

// DBStatus identifies an active IP database.
type DBStatus struct {
	Loaded       bool
	DatabaseType string
	BuildEpoch   uint
}

// Capabilities describes the features of the active IP databases.
type Capabilities struct {
	Available      bool
	HasCity        bool
	HasCoordinates bool
	HasASN         bool
	Primary        DBStatus
	ASN            DBStatus
	GeoIPDat       DBStatus
}

// Keep the offset cache compact for country and ASN queries.
type geoAttribution struct {
	CountryCode string
	ASOrg       string
	ASN         uint32
}

func (a geoAttribution) found() bool {
	return a.CountryCode != "" || a.ASN != 0 || a.ASOrg != ""
}

type geoRecord struct {
	geoAttribution
	location *geoLocation
}

type geoLocation struct {
	countryName string
	continent   string
	city        string
	latitude    float64
	longitude   float64
	hasCoords   bool
}

func (r geoRecord) found() bool {
	return r.geoAttribution.found() ||
		r.location != nil && (r.location.city != "" || r.location.hasCoords)
}

func (r geoRecord) info() GeoInfo {
	info := GeoInfo{CountryCode: r.CountryCode, ASOrg: r.ASOrg, ASN: r.ASN}
	if loc := r.location; loc != nil {
		info.CountryName = loc.countryName
		info.ContinentCode = loc.continent
		info.City = loc.city
		info.Latitude = loc.latitude
		info.Longitude = loc.longitude
		info.HasCoords = loc.hasCoords
	}
	enrichWithCentroid(&info)
	return info
}

// Config configures which GeoIP/ASN databases an Engine opens or discovers.
// Publish MMDB updates by atomically replacing the file, then reload. An
// active mapping still reads its original inode until the Engine releases it.
type Config struct {
	// PrimaryMMDB is an explicit path to a Country, City, or simple GeoIP MMDB.
	// If empty and discovery is enabled (with a non-nil LocationFinder), common
	// filenames are searched via LocationFinder.
	PrimaryMMDB string

	// IncludeLocation decodes city, name, and coordinate details and prefers
	// City databases during auto-discovery.
	IncludeLocation bool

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
