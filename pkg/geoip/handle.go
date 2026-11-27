// SPDX-License-Identifier: AGPL-3.0-only

package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"

	"github.com/daeuniverse/dae/common/fileio"
	"github.com/oschwald/maxminddb-golang/v2"
	"golang.org/x/sys/unix"
)

type mmapRegion struct {
	unmapped atomic.Bool
	data     []byte
}

func (m *mmapRegion) release() {
	if m != nil && m.unmapped.CompareAndSwap(false, true) {
		_ = unix.Munmap(m.data)
	}
}

// mmdbHandle wraps an immutable mmap'd *maxminddb.Reader with on-disk
// FileIdentity tracking and a bounded lock-free offset cache.
type mmdbHandle struct {
	path           string
	identity       FileIdentity
	reader         *maxminddb.Reader
	mapped         *mmapRegion
	cleanup        runtime.Cleanup
	cache          *offsetCache[geoAttribution]
	locationCache  *offsetCache[geoRecord]
	mayHaveASN     bool
	hasCountry     bool
	hasCity        bool
	hasCoordinates bool
	hasASN         bool
}

// dbTypeMayContainASN returns false for well-known pure-geolocation MMDB types
// that never contain ASN fields, letting LookupASN skip querying the primary DB
// when a dedicated ASN DB is loaded. Unknown/hybrid DB types conservatively return true.
func dbTypeMayContainASN(dbType string) bool {
	switch strings.ToLower(dbType) {
	case "geolite2-country", "geoip2-country",
		"geolite2-city", "geoip2-city",
		"dbip-country-lite", "dbip-city-lite",
		"sing-geoip", "metacubex", "clash":
		return false
	default:
		return true
	}
}

func openMMDB(ctx context.Context, path string, cacheSize int, includeLocation bool) (*mmdbHandle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, info, err := fileio.OpenRegular(path)
	if err != nil {
		return nil, fmt.Errorf("geoip: open mmdb %q: %w", path, err)
	}
	defer f.Close()

	id, err := fileIdentityFromInfo(path, info)
	if err != nil {
		return nil, fmt.Errorf("geoip: stat %q: %w", path, err)
	}
	size64 := info.Size()
	if size64 == 0 {
		return nil, fmt.Errorf("geoip: open mmdb %q: file is empty", path)
	}
	size := int(size64)
	if int64(size) != size64 {
		return nil, fmt.Errorf("geoip: open mmdb %q: file too large", path)
	}

	var region *mmapRegion
	data, err := unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		if errors.Is(err, unix.ENODEV) {
			data, err = io.ReadAll(fileio.NewContextReader(ctx, f))
			if err != nil {
				return nil, fmt.Errorf("geoip: read mmdb %q: %w", path, err)
			}
		} else {
			return nil, fmt.Errorf("geoip: mmap mmdb %q: %w", path, err)
		}
	} else {
		region = &mmapRegion{data: data}
	}

	reader, err := maxminddb.OpenBytes(data)
	if err != nil {
		region.release()
		return nil, fmt.Errorf("geoip: open mmdb %q: %w", path, err)
	}
	h := &mmdbHandle{
		path:       path,
		identity:   id,
		reader:     reader,
		mapped:     region,
		mayHaveASN: dbTypeMayContainASN(reader.Metadata.DatabaseType),
	}
	if includeLocation {
		h.locationCache = newOffsetCache[geoRecord](cacheSize)
	} else {
		h.cache = newOffsetCache[geoAttribution](cacheSize)
	}
	if region != nil {
		h.cleanup = runtime.AddCleanup(h, func(m *mmapRegion) {
			m.release()
		}, region)
	}
	h.inspectFeatures(ctx)
	return h, nil
}

func (h *mmdbHandle) inspectFeatures(ctx context.Context) {
	dbType := strings.ToLower(h.reader.Metadata.DatabaseType)
	h.hasASN = strings.Contains(dbType, "asn")
	h.hasCity = strings.Contains(dbType, "city") || strings.Contains(dbType, "enterprise")
	h.hasCoordinates = h.hasCity
	h.hasCountry = h.hasCity || strings.Contains(dbType, "country") || dbType == "sing-geoip" ||
		dbType == "metacubex" || dbType == "clash"
	if h.locationCache == nil {
		return
	}

	// Custom MMDBs can hold the same record layouts under different names.
	i := 0
	for res := range h.reader.Networks() {
		if i >= 8 || res.Err() != nil || ctx.Err() != nil {
			break
		}
		i++
		dec := geoRecordDecoder{location: new(geoLocation)}
		if err := res.Decode(&dec); err != nil {
			continue
		}
		rec := dec.record()
		h.hasCountry = h.hasCountry || rec.CountryCode != ""
		h.hasASN = h.hasASN || rec.ASN != 0 || rec.ASOrg != ""
		if rec.location != nil {
			h.hasCity = h.hasCity || rec.location.city != ""
			h.hasCoordinates = h.hasCoordinates || rec.location.hasCoords
		}
	}
}

func (h *mmdbHandle) status() DBStatus {
	if h == nil {
		return DBStatus{}
	}
	return DBStatus{
		Loaded:       true,
		DatabaseType: h.reader.Metadata.DatabaseType,
		BuildEpoch:   h.reader.Metadata.BuildEpoch,
	}
}

func (h *mmdbHandle) close() {
	if h == nil {
		return
	}
	if h.reader != nil {
		_ = h.reader.Close()
		h.reader = nil
	}
	if h.mapped != nil {
		h.cleanup.Stop()
		h.mapped.release()
		h.mapped = nil
	}
}

// lookup resolves an already-valid, already-unmapped ip against this MMDB
// handle using the lock-free offset cache and zero-reflection cursor decoder.
func (h *mmdbHandle) lookup(ip netip.Addr) (geoRecord, bool) {
	if h == nil {
		return geoRecord{}, false
	}
	if ip.Is6() && h.reader.Metadata.IPVersion == 4 {
		return geoRecord{}, false
	}
	res := h.reader.Lookup(ip)
	if !res.Found() {
		return geoRecord{}, false
	}
	offset := res.Offset()
	details := h.locationCache
	if details != nil {
		if cached, ok := details.Get(offset); ok {
			return cached, cached.found()
		}
	} else if cached, ok := h.cache.Get(offset); ok {
		return geoRecord{geoAttribution: cached}, cached.found()
	}

	var dec geoRecordDecoder
	if details != nil {
		dec.location = new(geoLocation)
	}
	if err := res.Decode(&dec); err != nil {
		return geoRecord{}, false
	}
	info := dec.record()
	if details != nil {
		details.Put(offset, info)
	} else {
		h.cache.Put(offset, info.geoAttribution)
	}
	return info, info.found()
}
