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
	path       string
	identity   FileIdentity
	reader     *maxminddb.Reader
	mapped     *mmapRegion
	cleanup    runtime.Cleanup
	cache      *offsetCache
	mayHaveASN bool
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

func openMMDB(ctx context.Context, path string, cacheSize int) (*mmdbHandle, error) {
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
		cache:      newOffsetCache(cacheSize),
		mayHaveASN: dbTypeMayContainASN(reader.Metadata.DatabaseType),
	}
	if region != nil {
		h.cleanup = runtime.AddCleanup(h, func(m *mmapRegion) {
			m.release()
		}, region)
	}
	return h, nil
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
func (h *mmdbHandle) lookup(ip netip.Addr) (GeoInfo, bool) {
	if h == nil {
		return GeoInfo{}, false
	}
	if ip.Is6() && h.reader.Metadata.IPVersion == 4 {
		return GeoInfo{}, false
	}
	res := h.reader.Lookup(ip)
	if !res.Found() {
		return GeoInfo{}, false
	}
	offset := res.Offset()
	if cached, ok := h.cache.Get(offset); ok {
		return cached, cached.Found()
	}

	var dec geoRecordDecoder
	dec.reset()
	if err := res.Decode(&dec); err != nil {
		return GeoInfo{}, false
	}
	info := dec.info
	h.cache.Put(offset, info)
	return info, info.Found()
}
