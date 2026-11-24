// SPDX-License-Identifier: AGPL-3.0-only

package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	log "github.com/sirupsen/logrus"
)

const maxConcurrentEntryLookups = 8

type entryDiscoveryKey struct {
	host, iface string
	mark        uint32
	markSet     bool // An explicit zero is different from inheriting the global mark.
}

type entryDiscovery struct {
	key      entryDiscoveryKey
	path     *PathSpec
	families uint8
	err      error
	retryDNS bool
}

// EntryDiscoveries is owned by one configuration preparation. It shares DNS
// and local-route observations across groups, and is discarded before reload.
// Effective egress settings are part of the key; family masks apply afterward.
type EntryDiscoveries struct {
	mu      sync.Mutex
	entries map[entryPreparationKey]*entryPreparationResult
}
type entryPreparationKey struct {
	host, iface, resolver string
	mark                  uint32
}
type entryPreparationResult struct {
	ready    chan struct{}
	families uint8
	err      error
}

func (d *EntryDiscoveries) lookup(ctx context.Context, path *PathSpec, option *dialer.GlobalOption, discover func(context.Context, *PathSpec) (uint8, error)) (uint8, error) {
	key := entryPreparationKey{host: entryHostname(path.Nodes[0].Property.Address), iface: path.Entry.Interface, resolver: option.DNSResolver, mark: path.effectiveMark(option)}
	d.mu.Lock()
	if result := d.entries[key]; result != nil {
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-result.ready:
			return result.families, result.err
		}
	}
	if d.entries == nil {
		d.entries = make(map[entryPreparationKey]*entryPreparationResult)
	}
	result := &entryPreparationResult{ready: make(chan struct{})}
	d.entries[key] = result
	d.mu.Unlock()
	result.families, result.err = discover(ctx, path)
	close(result.ready)
	return result.families, result.err
}

func (d *EntryDiscoveries) ExpandIPVariants(ctx context.Context, paths []*PathSpec, option *dialer.GlobalOption) ([]*PathSpec, error) {
	return expandIPVariants(ctx, paths, func(ctx context.Context, path *PathSpec) (uint8, error) {
		return d.lookup(ctx, path, option, func(ctx context.Context, path *PathSpec) (uint8, error) {
			return path.availableEntryFamilies(ctx, option, entryAddressUsable)
		})
	})
}

// ExpandIPVariants discovers families for a single materialization. Preparations
// with multiple targets share an EntryDiscoveries instance instead.
func ExpandIPVariants(ctx context.Context, paths []*PathSpec, option *dialer.GlobalOption) ([]*PathSpec, error) {
	return new(EntryDiscoveries).ExpandIPVariants(ctx, paths, option)
}

func expandIPVariants(ctx context.Context, paths []*PathSpec, discover func(context.Context, *PathSpec) (uint8, error)) ([]*PathSpec, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Deduplicate physical entries, keeping references in declaration order.
	// Different marks/interfaces must never share DNS or local-route results.
	cache := make(map[entryDiscoveryKey]*entryDiscovery)
	results := make([]*entryDiscovery, len(paths))
	var entries []*entryDiscovery
	for i, path := range paths {
		if path == nil || len(path.Nodes) == 0 || path.Nodes[0] == nil || path.Nodes[0].Property == nil {
			return nil, fmt.Errorf("cannot expand a proxy path without an entry node")
		}
		key := entryDiscoveryKey{host: entryHostname(path.Nodes[0].Property.Address), iface: path.Entry.Interface}
		if path.Entry.Mark != nil {
			key.mark, key.markSet = *path.Entry.Mark, true
		}
		entry := cache[key]
		if entry == nil {
			entry = &entryDiscovery{key: key, path: path}
			cache[key] = entry
			entries = append(entries, entry)
		}
		results[i] = entry
	}

	// A fixed worker pool bounds DNS pressure without one goroutine per entry.
	queue := make(chan *entryDiscovery, len(entries))
	for _, entry := range entries {
		queue <- entry
	}
	close(queue)
	var workers sync.WaitGroup
	for range min(maxConcurrentEntryLookups, len(entries)) {
		workers.Go(func() {
			for entry := range queue {
				if ctx.Err() != nil {
					return
				}
				entry.families, entry.err = discover(ctx, entry.path)
				if entry.err != nil {
					entry.families = 0
				} else {
					entry.families &= entryHostFamilies(entry.key.host)
				}
			}
		})
	}
	workers.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.err == nil {
			continue
		}
		logger := log.WithFields(log.Fields{"entry": entry.key.host, "interface": entry.key.iface}).WithError(entry.err)
		_, entry.retryDNS = errors.AsType[*net.DNSError](entry.err)
		if entry.retryDNS {
			logger.Warn("Could not resolve entry; retaining path for connectivity checks")
		} else {
			logger.Warn("Could not discover entry address families; skipping entry")
		}
	}

	expanded := make([]*PathSpec, 0, min(len(paths), MaxExpandedPaths))
	var retry []*PathSpec
	for i, path := range paths {
		entry := results[i]
		allowed := allFamilies
		if path.Entry.Families != nil {
			allowed = *path.Entry.Families
		}
		mask := entry.families & allowed
		if entry.retryDNS {
			mask = allowed
		}
		var families []int
		switch mask {
		case family4:
			families = []int{4}
		case family6:
			families = []int{6}
		case allFamilies:
			families = []int{4, 6}
			if entry.retryDNS {
				families = []int{0}
			}
		}
		if len(expanded)+len(retry)+len(families) > MaxExpandedPaths {
			return nil, fmt.Errorf("address-family expansion exceeds limit %d", MaxExpandedPaths)
		}
		for _, family := range families {
			variant := *path
			variant.IPVersion = family
			variant.showIPVersion = len(families) == 2
			if entry.retryDNS {
				retry = append(retry, &variant)
			} else {
				expanded = append(expanded, &variant)
			}
		}
	}
	// Keep the discovered candidates at their original selection indices.
	return append(expanded, retry...), nil
}
