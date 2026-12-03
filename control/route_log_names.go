// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/dae/pkg/dnscache"
	"github.com/miekg/dns"
)

// LAN names are display labels. Cache misses never hold up routing or the
// kernel event reader, including when many new source addresses arrive at once.
type lanLogNames struct {
	cache   *dnscache.Store[netip.Addr, string]
	queue   chan netip.Addr
	mu      sync.Mutex
	pending map[netip.Addr]bool
	cancel  context.CancelFunc
	done    chan struct{}
}

func newLANLogNames(parent context.Context, lookup func(context.Context, string) ([]string, error)) *lanLogNames {
	ctx, cancel := context.WithCancel(parent)
	n := &lanLogNames{
		cache: dnscache.NewStore[netip.Addr, string](1024, 0), queue: make(chan netip.Addr, 32),
		pending: make(map[netip.Addr]bool), cancel: cancel, done: make(chan struct{}),
	}
	go func() {
		defer close(n.done)
		pace := time.NewTicker(100 * time.Millisecond)
		defer pace.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case ip := <-n.queue:
				query, stop := context.WithTimeout(ctx, time.Second)
				names, _ := lookup(query, ip.String())
				stop()
				name := ""
				if len(names) > 0 {
					name = names[0]
				}
				// A short display lifetime also covers missing names and DHCP
				// servers that publish local PTR records with a zero DNS TTL.
				n.mu.Lock()
				n.cache.Put(ip, dnscache.Record[string]{Value: name, Expires: time.Now().Add(time.Minute)}, 0)
				delete(n.pending, ip)
				n.mu.Unlock()
			}
			select {
			case <-ctx.Done():
				return
			case <-pace.C:
			}
		}
	}()
	return n
}

func (n *lanLogNames) name(ip netip.Addr) string {
	ip = ip.Unmap()
	if n == nil || !ip.IsGlobalUnicast() {
		return ""
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if entry, ok := n.cache.Lookup(ip, time.Now()); ok {
		return entry.Value
	}
	if !n.pending[ip] {
		select {
		case n.queue <- ip:
			n.pending[ip] = true
		default:
		}
	}
	return ""
}

type routeLogNames struct {
	lan      *lanLogNames
	suffixes []string
}

func (n *routeLogNames) shortName(host string) string {
	if !strings.Contains(host, ".") || strings.Contains(host, ":") {
		return host
	}
	if len(host) > 1 && dns.IsFqdn(host) {
		host = host[:len(host)-1]
	}
	if len(n.suffixes) == 0 {
		return host
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	end := len(host)
	for _, suffix := range n.suffixes {
		start := len(host) - len(suffix)
		if start < 0 || !strings.EqualFold(host[start:], suffix) {
			continue
		}
		if start == 0 {
			return host
		}
		// IsFqdn distinguishes a label separator from an escaped literal dot.
		if start > 1 && dns.IsFqdn(host[:start]) {
			end = min(end, start-1)
		}
	}
	return host[:end]
}

// formatHostname normalizes a hostname by trimming whitespace, trailing FQDN
// dots, and any configured log_trim_domain_suffixes using shortName rules.
func (n *routeLogNames) formatHostname(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if n == nil {
		return strings.TrimSuffix(host, ".")
	}
	return n.shortName(host)
}

// resolveLANHostname resolves a LAN client's reverse-DNS hostname when
// log_lan_hostnames is enabled and trims configured log_trim_domain_suffixes.
func (c *ControlPlane) resolveLANHostname(ip netip.Addr) string {
	if c == nil || !ip.IsValid() {
		return ""
	}
	names := c.logNames.Load()
	if names == nil || names.lan == nil {
		return ""
	}
	host := names.lan.name(ip)
	if host == "" {
		return ""
	}
	return names.formatHostname(host)
}

// trimObserveHostname trims trailing dots and configured
// log_trim_domain_suffixes from an observed hostname.
func (c *ControlPlane) trimObserveHostname(host string) string {
	if c == nil {
		return strings.TrimSuffix(strings.TrimSpace(host), ".")
	}
	return c.logNames.Load().formatHostname(host)
}

// SetRouteLogNames publishes display settings without flushing cached PTRs.
// The plane's configuration owner serializes updates and shutdown.
func (c *ControlPlane) SetRouteLogNames(lan bool, suffixes []string) {
	next := &routeLogNames{suffixes: slices.Clone(suffixes)}
	old := c.logNames.Load()
	if lan {
		if old != nil {
			next.lan = old.lan
		}
		if next.lan == nil {
			next.lan = newLANLogNames(c.ctx, net.DefaultResolver.LookupAddr)
		}
	}
	c.logNames.Store(next)
	if !lan && old != nil && old.lan != nil {
		old.lan.cancel()
		<-old.lan.done
	}
}
