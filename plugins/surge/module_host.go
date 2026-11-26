// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/config_parser"
	dns "github.com/miekg/dns"
)

type HostEntry struct {
	Pattern            string
	Addresses          []netip.Addr
	Alias, Script      string
	Servers            []string
	SetKind, SetSource string
	Rules              []ModuleRule
}

func (h HostEntry) Match(name string) bool {
	return h.matchNormalized(normalizeDNSHost(name))
}

func (h HostEntry) matchNormalized(name string) bool {
	if name == "" {
		return false
	}
	if h.SetKind == "" {
		return matchHostPattern(h.Pattern, name)
	}
	return matchHostRules(h.Rules, name)
}

func matchHostRules(rules []ModuleRule, name string) bool {
	for _, rule := range rules {
		for _, clause := range rule.clauses {
			matched := true
			for _, p := range clause {
				var yes bool
				switch p.Type {
				case "DOMAIN":
					yes = name == p.Value
				case "DOMAIN-SUFFIX":
					yes = matchDomainSuffix(name, p.Value)
				case "DOMAIN-KEYWORD":
					yes = strings.Contains(name, p.Value)
				case "DOMAIN-WILDCARD":
					yes = matchHostPattern(p.Value, name)
				default:
					// DNS has no IP/port/process context for a Host set. An
					// unsupported predicate cannot become a hit by negation.
					matched = false
				}
				if !matched || yes == p.Not {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
		}
	}
	return false
}

func normalizeDNSHost(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func matchDomainSuffix(name, suffix string) bool {
	if len(name) < len(suffix) {
		return false
	}
	if len(name) == len(suffix) {
		return name == suffix
	}
	return name[len(name)-len(suffix)-1] == '.' && name[len(name)-len(suffix):] == suffix
}

func matchHostPattern(pattern, name string) bool {
	return (plugin.HostRule{Host: pattern}).Match(name, 53)
}

type dnsHostTarget struct {
	order         int
	module        *Module
	host          *HostEntry
	script        *Script
	plainServers  []netip.AddrPort
	serverStrings []string
	// Fallback matching fields (used only when entry is in dnsHostIndex.fallback).
	globPattern  string
	complexRules []ModuleRule
}

func (t *dnsHostTarget) matchesFallback(name string) bool {
	if t.host.SetKind == "" {
		return matchHostPattern(t.globPattern, name)
	}
	return matchHostRules(t.complexRules, name)
}

// dnsHostIndex accelerates [Host] lookup across all modules while preserving
// exact first-match priority via ascending declaration order.
type dnsHostIndex struct {
	exact          map[string]*dnsHostTarget
	suffix         map[string]*dnsHostTarget
	wildcardSuffix map[string]*dnsHostTarget
	fallback       []*dnsHostTarget
	empty          bool
}

func buildDNSHostIndex(modules []*Module) *dnsHostIndex {
	idx := &dnsHostIndex{}
	order := 0
	for _, module := range modules {
		var dnsScripts map[string]*Script
		for i := range module.DNSHosts {
			host := &module.DNSHosts[i]
			target := &dnsHostTarget{order: order, module: module, host: host}
			order++
			if host.Script != "" {
				if dnsScripts == nil {
					dnsScripts = make(map[string]*Script)
					for j := range module.Scripts {
						s := &module.Scripts[j]
						if s.Type == "dns" {
							if _, exists := dnsScripts[s.Name]; !exists {
								dnsScripts[s.Name] = s
							}
						}
					}
				}
				target.script = dnsScripts[host.Script]
			}
			if len(host.Servers) > 0 && len(host.Servers) <= 16 {
				allPlain := true
				targets := make([]netip.AddrPort, 0, len(host.Servers))
				for _, server := range host.Servers {
					ap, err := netip.ParseAddrPort(plugin.NormalizeDNSServer(server))
					if err != nil {
						allPlain = false
						break
					}
					targets = append(targets, ap)
				}
				if allPlain {
					target.plainServers = targets
					if len(targets) > 1 {
						target.serverStrings = make([]string, len(targets))
						for k, ap := range targets {
							target.serverStrings[k] = ap.String()
						}
					}
				}
			}
			if host.SetKind == "" {
				pat := normalizeDNSHost(host.Pattern)
				if pat == "" {
					continue
				}
				if !strings.ContainsAny(pat, "*?:") {
					if idx.exact == nil {
						idx.exact = make(map[string]*dnsHostTarget)
					}
					if _, exists := idx.exact[pat]; !exists {
						idx.exact[pat] = target
					}
				} else if strings.HasPrefix(pat, "*.") && len(pat) > 2 && !strings.ContainsAny(pat[2:], "*?:") {
					sub := pat[2:]
					if idx.wildcardSuffix == nil {
						idx.wildcardSuffix = make(map[string]*dnsHostTarget)
					}
					if _, exists := idx.wildcardSuffix[sub]; !exists {
						idx.wildcardSuffix[sub] = target
					}
				} else {
					target.globPattern = pat
					idx.fallback = append(idx.fallback, target)
				}
				continue
			}
			for _, rule := range host.Rules {
				var complexClauses [][]RuleDomain
				for _, clause := range rule.clauses {
					if len(clause) == 1 && !clause[0].Not {
						switch clause[0].Type {
						case "DOMAIN":
							if idx.exact == nil {
								idx.exact = make(map[string]*dnsHostTarget)
							}
							if _, exists := idx.exact[clause[0].Value]; !exists {
								idx.exact[clause[0].Value] = target
							}
							continue
						case "DOMAIN-SUFFIX":
							if idx.suffix == nil {
								idx.suffix = make(map[string]*dnsHostTarget)
							}
							if _, exists := idx.suffix[clause[0].Value]; !exists {
								idx.suffix[clause[0].Value] = target
							}
							continue
						}
					}
					complexClauses = append(complexClauses, clause)
				}
				if len(complexClauses) != 0 {
					target.complexRules = append(target.complexRules, ModuleRule{clauses: complexClauses})
				}
			}
			if len(target.complexRules) != 0 {
				idx.fallback = append(idx.fallback, target)
			}
		}
	}
	idx.empty = len(idx.exact) == 0 && len(idx.suffix) == 0 && len(idx.wildcardSuffix) == 0 && len(idx.fallback) == 0
	return idx
}

func (idx *dnsHostIndex) find(name string) *dnsHostTarget {
	if idx == nil || idx.empty || name == "" {
		return nil
	}
	var best *dnsHostTarget
	if cand := idx.exact[name]; cand != nil {
		best = cand
	}
	if len(idx.suffix) != 0 {
		if cand := idx.suffix[name]; cand != nil && (best == nil || cand.order < best.order) {
			best = cand
		}
	}
	if len(idx.suffix) != 0 || len(idx.wildcardSuffix) != 0 {
		for i := 0; i < len(name); i++ {
			if name[i] != '.' {
				continue
			}
			sub := name[i+1:]
			if len(idx.suffix) != 0 {
				if cand := idx.suffix[sub]; cand != nil && (best == nil || cand.order < best.order) {
					best = cand
				}
			}
			if len(idx.wildcardSuffix) != 0 {
				if cand := idx.wildcardSuffix[sub]; cand != nil && (best == nil || cand.order < best.order) {
					best = cand
				}
			}
		}
	}
	for _, cand := range idx.fallback {
		if best != nil && cand.order >= best.order {
			break
		}
		if cand.matchesFallback(name) {
			return cand
		}
	}
	return best
}

func parseHost(line string, m *Module) error {
	key, value, ok := strings.Cut(line, "=")
	if strings.HasPrefix(line, "DOMAIN-SET:") || strings.HasPrefix(line, "RULE-SET:") {
		// URLs may contain '=' on either side. A whitespace-delimited '='
		// unambiguously separates a resource URL from its Host target. Compact
		// set=target syntax remains available for sources without '='.
		for i := 1; i+1 < len(line); i++ {
			if line[i] == '=' && strings.ContainsRune(" \t", rune(line[i-1])) && strings.ContainsRune(" \t", rune(line[i+1])) {
				key, value, ok = line[:i], line[i+1:], true
				break
			}
		}
	}
	key, value = strings.TrimSpace(key), strings.TrimSpace(value)
	if !ok || key == "" || value == "" {
		return fmt.Errorf("Host requires a non-empty matcher and target")
	}
	host := HostEntry{Pattern: strings.TrimSuffix(strings.ToLower(key), ".")}
	if kind, source, ok := strings.Cut(key, ":"); ok && (kind == "DOMAIN-SET" || kind == "RULE-SET") {
		host.SetKind, host.SetSource = kind, source
	} else if source, err := netip.ParseAddr(key); err == nil && source.Zone() == "" {
		mapping := plugin.DestinationRewrite{Filter: []*config_parser.Function{{Name: "dip", Params: []*config_parser.Param{{Val: source.Unmap().String()}}}}}
		for target := range strings.SplitSeq(value, ",") {
			ip, err := netip.ParseAddr(strings.TrimSpace(target))
			if err != nil || ip.Zone() != "" {
				return fmt.Errorf("IP Host mapping requires literal target IPs")
			}
			mapping.To = append(mapping.To, ip.Unmap())
		}
		m.Hosts = append(m.Hosts, mapping)
		return nil
	} else if strings.ContainsAny(key, "/:\\= \t\r\n[]") {
		return fmt.Errorf("invalid Host matcher %q", key)
	}
	switch {
	case strings.HasPrefix(value, "server:"):
		for server := range strings.SplitSeq(strings.TrimPrefix(value, "server:"), ",") {
			server = strings.TrimSpace(server)
			if err := validateHostServer(server); err != nil {
				return err
			}
			host.Servers = append(host.Servers, server)
		}
		if len(host.Servers) > 16 {
			return fmt.Errorf("Host permits at most 16 DNS servers")
		}
	case strings.HasPrefix(value, "script:"):
		host.Script = strings.TrimSpace(strings.TrimPrefix(value, "script:"))
		if host.Script == "" {
			return fmt.Errorf("empty DNS script name")
		}
	default:
		for target := range strings.SplitSeq(value, ",") {
			ip, err := netip.ParseAddr(strings.TrimSpace(target))
			if err != nil || ip.Zone() != "" {
				if !strings.Contains(value, ",") {
					if _, ok := dns.IsDomainName(value); ok && !strings.ContainsAny(value, "*?:/ ") {
						host.Alias = dns.CanonicalName(value)
						break
					}
				}
				return fmt.Errorf("invalid Host target %q", value)
			}
			host.Addresses = append(host.Addresses, ip.Unmap())
		}
	}
	m.DNSHosts = append(m.DNSHosts, host)
	return nil
}

func validateHostServer(server string) error {
	switch server {
	case "system", "syslib", "force-syslib":
		return nil
	}
	if ip, err := netip.ParseAddr(server); err == nil && ip.Zone() == "" {
		return nil
	}
	if addr, err := netip.ParseAddrPort(server); err == nil && addr.Port() != 0 && addr.Addr().Zone() == "" {
		return nil
	}
	u, err := url.Parse(server)
	if err == nil && u.Hostname() != "" && u.User == nil {
		switch u.Scheme {
		case "udp", "tcp", "tcp+udp", "udp+tcp", "tls", "https", "quic", "h3", "http3":
			return nil
		}
	}
	return fmt.Errorf("invalid Host DNS server %q", server)
}
