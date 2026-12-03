// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/api"
)

// ParseQuickFilter parses a Hubble/mitmproxy-inspired interactive filter bar
// string into an api.FlowFilter (preserving base window/expr/toggles).
//
// Supported tokens (prefix '!' to negate):
//
//	verdict:proxy      v:direct         !verdict:block
//	domain:github.com  d:example.com    !domain:apple.com
//	outbound:proxy     out:direct       !out:direct
//	node:hk-01         n:jp             !node:hk-01
//	proto:tcp          protocol:udp     l7:h2
//	datapath:mitm      path:kernel
//	country:US         cc:CN            asn:13335
//	src:192.168.1.5    dst:1.1.1.1      port:443        dport:443
//	mac:aa:bb:cc:...   proc:curl        pname:firefox
//	active             mitm
//
// Bare terms become search terms (or excluded search terms when prefixed with '!').
func ParseQuickFilter(raw string, base api.FlowFilter) api.FlowFilter {
	f := base
	var ex api.FlowFilterExclude
	if f.Exclude != nil {
		ex = *f.Exclude
	}

	addSearch := func(term string, neg bool) {
		if neg {
			if ex.Search == "" {
				ex.Search = term
			} else {
				ex.SearchTerms = append(ex.SearchTerms, term)
			}
			return
		}
		if f.Search == "" {
			f.Search = term
		} else {
			f.SearchTerms = append(f.SearchTerms, term)
		}
	}

	for token := range strings.FieldsSeq(raw) {
		neg := false
		if rest, ok := strings.CutPrefix(token, "!"); ok && rest != "" {
			neg = true
			token = rest
		}
		if key, val, hasColon := strings.Cut(token, ":"); hasColon && val != "" {
			switch strings.ToLower(key) {
			case "dir", "direction":
				val = strings.ToLower(val)
				if neg {
					ex.Directions = append(ex.Directions, val)
				} else {
					f.Directions = append(f.Directions, val)
				}
			case "in", "in-if", "in_if", "ingress", "ingress-interface", "ingress_interface":
				if neg {
					ex.IngressInterfaces = append(ex.IngressInterfaces, val)
				} else {
					f.IngressInterfaces = append(f.IngressInterfaces, val)
				}
			case "bport", "port-if", "port_if", "bridge-port", "bridge_port":
				if neg {
					ex.BridgePorts = append(ex.BridgePorts, val)
				} else {
					f.BridgePorts = append(f.BridgePorts, val)
				}
			case "egress", "out-if", "out_if", "outif", "egress-interface", "egress_interface":
				if neg {
					ex.EgressInterfaces = append(ex.EgressInterfaces, val)
				} else {
					f.EgressInterfaces = append(f.EgressInterfaces, val)
				}
			case "v", "verdict":
				if neg {
					ex.Verdicts = append(ex.Verdicts, val)
				} else {
					f.Verdicts = append(f.Verdicts, val)
				}
			case "path", "datapath":
				if neg {
					ex.Datapaths = append(ex.Datapaths, val)
				} else {
					f.Datapaths = append(f.Datapaths, val)
				}
			case "p", "proto", "protocol":
				if neg {
					ex.Protocols = append(ex.Protocols, val)
				} else {
					f.Protocols = append(f.Protocols, val)
				}
			case "l7":
				if neg {
					ex.L7Protocols = append(ex.L7Protocols, val)
				} else {
					f.L7Protocols = append(f.L7Protocols, val)
				}
			case "out", "outbound":
				if neg {
					ex.Outbounds = append(ex.Outbounds, val)
				} else {
					f.Outbounds = append(f.Outbounds, val)
				}
			case "n", "node":
				if neg {
					ex.Nodes = append(ex.Nodes, val)
				} else {
					f.Nodes = append(f.Nodes, val)
				}
			case "cc", "country":
				val = strings.ToUpper(val)
				if neg {
					ex.Countries = append(ex.Countries, val)
				} else {
					f.Countries = append(f.Countries, val)
				}
			case "asn":
				if n, err := strconv.ParseUint(val, 10, 32); err == nil {
					if neg {
						ex.ASNs = append(ex.ASNs, uint32(n))
					} else {
						f.ASNs = append(f.ASNs, uint32(n))
					}
				} else {
					addSearch(token, neg)
				}
			case "d", "domain", "host", "sni":
				if neg {
					ex.Domains = append(ex.Domains, val)
				} else {
					f.Domains = append(f.Domains, val)
				}
			case "src", "sip", "from":
				if neg {
					ex.SourceIPs = append(ex.SourceIPs, val)
				} else {
					f.SourceIPs = append(f.SourceIPs, val)
				}
			case "dst", "dip", "to":
				if neg {
					ex.DestIPs = append(ex.DestIPs, val)
				} else {
					f.DestIPs = append(f.DestIPs, val)
				}
			case "port":
				if n, err := strconv.Atoi(val); err == nil && n > 0 && n <= 65535 {
					if neg {
						ex.Ports = append(ex.Ports, n)
					} else {
						f.Ports = append(f.Ports, n)
					}
				} else {
					addSearch(token, neg)
				}
			case "dport", "to-port":
				if n, err := strconv.Atoi(val); err == nil && n > 0 && n <= 65535 {
					if neg {
						ex.DestPorts = append(ex.DestPorts, n)
					} else {
						f.DestPorts = append(f.DestPorts, n)
					}
				} else {
					addSearch(token, neg)
				}
			case "mac":
				if neg {
					ex.MACs = append(ex.MACs, val)
				} else {
					f.MACs = append(f.MACs, val)
				}
			case "proc", "pname", "process":
				if neg {
					ex.Processes = append(ex.Processes, val)
				} else {
					f.Processes = append(f.Processes, val)
				}
			case "close", "close_reason":
				if neg {
					ex.CloseReasons = append(ex.CloseReasons, val)
				} else {
					f.CloseReasons = append(f.CloseReasons, val)
				}
			default:
				addSearch(token, neg)
			}
			continue
		}

		switch strings.ToLower(token) {
		case "inbound", "outbound":
			val := strings.ToLower(token)
			if neg {
				ex.Directions = append(ex.Directions, val)
			} else {
				f.Directions = append(f.Directions, val)
			}
		case "active":
			if !neg {
				f.ActiveOnly = true
			}
		case "mitm":
			if neg {
				ex.MITMOnly = true
			} else {
				f.MITMOnly = true
			}
		case "error", "err":
			if neg {
				ex.HasError = new(true)
			} else {
				f.HasError = new(true)
			}
		case "keylog":
			if neg {
				ex.HasKeylog = new(true)
			} else {
				f.HasKeylog = new(true)
			}
		default:
			addSearch(token, neg)
		}
	}

	if hasExclude(ex) {
		f.Exclude = &ex
	} else {
		f.Exclude = nil
	}
	return f
}

// ParseL7QuickFilter parses interactive quick filter tokens for the L7 view.
func ParseL7QuickFilter(raw string, base api.L7Filter) (api.L7Filter, error) {
	f := base
	f.Hosts = slices.Clip(f.Hosts)
	f.Methods = slices.Clip(f.Methods)
	f.Protocols = slices.Clip(f.Protocols)
	f.Outbounds = slices.Clip(f.Outbounds)
	var searchParts []string
	var statusTokens []string
	if f.Search != "" {
		searchParts = append(searchParts, f.Search)
	}
	for token := range strings.FieldsSeq(raw) {
		key, val, ok := strings.Cut(token, ":")
		if ok && (strings.EqualFold(key, "s") || strings.EqualFold(key, "status")) {
			statusTokens = append(statusTokens, strings.Split(val, ",")...)
			continue
		}
		if ok && val != "" {
			switch strings.ToLower(key) {
			case "h", "host", "d", "domain":
				f.Hosts = append(f.Hosts, val)
			case "m", "method":
				f.Methods = append(f.Methods, strings.ToUpper(val))
			case "p", "proto", "protocol", "l7":
				f.Protocols = append(f.Protocols, strings.ToLower(val))
			case "out", "outbound":
				f.Outbounds = append(f.Outbounds, val)
			default:
				searchParts = append(searchParts, token)
			}
			continue
		}
		if strings.EqualFold(token, "mutated") {
			f.MutatedOnly = true
			continue
		}
		searchParts = append(searchParts, token)
	}
	if err := ApplyL7StatusExprs(&f, statusTokens); err != nil {
		return base, err
	}
	f.Search = strings.Join(searchParts, " ")
	return f, nil
}

// ApplyL7StatusExprs parses one or more HTTP status expressions ("200", "4xx",
// "400-599") into filter with union semantics. Because the server ANDs Statuses
// with StatusMin/StatusMax, mixed exact+range or multi-range selections expand
// into deduplicated Statuses with StatusMin=StatusMax=0, while a single range
// uses StatusMin/StatusMax compactly.
func ApplyL7StatusExprs(filter *api.L7Filter, exprs []string) error {
	if len(exprs) == 0 {
		return nil
	}
	type statusRange struct{ lo, hi int }
	var ranges []statusRange
	var exacts []int
	for _, raw := range exprs {
		minS, maxS, exact := ParseStatusExpr(raw)
		switch {
		case exact > 0:
			exacts = append(exacts, exact)
		case minS > 0 && maxS > 0:
			ranges = append(ranges, statusRange{lo: minS, hi: maxS})
		default:
			return fmt.Errorf("invalid --status %q (expected 200, 4xx, or 400-599)", raw)
		}
	}
	if len(exacts) == 0 && len(ranges) == 1 && len(filter.Statuses) == 0 && filter.StatusMin == 0 && filter.StatusMax == 0 {
		filter.StatusMin = ranges[0].lo
		filter.StatusMax = ranges[0].hi
		return nil
	}
	seen := make(map[int]struct{}, len(filter.Statuses)+len(exacts)+len(ranges)*100)
	for _, s := range filter.Statuses {
		seen[s] = struct{}{}
	}
	if filter.StatusMin > 0 && filter.StatusMax >= filter.StatusMin {
		for code := filter.StatusMin; code <= filter.StatusMax; code++ {
			seen[code] = struct{}{}
		}
	}
	for _, s := range exacts {
		seen[s] = struct{}{}
	}
	for _, r := range ranges {
		for code := r.lo; code <= r.hi; code++ {
			seen[code] = struct{}{}
		}
	}
	filter.StatusMin = 0
	filter.StatusMax = 0
	codes := make([]int, 0, len(seen))
	for code := range seen {
		codes = append(codes, code)
	}
	slices.Sort(codes)
	filter.Statuses = codes
	return nil
}

// ParseDNSQuickFilter parses interactive quick filter tokens for the DNS view.
func ParseDNSQuickFilter(raw string, base api.DNSFilter) api.DNSFilter {
	f := base
	var searchParts []string
	if f.Search != "" {
		searchParts = append(searchParts, f.Search)
	}
	for token := range strings.FieldsSeq(raw) {
		if key, val, ok := strings.Cut(token, ":"); ok && val != "" {
			switch strings.ToLower(key) {
			case "q", "qname", "d", "domain":
				f.QName = val
			case "t", "qtype", "type":
				f.QType = strings.ToUpper(val)
			case "r", "rcode":
				f.RCode = strings.ToUpper(val)
			case "ip":
				f.IP = val
			case "mac":
				f.MAC = val
			case "up", "upstream":
				f.Upstream = val
			case "p", "proto", "protocol":
				f.Protocol = strings.ToLower(val)
			case "out", "outbound":
				f.Outbound = val
			default:
				searchParts = append(searchParts, token)
			}
			continue
		}
		searchParts = append(searchParts, token)
	}
	f.Search = strings.Join(searchParts, " ")
	return f
}

// ParseStatusExpr parses "200", "4xx", "400-599" into (min, max, exact).
func ParseStatusExpr(raw string) (minCode, maxCode, exact int) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, 0, 0
	}
	if len(s) == 3 && s[1] == 'x' && s[2] == 'x' && s[0] >= '1' && s[0] <= '5' {
		base := int(s[0]-'0') * 100
		return base, base + 99, 0
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, errA := strconv.Atoi(strings.TrimSpace(lo))
		b, errB := strconv.Atoi(strings.TrimSpace(hi))
		if errA == nil && errB == nil && a >= 100 && b <= 599 && a <= b {
			return a, b, 0
		}
		return 0, 0, 0
	}
	if n, err := strconv.Atoi(s); err == nil && n >= 100 && n <= 599 {
		return 0, 0, n
	}
	return 0, 0, 0
}

func hasExclude(ex api.FlowFilterExclude) bool {
	return len(ex.Verdicts) > 0 || len(ex.Datapaths) > 0 || len(ex.Protocols) > 0 ||
		len(ex.Outbounds) > 0 || len(ex.Nodes) > 0 || len(ex.MACs) > 0 ||
		len(ex.DeviceIDs) > 0 || len(ex.SourceIPs) > 0 || len(ex.DestIPs) > 0 ||
		len(ex.Ports) > 0 || len(ex.DestPorts) > 0 || len(ex.Domains) > 0 ||
		len(ex.Processes) > 0 || len(ex.Countries) > 0 || len(ex.ASNs) > 0 ||
		len(ex.L7Protocols) > 0 || len(ex.Directions) > 0 ||
		len(ex.IngressInterfaces) > 0 || len(ex.BridgePorts) > 0 ||
		len(ex.EgressInterfaces) > 0 || ex.HasDomain != nil || ex.HasMAC != nil ||
		ex.Search != "" || len(ex.SearchTerms) > 0 || len(ex.EffectiveOutbounds) > 0 ||
		ex.MITMOnly || ex.Rule != nil || len(ex.CloseReasons) > 0 ||
		ex.HasError != nil || ex.HasKeylog != nil
}
