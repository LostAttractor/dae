// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/trie"
)

type diagnosticDomain struct {
	bump, routing []uint32
	resident      bool
}

type diagnosticState struct {
	matcher           *RoutingMatcher
	names             map[uint8]string
	network           common.NetworkIndex // The flow's network.
	networks          map[common.NetworkIndex]map[uint8]api.ExplainOutbound
	selected          map[common.NetworkIndex]map[uint8]*dialer.Dialer
	connectivity      map[common.NetworkIndex]map[uint8]bool
	electing          map[uint8]bool // Groups electing a path on the flow's network.
	domains           map[netip.Addr]diagnosticDomain
	evidence          []api.DomainEvidence
	registered        map[string]bool
	registeredCount   map[string]int
	registryIPv4      bool
	paired            map[string]map[netip.Addr]DomainVerification
	clientSets        map[string]bool
	mitmEnabled       bool
	mitmKnown         bool
	fields            []api.DiagnosticField
	verifiedName      bool
	routeEpoch        uint64
	membershipAssumed bool
	samples           *plugin.DiagnosticSamples
	inspect           *inspectProjection
}

func diagnosticNetwork(request api.ExplainRequest, destination netip.Addr) (common.NetworkType, error) {
	network := common.NetworkType{L4Proto: consts.L4ProtoStr(request.Flow.Protocol), IpVersion: consts.IpVersionStrFromAddr(destination)}
	if request.Network != "" {
		switch request.Network {
		case "tcp4", "tcp6", "udp4", "udp6":
			network.L4Proto = consts.L4ProtoStr(request.Network[:3])
			network.IpVersion = consts.IpVersionStr(request.Network[3:])
		default:
			return network, fmt.Errorf("network must be tcp4, tcp6, udp4 or udp6")
		}
	}
	return network, nil
}

func (c *ControlPlane) diagnosticState(request api.ExplainRequest, input routingInput, matcher *RoutingMatcher) (*diagnosticState, error) {
	s := &diagnosticState{matcher: matcher, names: make(map[uint8]string),
		domains: make(map[netip.Addr]diagnosticDomain), evidence: []api.DomainEvidence{}, registered: make(map[string]bool), paired: make(map[string]map[netip.Addr]DomainVerification), clientSets: make(map[string]bool),
		samples: plugin.NewDiagnosticSamples()}
	s.registeredCount, s.registryIPv4 = make(map[string]int), input.dst.Addr().Is4()
	network, err := diagnosticNetwork(request, input.dst.Addr())
	if err != nil {
		return nil, err
	}
	s.networks = make(map[common.NetworkIndex]map[uint8]api.ExplainOutbound)
	s.selected = make(map[common.NetworkIndex]map[uint8]*dialer.Dialer)
	s.connectivity = make(map[common.NetworkIndex]map[uint8]bool)
	for index := range common.NetworkIndex(common.NetworkTypeCount) {
		network := index.NetworkType()
		s.networks[index] = make(map[uint8]api.ExplainOutbound)
		s.selected[index] = make(map[uint8]*dialer.Dialer)
		s.connectivity[index] = map[uint8]bool{uint8(consts.OutboundDirect): true, uint8(consts.OutboundBlock): true}
		for i, group := range c.outbounds {
			id := uint8(i)
			s.names[id] = group.Name
			s.networks[index][id], s.selected[index][id] = group.ExplainSelection(network)
			s.connectivity[index][id] = group.Available(*network)
		}
	}
	s.network = network.Index()
	s.electing = make(map[uint8]bool)
	for i, group := range c.outbounds {
		s.electing[uint8(i)] = group.Electing(network)
	}
	// Tests and no-load configurations may not instantiate builtin groups.
	s.names[uint8(consts.OutboundDirect)], s.names[uint8(consts.OutboundBlock)] = "direct", "block"
	matcher.outboundUsable = func(id uint8, proto consts.L4ProtoType, family consts.IpVersionType) bool {
		return s.connectivity[diagnosticNetworkIndex(proto, family)][id]
	}
	for _, name := range c.clientSets() {
		joined := c.settings != nil && slices.Contains(c.settings.Members(name), input.mac)
		s.clientSets[name] = joined
		s.fields = append(s.fields, api.DiagnosticField{Name: "client." + name, Value: fmt.Sprint(joined), Source: "runtime"})
		if input.mac == [6]byte{} && request.Context.LinkType != "ip" && request.Context.Origin != "daemon" {
			s.fields[len(s.fields)-1].Value, s.fields[len(s.fields)-1].Source = "", "unknown"
		}
	}
	c.muRealDomainSet.Lock()
	if c.realDomainSet != nil {
		s.verifiedName = c.realDomainSet.TestString(diagnosticHostname(request) + ".")
	}
	c.muRealDomainSet.Unlock()
	if c.deviceRoutes != nil {
		c.deviceRoutes.mu.Lock()
		if device := c.deviceRoutes.devices[input.mac]; device != nil {
			s.routeEpoch = device.epoch
		}
		c.deviceRoutes.mu.Unlock()
	}
	if c.settings != nil {
		if enabled, exists := c.settings.MITM(input.mac); exists {
			s.mitmEnabled, s.mitmKnown = enabled, true
		} else if request.Context.SourceIP != "" && (request.Context.MAC != "" || request.Context.LinkType == "ip") {
			s.mitmEnabled, _ = c.mitmSelection(input.src.Addr(), input.mac)
			s.mitmKnown = true
		}
	}
	if c.MITMHost() == nil {
		s.mitmKnown = true
	}
	s.fields = append(s.fields, api.DiagnosticField{Name: "mitm.enabled", Value: fmt.Sprint(s.mitmEnabled), Source: "runtime"})
	if !s.mitmKnown {
		s.fields[len(s.fields)-1].Source = "unknown"
	}
	matcher.httpClientAllowed = func(netip.Addr, [6]byte) bool { return !s.mitmKnown || s.mitmEnabled }
	if c.core != nil && c.core.domainRegistry != nil {
		wanted := map[netip.Addr]bool{input.dst.Addr(): true}
		if request.Compare != nil {
			for _, binding := range request.Compare.Bindings {
				ip, _ := diagnosticAddress(binding.IP)
				wanted[ip] = true
			}
		}
		for _, entry := range matcher.destinationProgram(input.profileID).predicates {
			for _, ip := range entry.targets {
				wanted[ip.Unmap()] = true
			}
		}
		host := strings.TrimSuffix(strings.ToLower(cmp.Or(request.Flow.Destination.Domain, diagnosticHostname(request))), ".") + "."
		snapshot := c.core.domainRegistry.Snapshot(slices.Collect(maps.Keys(wanted)), host)
		s.inspect = snapshot.inspect
		for name, record := range snapshot.names {
			s.registeredCount[name] = record.families[domainFamily(input.dst.Addr())]
			s.registered[name] = s.registeredCount[name] > 0
			for ip, pair := range record.pairs {
				if s.paired[name] == nil {
					s.paired[name] = make(map[netip.Addr]DomainVerification)
				}
				s.paired[name][ip] = pair.verification
				s.evidence = append(s.evidence, api.DomainEvidence{Domain: name, IP: ip.String(), Resident: pair.resident, RetainUntil: pair.retainUntil, Source: "registry"})
			}
		}
		for ip, record := range snapshot.kernel {
			s.domains[ip] = diagnosticDomain{resident: true, bump: record.bump, routing: record.routing}
		}
	}
	slices.SortFunc(s.evidence, func(a, b api.DomainEvidence) int {
		return cmp.Or(strings.Compare(a.Domain, b.Domain), strings.Compare(a.IP, b.IP))
	})
	return s, nil
}

func (s *diagnosticState) assumed(assumptions api.DiagnosticAssumptions, mac [6]byte) (*diagnosticState, error) {
	next := *s
	next.matcher = s.matcher.diagnosticSnapshot()
	next.clientSets, next.domains = maps.Clone(s.clientSets), maps.Clone(s.domains)
	next.connectivity = make(map[common.NetworkIndex]map[uint8]bool)
	next.electing = maps.Clone(s.electing)
	next.networks = make(map[common.NetworkIndex]map[uint8]api.ExplainOutbound)
	for index, values := range s.networks {
		next.networks[index] = maps.Clone(values)
	}
	for index, values := range s.connectivity {
		next.connectivity[index] = maps.Clone(values)
	}
	next.evidence = slices.Clone(s.evidence)
	next.paired = maps.Clone(s.paired)
	next.registered = maps.Clone(s.registered)
	next.registeredCount = maps.Clone(s.registeredCount)
	for name, joined := range assumptions.ClientSets {
		if _, ok := s.clientSets[name]; !ok {
			return nil, fmt.Errorf("unknown client set %q", name)
		}
		if mac == [6]byte{} {
			return nil, fmt.Errorf("client membership comparison requires a MAC")
		}
		next.clientSets[name] = joined
		next.membershipAssumed = next.membershipAssumed || joined != s.clientSets[name]
		for i := range next.matcher.matches {
			if next.matcher.clientAt(uint32(i)) != name {
				continue
			}
			var prefixes []netip.Prefix
			if joined {
				prefixes = sourceMacPrefixes([][6]byte{mac})
			}
			t, err := trie.NewTrieFromPrefixes(prefixes)
			if err != nil {
				return nil, err
			}
			next.matcher.lpmMatcher[next.matcher.clientSlot(uint32(i))] = t
		}
	}
	for name, available := range assumptions.Outbounds {
		found := false
		for id, candidate := range s.names {
			if candidate == name {
				found = true
				for _, values := range next.connectivity {
					values[id] = available
				}
				// An assumed state is settled, not awaiting an election.
				next.electing[id] = false
				for _, values := range next.networks {
					value := values[id]
					value.Available = available
					values[id] = value
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown outbound %q", name)
		}
	}
	next.matcher.outboundUsable = func(id uint8, proto consts.L4ProtoType, family consts.IpVersionType) bool {
		return next.connectivity[diagnosticNetworkIndex(proto, family)][id]
	}
	if assumptions.MITM != nil {
		next.mitmKnown, next.mitmEnabled = true, *assumptions.MITM
	}
	next.matcher.httpClientAllowed = func(netip.Addr, [6]byte) bool { return !next.mitmKnown || next.mitmEnabled }
	for _, binding := range assumptions.Bindings {
		ip, _ := diagnosticAddress(binding.IP)
		domain := diagnosticDomain{resident: len(binding.Domains) != 0}
		next.evidence = slices.DeleteFunc(next.evidence, func(e api.DomainEvidence) bool { return e.IP == ip.String() })
		for name, pairs := range next.paired {
			if pairs[ip].Paired {
				pairs = maps.Clone(pairs)
				delete(pairs, ip)
				next.paired[name] = pairs
				if ip.Is4() == next.registryIPv4 {
					next.registeredCount[name]--
					next.registered[name] = next.registeredCount[name] > 0
				}
			}
		}
		for i, name := range binding.Domains {
			name = strings.TrimSuffix(strings.ToLower(name), ".") + "."
			bitmap := next.matcher.domainMatcher.MatchDomainBitmap(name)
			if i == 0 {
				domain.bump, domain.routing = slices.Clone(bitmap), slices.Clone(bitmap)
			} else {
				for j, word := range bitmap {
					domain.bump[j] |= word
					domain.routing[j] &= word
				}
			}
			next.evidence = append(next.evidence, api.DomainEvidence{Domain: name, IP: ip.String(), Source: "assumption"})
			pairs := maps.Clone(next.paired[name])
			if pairs == nil {
				pairs = make(map[netip.Addr]DomainVerification)
			}
			if !pairs[ip].Paired && ip.Is4() == next.registryIPv4 {
				next.registeredCount[name]++
				next.registered[name] = true
			}
			pairs[ip] = DomainVerification{Registered: true, Paired: true}
			next.paired[name] = pairs
		}
		next.domains[ip] = domain
	}
	return &next, nil
}

func (c *ControlPlane) resolveDiagnosticDestination(ctx context.Context, request *api.ExplainRequest) (source, host string, chosen netip.Addr, candidates []netip.Addr, note string) {
	if !request.Resolve || (request.Kind != "flow" && request.Kind != "plugins") || request.Flow.Destination.IP != "" {
		return "", "", netip.Addr{}, nil, ""
	}
	host = strings.TrimSuffix(strings.ToLower(cmp.Or(request.Flow.Destination.Domain, diagnosticHostname(*request))), ".")
	if host == "" {
		return "", "", netip.Addr{}, nil, ""
	}
	family := "ip"
	if request.Context.Origin != "daemon" && request.Context.SourceIP != "" {
		if src, err := diagnosticAddress(request.Context.SourceIP); err == nil {
			if src.Is4() {
				family = "ip4"
			} else {
				family = "ip6"
			}
		}
	}
	matchesFamily := func(ip netip.Addr) bool {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.Zone() != "" {
			return false
		}
		switch family {
		case "ip4":
			return ip.Is4()
		case "ip6":
			return ip.Is6()
		default:
			return true
		}
	}
	fqdn := host + "."
	if c.core != nil && c.core.domainRegistry != nil {
		snap := c.core.domainRegistry.Snapshot(nil, fqdn)
		if record, ok := snap.names[fqdn]; ok {
			type cachedEntry struct {
				ip       netip.Addr
				resident bool
			}
			var cached []cachedEntry
			for ip, pair := range record.pairs {
				ip = ip.Unmap()
				if matchesFamily(ip) {
					cached = append(cached, cachedEntry{ip: ip, resident: pair.resident})
				}
			}
			slices.SortFunc(cached, func(a, b cachedEntry) int {
				if a.resident != b.resident {
					if a.resident {
						return -1
					}
					return 1
				}
				if a.ip.Is4() != b.ip.Is4() {
					if a.ip.Is4() {
						return -1
					}
					return 1
				}
				return a.ip.Compare(b.ip)
			})
			if len(cached) != 0 {
				for _, entry := range cached {
					candidates = append(candidates, entry.ip)
				}
				chosen = cached[0].ip
				request.Flow.Destination.IP = chosen.String()
				return "cache", host, chosen, candidates, ""
			}
		}
	}
	lookup := c.diagnosticLookupIP
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := lookup(lookupCtx, family, host)
	if err != nil {
		return "", host, netip.Addr{}, nil, fmt.Sprintf("Automatic IP lookup for %s failed: %v", host, err)
	}
	seen := make(map[netip.Addr]bool, len(addrs))
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !matchesFamily(addr) || seen[addr] {
			continue
		}
		seen[addr] = true
		candidates = append(candidates, addr)
	}
	if len(candidates) == 0 {
		return "", host, netip.Addr{}, nil, fmt.Sprintf("Automatic IP lookup for %s returned no matching addresses.", host)
	}
	chosen = candidates[0]
	request.Flow.Destination.IP = chosen.String()
	return "dns", host, chosen, candidates, fmt.Sprintf("Resolved %s to %s via DNS and simulated its domain-to-IP mapping for this check without modifying live state.", host, chosen)
}

func (s *diagnosticState) applyResolvedBinding(host string, chosen netip.Addr, candidates []netip.Addr) {
	fqdn := strings.TrimSuffix(strings.ToLower(host), ".") + "."
	bitmap := s.matcher.domainMatcher.MatchDomainBitmap(fqdn)
	if existing := s.domains[chosen]; existing.resident {
		bump := slices.Clone(existing.bump)
		routing := slices.Clone(existing.routing)
		for i, word := range bitmap {
			if i < len(bump) {
				bump[i] |= word
			}
			if i < len(routing) {
				routing[i] &= word
			}
		}
		s.domains[chosen] = diagnosticDomain{resident: true, bump: bump, routing: routing}
	} else {
		s.domains[chosen] = diagnosticDomain{resident: true, bump: slices.Clone(bitmap), routing: slices.Clone(bitmap)}
	}
	pairs := maps.Clone(s.paired[fqdn])
	if pairs == nil {
		pairs = make(map[netip.Addr]DomainVerification)
	}
	if !pairs[chosen].Paired && chosen.Is4() == s.registryIPv4 {
		s.registeredCount[fqdn]++
		s.registered[fqdn] = true
	}
	pairs[chosen] = DomainVerification{Registered: true, Paired: true}
	s.paired[fqdn] = pairs
	hasEvidence := func(ip string) bool {
		return slices.ContainsFunc(s.evidence, func(e api.DomainEvidence) bool {
			return strings.EqualFold(e.Domain, fqdn) && e.IP == ip
		})
	}
	for _, ip := range candidates {
		if !hasEvidence(ip.String()) {
			s.evidence = append(s.evidence, api.DomainEvidence{Domain: fqdn, IP: ip.String(), Source: "dns"})
		}
	}
	slices.SortFunc(s.evidence, func(a, b api.DomainEvidence) int {
		return cmp.Or(strings.Compare(a.Domain, b.Domain), strings.Compare(a.IP, b.IP))
	})
}

// Explain evaluates a pinned control-plane generation. Every comparison uses
// the same copied rule tables, memberships, domain evidence and health samples.
func (c *ControlPlane) Explain(ctx context.Context, request api.ExplainRequest, inherited bool) (*api.ExplainResponse, error) {
	if err := prepareDiagnosticRequest(&request); err != nil {
		return nil, err
	}
	resolvedSource, resolvedHost, resolvedIP, resolvedCandidates, resolveNote := c.resolveDiagnosticDestination(ctx, &request)
	if c.routingMatcher == nil {
		return nil, fmt.Errorf("routing is unavailable")
	}
	c.settingsMu.Lock()
	matcher := c.routingMatcher.diagnosticSnapshot()
	input, missing, fields, err := diagnosticInput(request, matcher)
	if err != nil {
		c.settingsMu.Unlock()
		return nil, err
	}
	state, err := c.diagnosticState(request, input, matcher)
	c.settingsMu.Unlock()
	if err != nil {
		return nil, err
	}
	if resolvedSource != "" {
		for i := range fields {
			if fields[i].Name == "destination.ip" {
				fields[i].Source = resolvedSource
			}
		}
		if resolvedSource == "dns" {
			state.applyResolvedBinding(resolvedHost, resolvedIP, resolvedCandidates)
		}
	}
	response := &api.ExplainResponse{Schema: api.DiagnosticsSchemaVersion, Generation: c.routingGeneration, ObservedAt: time.Now(), Context: append(fields, state.fields...)}
	if inherited {
		for i := range response.Context {
			field := &response.Context[i]
			if slices.Contains([]string{"source_ip", "mac", "link_type", "ifindex", "physical_ifindex", "origin"}, field.Name) && field.Source != "unknown" {
				field.Source = "request"
			}
		}
	}
	response.Current, err = c.explainState(ctx, request, state, input, missing)
	if err != nil {
		return nil, err
	}
	if resolveNote != "" {
		response.Current.Notes = append(response.Current.Notes, resolveNote)
	}
	if request.Compare != nil {
		next, err := state.assumed(*request.Compare, input.mac)
		if err != nil {
			return nil, err
		}
		compared, err := c.explainState(ctx, request, next, input, missing)
		if err != nil {
			return nil, err
		}
		if resolveNote != "" {
			compared.Notes = append(compared.Notes, resolveNote)
		}
		response.Compared = &compared
		response.Compared.Assumptions = request.Compare
	}
	if request.Kind == "flow" {
		inactive := state.matcher.inactiveSteps(input.profileID, state.names)
		response.Current.Steps = append(response.Current.Steps, inactive...)
		if response.Compared != nil {
			response.Compared.Steps = append(response.Compared.Steps, inactive...)
		}
	}
	matcher.annotatePolicyMatches(response.Current.Steps, input.profileID, !missing["policy"])
	if response.Compared != nil {
		matcher.annotatePolicyMatches(response.Compared.Steps, input.profileID, !missing["policy"])
	}
	if request.Detail == "rules" {
		for i := range response.Current.Steps {
			response.Current.Steps[i].Conditions = nil
		}
		if response.Compared != nil {
			for i := range response.Compared.Steps {
				response.Compared.Steps[i].Conditions = nil
			}
		}
	}
	return response, nil
}

func (c *ControlPlane) explainState(ctx context.Context, request api.ExplainRequest, s *diagnosticState, input routingInput, missing map[string]bool) (api.ExplainResult, error) {
	ctx = diagnosticDNSQuestion(ctx, request)
	result := api.ExplainResult{Decision: api.ExplainDecision{Complete: true, Verdict: "analysis", Policy: s.matcher.diagnosticPolicy(input)}, Steps: []api.ExplainStep{}, Domains: slices.Clone(s.evidence), Outbounds: []api.ExplainOutbound{}, Notes: []string{}}
	if missing["policy"] {
		result.Decision.Policy = ""
	}
	if request.Kind == "domain" {
		domain := cmp.Or(request.Flow.Destination.Domain, diagnosticHostname(request))
		result.Domains = slices.DeleteFunc(result.Domains, func(e api.DomainEvidence) bool {
			return domain != "" && !strings.EqualFold(strings.TrimSuffix(e.Domain, "."), strings.TrimSuffix(domain, ".")) ||
				request.Flow.Destination.IP != "" && e.IP != input.dst.Addr().String()
		})
		if len(result.Domains) == 0 {
			result.Notes = append(result.Notes, "No retained evidence; no DNS query was sent.")
		}
		return result, nil
	}
	if request.Kind == "outbound" {
		for _, outbound := range s.networks[s.network] {
			if request.Outbound == "" || outbound.Name == request.Outbound {
				result.Outbounds = append(result.Outbounds, outbound)
			}
		}
		if len(result.Outbounds) == 0 {
			return result, fmt.Errorf("outbound not found")
		}
		slices.SortFunc(result.Outbounds, func(a, b api.ExplainOutbound) int { return strings.Compare(a.Name, b.Name) })
		return result, nil
	}
	if request.Kind == "plugins" || request.Kind == "dns" && request.Flow.Destination.IP == "" {
		c.explainPlugins(ctx, request, s, &result, request.Kind == "dns")
		if request.Kind == "dns" {
			result.Notes = append(result.Notes, "DNS policy analysis; provide the DNS server IP and port to include its kernel capture and connection routing.")
		}
		return result, ctx.Err()
	}
	return c.explainFlow(ctx, request, s, input, missing, result)
}

func (c *ControlPlane) explainFlow(ctx context.Context, request api.ExplainRequest, s *diagnosticState, input routingInput, missing map[string]bool, result api.ExplainResult) (api.ExplainResult, error) {
	result.Notes = append(result.Notes, "Fresh unfragmented flow at a configured dae hook; existing connection and UDP-source lifetimes may retain a prior decision.")
	missing = cloneMissing(missing)
	missing["mitm_client_identity"] = !s.mitmKnown
	input.diagnosticInspect = s.inspect
	input.domain = "" // A supplied SNI is never kernel DNS evidence.
	if domain := s.domains[input.dst.Addr()]; domain.resident {
		input.domainBitmap, input.domainBumpBitmap = domain.routing, domain.bump
	}
	if !missing["destination.ip"] {
		dstIP := input.dst.Addr().String()
		for _, evidence := range s.evidence {
			if evidence.IP == dstIP {
				name := strings.TrimSuffix(evidence.Domain, ".")
				if !slices.Contains(input.diagnosticDomains, name) {
					input.diagnosticDomains = append(input.diagnosticDomains, name)
				}
			}
		}
	}
	if missing["destination.ip"] {
		missing["domain_mapping"] = true
	}
	if !input.kernel {
		input.domain = diagnosticHostname(request)
		input.stage = routeAfterTarget
	}
	spans := s.matcher.profiles[input.profileID]
	// Explicit userspace requests choose their destination before routing it.
	// Evaluating the original target here could terminate on a rule that the
	// actual rewritten target never visits.
	evaluation := routingEvaluation{outbound: consts.OutboundDirect}
	var steps []api.ExplainStep
	var required []string
	var selected string
	var err error
	if input.kernel {
		evaluation, steps, required, selected, err = s.matcher.explainSpans(ctx, spans, input, missing, s.names, "kernel")
		if err != nil {
			return result, err
		}
	}
	result.Steps = append(result.Steps, steps...)
	decision := &result.Decision
	decision.RuleID, decision.Mark, decision.Must, decision.Capture = selected, evaluation.mark, evaluation.must, captureNames(evaluation.captureFlags)
	decision.OriginalTarget = input.dst.String()
	decision.Targets = []string{input.dst.String()}
	decision.Outbound = s.names[uint8(evaluation.outbound)]
	decision.Verdict = "userspace"
	if input.kernel && evaluation.outbound == consts.OutboundDirect && evaluation.captureFlags == 0 {
		decision.Verdict = "kernel_direct"
	}
	if evaluation.outbound == consts.OutboundBlock {
		decision.Verdict = "drop"
	}
	for _, field := range []string{"destination.ip", "destination.port"} {
		if missing[field] {
			required = append(required, field)
		}
	}
	if missing["policy"] {
		required = append(required, "ifindex")
	}
	if len(required) != 0 {
		decision.Complete, decision.Verdict, decision.Outbound, decision.RuleID = false, "unknown", "", ""
		slices.Sort(required)
		decision.Missing = slices.Compact(required)
		if missing["destination.ip"] {
			decision.OriginalTarget = net.JoinHostPort(request.Flow.Destination.Domain, fmt.Sprint(request.Flow.Destination.Port))
			decision.Targets = nil
			for _, evidence := range s.evidence {
				if strings.EqualFold(strings.TrimSuffix(evidence.Domain, "."), strings.TrimSuffix(request.Flow.Destination.Domain, ".")) {
					decision.Targets = append(decision.Targets, net.JoinHostPort(evidence.IP, fmt.Sprint(request.Flow.Destination.Port)))
				}
			}
		}
		return result, nil
	}
	if decision.Verdict == "kernel_direct" || decision.Verdict == "drop" {
		return result, nil
	}
	return c.explainHandoff(ctx, request, s, input, missing, evaluation, result)
}

func (c *ControlPlane) explainHandoff(ctx context.Context, request api.ExplainRequest, s *diagnosticState, input routingInput, missing map[string]bool, evaluation routingEvaluation, result api.ExplainResult) (api.ExplainResult, error) {
	decision := &result.Decision
	ingressDestination := input.dst
	spans := s.matcher.profiles[input.profileID]
	// The classifier rejects unavailable ordinary proxies immediately when
	// configured to block. Capture and DNS run their own userspace decisions.
	switch c.diagnosticHandoffState(input, evaluation, s) {
	case outboundConnectivityNoAliveBlock:
		decision.Verdict = "drop"
		result.Notes = append(result.Notes, "No available outbound; kernel no-connectivity policy blocks this flow.")
		return result, nil
	case outboundConnectivityNoAliveDirect:
		decision.Verdict = "kernel_direct"
		decision.OriginalOutbound, decision.Outbound = decision.Outbound, s.names[uint8(consts.OutboundDirect)]
		result.Notes = append(result.Notes, "No available outbound; kernel no-connectivity policy forwards this flow directly.")
		return result, nil
	}
	if request.Kind == "dns" || evaluation.captureFlags&captureDNS != 0 {
		if evaluation.must {
			result.Notes = append(result.Notes, "must bypasses DNS middleware.")
		} else {
			if c.explainPlugins(c.diagnosticDNSContext(ctx, request, input, evaluation, missing, s), request, s, &result, true) {
				return result, ctx.Err()
			}
		}
		if !decision.Complete || decision.Verdict == "local_response" {
			return result, ctx.Err()
		}
	}
	hostname := diagnosticHostname(request)
	if evaluation.captureFlags&captureHTTP != 0 {
		c.explainPlugins(ctx, request, s, &result, false)
		if !decision.Complete || decision.Verdict == "local_response" {
			return result, ctx.Err()
		}
	}
	facts := routeFacts{outbound: evaluation.outbound, capture: evaluation.captureFlags, destination: !input.kernel, mode: c.rerouteMode, dialOverride: c.dialTargetOverride}
	targetRoute := planRoute(facts).target
	// As in live routing, only a rewritten target is explicit and never dials
	// the sniffed name.
	rewritten := false
	if targetRoute {
		complete, selected, err := c.explainDestination(ctx, s, &input, hostname, missing, &result)
		if err != nil || !complete {
			return result, err
		}
		rewritten = selected
	}

	plan, verified, needs := c.diagnosticRoutePlan(request, s, ingressDestination, hostname, missing, facts)
	if len(needs) != 0 {
		decision.Complete, decision.Outbound, decision.Missing = false, "", needs
		return result, nil
	}
	if plan.action == routeMatch || plan.action == routeTarget {
		// Without a trusted hostname, a handoff keeps the kernel's DNS evidence.
		input.kernel = false
		if verified || request.Context.Origin == "daemon" {
			input.domain, input.domainBitmap, input.domainBumpBitmap = hostname, nil, nil
		} else {
			input.domain = ""
		}
		if targetRoute {
			domain := s.domains[input.dst.Addr()]
			input = input.targetInput(input.domain, request.Context.Origin == "daemon", domain.bump, domain.routing)
		}
		next, steps, needs, selected, err := s.matcher.explainSpans(ctx, spans, input, missing, s.names, "userspace")
		if err != nil {
			return result, err
		}
		evaluation = next
		result.Steps = append(result.Steps, steps...)
		decision.RuleID, decision.Mark, decision.Must = selected, evaluation.mark, evaluation.must
		decision.Outbound = s.names[uint8(evaluation.outbound)]
		if len(needs) != 0 || evaluation.outbound > consts.OutboundUserDefinedMax {
			decision.Complete, decision.Outbound = false, ""
			decision.Missing = append(needs, "trusted_hostname")
			return result, nil
		}
	}
	if evaluation.outbound == consts.OutboundBlock {
		decision.Verdict = "drop"
		return result, nil
	}
	networkIndex := diagnosticNetworkIndex(input.l4proto, consts.IpVersionFromAddr(input.dst.Addr()))
	if outbound, exists := s.networks[networkIndex][uint8(evaluation.outbound)]; exists {
		result.Outbounds = append(result.Outbounds, outbound)
	}
	name := c.dialsName(plan.override, evaluation.outbound, input.l4proto, hostname, rewritten, nil)
	if selected := servingOutbound(evaluation.outbound, *networkIndex.NetworkType(), name, c.noConnectivityOutbound, s.matcher.outboundUsable); selected != evaluation.outbound {
		decision.OriginalOutbound, decision.Outbound = decision.Outbound, s.names[uint8(selected)]
		result.Notes = append(result.Notes, "No usable node in the sampled state; automatic recovery can change the next connection's choice.")
		if selected == consts.OutboundBlock {
			decision.Verdict = "drop"
		}
	} else if name {
		decision.Targets = []string{net.JoinHostPort(hostname, fmt.Sprint(input.dst.Port()))}
	}
	return result, ctx.Err()
}

// explainDestination reports whether the destination is known and whether a
// rule rewrote it.
func (c *ControlPlane) explainDestination(ctx context.Context, s *diagnosticState, input *routingInput, hostname string, missing map[string]bool, result *api.ExplainResult) (complete, rewritten bool, err error) {
	decision := &result.Decision
	for i, entry := range s.matcher.destinationProgram(input.profileID).predicates {
		p := *input
		p.kernel, p.domain, p.domainBitmap, p.domainBumpBitmap, p.stage = false, hostname, nil, nil, routeFromIngress
		matched, trace, needs, _, err := s.matcher.explainSpans(ctx, []routingSpan{entry.span}, p, missing, s.names, fmt.Sprintf("destination/%d", i))
		if err != nil {
			return false, false, err
		}
		for j := range trace {
			for _, ip := range entry.targets {
				port := entry.port
				if port == 0 {
					port = p.dst.Port()
				}
				trace[j].Targets = append(trace[j].Targets, netip.AddrPortFrom(ip, port).String())
			}
		}
		result.Steps = append(result.Steps, trace...)
		if len(needs) != 0 {
			decision.Complete, decision.Missing = false, needs
			return false, false, nil
		}
		if entry.domain && hostname == "" || !matched.matched {
			continue
		}
		decision.Targets = nil
		for _, ip := range entry.targets {
			port := entry.port
			if port == 0 {
				port = input.dst.Port()
			}
			decision.Targets = append(decision.Targets, netip.AddrPortFrom(ip, port).String())
		}
		if len(entry.targets) != 1 {
			decision.Complete, decision.Outbound = false, ""
			result.Notes = append(result.Notes, "Random destination candidates are listed; no target was selected.")
			return false, false, nil
		}
		input.dst = netip.MustParseAddrPort(decision.Targets[0])
		return true, true, nil
	}
	return true, false, nil
}

func (c *ControlPlane) explainPlugins(ctx context.Context, request api.ExplainRequest, state *diagnosticState, result *api.ExplainResult, dns bool) bool {
	host := c.MITMHost()
	if host == nil {
		result.Steps = append(result.Steps, api.ExplainStep{ID: "plugins/disabled", Stage: "configuration", Expression: "plugin host", Status: "inactive", Match: "miss", Reason: "no_active_plugins"})
		return false
	}
	if !dns && !state.mitmKnown {
		result.Decision.Complete = false
		result.Decision.Missing = append(result.Decision.Missing, "mitm_client_identity")
		return false
	}
	if !dns && !state.mitmEnabled {
		result.Steps = append(result.Steps, api.ExplainStep{ID: "mitm/client", Stage: "mitm", Expression: "device MITM gate", Status: "skipped", Match: "miss", Reason: "client_not_allowed"})
		return false
	}
	if !dns && request.Flow.SNI == nil && request.Flow.HTTP == nil {
		result.Decision.Complete = false
		result.Decision.Missing = append(result.Decision.Missing, "hostname")
		return false
	}
	if !dns {
		output := host.ExplainHTTP(ctx, plugin.HTTPExplainRequest{Flow: request.Flow, Context: request.Context, Samples: state.samples})
		result.Steps = append(result.Steps, output.Steps...)
		if !output.Complete {
			result.Decision.Complete = false
			result.Decision.Outbound = ""
			result.Notes = append(result.Notes, "A plugin requires runtime execution or additional context; subsequent routing is undetermined.")
		}
		if output.HTTP != nil && request.Flow.HTTP != nil && output.HTTP.URL != request.Flow.HTTP.URL {
			result.Decision.Complete, result.Decision.Outbound = false, ""
			result.Decision.Targets = []string{output.HTTP.URL}
			result.Decision.Missing = append(result.Decision.Missing, "rewritten_target_address")
		}
		if output.Terminal {
			result.Decision.Complete = output.Complete
			result.Decision.Outbound = ""
			result.Decision.Targets = nil
			result.Decision.Verdict = "local_response"
		}
		return output.Terminal
	}
	output := host.ExplainDNS(ctx, plugin.DNSExplainRequest{
		Query:   diagnosticDNSRequest(ctx),
		Flow:    request.Flow,
		DNS:     request.DNS,
		Context: request.Context,
		Samples: state.samples,
	})
	cacheHit := false
	if !output.Terminal && output.NextQuery != nil {
		query := *output.NextQuery
		candidates := output.Dials
		if len(candidates) == 0 && query.Destination.IsValid() {
			candidates = []plugin.DiagnosticDial{{Protocol: query.Network, Target: api.DiagnosticTarget{IP: query.Destination.Addr().String(), Port: int(query.Destination.Port())}}}
		}
		checkCache := true
		if output.Complete && len(candidates) != 0 {
			query, checkCache = c.diagnosticDNSUpstream(ctx, state, query, candidates)
		}
		if checkCache {
			cache := host.ExplainDNSCache(ctx, plugin.DNSCacheExplainRequest{
				Query:   query,
				Context: request.Context,
				Samples: state.samples,
			})
			output.Steps = append(output.Steps, cache.Steps...)
			output.Complete = output.Complete && cache.Complete
			cacheHit = output.Complete && cache.CacheHit
			if cacheHit {
				output.Dials = nil
			}
		}
	}
	result.Steps = append(result.Steps, output.Steps...)
	if !output.Complete {
		result.Decision.Complete = false
		result.Decision.Outbound = ""
		result.Notes = append(result.Notes, "A plugin requires runtime execution or additional context; subsequent routing is undetermined.")
	}
	if output.Terminal {
		result.Decision.Complete = output.Complete
		result.Decision.Outbound = ""
		result.Decision.Targets = nil
		result.Decision.Verdict = "local_response"
	}
	if cacheHit {
		result.Decision.Outbound, result.Decision.Verdict = "", "userspace"
		result.Decision.Targets = nil
		result.Notes = append(result.Notes, "The raw upstream answer is cached; no transport or node selection is needed.")
	}
	if len(output.Dials) != 0 {
		result.Decision.Targets = nil
		result.Decision.Outbound = ""
		for i, dial := range output.Dials {
			target := net.JoinHostPort(cmp.Or(dial.Target.IP, dial.Target.Domain), fmt.Sprint(dial.Target.Port))
			result.Decision.Targets = append(result.Decision.Targets, target)
			child := request
			child.Kind, child.DNS, child.Compare = "flow", nil, nil
			child.Context.Origin = "daemon"
			child.Flow = api.DiagnosticFlow{Protocol: dial.Protocol, Destination: dial.Target}
			input, missing, _, err := diagnosticInput(child, state.matcher)
			if err != nil {
				result.Decision.Complete = false
				result.Notes = append(result.Notes, err.Error())
				continue
			}
			_, inheritedMissing, _, err := diagnosticInput(request, state.matcher)
			if err != nil {
				result.Decision.Complete = false
				result.Notes = append(result.Notes, err.Error())
				continue
			}
			for _, field := range []string{"source_ip", "source_port", "mac", "ifindex", "physical_ifindex", "process_name", "dscp"} {
				if inheritedMissing[field] {
					missing[field] = true
				}
			}
			transport, err := c.explainState(ctx, child, state, input, missing)
			if err != nil {
				result.Decision.Complete = false
				result.Notes = append(result.Notes, err.Error())
				continue
			}
			for _, step := range transport.Steps {
				step.ID = fmt.Sprintf("dns_transport/%d/%s", i, step.ID)
				step.Parent = target
				result.Steps = append(result.Steps, step)
			}
			result.Outbounds = append(result.Outbounds, transport.Outbounds...)
			result.Decision.Complete = result.Decision.Complete && transport.Decision.Complete
			result.Decision.Missing = append(result.Decision.Missing, transport.Decision.Missing...)
			if len(output.Dials) == 1 {
				result.Decision.Outbound, result.Decision.OriginalOutbound = transport.Decision.Outbound, transport.Decision.OriginalOutbound
				result.Decision.Mark, result.Decision.Must = transport.Decision.Mark, transport.Decision.Must
				result.Decision.Targets = transport.Decision.Targets
				result.Decision.Verdict = transport.Decision.Verdict
			}
		}
		if len(output.Dials) > 1 {
			result.Decision.Complete = false
			result.Notes = append(result.Notes, "DNS transport candidates are analyzed independently; no protocol/address race was executed.")
		}
	}
	return cacheHit || len(output.Dials) != 0 || output.Terminal
}
