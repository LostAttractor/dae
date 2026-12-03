// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/macaddr"
)

type compiledFlowDimensions struct {
	verdicts           map[string]struct{}
	datapaths          map[string]struct{}
	protocols          map[string]struct{}
	outbounds          map[string]struct{}
	effectiveOutbounds map[string]struct{}
	nodes              []string
	macs               map[string]struct{}
	deviceIDs          map[string]struct{}
	sourceIPs          []netip.Prefix
	destIPs            []netip.Prefix
	ports              map[int]struct{}
	destPorts          map[int]struct{}
	domains            []domainMatcherExpr
	processes          map[string]struct{}
	countries          map[string]struct{}
	asns               map[uint32]struct{}
	l7Protocols        map[string]struct{}
	closeReasons       map[string]struct{}
	directions         map[string]struct{}
	ingressInterfaces  map[string]struct{}
	bridgePorts        map[string]struct{}
	egressInterfaces   map[string]struct{}
	hasDomain          *bool
	hasMAC             *bool
	hasError           *bool
	hasKeylog          *bool
	searchTerms        []string
	mitmOnly           bool
	rule               *api.FlowRuleSelector
}

type flowFilterDimensions struct {
	verdicts           []string
	datapaths          []string
	protocols          []string
	outbounds          []string
	effectiveOutbounds []string
	nodes              []string
	macs               []string
	deviceIDs          []string
	sourceIPs          []string
	destIPs            []string
	ports              []int
	destPorts          []int
	domains            []string
	processes          []string
	countries          []string
	asns               []uint32
	l7Protocols        []string
	closeReasons       []string
	directions         []string
	ingressInterfaces  []string
	bridgePorts        []string
	egressInterfaces   []string
	hasDomain          *bool
	hasMAC             *bool
	hasError           *bool
	hasKeylog          *bool
	searchTerms        []string
	mitmOnly           bool
	rule               *api.FlowRuleSelector
}

// CompiledFlowFilter evaluates structured api.FlowFilter fields, structured
// exclusions, and an optional server-compiled predicate expression DSL.
type CompiledFlowFilter struct {
	empty               bool
	hasScopeConstraints bool
	include             compiledFlowDimensions
	exclude             *compiledFlowDimensions
	excludePaths        []compiledFlowDimensions
	activeOnly          bool
	minBytes            uint64
	minDurationMS       int64
	window              string
	windowDur           time.Duration
	windowAll           bool
	since               time.Time
	until               time.Time
	expressions         flowConjunction
	hasL7Pred           bool
	hasKeylogPred       bool
}

// CompiledL7Filter evaluates api.L7Filter against L7 exchanges.
type CompiledL7Filter struct {
	empty       bool
	flowID      uint64
	hosts       []domainMatcherExpr
	methods     map[string]struct{}
	statuses    map[int]struct{}
	statusMin   int
	statusMax   int
	protocols   map[string]struct{}
	outbounds   map[string]struct{}
	plugins     map[string]struct{}
	mutatedOnly bool
	search      string
	window      string
	windowDur   time.Duration
	windowAll   bool
	since       time.Time
	until       time.Time
}

type flowExprNode interface {
	eval(flow *api.FlowRecord, l7 *flowL7Evidence) bool
}

type flowConjunction []flowExprNode

func (nodes flowConjunction) eval(flow *api.FlowRecord, l7 *flowL7Evidence) bool {
	for _, node := range nodes {
		if !node.eval(flow, l7) {
			return false
		}
	}
	return true
}

type flowOrNode struct{ left, right flowExprNode }

func (n flowOrNode) eval(f *api.FlowRecord, l7 *flowL7Evidence) bool {
	return n.left.eval(f, l7) || n.right.eval(f, l7)
}

type flowAndNode struct{ left, right flowExprNode }

func (n flowAndNode) eval(f *api.FlowRecord, l7 *flowL7Evidence) bool {
	return n.left.eval(f, l7) && n.right.eval(f, l7)
}

type flowNotNode struct{ child flowExprNode }

func (n flowNotNode) eval(f *api.FlowRecord, l7 *flowL7Evidence) bool {
	return !n.child.eval(f, l7)
}

type flowPredFunc func(flow *api.FlowRecord, l7 *flowL7Evidence) bool

func (fn flowPredFunc) eval(f *api.FlowRecord, l7 *flowL7Evidence) bool { return fn(f, l7) }

type intRange struct {
	lo, hi int
}

func (r intRange) contains(v int) bool { return v >= r.lo && v <= r.hi }

type domainMatcherKind uint8

const (
	domainMatchSuffix domainMatcherKind = iota
	domainMatchFull
	domainMatchKeyword
	domainMatchRegexp
)

type domainMatcherExpr struct {
	kind domainMatcherKind
	val  string
	re   *regexp.Regexp
}

const (
	maxFilterRegexps     = 32
	maxFilterRegexpBytes = 8192
)

// A stream can carry flow, L7 and DNS filters in the same request.
type filterCompiler struct {
	regexps     int
	regexpBytes int
}

func (c *filterCompiler) parseDomainMatcher(raw string) (domainMatcherExpr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return domainMatcherExpr{}, fmt.Errorf("empty domain argument")
	}
	kind := domainMatchSuffix
	if prefix, rest, ok := strings.Cut(s, ":"); ok {
		switch strings.ToLower(strings.TrimSpace(prefix)) {
		case "full":
			kind = domainMatchFull
			s = strings.TrimSpace(rest)
		case "suffix":
			kind = domainMatchSuffix
			s = strings.TrimSpace(rest)
		case "keyword", "contains":
			kind = domainMatchKeyword
			s = strings.TrimSpace(rest)
		case "regexp", "regex":
			kind = domainMatchRegexp
			s = strings.TrimSpace(rest)
		}
	}
	if s == "" {
		return domainMatcherExpr{}, fmt.Errorf("empty domain pattern %q", raw)
	}
	if kind == domainMatchRegexp {
		if c.regexps >= maxFilterRegexps || len(s) > maxFilterRegexpBytes-c.regexpBytes {
			return domainMatcherExpr{}, fmt.Errorf("filter exceeds %d regexps or %d regexp bytes", maxFilterRegexps, maxFilterRegexpBytes)
		}
		c.regexps++
		c.regexpBytes += len(s)
		re, err := regexp.Compile("(?i)" + s)
		if err != nil {
			return domainMatcherExpr{}, fmt.Errorf("invalid domain regexp %q: %w", s, err)
		}
		return domainMatcherExpr{kind: kind, val: s, re: re}, nil
	}
	return domainMatcherExpr{kind: kind, val: strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(s, ".")), ".")}, nil
}

func (m domainMatcherExpr) match(host string) bool {
	if host == "" {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	switch m.kind {
	case domainMatchFull:
		return h == m.val
	case domainMatchKeyword:
		return strings.Contains(h, m.val)
	case domainMatchRegexp:
		return m.re.MatchString(h)
	default: // suffix
		if h == m.val {
			return true
		}
		return len(h) > len(m.val) && strings.HasSuffix(h, m.val) && h[len(h)-len(m.val)-1] == '.'
	}
}

func normalizeMACFilter(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	return strings.ReplaceAll(s, "-", ":")
}

func normalizeL7Proto(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "http", "http/1.0", "http/1.1", "http1", "h1":
		return "http"
	case "h2", "http2", "http/2", "http/2.0":
		return "h2"
	case "h3", "http3", "http/3", "http/3.0":
		return "h3"
	case "ws", "wss", "websocket":
		return "ws"
	case "grpc":
		return "grpc"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func parseIPOrPrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP %q: %w", raw, err)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func parseIntRange(raw string, minVal, maxVal int) (intRange, error) {
	s := strings.TrimSpace(raw)
	if loStr, hiStr, ok := strings.Cut(s, "-"); ok {
		lo, err := strconv.Atoi(strings.TrimSpace(loStr))
		if err != nil {
			return intRange{}, fmt.Errorf("invalid range %q", raw)
		}
		hi, err := strconv.Atoi(strings.TrimSpace(hiStr))
		if err != nil {
			return intRange{}, fmt.Errorf("invalid range %q", raw)
		}
		if lo < minVal || hi > maxVal || lo > hi {
			return intRange{}, fmt.Errorf("range %q out of bounds [%d,%d]", raw, minVal, maxVal)
		}
		return intRange{lo: lo, hi: hi}, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < minVal || v > maxVal {
		return intRange{}, fmt.Errorf("invalid integer %q (expected %d..%d)", raw, minVal, maxVal)
	}
	return intRange{lo: v, hi: v}, nil
}

func toLowerSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(items))
	for _, it := range items {
		if v := strings.ToLower(strings.TrimSpace(it)); v != "" {
			out[v] = struct{}{}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (c *filterCompiler) compileFlowDimensions(prefix string, in flowFilterDimensions) (compiledFlowDimensions, error) {
	d := compiledFlowDimensions{
		verdicts:           toLowerSet(in.verdicts),
		datapaths:          toLowerSet(in.datapaths),
		protocols:          toLowerSet(in.protocols),
		outbounds:          toLowerSet(in.outbounds),
		processes:          toLowerSet(in.processes),
		effectiveOutbounds: toLowerSet(in.effectiveOutbounds),
		closeReasons:       toLowerSet(in.closeReasons),
		directions:         toLowerSet(in.directions),
		ingressInterfaces:  toLowerSet(in.ingressInterfaces),
		bridgePorts:        toLowerSet(in.bridgePorts),
		egressInterfaces:   toLowerSet(in.egressInterfaces),
		mitmOnly:           in.mitmOnly,
	}
	for _, raw := range in.searchTerms {
		if term := strings.ToLower(strings.TrimSpace(raw)); term != "" {
			d.searchTerms = append(d.searchTerms, term)
		}
	}
	if in.rule != nil {
		if *in.rule == (api.FlowRuleSelector{}) {
			return compiledFlowDimensions{}, fmt.Errorf("%s.rule: empty selector", prefix)
		}
		d.rule = new(*in.rule)
	}
	if in.hasDomain != nil {
		d.hasDomain = new(*in.hasDomain)
	}
	if in.hasMAC != nil {
		d.hasMAC = new(*in.hasMAC)
	}
	if in.hasError != nil {
		d.hasError = new(*in.hasError)
	}
	if in.hasKeylog != nil {
		d.hasKeylog = new(*in.hasKeylog)
	}
	for _, n := range in.nodes {
		if v := strings.ToLower(strings.TrimSpace(n)); v != "" {
			d.nodes = append(d.nodes, v)
		}
	}
	if len(in.macs) > 0 {
		d.macs = make(map[string]struct{}, len(in.macs))
		for _, m := range in.macs {
			if nm := normalizeMACFilter(m); nm != "" {
				d.macs[nm] = struct{}{}
			}
		}
	}
	if len(in.deviceIDs) > 0 {
		d.deviceIDs = make(map[string]struct{}, len(in.deviceIDs))
		for _, raw := range in.deviceIDs {
			id := strings.TrimSpace(raw)
			if addr, err := netip.ParseAddr(id); err == nil {
				d.deviceIDs[addr.Unmap().String()] = struct{}{}
			} else if mac, err := macaddr.ParseClient(id); err == nil {
				d.deviceIDs[net.HardwareAddr(mac[:]).String()] = struct{}{}
			} else {
				return compiledFlowDimensions{}, fmt.Errorf("%s.device_ids: invalid MAC or IP %q", prefix, raw)
			}
		}
	}
	for _, s := range in.sourceIPs {
		if strings.TrimSpace(s) == "" {
			continue
		}
		p, err := parseIPOrPrefix(s)
		if err != nil {
			return compiledFlowDimensions{}, fmt.Errorf("%s.source_ips: %w", prefix, err)
		}
		d.sourceIPs = append(d.sourceIPs, p)
	}
	for _, s := range in.destIPs {
		if strings.TrimSpace(s) == "" {
			continue
		}
		p, err := parseIPOrPrefix(s)
		if err != nil {
			return compiledFlowDimensions{}, fmt.Errorf("%s.dest_ips: %w", prefix, err)
		}
		d.destIPs = append(d.destIPs, p)
	}
	if len(in.ports) > 0 {
		d.ports = make(map[int]struct{}, len(in.ports))
		for _, p := range in.ports {
			if p < 0 || p > 65535 {
				return compiledFlowDimensions{}, fmt.Errorf("%s.ports: invalid port %d", prefix, p)
			}
			d.ports[p] = struct{}{}
		}
	}
	if len(in.destPorts) > 0 {
		d.destPorts = make(map[int]struct{}, len(in.destPorts))
		for _, port := range in.destPorts {
			if port < 1 || port > 65535 {
				return compiledFlowDimensions{}, fmt.Errorf("%s.dest_ports: invalid port %d", prefix, port)
			}
			d.destPorts[port] = struct{}{}
		}
	}
	for _, dom := range in.domains {
		if strings.TrimSpace(dom) == "" {
			continue
		}
		m, err := c.parseDomainMatcher(dom)
		if err != nil {
			return compiledFlowDimensions{}, fmt.Errorf("%s.domains: %w", prefix, err)
		}
		d.domains = append(d.domains, m)
	}
	if len(in.countries) > 0 {
		d.countries = make(map[string]struct{}, len(in.countries))
		for _, cc := range in.countries {
			if v := strings.ToUpper(strings.TrimSpace(cc)); v != "" {
				d.countries[v] = struct{}{}
			}
		}
	}
	if len(in.asns) > 0 {
		d.asns = make(map[uint32]struct{}, len(in.asns))
		for _, asn := range in.asns {
			d.asns[asn] = struct{}{}
		}
	}
	if len(in.l7Protocols) > 0 {
		d.l7Protocols = make(map[string]struct{}, len(in.l7Protocols))
		for _, lp := range in.l7Protocols {
			if v := normalizeL7Proto(lp); v != "" {
				d.l7Protocols[v] = struct{}{}
			}
		}
	}
	return d, nil
}

func (d *compiledFlowDimensions) isEmpty() bool {
	if d == nil {
		return true
	}
	return len(d.verdicts) == 0 && len(d.datapaths) == 0 && len(d.protocols) == 0 &&
		len(d.outbounds) == 0 && len(d.nodes) == 0 && len(d.macs) == 0 && len(d.deviceIDs) == 0 &&
		len(d.sourceIPs) == 0 && len(d.destIPs) == 0 && len(d.ports) == 0 && len(d.destPorts) == 0 &&
		len(d.domains) == 0 && len(d.processes) == 0 && len(d.countries) == 0 &&
		len(d.asns) == 0 && len(d.l7Protocols) == 0 && len(d.closeReasons) == 0 &&
		len(d.directions) == 0 && len(d.ingressInterfaces) == 0 && len(d.bridgePorts) == 0 && len(d.egressInterfaces) == 0 &&
		d.hasDomain == nil && d.hasMAC == nil && d.hasError == nil && d.hasKeylog == nil &&
		len(d.searchTerms) == 0 && len(d.effectiveOutbounds) == 0 && !d.mitmOnly && d.rule == nil
}

func flowDirection(f *api.FlowRecord) string {
	return f.EffectiveDirection()
}

func isForwardedInbound(f *api.FlowRecord) bool {
	return flowDirection(f) == "inbound" &&
		(f.NATDestIP != "" || f.NATDestPort > 0 || f.EgressIfIndex != 0 || strings.TrimSpace(f.EgressInterface) != "")
}

func flowDeviceAddress(f *api.FlowRecord) (mac, ip string) {
	if flowDirection(f) != "inbound" {
		return f.MAC, f.SourceIP
	}
	if isForwardedInbound(f) {
		return f.MAC, f.DestIP
	}
	return "", ""
}

func localFlowOrigin(origin string) bool {
	return strings.EqualFold(origin, "local") || strings.EqualFold(origin, "daemon")
}

func flowIngressInterface(f *api.FlowRecord) string {
	return f.EffectiveIngressInterface()
}

func isObservedErrorFlow(f *api.FlowRecord) bool {
	return f.Error != "" || strings.EqualFold(f.CloseReason, "error")
}

func matchFlowOutbound(flow *api.FlowRecord, outbounds map[string]struct{}) bool {
	if _, ok := outbounds[strings.ToLower(flow.Outbound)]; ok {
		return true
	}
	_, ok := outbounds[strings.ToLower(flow.OriginalOutbound)]
	return ok
}

func isObservedMITMFlow(f *api.FlowRecord) bool {
	return f.MITM || strings.EqualFold(f.Verdict, "mitm") || strings.EqualFold(f.Datapath, "mitm")
}

func matchFlowRule(flow *api.FlowRecord, selector *api.FlowRuleSelector) bool {
	rule := flow.Rule
	if rule == nil || rule.Generation != selector.Generation || rule.Policy != selector.Policy {
		return false
	}
	if selector.ID != "" {
		return rule.RuleID == selector.ID && (selector.Expression == "" || rule.Expression == selector.Expression)
	}
	return rule.Expression == selector.Expression && (selector.Expression == "" || rule.RuleID == "")
}

func matchFlowNode(flow *api.FlowRecord, wants []string) bool {
	nodeName := strings.ToLower(flow.NodeName)
	nodeID := strings.ToLower(flow.NodeID)
	for _, want := range wants {
		if nodeID == want || nodeName == want || (nodeName != "" && strings.Contains(nodeName, want)) {
			return true
		}
	}
	return false
}

func matchFlowPort(flow *api.FlowRecord, ports map[int]struct{}) bool {
	if _, ok := ports[flow.DestPort]; ok {
		return true
	}
	_, ok := ports[flow.SourcePort]
	return ok
}

func matchFlowDevice(flow *api.FlowRecord, ids map[string]struct{}) bool {
	mac, ip := flowDeviceAddress(flow)
	if _, ok := ids[normalizeMACFilter(mac)]; ok {
		return true
	}
	_, ok := ids[normalizeIPString(ip)]
	return ok
}

func matchFlowCountry(flow *api.FlowRecord, countries map[string]struct{}) bool {
	if flow.DestGeo == nil {
		return false
	}
	_, ok := countries[strings.ToUpper(flow.DestGeo.CountryCode)]
	return ok
}

func matchFlowASN(flow *api.FlowRecord, asns map[uint32]struct{}) bool {
	if flow.DestGeo == nil {
		return false
	}
	_, ok := asns[flow.DestGeo.ASN]
	return ok
}

func matchFlowL7Proto(flow *api.FlowRecord, exchanges []flowL7Evidence, protos map[string]struct{}) bool {
	if _, ok := protos[normalizeL7Proto(flow.L7Protocol)]; ok {
		return true
	}
	for i := range exchanges {
		ex := &exchanges[i]
		if _, ok := protos[normalizeL7Proto(ex.Kind)]; ok {
			return true
		}
		if _, ok := protos[normalizeL7Proto(ex.Protocol)]; ok {
			return true
		}
	}
	return false
}

func (d *compiledFlowDimensions) matchAll(flow *api.FlowRecord, exchanges []flowL7Evidence) bool {
	if len(d.verdicts) > 0 {
		if _, ok := d.verdicts[strings.ToLower(flow.Verdict)]; !ok {
			return false
		}
	}
	if len(d.datapaths) > 0 {
		if _, ok := d.datapaths[strings.ToLower(flow.Datapath)]; !ok {
			return false
		}
	}
	if len(d.protocols) > 0 {
		if _, ok := d.protocols[strings.ToLower(flow.Protocol)]; !ok {
			return false
		}
	}
	if len(d.outbounds) > 0 && !matchFlowOutbound(flow, d.outbounds) {
		return false
	}
	if len(d.effectiveOutbounds) > 0 {
		if _, ok := d.effectiveOutbounds[strings.ToLower(flow.Outbound)]; !ok {
			return false
		}
	}
	if (d.mitmOnly && !isObservedMITMFlow(flow)) || (d.rule != nil && !matchFlowRule(flow, d.rule)) {
		return false
	}
	if len(d.nodes) > 0 && !matchFlowNode(flow, d.nodes) {
		return false
	}
	if len(d.macs) > 0 {
		if _, ok := d.macs[normalizeMACFilter(flow.MAC)]; !ok {
			return false
		}
	}
	if len(d.deviceIDs) > 0 && !matchFlowDevice(flow, d.deviceIDs) {
		return false
	}
	if len(d.sourceIPs) > 0 && !matchIPPrefixes(flow.SourceIP, d.sourceIPs) {
		return false
	}
	if len(d.destIPs) > 0 && !matchIPPrefixes(flow.DestIP, d.destIPs) {
		return false
	}
	if len(d.ports) > 0 && !matchFlowPort(flow, d.ports) {
		return false
	}
	if len(d.destPorts) > 0 {
		if _, ok := d.destPorts[flow.DestPort]; !ok {
			return false
		}
	}
	if len(d.domains) > 0 && !matchAnyDomain(flow, d.domains) {
		return false
	}
	if len(d.processes) > 0 {
		if _, ok := d.processes[strings.ToLower(flow.ProcessName)]; !ok {
			return false
		}
	}
	if len(d.countries) > 0 && !matchFlowCountry(flow, d.countries) {
		return false
	}
	if len(d.asns) > 0 && !matchFlowASN(flow, d.asns) {
		return false
	}
	if len(d.l7Protocols) > 0 && !matchFlowL7Proto(flow, exchanges, d.l7Protocols) {
		return false
	}
	if len(d.closeReasons) > 0 {
		if _, ok := d.closeReasons[strings.ToLower(flow.CloseReason)]; !ok {
			return false
		}
	}
	if len(d.directions) > 0 {
		if _, ok := d.directions[flowDirection(flow)]; !ok {
			return false
		}
	}
	if len(d.ingressInterfaces) > 0 {
		if _, ok := d.ingressInterfaces[strings.ToLower(flowIngressInterface(flow))]; !ok {
			return false
		}
	}
	if len(d.bridgePorts) > 0 {
		if _, ok := d.bridgePorts[strings.ToLower(strings.TrimSpace(flow.BridgePort))]; !ok {
			return false
		}
	}
	if len(d.egressInterfaces) > 0 {
		if _, ok := d.egressInterfaces[strings.ToLower(strings.TrimSpace(flow.EgressInterface))]; !ok {
			return false
		}
	}
	if d.hasMAC != nil && (flow.MAC != "") != *d.hasMAC {
		return false
	}
	if d.hasDomain != nil && (flowDomainLabel(flow) != "") != *d.hasDomain {
		return false
	}
	if d.hasError != nil && isObservedErrorFlow(flow) != *d.hasError {
		return false
	}
	if d.hasKeylog != nil && flow.HasKeylog != *d.hasKeylog {
		return false
	}
	for _, term := range d.searchTerms {
		if !matchFlowSearch(flow, term) {
			return false
		}
	}
	return true
}

func (d *compiledFlowDimensions) matchAny(flow *api.FlowRecord, exchanges []flowL7Evidence) bool {
	if len(d.verdicts) > 0 {
		if _, ok := d.verdicts[strings.ToLower(flow.Verdict)]; ok {
			return true
		}
	}
	if len(d.datapaths) > 0 {
		if _, ok := d.datapaths[strings.ToLower(flow.Datapath)]; ok {
			return true
		}
	}
	if len(d.protocols) > 0 {
		if _, ok := d.protocols[strings.ToLower(flow.Protocol)]; ok {
			return true
		}
	}
	if len(d.outbounds) > 0 && matchFlowOutbound(flow, d.outbounds) {
		return true
	}
	if _, ok := d.effectiveOutbounds[strings.ToLower(flow.Outbound)]; ok {
		return true
	}
	if (d.mitmOnly && isObservedMITMFlow(flow)) || (d.rule != nil && matchFlowRule(flow, d.rule)) {
		return true
	}
	if len(d.nodes) > 0 && matchFlowNode(flow, d.nodes) {
		return true
	}
	if len(d.macs) > 0 {
		if _, ok := d.macs[normalizeMACFilter(flow.MAC)]; ok {
			return true
		}
	}
	if len(d.deviceIDs) > 0 && matchFlowDevice(flow, d.deviceIDs) {
		return true
	}
	if len(d.sourceIPs) > 0 && matchIPPrefixes(flow.SourceIP, d.sourceIPs) {
		return true
	}
	if len(d.destIPs) > 0 && matchIPPrefixes(flow.DestIP, d.destIPs) {
		return true
	}
	if len(d.ports) > 0 && matchFlowPort(flow, d.ports) {
		return true
	}
	if _, ok := d.destPorts[flow.DestPort]; ok {
		return true
	}
	if len(d.domains) > 0 && matchAnyDomain(flow, d.domains) {
		return true
	}
	if len(d.processes) > 0 {
		if _, ok := d.processes[strings.ToLower(flow.ProcessName)]; ok {
			return true
		}
	}
	if len(d.countries) > 0 && matchFlowCountry(flow, d.countries) {
		return true
	}
	if len(d.asns) > 0 && matchFlowASN(flow, d.asns) {
		return true
	}
	if len(d.l7Protocols) > 0 && matchFlowL7Proto(flow, exchanges, d.l7Protocols) {
		return true
	}
	if len(d.closeReasons) > 0 {
		if _, ok := d.closeReasons[strings.ToLower(flow.CloseReason)]; ok {
			return true
		}
	}
	if len(d.directions) > 0 {
		if _, ok := d.directions[flowDirection(flow)]; ok {
			return true
		}
	}
	if len(d.ingressInterfaces) > 0 {
		if _, ok := d.ingressInterfaces[strings.ToLower(flowIngressInterface(flow))]; ok {
			return true
		}
	}
	if len(d.bridgePorts) > 0 {
		if _, ok := d.bridgePorts[strings.ToLower(strings.TrimSpace(flow.BridgePort))]; ok {
			return true
		}
	}
	if len(d.egressInterfaces) > 0 {
		if _, ok := d.egressInterfaces[strings.ToLower(strings.TrimSpace(flow.EgressInterface))]; ok {
			return true
		}
	}
	if d.hasMAC != nil && (flow.MAC != "") == *d.hasMAC {
		return true
	}
	if d.hasDomain != nil && (flowDomainLabel(flow) != "") == *d.hasDomain {
		return true
	}
	if d.hasError != nil && isObservedErrorFlow(flow) == *d.hasError {
		return true
	}
	if d.hasKeylog != nil && flow.HasKeylog == *d.hasKeylog {
		return true
	}
	for _, term := range d.searchTerms {
		if matchFlowSearch(flow, term) {
			return true
		}
	}
	return false
}

// CompileFlowFilter validates and compiles a structured api.FlowFilter, its
// optional structured exclusions, and its optional expr predicate string into a
// reusable matcher.
func CompileFlowFilter(filter api.FlowFilter) (*CompiledFlowFilter, error) {
	return new(filterCompiler).compileFlowFilter(filter)
}

func (c *filterCompiler) compileFlowFilter(filter api.FlowFilter) (*CompiledFlowFilter, error) {
	if !filter.Since.IsZero() && !filter.Until.IsZero() && filter.Until.Before(filter.Since) {
		return nil, fmt.Errorf("filter.until must not be before filter.since")
	}
	inc, err := c.compileFlowDimensions("filter", flowFilterDimensions{
		verdicts:           filter.Verdicts,
		datapaths:          filter.Datapaths,
		protocols:          filter.Protocols,
		outbounds:          filter.Outbounds,
		effectiveOutbounds: filter.EffectiveOutbounds,
		nodes:              filter.Nodes,
		macs:               filter.MACs,
		deviceIDs:          filter.DeviceIDs,
		sourceIPs:          filter.SourceIPs,
		destIPs:            filter.DestIPs,
		ports:              filter.Ports,
		destPorts:          filter.DestPorts,
		domains:            filter.Domains,
		processes:          filter.Processes,
		countries:          filter.Countries,
		asns:               filter.ASNs,
		l7Protocols:        filter.L7Protocols,
		closeReasons:       filter.CloseReasons,
		directions:         filter.Directions,
		ingressInterfaces:  filter.IngressInterfaces,
		bridgePorts:        filter.BridgePorts,
		egressInterfaces:   filter.EgressInterfaces,
		hasDomain:          filter.HasDomain,
		hasMAC:             filter.HasMAC,
		hasError:           filter.HasError,
		hasKeylog:          filter.HasKeylog,
		searchTerms:        append([]string{filter.Search}, filter.SearchTerms...),
		mitmOnly:           filter.MITMOnly,
		rule:               filter.Rule,
	})
	if err != nil {
		return nil, err
	}
	cf := &CompiledFlowFilter{
		include:       inc,
		activeOnly:    filter.ActiveOnly,
		minBytes:      filter.MinBytes,
		minDurationMS: filter.MinDurationMS,
		since:         filter.Since,
		until:         filter.Until,
		hasL7Pred:     len(inc.l7Protocols) != 0,
		hasKeylogPred: inc.hasKeylog != nil,
	}
	if rawWin := strings.TrimSpace(filter.Window); rawWin != "" {
		win, dur, _, all, err := api.NormalizeObserveWindow(rawWin)
		if err != nil {
			return nil, fmt.Errorf("filter.window: %w", err)
		}
		cf.window = win
		cf.windowDur = dur
		cf.windowAll = all
	}
	if filter.Exclude != nil {
		ex, err := c.compileFlowExclusion("filter.exclude", *filter.Exclude)
		if err != nil {
			return nil, err
		}
		if !ex.isEmpty() {
			cf.exclude = &ex
			cf.hasL7Pred = cf.hasL7Pred || len(ex.l7Protocols) != 0
			cf.hasKeylogPred = cf.hasKeylogPred || ex.hasKeylog != nil
		}
	}
	for _, path := range filter.ExcludePaths {
		ex, err := c.compileFlowExclusion("filter.exclude_paths", path)
		if err != nil {
			return nil, err
		}
		if !ex.isEmpty() {
			cf.excludePaths = append(cf.excludePaths, ex)
			cf.hasL7Pred = cf.hasL7Pred || len(ex.l7Protocols) != 0
			cf.hasKeylogPred = cf.hasKeylogPred || ex.hasKeylog != nil
		}
	}
	for i, raw := range append([]string{filter.Expr}, filter.Expressions...) {
		exprText := strings.TrimSpace(raw)
		if exprText == "" {
			continue
		}
		node, hasL7, hasKeylog, err := c.parseFlowExpr(exprText)
		if err != nil {
			if i > 0 {
				return nil, fmt.Errorf("filter.expressions[%d]: %w", i-1, err)
			}
			return nil, fmt.Errorf("filter.expr: %w", err)
		}
		cf.expressions = append(cf.expressions, node)
		cf.hasL7Pred = cf.hasL7Pred || hasL7
		cf.hasKeylogPred = cf.hasKeylogPred || hasKeylog
	}

	cf.hasScopeConstraints = !(cf.include.isEmpty() && cf.exclude == nil && len(cf.excludePaths) == 0 && !cf.activeOnly &&
		cf.minBytes == 0 && cf.minDurationMS == 0 &&
		cf.since.IsZero() && cf.until.IsZero() && len(cf.expressions) == 0)
	cf.empty = !cf.hasScopeConstraints && (cf.window == "" || cf.windowAll)
	return cf, nil
}

func (c *filterCompiler) compileFlowExclusion(prefix string, ex api.FlowFilterExclude) (compiledFlowDimensions, error) {
	return c.compileFlowDimensions(prefix, flowFilterDimensions{
		verdicts:           ex.Verdicts,
		datapaths:          ex.Datapaths,
		protocols:          ex.Protocols,
		outbounds:          ex.Outbounds,
		effectiveOutbounds: ex.EffectiveOutbounds,
		nodes:              ex.Nodes,
		macs:               ex.MACs,
		deviceIDs:          ex.DeviceIDs,
		sourceIPs:          ex.SourceIPs,
		destIPs:            ex.DestIPs,
		ports:              ex.Ports,
		destPorts:          ex.DestPorts,
		domains:            ex.Domains,
		processes:          ex.Processes,
		countries:          ex.Countries,
		asns:               ex.ASNs,
		l7Protocols:        ex.L7Protocols,
		closeReasons:       ex.CloseReasons,
		directions:         ex.Directions,
		ingressInterfaces:  ex.IngressInterfaces,
		bridgePorts:        ex.BridgePorts,
		egressInterfaces:   ex.EgressInterfaces,
		hasDomain:          ex.HasDomain,
		hasMAC:             ex.HasMAC,
		hasError:           ex.HasError,
		hasKeylog:          ex.HasKeylog,
		searchTerms:        append([]string{ex.Search}, ex.SearchTerms...),
		mitmOnly:           ex.MITMOnly,
		rule:               ex.Rule,
	})
}

// Empty reports whether no filter constraints (including rolling window) are set.
func (f *CompiledFlowFilter) Empty() bool {
	return f == nil || f.empty
}

// HasScopeConstraints reports whether any non-window filter criterion or
// explicit Since/Until range is set (used to decide filter-scoped time series).
func (f *CompiledFlowFilter) HasScopeConstraints() bool {
	return f != nil && f.hasScopeConstraints
}

// HasExplicitTimeRange reports whether explicit Since or Until bounds are set.
func (f *CompiledFlowFilter) HasExplicitTimeRange() bool {
	return f != nil && (!f.since.IsZero() || !f.until.IsZero())
}

// Window returns the normalized rolling window configured on the filter, if any.
func (f *CompiledFlowFilter) Window() string {
	if f == nil {
		return ""
	}
	return f.window
}

// HasL7Predicates reports whether the filter uses correlated L7 exchanges.
func (f *CompiledFlowFilter) HasL7Predicates() bool {
	return f != nil && f.hasL7Pred
}

// HasKeylogPredicates reports whether the filter checks flow.HasKeylog.
func (f *CompiledFlowFilter) HasKeylogPredicates() bool {
	return f != nil && f.hasKeylogPred
}

// Match evaluates the compiled filter against flow without L7 exchange context.
func (f *CompiledFlowFilter) Match(flow *api.FlowRecord) bool {
	return f.MatchWithL7At(flow, nil, time.Now())
}

// MatchAt evaluates the compiled filter against flow at timestamp now.
func (f *CompiledFlowFilter) MatchAt(flow *api.FlowRecord, now time.Time) bool {
	return f.MatchWithL7At(flow, nil, now)
}

// MatchFlowWithStore evaluates the compiled filter against flow, consulting
// l7Store for correlated L7 exchanges when the expression uses status()/method()
// predicates.
func (f *CompiledFlowFilter) MatchFlowWithStore(flow *api.FlowRecord, l7Store *ObserveL7Store) bool {
	return f.MatchFlowWithStoreAt(flow, l7Store, time.Now())
}

// MatchFlowWithStoreAt evaluates the compiled filter against flow at timestamp
// now, consulting l7Store for correlated L7 exchanges when needed.
func (f *CompiledFlowFilter) MatchFlowWithStoreAt(flow *api.FlowRecord, l7Store *ObserveL7Store, now time.Time) bool {
	return f.matchFlowWithEvidence(flow, l7Store, nil, now)
}

func (f *CompiledFlowFilter) matchFlowWithEvidence(flow *api.FlowRecord, l7Store *ObserveL7Store, closing []flowL7Evidence, now time.Time) bool {
	if flow == nil {
		return false
	}
	if f == nil || f.empty {
		return true
	}
	var exchanges []flowL7Evidence
	if f.hasL7Pred && l7Store != nil && flow.FlowID != 0 {
		exchanges = l7Store.filterEvidence(flow.FlowID, closing)
	}
	return f.matchWithExchangesAt(flow, exchanges, now)
}

// MatchWithL7 evaluates the compiled filter against flow and optional L7 context.
func (f *CompiledFlowFilter) MatchWithL7(flow *api.FlowRecord, l7 *api.L7Exchange) bool {
	return f.MatchWithL7At(flow, l7, time.Now())
}

// MatchWithL7At evaluates the compiled filter against flow and optional L7
// context using now for dynamic rolling window evaluation.
func (f *CompiledFlowFilter) MatchWithL7At(flow *api.FlowRecord, l7 *api.L7Exchange, now time.Time) bool {
	if l7 == nil {
		return f.matchWithExchangesAt(flow, nil, now)
	}
	return f.matchWithExchangesAt(flow, []flowL7Evidence{l7Evidence(l7)}, now)
}

func flowDurationAt(flow *api.FlowRecord, now time.Time) int64 {
	if now.IsZero() {
		now = time.Now()
	}
	if flow.StartedAt.IsZero() || !strings.EqualFold(flow.State, "active") && !flow.ClosedAt.After(now) {
		return flow.DurationMS
	}
	elapsed := max(0, now.Sub(flow.StartedAt).Milliseconds())
	if flow.UpdatedAt.After(now) || flow.ClosedAt.After(now) {
		return elapsed // Later counter samples and closes fall beyond a pagination cursor.
	}
	return max(flow.DurationMS, elapsed)
}

func (f *CompiledFlowFilter) matchWithExchangesAt(flow *api.FlowRecord, exchanges []flowL7Evidence, now time.Time) bool {
	if flow == nil {
		return false
	}
	if f == nil || f.empty {
		return true
	}
	if f.activeOnly && !strings.EqualFold(flow.State, "active") {
		return false
	}
	if f.minBytes > 0 && flow.UploadBytes+flow.DownloadBytes < f.minBytes {
		return false
	}
	if f.minDurationMS > 0 && flowDurationAt(flow, now) < f.minDurationMS {
		return false
	}
	if !f.include.matchAll(flow, exchanges) {
		return false
	}
	if !f.since.IsZero() {
		ts := flow.UpdatedAt
		if ts.IsZero() {
			ts = flow.StartedAt
		}
		if !ts.IsZero() && ts.Before(f.since) {
			return false
		}
	} else if f.until.IsZero() && f.windowDur > 0 && !f.windowAll {
		// Active flows stay visible in rolling windows; completed flows must fall within [now - windowDur, now].
		if !strings.EqualFold(flow.State, "active") {
			if now.IsZero() {
				now = time.Now()
			}
			ts := flow.UpdatedAt
			if ts.IsZero() {
				ts = flow.StartedAt
			}
			if !ts.IsZero() && ts.Before(now.Add(-f.windowDur)) {
				return false
			}
		}
	}
	if !f.until.IsZero() && !flow.StartedAt.IsZero() && flow.StartedAt.After(f.until) {
		return false
	}
	if f.exclude != nil && f.exclude.matchAny(flow, exchanges) {
		return false
	}
	for _, path := range f.excludePaths {
		if path.matchAll(flow, exchanges) {
			return false
		}
	}
	if len(f.expressions) == 0 {
		return true
	}
	if len(exchanges) == 0 {
		return f.expressions.eval(flow, nil)
	}
	for i := range exchanges {
		if f.expressions.eval(flow, &exchanges[i]) {
			return true
		}
	}
	return false
}

func matchIPPrefixes(rawIP string, prefixes []netip.Prefix) bool {
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func matchAnyDomain(flow *api.FlowRecord, matchers []domainMatcherExpr) bool {
	for _, m := range matchers {
		if m.match(flow.Domain) || m.match(flow.SNI) {
			return true
		}
	}
	return false
}

func matchFlowSearch(flow *api.FlowRecord, q string) bool {
	fields := []string{
		flow.Domain, flow.SNI, flow.DestIP, flow.SourceIP, flow.MAC,
		flow.Hostname, flow.ProcessName, flow.Outbound, flow.NodeName, flow.ID,
		flowDirection(flow), flow.IngressInterface, flow.Interface, flow.BridgePort, flow.EgressInterface, flow.NATDestIP,
		strconv.Itoa(flow.SourcePort), strconv.Itoa(flow.DestPort),
	}
	for _, field := range fields {
		if field != "" && strings.Contains(strings.ToLower(field), q) {
			return true
		}
	}
	if flow.DestGeo != nil {
		if strings.Contains(strings.ToLower(flow.DestGeo.CountryCode), q) ||
			strings.Contains(strings.ToLower(flow.DestGeo.CountryName), q) ||
			strings.Contains(strings.ToLower(flow.DestGeo.City), q) ||
			strings.Contains(strings.ToLower(flow.DestGeo.ASOrg), q) {
			return true
		}
	}
	if flow.Rule != nil && (strings.Contains(strings.ToLower(flow.Rule.Expression), q) ||
		strings.Contains(strings.ToLower(flow.Rule.RuleID), q)) {
		return true
	}
	return false
}

// --- Recursive-descent Flow Filter DSL parser ---

type exprTokenKind uint8

const (
	tokEOF exprTokenKind = iota
	tokIdent
	tokLParen
	tokRParen
	tokComma
	tokAnd
	tokOr
	tokNot
	tokString
)

type exprToken struct {
	kind exprTokenKind
	text string
	pos  int
}

func tokenizeFlowExpr(input string) ([]exprToken, error) {
	var tokens []exprToken
	for i := 0; i < len(input); {
		ch := input[i]
		if unicode.IsSpace(rune(ch)) {
			i++
			continue
		}
		if len(tokens) >= 512 {
			return nil, fmt.Errorf("flow expression exceeds the 512 token limit")
		}
		switch ch {
		case '(':
			tokens = append(tokens, exprToken{kind: tokLParen, text: "(", pos: i})
			i++
		case ')':
			tokens = append(tokens, exprToken{kind: tokRParen, text: ")", pos: i})
			i++
		case ',':
			tokens = append(tokens, exprToken{kind: tokComma, text: ",", pos: i})
			i++
		case '!':
			tokens = append(tokens, exprToken{kind: tokNot, text: "!", pos: i})
			i++
		case '&':
			if i+1 >= len(input) || input[i+1] != '&' {
				return nil, fmt.Errorf("unexpected '&' at position %d (expected '&&')", i)
			}
			tokens = append(tokens, exprToken{kind: tokAnd, text: "&&", pos: i})
			i += 2
		case '|':
			if i+1 >= len(input) || input[i+1] != '|' {
				return nil, fmt.Errorf("unexpected '|' at position %d (expected '||')", i)
			}
			tokens = append(tokens, exprToken{kind: tokOr, text: "||", pos: i})
			i += 2
		case '"', '\'':
			quote := ch
			start := i
			i++
			var sb strings.Builder
			closed := false
			for i < len(input) {
				c := input[i]
				if c == '\\' && i+1 < len(input) {
					sb.WriteByte(input[i+1])
					i += 2
					continue
				}
				if c == quote {
					i++
					closed = true
					break
				}
				sb.WriteByte(c)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string starting at position %d", start)
			}
			tokens = append(tokens, exprToken{kind: tokString, text: sb.String(), pos: start})
		default:
			start := i
			for i < len(input) {
				c := input[i]
				if unicode.IsSpace(rune(c)) || c == '(' || c == ')' || c == ',' || c == '!' || c == '&' || c == '|' || c == '"' || c == '\'' {
					break
				}
				i++
			}
			tokens = append(tokens, exprToken{kind: tokIdent, text: input[start:i], pos: start})
		}
	}
	tokens = append(tokens, exprToken{kind: tokEOF, pos: len(input)})
	return tokens, nil
}

type flowExprParser struct {
	compiler      *filterCompiler
	tokens        []exprToken
	pos           int
	hasL7Pred     bool
	hasKeylogPred bool
}

func (c *filterCompiler) parseFlowExpr(input string) (flowExprNode, bool, bool, error) {
	tokens, err := tokenizeFlowExpr(input)
	if err != nil {
		return nil, false, false, err
	}
	p := &flowExprParser{tokens: tokens, compiler: c}
	node, err := p.parseOr()
	if err != nil {
		return nil, false, false, err
	}
	if p.peek().kind != tokEOF {
		return nil, false, false, fmt.Errorf("unexpected token %q at position %d", p.peek().text, p.peek().pos)
	}
	return node, p.hasL7Pred, p.hasKeylogPred, nil
}

func (p *flowExprParser) peek() exprToken {
	return p.tokens[p.pos]
}

func (p *flowExprParser) next() exprToken {
	tok := p.tokens[p.pos]
	if p.pos < len(p.tokens)-1 {
		p.pos++
	}
	return tok
}

func (p *flowExprParser) parseOr() (flowExprNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOr {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = flowOrNode{left: left, right: right}
	}
	return left, nil
}

func (p *flowExprParser) parseAnd() (flowExprNode, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokAnd {
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = flowAndNode{left: left, right: right}
	}
	return left, nil
}

func (p *flowExprParser) parseUnary() (flowExprNode, error) {
	if p.peek().kind == tokNot {
		p.next()
		child, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return flowNotNode{child: child}, nil
	}
	if p.peek().kind == tokLParen {
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("expected ')' at position %d", p.peek().pos)
		}
		p.next()
		return inner, nil
	}
	return p.parsePredicate()
}

func (p *flowExprParser) parsePredicate() (flowExprNode, error) {
	nameTok := p.peek()
	if nameTok.kind != tokIdent {
		return nil, fmt.Errorf("expected predicate name at position %d, got %q", nameTok.pos, nameTok.text)
	}
	p.next()
	if p.peek().kind != tokLParen {
		return nil, fmt.Errorf("expected '(' after predicate %q at position %d", nameTok.text, p.peek().pos)
	}
	p.next()
	name := strings.ToLower(nameTok.text)
	var args []string
	if p.peek().kind == tokRParen {
		if name != "error" && name != "keylog" {
			return nil, fmt.Errorf("predicate %q requires at least one argument", nameTok.text)
		}
		p.next()
	} else {
		for {
			tok := p.peek()
			if tok.kind != tokIdent && tok.kind != tokString {
				return nil, fmt.Errorf("expected argument for %q at position %d, got %q", nameTok.text, tok.pos, tok.text)
			}
			args = append(args, tok.text)
			p.next()
			if p.peek().kind == tokComma {
				p.next()
				continue
			}
			if p.peek().kind == tokRParen {
				p.next()
				break
			}
			return nil, fmt.Errorf("expected ',' or ')' in %q at position %d", nameTok.text, p.peek().pos)
		}
	}
	switch name {
	case "status", "method", "l7":
		p.hasL7Pred = true
	case "keylog":
		p.hasKeylogPred = true
	}
	return p.compiler.compilePredicate(name, args)
}

func (c *filterCompiler) compilePredicate(name string, args []string) (flowExprNode, error) {
	switch name {
	case "domain":
		matchers := make([]domainMatcherExpr, 0, len(args))
		for _, a := range args {
			m, err := c.parseDomainMatcher(a)
			if err != nil {
				return nil, fmt.Errorf("domain(%s): %w", a, err)
			}
			matchers = append(matchers, m)
		}
		return flowPredFunc(func(flow *api.FlowRecord, l7 *flowL7Evidence) bool {
			if matchAnyDomain(flow, matchers) {
				return true
			}
			if l7 != nil {
				for _, m := range matchers {
					if m.match(l7.Host) || m.match(l7.SNI) {
						return true
					}
				}
			}
			return false
		}), nil

	case "sni":
		matchers := make([]domainMatcherExpr, 0, len(args))
		for _, a := range args {
			m, err := c.parseDomainMatcher(a)
			if err != nil {
				return nil, fmt.Errorf("sni(%s): %w", a, err)
			}
			matchers = append(matchers, m)
		}
		return flowPredFunc(func(flow *api.FlowRecord, l7 *flowL7Evidence) bool {
			for _, m := range matchers {
				if m.match(flow.SNI) || (l7 != nil && m.match(l7.SNI)) {
					return true
				}
			}
			return false
		}), nil

	case "dip":
		prefixes, err := parsePrefixesArg(name, args)
		if err != nil {
			return nil, err
		}
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			return matchIPPrefixes(flow.DestIP, prefixes)
		}), nil

	case "sip":
		prefixes, err := parsePrefixesArg(name, args)
		if err != nil {
			return nil, err
		}
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			return matchIPPrefixes(flow.SourceIP, prefixes)
		}), nil

	case "dport":
		ranges, err := parseRangesArg(name, args, 0, 65535)
		if err != nil {
			return nil, err
		}
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			for _, r := range ranges {
				if r.contains(flow.DestPort) {
					return true
				}
			}
			return false
		}), nil

	case "sport":
		ranges, err := parseRangesArg(name, args, 0, 65535)
		if err != nil {
			return nil, err
		}
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			for _, r := range ranges {
				if r.contains(flow.SourcePort) {
					return true
				}
			}
			return false
		}), nil

	case "l4proto", "proto":
		set := toLowerSet(args)
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok := set[strings.ToLower(flow.Protocol)]
			return ok
		}), nil

	case "mac":
		set := make(map[string]struct{}, len(args))
		for _, a := range args {
			set[normalizeMACFilter(a)] = struct{}{}
		}
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok := set[normalizeMACFilter(flow.MAC)]
			return ok
		}), nil

	case "pname", "process":
		set := toLowerSet(args)
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok := set[strings.ToLower(flow.ProcessName)]
			return ok
		}), nil

	case "outbound":
		set := toLowerSet(args)
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok1 := set[strings.ToLower(flow.Outbound)]
			_, ok2 := set[strings.ToLower(flow.OriginalOutbound)]
			return ok1 || ok2
		}), nil

	case "verdict":
		set := toLowerSet(args)
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok := set[strings.ToLower(flow.Verdict)]
			return ok
		}), nil

	case "node":
		wants := make([]string, 0, len(args))
		for _, a := range args {
			wants = append(wants, strings.ToLower(strings.TrimSpace(a)))
		}
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			nn := strings.ToLower(flow.NodeName)
			ni := strings.ToLower(flow.NodeID)
			for _, w := range wants {
				if nn == w || ni == w || (nn != "" && strings.Contains(nn, w)) {
					return true
				}
			}
			return false
		}), nil

	case "country":
		set := make(map[string]struct{}, len(args))
		for _, a := range args {
			set[strings.ToUpper(strings.TrimSpace(a))] = struct{}{}
		}
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			if flow.DestGeo == nil {
				return false
			}
			_, ok := set[strings.ToUpper(flow.DestGeo.CountryCode)]
			return ok
		}), nil

	case "asn":
		set := make(map[uint32]struct{}, len(args))
		for _, a := range args {
			s := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(a)), "AS")
			v, err := strconv.ParseUint(s, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("asn(%s): invalid ASN", a)
			}
			set[uint32(v)] = struct{}{}
		}
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			if flow.DestGeo == nil {
				return false
			}
			_, ok := set[flow.DestGeo.ASN]
			return ok
		}), nil

	case "datapath":
		set := toLowerSet(args)
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok := set[strings.ToLower(flow.Datapath)]
			return ok
		}), nil

	case "l7":
		set := make(map[string]struct{}, len(args))
		for _, a := range args {
			set[normalizeL7Proto(a)] = struct{}{}
		}
		return flowPredFunc(func(flow *api.FlowRecord, l7 *flowL7Evidence) bool {
			if _, ok := set[normalizeL7Proto(flow.L7Protocol)]; ok {
				return true
			}
			if l7 != nil {
				if _, ok := set[normalizeL7Proto(l7.Kind)]; ok {
					return true
				}
				if _, ok := set[normalizeL7Proto(l7.Protocol)]; ok {
					return true
				}
			}
			return false
		}), nil

	case "status":
		ranges, err := parseRangesArg(name, args, 100, 599)
		if err != nil {
			return nil, err
		}
		return flowPredFunc(func(_ *api.FlowRecord, l7 *flowL7Evidence) bool {
			if l7 == nil {
				return false
			}
			for _, r := range ranges {
				if r.contains(l7.Status) {
					return true
				}
			}
			return false
		}), nil

	case "method":
		set := make(map[string]struct{}, len(args))
		for _, a := range args {
			set[strings.ToUpper(strings.TrimSpace(a))] = struct{}{}
		}
		return flowPredFunc(func(_ *api.FlowRecord, l7 *flowL7Evidence) bool {
			if l7 == nil {
				return false
			}
			_, ok := set[strings.ToUpper(l7.Method)]
			return ok
		}), nil

	case "state":
		set := toLowerSet(args)
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok := set[strings.ToLower(flow.State)]
			return ok
		}), nil

	case "ipversion":
		set := make(map[int]struct{}, len(args))
		for _, a := range args {
			v, err := strconv.Atoi(strings.TrimSpace(a))
			if err != nil || (v != 4 && v != 6) {
				return nil, fmt.Errorf("ipversion(%s): expected 4 or 6", a)
			}
			set[v] = struct{}{}
		}
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok := set[flow.IPVersion]
			return ok
		}), nil

	case "error":
		if len(args) == 0 {
			return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
				return isObservedErrorFlow(flow)
			}), nil
		}
		wants := make([]string, 0, len(args))
		for _, a := range args {
			wants = append(wants, strings.ToLower(strings.TrimSpace(a)))
		}
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			if !isObservedErrorFlow(flow) {
				return false
			}
			lower := strings.ToLower(flow.Error)
			for _, w := range wants {
				if w == "" || strings.Contains(lower, w) {
					return true
				}
			}
			return false
		}), nil

	case "keylog":
		want := true
		if len(args) > 0 {
			v, err := strconv.ParseBool(strings.TrimSpace(args[0]))
			if err != nil {
				return nil, fmt.Errorf("keylog(%s): expected true or false", args[0])
			}
			want = v
		}
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			return flow.HasKeylog == want
		}), nil

	case "close_reason":
		set := toLowerSet(args)
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok := set[strings.ToLower(flow.CloseReason)]
			return ok
		}), nil

	case "direction", "dir":
		set := toLowerSet(args)
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok := set[flowDirection(flow)]
			return ok
		}), nil

	case "ingress_interface", "in_iface", "iface":
		set := toLowerSet(args)
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok := set[strings.ToLower(flowIngressInterface(flow))]
			return ok
		}), nil

	case "bridge_port", "phys_iface", "port_iface":
		set := toLowerSet(args)
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok := set[strings.ToLower(strings.TrimSpace(flow.BridgePort))]
			return ok
		}), nil

	case "egress_interface", "out_iface":
		set := toLowerSet(args)
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			_, ok := set[strings.ToLower(strings.TrimSpace(flow.EgressInterface))]
			return ok
		}), nil

	case "policy":
		set := toLowerSet(args)
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			if flow.Rule == nil {
				return false
			}
			_, ok := set[strings.ToLower(flow.Rule.Policy)]
			return ok
		}), nil

	case "rule":
		wants := make([]string, 0, len(args))
		for _, a := range args {
			wants = append(wants, strings.ToLower(strings.TrimSpace(a)))
		}
		return flowPredFunc(func(flow *api.FlowRecord, _ *flowL7Evidence) bool {
			if flow.Rule == nil {
				return false
			}
			expr := strings.ToLower(flow.Rule.Expression)
			id := strings.ToLower(flow.Rule.RuleID)
			for _, w := range wants {
				if id == w || expr == w || (expr != "" && strings.Contains(expr, w)) {
					return true
				}
			}
			return false
		}), nil

	default:
		return nil, fmt.Errorf("unknown predicate %q", name)
	}
}

func parsePrefixesArg(name string, args []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(args))
	for _, a := range args {
		p, err := parseIPOrPrefix(a)
		if err != nil {
			return nil, fmt.Errorf("%s(%s): %w", name, a, err)
		}
		out = append(out, p)
	}
	return out, nil
}

func parseRangesArg(name string, args []string, minVal, maxVal int) ([]intRange, error) {
	out := make([]intRange, 0, len(args))
	for _, a := range args {
		r, err := parseIntRange(a, minVal, maxVal)
		if err != nil {
			return nil, fmt.Errorf("%s(%s): %w", name, a, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// CompileL7Filter validates and compiles an api.L7Filter.
func CompileL7Filter(filter api.L7Filter) (*CompiledL7Filter, error) {
	return new(filterCompiler).compileL7Filter(filter)
}

func (c *filterCompiler) compileL7Filter(filter api.L7Filter) (*CompiledL7Filter, error) {
	cf := &CompiledL7Filter{
		flowID:      filter.FlowID,
		statusMin:   filter.StatusMin,
		statusMax:   filter.StatusMax,
		outbounds:   toLowerSet(filter.Outbounds),
		plugins:     toLowerSet(filter.Plugins),
		mutatedOnly: filter.MutatedOnly,
		search:      strings.ToLower(strings.TrimSpace(filter.Search)),
		since:       filter.Since,
		until:       filter.Until,
	}
	if rawWin := strings.TrimSpace(filter.Window); rawWin != "" {
		win, dur, _, all, err := api.NormalizeObserveWindow(rawWin)
		if err != nil {
			return nil, fmt.Errorf("l7_filter.window: %w", err)
		}
		cf.window = win
		cf.windowDur = dur
		cf.windowAll = all
	}
	for _, h := range filter.Hosts {
		if strings.TrimSpace(h) == "" {
			continue
		}
		m, err := c.parseDomainMatcher(h)
		if err != nil {
			return nil, fmt.Errorf("l7_filter.hosts: %w", err)
		}
		cf.hosts = append(cf.hosts, m)
	}
	if len(filter.Methods) > 0 {
		cf.methods = make(map[string]struct{}, len(filter.Methods))
		for _, m := range filter.Methods {
			if v := strings.ToUpper(strings.TrimSpace(m)); v != "" {
				cf.methods[v] = struct{}{}
			}
		}
	}
	if len(filter.Statuses) > 0 {
		cf.statuses = make(map[int]struct{}, len(filter.Statuses))
		for _, s := range filter.Statuses {
			cf.statuses[s] = struct{}{}
		}
	}
	if len(filter.Protocols) > 0 {
		cf.protocols = make(map[string]struct{}, len(filter.Protocols))
		for _, p := range filter.Protocols {
			if v := normalizeL7Proto(p); v != "" {
				cf.protocols[v] = struct{}{}
			}
		}
	}
	cf.empty = cf.flowID == 0 && len(cf.hosts) == 0 && len(cf.methods) == 0 &&
		len(cf.statuses) == 0 && cf.statusMin == 0 && cf.statusMax == 0 &&
		len(cf.protocols) == 0 && len(cf.outbounds) == 0 && len(cf.plugins) == 0 &&
		!cf.mutatedOnly && cf.search == "" && cf.since.IsZero() && cf.until.IsZero() &&
		(cf.window == "" || cf.windowAll)
	return cf, nil
}

// Match evaluates the compiled L7 filter against an exchange and optional detail.
func (f *CompiledL7Filter) Match(ex *api.L7Exchange, detail *api.L7ExchangeDetail) bool {
	return f.MatchAt(ex, detail, time.Now())
}

// MatchAt evaluates the compiled L7 filter against an exchange and optional
// detail using now for dynamic rolling window evaluation.
func (f *CompiledL7Filter) MatchAt(ex *api.L7Exchange, detail *api.L7ExchangeDetail, now time.Time) bool {
	if ex == nil {
		return false
	}
	if f == nil || f.empty {
		return true
	}
	if f.flowID != 0 && ex.FlowID != f.flowID {
		return false
	}
	if f.mutatedOnly && !ex.PluginMutated {
		return false
	}
	if len(f.hosts) > 0 {
		matched := false
		for _, m := range f.hosts {
			if m.match(ex.Host) || m.match(ex.SNI) || m.match(ex.RequestAuthority) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(f.methods) > 0 {
		if _, ok := f.methods[strings.ToUpper(ex.Method)]; !ok {
			return false
		}
	}
	if len(f.statuses) > 0 {
		if _, ok := f.statuses[ex.Status]; !ok {
			return false
		}
	}
	if f.statusMin > 0 && ex.Status < f.statusMin {
		return false
	}
	if f.statusMax > 0 && ex.Status > f.statusMax {
		return false
	}
	if len(f.protocols) > 0 {
		_, okKind := f.protocols[normalizeL7Proto(ex.Kind)]
		_, okProto := f.protocols[normalizeL7Proto(ex.Protocol)]
		if !okKind && !okProto {
			return false
		}
	}
	if len(f.outbounds) > 0 {
		if ex.Upstream == nil {
			return false
		}
		_, ok1 := f.outbounds[strings.ToLower(ex.Upstream.Outbound)]
		_, ok2 := f.outbounds[strings.ToLower(ex.Upstream.OriginalOutbound)]
		if !ok1 && !ok2 {
			return false
		}
	}
	if len(f.plugins) > 0 {
		if detail == nil || len(detail.PluginSteps) == 0 {
			return false
		}
		matched := false
		for _, step := range detail.PluginSteps {
			if _, ok := f.plugins[strings.ToLower(step.InstanceID)]; ok {
				matched = true
				break
			}
			if _, ok := f.plugins[strings.ToLower(step.Type)]; ok {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if !f.since.IsZero() {
		if !ex.StartedAt.IsZero() && ex.StartedAt.Before(f.since) {
			return false
		}
	} else if f.until.IsZero() && f.windowDur > 0 && !f.windowAll {
		if now.IsZero() {
			now = time.Now()
		}
		if !ex.StartedAt.IsZero() && ex.StartedAt.Before(now.Add(-f.windowDur)) {
			return false
		}
	}
	if !f.until.IsZero() && !ex.StartedAt.IsZero() && ex.StartedAt.After(f.until) {
		return false
	}
	if f.search != "" {
		fields := []string{ex.ID, ex.Host, ex.URL, ex.Path, ex.Method, ex.ContentType, ex.SNI, ex.Error}
		found := false
		for _, field := range fields {
			if field != "" && strings.Contains(strings.ToLower(field), f.search) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
