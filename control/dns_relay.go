// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/netutils"
	"github.com/daeuniverse/dae/common/resource"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/outbound/pool"
	dns "github.com/miekg/dns"
	log "github.com/sirupsen/logrus"
)

// dnsRelay forwards client messages to their routed destination. It has no
// query generator, resolver policy, response cache, retry or transport fallback.
type dnsRelay struct {
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	closed bool
	active sync.WaitGroup
	slots  chan struct{}
}

func newDNSRelay() *dnsRelay {
	ctx, cancel := context.WithCancel(context.Background())
	return &dnsRelay{ctx: ctx, cancel: cancel, slots: make(chan struct{}, 1024)}
}

var errDNSCapacity = errors.New("DNS request capacity exhausted")

func (r *dnsRelay) admit() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return net.ErrClosed
	}
	select {
	case r.slots <- struct{}{}:
	default:
		return errDNSCapacity
	}
	r.active.Add(1)
	return nil
}

func (r *dnsRelay) finish() { <-r.slots; r.active.Done() }

func (r *dnsRelay) stop() {
	r.mu.Lock()
	r.closed = true
	r.cancel()
	r.mu.Unlock()
}

func (r *dnsRelay) Close() error {
	r.stop()
	r.active.Wait()
	return nil
}

// scopedDNSDestination binds a link-local IPv6 DNS target to the trusted host
// interface index captured by eBPF. Ingress sockets inside daeNetns report the
// netkit peer's scope rather than the host link, so override replaces it.
func scopedDNSDestination(dst netip.AddrPort, ifindex uint32, override bool) netip.AddrPort {
	if ifindex == 0 || !dst.IsValid() || !dst.Addr().Is6() || !dst.Addr().IsLinkLocalUnicast() {
		return dst
	}
	if !override && dst.Addr().Zone() != "" {
		return dst
	}
	return netip.AddrPortFrom(dst.Addr().WithZone(strconv.FormatUint(uint64(ifindex), 10)), dst.Port())
}

func (c *ControlPlane) dnsRequest(wire []byte, network string, src, dst netip.AddrPort, identity routingResult) (*plugin.DNSExchange, bool, error) {
	dst = scopedDNSDestination(dst, identity.Ifindex, false)
	proto := consts.L4ProtoStr_TCP
	if network == "udp" {
		proto = consts.L4ProtoStr_UDP
	}
	target, err := c.routingMatcher.matchDestination(&RouteParam{Src: src, Dest: dst, routingResult: &identity,
		networkType: common.NetworkType{L4Proto: proto, IpVersion: consts.IpVersionStrFromAddr(dst.Addr())}})
	if err != nil {
		return nil, false, err
	}
	if !target.IsValid() {
		target = dst
	}
	// Destination capture can hand off before terminal flow controls. Evaluate
	// the selected target before admitting plugins, so a later must still wins.
	bypass := identity.Must != 0
	if identity.CaptureFlags&(captureDestination|captureHTTPRequest) != 0 {
		input := identity.routingInput(src, target, "", proto.ToL4ProtoType())
		input.stage = routeAfterTarget
		outbound, _, must, err := c.routingMatcher.match(input)
		if err != nil {
			return nil, false, err
		}
		if outbound == consts.OutboundBlock {
			return nil, false, errors.New("DNS destination blocked by routing")
		}
		bypass = bypass || must
	}
	var request *plugin.DNSExchange
	dialContext, listenPacket := c.dnsDialers(identity, func(ctx context.Context, network, address, hostname string) (*DialOption, error) {
		return c.dnsUpstreamOption(ctx, network, address, hostname, request, identity)
	})
	request = plugin.NewDNSExchange(plugin.DNSRequest{
		DNSPacket:           plugin.DNSWire(wire),
		Network:             network,
		Source:              src,
		SourceMAC:           identity.Mac,
		SourceOrigin:        identity.sourceOrigin(),
		OriginalDestination: dst,
		Destination:         target,
		Interface:           identity.Ifindex,
	}, plugin.DNSExchangeOptions{
		DialContext:  dialContext,
		ListenPacket: listenPacket,
		RouteUpstream: func(ctx context.Context, query *plugin.DNSExchange, upstream plugin.DNSUpstream) (*plugin.DNSExchange, error) {
			option, err := c.dnsUpstreamOption(ctx, upstream.Network, upstream.Address.String(), upstream.Hostname, query, identity)
			if err != nil {
				return nil, err
			}
			query.Egress = c.dnsEgress(option.Outbound, option.Dialer, option.Direct, option.Mark)
			if option.Outbound != nil {
				query.Outbound = option.Outbound.Name
			}
			query.DialContext, query.ListenPacket = c.dnsDialers(identity, func(_ context.Context, network, address, hostname string) (*DialOption, error) {
				if network != upstream.Network || address != upstream.Address.String() || hostname != upstream.Hostname {
					return nil, errors.New("DNS transport changed its prepared upstream")
				}
				return option, nil
			})
			return query, nil
		},
	})
	return request, bypass, nil
}

// dnsEgress identifies the network position an answer stands for: the
// selected proxy path, or direct traffic with its effective mark. A failover
// or reload that changes the node changes the egress. A group that picks a
// node per connection stands for all its members: its traffic takes any of
// them regardless of the node that carried the query.
func (c *ControlPlane) dnsEgress(group *outbound.DialerGroup, path *dialer.Dialer, direct bool, mark uint32) string {
	if direct {
		if mark == 0 {
			mark = c.soMarkFromDae
		}
		return "direct/" + strconv.FormatUint(uint64(mark), 10)
	}
	if group.SelectsPerConnection() {
		return "proxy/" + group.PathsDigest()
	}
	return "proxy/" + path.LinkDigest()
}

// dnsUpstreamOption routes one DNS dial and selects its node.
func (c *ControlPlane) dnsUpstreamOption(ctx context.Context, network, address, hostname string, request *plugin.DNSExchange, identity routingResult) (*DialOption, error) {
	param, decision, err := c.routingMatcher.dnsRoute(ctx, network, address, hostname, request, identity)
	if err != nil {
		return nil, err
	}
	return c.selectDialOption(ctx, param, decision.outbound, decision.mark, false, nil)
}

// dnsDialers dial the node selected for each dial. Unbound exchanges select
// for every dial; prepared exchanges reuse their upstream selection.
func (c *ControlPlane) dnsDialers(identity routingResult, selectOption func(ctx context.Context, network, address, hostname string) (*DialOption, error)) (
	func(ctx context.Context, network, address, hostname string) (net.Conn, error),
	func(ctx context.Context, address, hostname string) (net.PacketConn, error),
) {
	dial := func(ctx context.Context, network, address, hostname string) (net.Conn, error) {
		option, err := selectOption(ctx, network, address, hostname)
		if err != nil {
			return nil, err
		}
		return c.dialDNSUpstream(ctx, network, option, identity)
	}
	listen := func(ctx context.Context, address, hostname string) (net.PacketConn, error) {
		option, err := selectOption(ctx, "udp", address, hostname)
		if err != nil {
			return nil, err
		}
		return c.listenDNSUpstream(ctx, option, identity)
	}
	return dial, listen
}

func (matcher *RoutingMatcher) dnsRoute(ctx context.Context, network, address, hostname string, request *plugin.DNSExchange, identity routingResult) (*RouteParam, routeDecision, error) {
	if network != "tcp" && network != "udp" {
		return nil, routeDecision{}, fmt.Errorf("unsupported DNS dial network %q", network)
	}
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, routeDecision{}, fmt.Errorf("DNS plugin dial target must be an IP:port: %w", err)
	}
	if target.Port() == 0 {
		return nil, routeDecision{}, fmt.Errorf("DNS plugin dial target requires a nonzero port")
	}
	trustedLinkLocal := hostname == "" &&
		target == request.OriginalDestination &&
		request.Destination == request.OriginalDestination &&
		target.Addr().Is6() && target.Addr().IsLinkLocalUnicast() &&
		target.Addr().Zone() != ""
	if target.Addr().Zone() != "" && !trustedLinkLocal {
		return nil, routeDecision{}, fmt.Errorf("DNS plugin dial target requires a nonzero port and an unzoned IP")
	}
	if err := ctx.Err(); err != nil {
		return nil, routeDecision{}, err
	}
	if _, err := netip.ParseAddr(hostname); err == nil {
		hostname = ""
	}
	proto := consts.L4ProtoStr_TCP
	if network == "udp" {
		proto = consts.L4ProtoStr_UDP
	}
	param := &RouteParam{Src: request.Source, Dest: target, Domain: hostname, routingResult: &identity, explicitTarget: true,
		networkType: common.NetworkType{L4Proto: proto, IpVersion: consts.IpVersionStrFromAddr(target.Addr())}}
	// Target transformation was performed once at ingress. Preserve the kernel
	// decision only for the unchanged flow; plugin servers get fresh target policy.
	decision, valid := kernelRoute(&identity)
	if !(hostname == "" && target == request.OriginalDestination && request.Destination == request.OriginalDestination && network == request.Network && valid && identity.CaptureFlags&(captureDestination|captureHTTPRequest) == 0) {
		// DNS transports always use the selected IP even when hostname routing
		// and dial_target_override are enabled.
		param.destination = target
		input := param.routingInput(hostname, target).targetInput(hostname, true, nil, nil)
		decision.outbound, decision.mark, decision.must, err = matcher.match(input)
	}
	if err == nil && decision.outbound > consts.OutboundUserDefinedMax {
		err = fmt.Errorf("cannot resolve DNS routing for %s", target)
	}
	if err == nil && decision.outbound == consts.OutboundBlock {
		err = errors.New("DNS destination blocked by routing")
	}
	if err == nil && target.Addr().Zone() != "" && decision.outbound != consts.OutboundDirect {
		err = fmt.Errorf("scoped IPv6 DNS destination %s requires direct outbound", target)
	}
	decision.apply(param.routingResult)
	return param, decision, err
}

func (c *ControlPlane) processDNS(ctx context.Context, request *plugin.DNSExchange, identity routingResult, bypass bool, terminal plugin.DNSHandler, deliver func([]byte) error) (err error) {
	hub := c.observeHub()
	var observedResp *plugin.DNSResponse
	var session *time.Time
	if hub != nil {
		session = hub.dnsSession.Load()
	}
	if session != nil {
		startedAt := time.Now()
		var finishedAt time.Time
		write := deliver
		deliver = func(wire []byte) error {
			err := write(wire)
			finishedAt = time.Now()
			return err
		}
		defer func() {
			if bypass && observedResp == nil && err == nil {
				return
			}
			if finishedAt.IsZero() {
				finishedAt = time.Now()
			}
			c.recordObservedDNS(hub, session, request, observedResp, identity, startedAt, finishedAt, err)
		}()
	}
	if bypass {
		response, err := terminal(ctx, request)
		observedResp = response
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if response != nil {
			wire, err := response.Wire()
			if err != nil {
				return err
			}
			return deliver(wire)
		}
		return nil
	}
	admission, err := c.admitMITM(ctx)
	if err != nil {
		return err
	}
	defer admission.Release()
	host := admission.Host()
	if host != nil {
		// Auxiliary HTTP always selects its own target using the original DNS
		// client's identity, before looking up a policy-keyed connection pool.
		planner := &httpRoutePlanner{plane: c, network: "tcp", source: request.Source, identity: identity}
		client, closeClient := host.RoutedHTTPClient(planner.plan)
		client.Timeout = consts.DefaultDNSTimeout
		request.Client = client
		defer closeClient()
	}
	_, err = admission.HandleDNS(ctx, request, terminal, func(response *plugin.DNSResponse) error {
		query := request.MessageCopy()
		var wire []byte
		var err error
		if response.IsWire() {
			wire, err = response.Wire()
		} else {
			message := response.MessageCopy()
			if message == nil {
				return errors.New("empty DNS response")
			}
			// Transaction signatures cover wire bytes; even Truncate can change compression.
			if !response.HasAdditional(dns.TypeTSIG, dns.TypeSIG) {
				if request.Network == "udp" {
					limit := dns.MinMsgSize
					if query != nil {
						if opt := query.IsEdns0(); opt != nil {
							limit = max(limit, int(opt.UDPSize()))
						}
					}
					message.Truncate(limit)
				}
				message.Compress = true
			}
			wire, err = message.Pack()
		}
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// Observe exactly the delivered bytes, including local truncation.
		if !response.IsWire() {
			response.DNSPacket = plugin.DNSWire(wire)
		}
		observedResp = response
		matches := dnsResponseMatches(query, response.MessageCopy())
		var journal func()
		if matches {
			now := time.Now()
			if response.ReceivedAt.IsZero() {
				response.ReceivedAt = now
			}
			// The kernel holds the answer's domain evidence before the client
			// can connect to an answered address. A failed delivery keeps it:
			// the answer is genuine, only undelivered.
			if c.core != nil && c.routingMatcher != nil {
				journal = c.observeDNS(request, response, now)
			}
		}
		err = deliver(wire)
		// An unsynced journal write is as durable after the reply as before
		// it, and can block on writeback.
		if journal != nil {
			journal()
		}
		if err != nil {
			return err
		}
		if matches {
			host.ObserveDNS(ctx, request, response)
		}
		return nil
	})
	return err
}

func (c *ControlPlane) recordObservedDNS(
	hub *ObserveHub,
	session *time.Time,
	request *plugin.DNSExchange,
	response *plugin.DNSResponse,
	identity routingResult,
	startedAt, finishedAt time.Time,
	err error,
) {
	if session == nil || request == nil || hub.dnsSession.Load() != session {
		return
	}
	query := request.MessageCopy()
	var reply *dns.Msg
	if response != nil {
		reply = response.MessageCopy()
	}

	var qname, qtype string
	if query != nil && len(query.Question) > 0 {
		qname = strings.TrimSuffix(query.Question[0].Name, ".")
		qtype = dnsTypeName(query.Question[0].Qtype)
	} else if reply != nil && len(reply.Question) > 0 {
		qname = strings.TrimSuffix(reply.Question[0].Name, ".")
		qtype = dnsTypeName(reply.Question[0].Qtype)
	}
	if qname == "" && reply == nil && err == nil {
		return
	}
	if qtype == "" {
		qtype = "UNKNOWN"
	}

	rcode := "NOERROR"
	if reply != nil {
		rcode = dnsRCodeName(reply.Rcode)
	} else if err != nil {
		rcode = "ERROR"
	}

	var (
		cnames    []string
		answers   []api.DNSAnswerRecord
		answerIPs []string
	)
	if reply != nil && len(reply.Answer) > 0 {
		seenCNAME := make(map[string]struct{})
		seenIP := make(map[string]struct{})
		observed := reply.Answer[:min(len(reply.Answer), maxDNSAnswers)]
		answers = make([]api.DNSAnswerRecord, 0, len(observed))
		for _, rr := range observed {
			if rr == nil {
				continue
			}
			hdr := rr.Header()
			rrType := dnsTypeName(hdr.Rrtype)
			ttl := observedDNSTTL(hdr.Ttl)
			val := formatDNSAnswerValue(rr)
			answers = append(answers, api.DNSAnswerRecord{
				Type:  rrType,
				Value: val,
				TTL:   ttl,
			})
			switch r := rr.(type) {
			case *dns.A:
				if ip, ok := netip.AddrFromSlice(r.A); ok {
					ipStr := ip.Unmap().String()
					if _, dup := seenIP[ipStr]; !dup {
						seenIP[ipStr] = struct{}{}
						answerIPs = append(answerIPs, ipStr)
					}
				}
			case *dns.AAAA:
				if ip, ok := netip.AddrFromSlice(r.AAAA); ok {
					ipStr := ip.Unmap().String()
					if _, dup := seenIP[ipStr]; !dup {
						seenIP[ipStr] = struct{}{}
						answerIPs = append(answerIPs, ipStr)
					}
				}
			case *dns.CNAME:
				target := strings.TrimSuffix(r.Target, ".")
				if target != "" {
					if _, dup := seenCNAME[target]; !dup {
						seenCNAME[target] = struct{}{}
						cnames = append(cnames, target)
					}
				}
			}
		}
	}

	var origin string
	var cacheHit bool
	if response != nil {
		origin = response.Origin
		cacheHit = response.Cached
	}
	upstream := ""
	switch {
	case origin != "" && origin != "relay":
		upstream = origin
	case request.Upstream != "":
		upstream = request.Upstream
	case request.Destination.IsValid():
		netName := request.Network
		if netName == "" {
			netName = "udp"
		}
		upstream = netName + "://" + request.Destination.String()
	}

	outboundName := ""
	proto := ""
	if response != nil {
		outboundName, proto = response.Outbound, response.Protocol
	}
	if outboundName == "" && !cacheHit {
		if strings.HasPrefix(request.Egress, "direct/") {
			outboundName = consts.OutboundDirect.String()
		} else if origin == "relay" || origin == "" {
			if idx := int(identity.Outbound); idx >= 0 && idx < len(c.outbounds) && c.outbounds[idx] != nil {
				outboundName = c.outbounds[idx].Name
			} else if consts.OutboundIndex(identity.Outbound) == consts.OutboundDirect {
				outboundName = consts.OutboundDirect.String()
			}
		}
	}

	if proto == "" {
		proto = classifyDNSProtocol(origin, upstream, request.Network)
	}

	var clientIP, clientMAC, hostname string
	if request.Source.IsValid() {
		clientIP = request.Source.Addr().Unmap().String()
		if request.SourceOrigin == plugin.SourceLAN {
			hostname = c.resolveLANHostname(request.Source.Addr())
		}
	}
	if request.SourceMAC != [6]byte{} {
		clientMAC = net.HardwareAddr(request.SourceMAC[:]).String()
	}

	var ruleSummary string
	if identity.RuleId != RouteRuleNone {
		if expr, _, _, _, ok := c.RuleMetadata(identity.RuleId); ok {
			ruleSummary = expr
		}
	}

	var errStr string
	if err != nil {
		errStr = resource.RedactError(err).Error()
	}

	durMS := float64(finishedAt.Sub(startedAt)) / float64(time.Millisecond)
	var answerTTLs map[netip.Addr]uint32
	if err == nil && len(answerIPs) > 0 {
		answerTTLs = make(map[netip.Addr]uint32, len(answerIPs))
		dnsMessageEvidence(query, reply, finishedAt, answerTTLs)
	}
	hub.recordDNSQuery(api.DNSQueryRecord{
		Timestamp:        startedAt,
		DurationMS:       durMS,
		Protocol:         proto,
		QName:            qname,
		QType:            qtype,
		RCode:            rcode,
		CNAMEs:           cnames,
		Answers:          answers,
		AnswerIPs:        answerIPs,
		AnswersTruncated: reply != nil && len(reply.Answer) > maxDNSAnswers,
		Upstream:         observedDNSUpstream(upstream),
		Outbound:         outboundName,
		CacheHit:         cacheHit,
		ClientIP:         clientIP,
		ClientMAC:        clientMAC,
		Hostname:         hostname,
		RuleSummary:      ruleSummary,
		Error:            errStr,
	}, answerTTLs, session)
}

func dnsTypeName(qtype uint16) string {
	if s, ok := dns.TypeToString[qtype]; ok {
		return s
	}
	return fmt.Sprintf("TYPE%d", qtype)
}

func dnsRCodeName(rcode int) string {
	if s, ok := dns.RcodeToString[rcode]; ok {
		return s
	}
	return fmt.Sprintf("RCODE%d", rcode)
}

func observedDNSUpstream(raw string) string {
	scheme, _, _ := strings.Cut(raw, "://")
	switch strings.ToLower(scheme) {
	case "http", "https", "doh", "h3", "http3":
		if endpoint, err := url.Parse(raw); err == nil && endpoint.Host != "" {
			return endpoint.Scheme + "://" + endpoint.Host
		}
		return "<invalid>"
	default:
		return raw
	}
}

func classifyDNSProtocol(origin, upstream, reqNet string) string {
	check := strings.ToLower(strings.TrimSpace(origin))
	if check == "" || check == "relay" {
		check = strings.ToLower(strings.TrimSpace(upstream))
	}
	switch {
	case strings.HasPrefix(check, "https://"), strings.HasPrefix(check, "http://"), strings.HasPrefix(check, "doh://"), strings.HasPrefix(check, "h3://"):
		return "doh"
	case strings.HasPrefix(check, "tls://"), strings.HasPrefix(check, "dot://"):
		return "dot"
	case strings.HasPrefix(check, "quic://"), strings.HasPrefix(check, "doq://"):
		return "doq"
	case strings.HasPrefix(check, "tcp://"), strings.HasPrefix(check, "tcp+"):
		return "tcp"
	case strings.HasPrefix(check, "udp://"):
		return "udp"
	case strings.HasPrefix(check, "dns://"), check == "", check == "relay":
		if strings.EqualFold(reqNet, "tcp") {
			return "tcp"
		}
		return "udp"
	default:
		return "plugin"
	}
}

func formatDNSAnswerValue(rr dns.RR) string {
	switch r := rr.(type) {
	case *dns.A:
		return r.A.String()
	case *dns.AAAA:
		return r.AAAA.String()
	case *dns.CNAME:
		return strings.TrimSuffix(r.Target, ".")
	case *dns.PTR:
		return strings.TrimSuffix(r.Ptr, ".")
	case *dns.NS:
		return strings.TrimSuffix(r.Ns, ".")
	case *dns.MX:
		return fmt.Sprintf("%d %s", r.Preference, strings.TrimSuffix(r.Mx, "."))
	case *dns.TXT:
		return strings.Join(r.Txt, " ")
	case *dns.SRV:
		return fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, strings.TrimSuffix(r.Target, "."))
	default:
		return strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String()))
	}
}

func (c *ControlPlane) handleDNSUDP(wire []byte, src, dst netip.AddrPort, identity routingResult) {
	r := c.dnsRelay
	if r == nil {
		return
	}
	if err := r.admit(); err != nil {
		if err == errDNSCapacity {
			dropDNSAdmission.Add(1)
		}
		return
	}
	routeLease, err := c.deviceRoutes.acquire(&identity)
	if err != nil {
		r.finish()
		return
	}
	upstreamDst := scopedDNSDestination(dst, identity.Ifindex, true)
	request, bypass, err := c.dnsRequest(wire, "udp", src, upstreamDst, identity)
	if err != nil {
		r.finish()
		return
	}
	go func() {
		defer r.finish()
		ctx, cancel := context.WithTimeout(r.ctx, consts.DefaultDNSTimeout)
		defer cancel()
		stopRoute := watchAbort(nil, nil, routeLease, cancel)
		defer stopRoute()
		if routeLease.AbortCause() != nil {
			return
		}
		err := c.processDNS(ctx, request, identity, bypass, relayDNSUDP, func(wire []byte) error {
			if cause := routeLease.AbortCause(); cause != nil {
				return cause
			}
			return c.sendDNSReply(wire, dst, src, identity.dns)
		})
		if err != nil && ctx.Err() == nil {
			log.WithError(resource.RedactError(err)).WithFields(log.Fields{"source": src, "destination": dst}).Debug("DNS relay failed")
		}
	}()
}

func relayDNSUDP(ctx context.Context, request *plugin.DNSExchange) (*plugin.DNSResponse, error) {
	query, err := request.Wire()
	if err != nil {
		return nil, err
	}
	conn, err := request.DialContext(ctx, "udp", request.Destination.String(), "")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	wire := pool.GetBuffer(consts.MaxDnsMessageSize)
	defer pool.PutBuffer(wire)
	n, err := conn.Read(wire)
	if err != nil {
		return nil, err
	}
	// The response owns only its received bytes, not the pooled receive buffer.
	return &plugin.DNSResponse{DNSPacket: plugin.DNSWire(wire[:n]), ReceivedAt: time.Now(), Origin: "relay", Protocol: "udp", Outbound: dnsConnOutbound(conn)}, nil
}

const dnsTCPIdle = 2 * consts.DefaultDNSTimeout

var errDNSRetainedEOF = fmt.Errorf("retained DNS stream closed: %w", io.EOF)

func dnsZoneTransfer(request *plugin.DNSExchange) bool {
	header, _ := request.Header()
	q, single := request.Question()
	return single && !header.Response && header.Opcode == dns.OpcodeQuery && (q.Qtype == dns.TypeAXFR || q.Qtype == dns.TypeIXFR)
}

func exchangeUnpooledDNS(session, operation context.Context, request *plugin.DNSExchange, transfer *dnsTCPDelivery, write func([]byte) error) (*plugin.DNSResponse, error) {
	upstream, err := request.DialContext(operation, "tcp", request.Destination.String(), "")
	if err != nil {
		return nil, err
	}
	if transfer == nil {
		stream := newDNSStream(upstream, 0, func([]byte) error { return nil }, func() {})
		defer stream.close()
		return stream.exchange(operation, request, nil)
	}
	// Keep the request's admission slot while its dedicated stream forwards
	// continuation frames, even after the first-response deadline is released.
	transfer.unpooled.Add(1)
	stop := context.AfterFunc(session, func() { _ = upstream.Close() })
	stream := newDNSStream(upstream, dnsTCPIdle, write, func() {
		stop()
		_ = upstream.Close()
		transfer.unpooled.Done()
	})
	response, err := stream.exchange(operation, request, transfer)
	if err != nil {
		_ = upstream.Close()
	}
	return response, err
}

func (c *ControlPlane) serveDNSTCP(conn net.Conn, src, dst netip.AddrPort, identity routingResult) error {
	r := c.dnsRelay
	if r == nil || r.admit() != nil {
		return net.ErrClosed
	}
	defer r.finish()
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	routeLease, err := c.deviceRoutes.acquire(&identity)
	if err != nil {
		return err
	}
	stopRoute := watchAbort(nil, nil, routeLease, cancel)
	defer stopRoute()
	// Native/Host DNAT is a connection decision. Reuse the selected target for
	// every message rather than randomly selecting a new address per query.
	template, bypass, err := c.dnsRequest(nil, "tcp", src, dst, identity)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	// Both request and response progress refresh idle time. Once a retained upstream
	// closes, stop accepting requests and drain admitted response writers before
	// propagating closure to the client. A later write cannot rearm that cutoff.
	var readMu sync.Mutex
	upstreamClosed := false
	refreshRead := func() {
		readMu.Lock()
		defer readMu.Unlock()
		if !upstreamClosed {
			_ = conn.SetReadDeadline(time.Now().Add(dnsTCPIdle))
		}
	}
	endRead := func() {
		readMu.Lock()
		defer readMu.Unlock()
		upstreamClosed = true
		_ = conn.SetReadDeadline(time.Now())
	}
	var writeMu, streamsMu sync.Mutex
	write := func(wire []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(consts.DefaultDNSTimeout))
		if err := netutils.WriteDNSFrame(conn, wire); err != nil {
			cancel() // A partially written frame invalidates the client stream.
			return err
		}
		refreshRead()
		return nil
	}
	// A retained stream belongs to one egress and resolver address. A group
	// picking nodes per connection keeps the node its stream opened with.
	// Pending slots let concurrent queries for the same key share one dial
	// without holding streamsMu across network I/O.
	type streamKey struct {
		egress      string
		destination netip.AddrPort
	}
	type streamEntry struct {
		ready  chan struct{}
		stream *dnsStream
		err    error
	}
	streams := make(map[streamKey]*streamEntry)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		streamsMu.Lock()
		for _, entry := range streams {
			if entry.stream != nil {
				_ = entry.stream.conn.Close()
			}
		}
		streamsMu.Unlock()
		workers.Wait()
		for _, entry := range streams {
			if entry.stream != nil {
				entry.stream.close()
			}
		}
	}()
	terminal := func(operation context.Context, request *plugin.DNSExchange, delivery *dnsTCPDelivery) (*plugin.DNSResponse, error) {
		if dnsZoneTransfer(request) {
			if delivery == nil || request.IsIndependent() {
				return nil, errors.New("auxiliary DNS exchange cannot return a zone transfer")
			}
			return exchangeUnpooledDNS(ctx, operation, request, delivery, write)
		}
		if request.IsIndependent() {
			return exchangeUnpooledDNS(ctx, operation, request, nil, write)
		}
		key := streamKey{request.Egress, request.Destination}
		streamsMu.Lock()
		entry := streams[key]
		dialing := false
		if entry == nil {
			// Retained streams are bounded; further egresses, e.g. after
			// repeated node switches, exchange on their own connection.
			if len(streams) >= 16 {
				streamsMu.Unlock()
				return exchangeUnpooledDNS(ctx, operation, request, nil, write)
			}
			entry = &streamEntry{ready: make(chan struct{})}
			streams[key] = entry
			dialing = true
		}
		streamsMu.Unlock()
		if dialing {
			upstream, err := request.DialContext(operation, "tcp", request.Destination.String(), "")
			streamsMu.Lock()
			if err == nil && ctx.Err() != nil {
				_ = upstream.Close()
				err = ctx.Err()
			}
			if err != nil {
				entry.err = err
				delete(streams, key)
			} else {
				entry.stream = newDNSStream(upstream, 0, write, endRead)
			}
			close(entry.ready)
			streamsMu.Unlock()
		} else {
			select {
			case <-entry.ready:
			case <-operation.Done():
				return nil, operation.Err()
			}
		}
		if entry.err != nil {
			return nil, entry.err
		}
		stream := entry.stream
		response, err := stream.exchange(operation, request, nil)
		if stream.closedAtEOF(err) {
			endRead()
			return nil, errDNSRetainedEOF
		}
		return response, err
	}
	concurrency := make(chan struct{}, 32)
	refreshRead()
	for {
		wire, err := netutils.ReadDNSFrame(conn)
		if err != nil {
			readMu.Lock()
			closed := upstreamClosed
			readMu.Unlock()
			if errors.Is(err, io.EOF) || closed {
				// Both a half-closed client and a retiring pooled upstream can
				// still have admitted responses or dedicated transfers to drain.
				workers.Wait()
				return nil
			}
			return err
		}
		refreshRead()
		select {
		case concurrency <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		if r.admit() != nil {
			return errDNSCapacity
		}
		request := template.Copy()
		request.DNSPacket = plugin.DNSWire(wire)
		workers.Go(func() {
			defer r.finish()
			defer func() { <-concurrency }()
			operation, stop := context.WithTimeout(ctx, consts.DefaultDNSTimeout)
			var delivery *dnsTCPDelivery
			deliver := write
			if dnsZoneTransfer(request) {
				delivery = &dnsTCPDelivery{done: make(chan struct{})}
				deliver = func(wire []byte) error {
					if err := write(wire); err != nil {
						return err
					}
					delivery.wire = wire
					return nil
				}
			}
			err := c.processDNS(operation, request, identity, bypass, func(ctx context.Context, query *plugin.DNSExchange) (*plugin.DNSResponse, error) {
				return terminal(ctx, query, delivery)
			}, deliver)
			// A missing reply after retained upstream EOF must not cancel other writers.
			if err != nil && delivery == nil && !errors.Is(err, errDNSRetainedEOF) {
				cancel()
			}
			stop()
			if delivery != nil {
				close(delivery.done)
				delivery.unpooled.Wait()
			}
		})
	}
}
