// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
	dns "github.com/miekg/dns"
)

func (e *Engine) WrapDNS(next plugin.DNSHandler) plugin.DNSHandler {
	return func(ctx context.Context, request *plugin.DNSExchange) (*plugin.DNSResponse, error) {
		if e.dnsIndex != nil && e.dnsIndex.empty {
			return next(ctx, request)
		}
		if !hostDNSPacket(request.DNSPacket) {
			return next(ctx, request)
		}
		return e.resolveHost(ctx, request, next, nil)
	}
}

func hostDNSPacket(packet plugin.DNSPacket) bool {
	question, _ := packet.Question()
	return packet.Replayable() && question.Qclass == dns.ClassINET
}

func (e *Engine) findDNSHostTarget(name string) *dnsHostTarget {
	if e.dnsIndex != nil {
		return e.dnsIndex.find(name)
	}
	for _, module := range e.options.Modules {
		for i := range module.DNSHosts {
			host := &module.DNSHosts[i]
			if host.matchNormalized(name) {
				return &dnsHostTarget{module: module, host: host}
			}
		}
	}
	return nil
}

func (e *Engine) findDNSHost(name string) (*Module, *HostEntry) {
	if target := e.findDNSHostTarget(normalizeDNSHost(name)); target != nil {
		return target.module, target.host
	}
	return nil, nil
}

func (e *Engine) UseDNSAddress(name string) (use, applicable bool) {
	module, host := e.findDNSHost(name)
	if host == nil {
		return false, false
	}
	if !module.UseHostsForProxy {
		return false, true
	}
	for range 16 {
		if len(host.Addresses) != 0 {
			return true, true
		}
		if host.Alias == "" {
			return false, true
		}
		_, host = e.findDNSHost(host.Alias)
		if host == nil {
			return false, true
		}
	}
	return false, true
}

func (e *Engine) resolveHost(ctx context.Context, request *plugin.DNSExchange, next plugin.DNSHandler, seen map[string]bool) (*plugin.DNSResponse, error) {
	q, _ := request.Question()
	name := normalizeDNSHost(q.Name)
	if seen != nil && (seen[name] || len(seen) >= 16) {
		return nil, fmt.Errorf("Host alias loop or depth limit at %s.", name)
	}
	target := e.findDNSHostTarget(name)
	if target == nil {
		return next(ctx, request)
	}
	module, host := target.module, target.host
	e.metrics.match("dns_host")
	if len(host.Addresses) > 0 {
		return hostAddressResponse(request, host.Addresses, 60), nil
	}
	if host.Alias != "" {
		cname := &dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: host.Alias}
		if q.Qtype == dns.TypeCNAME {
			response := hostAddressResponse(request, nil, 60)
			message := response.MessageCopy()
			message.Answer = []dns.RR{cname}
			response.DNSPacket = plugin.DNSMessage(message)
			return response, nil
		}
		if seen == nil {
			seen = make(map[string]bool, 4)
		}
		seen[name] = true
		alias := request.Copy()
		query := request.MessageCopy()
		aliasQuery := query.Copy()
		aliasQuery.Question[0].Name = host.Alias
		alias.DNSPacket = plugin.DNSMessage(aliasQuery)
		response, err := e.resolveHost(ctx, alias, next, seen)
		if err != nil || response == nil {
			return response, err
		}
		response = response.Copy()
		// The relay intentionally forwards uncorrelated datagrams. Rewriting
		// must never turn one into an answer for the original client query.
		if err := alias.ValidateResponse(response, true); err != nil {
			return nil, err
		}
		message := response.MessageCopy()
		if message == nil {
			return nil, fmt.Errorf("Host alias returned an empty DNS response")
		}
		message.Id = query.Id
		message.Question = query.Question
		message.AuthenticatedData = false
		for _, rr := range message.Answer {
			cname.Hdr.Ttl = min(cname.Hdr.Ttl, rr.Header().Ttl)
		}
		message.Answer = append([]dns.RR{cname}, message.Answer...)
		response.DNSPacket = plugin.DNSMessage(message)
		return response, nil
	}
	if host.Script != "" {
		return e.runDNSScript(ctx, module, target.script, host.Script, request, next)
	}
	return resolveHostServersPreparsed(ctx, request, host.Servers, target.plainServers, target.serverStrings, next)
}

func hostAddressResponse(request *plugin.DNSExchange, addresses []netip.Addr, ttl uint32) *plugin.DNSResponse {
	query := request.MessageCopy()
	m := new(dns.Msg).SetReply(query)
	m.Authoritative, m.RecursionAvailable = true, true
	q := query.Question[0]
	for _, ip := range addresses {
		if ip.Is4() && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeANY) {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.IP(ip.AsSlice())})
		} else if ip.Is6() && (q.Qtype == dns.TypeAAAA || q.Qtype == dns.TypeANY) {
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl}, AAAA: net.IP(ip.AsSlice())})
		}
	}
	return &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(m), ReceivedAt: time.Now(), Origin: "surge:host"}
}

func resolveHostServers(ctx context.Context, request *plugin.DNSExchange, servers []string, next plugin.DNSHandler) (*plugin.DNSResponse, error) {
	return resolveHostServersPreparsed(ctx, request, servers, nil, nil, next)
}

func resolveHostServersPreparsed(ctx context.Context, request *plugin.DNSExchange, servers []string, plainServers []netip.AddrPort, serverStrings []string, next plugin.DNSHandler) (*plugin.DNSResponse, error) {
	if len(servers) > 16 {
		return nil, errors.New("Host permits at most 16 DNS servers")
	}
	if len(servers) == 1 {
		switch servers[0] {
		case "system", "syslib", "force-syslib":
			q, _ := request.Question()
			network := "ip"
			if q.Qtype == dns.TypeA {
				network = "ip4"
			} else if q.Qtype == dns.TypeAAAA {
				network = "ip6"
			} else {
				return resolveSystemDNS(ctx, request)
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, network, q.Name)
			if err != nil {
				if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {
					// LookupNetIP collapses NXDOMAIN and NODATA. Retrieve the
					// protocol response to preserve its rcode and authority.
					return resolveSystemDNS(ctx, request)
				}
				return nil, err
			}
			return hostAddressResponse(request, ips, 0), nil
		}
		// A plain per-domain server assignment just redirects the intercepted
		// request. More advanced transports are provided by the resolver plugin.
		if len(plainServers) == 1 {
			redirected := request.Copy()
			redirected.Destination = plainServers[0]
			redirected.ServerAssigned = true
			return next(ctx, redirected)
		}
		if target, err := netip.ParseAddrPort(plugin.NormalizeDNSServer(servers[0])); err == nil {
			redirected := request.Copy()
			redirected.Destination = target
			redirected.ServerAssigned = true
			return next(ctx, redirected)
		}
	}
	if !request.HasResolver() {
		if len(servers) > 1 {
			if len(plainServers) == len(servers) {
				return resolvePlainDNSServers(ctx, request, plainServers, serverStrings, next)
			}
			targets := make([]netip.AddrPort, 0, len(servers))
			for _, server := range servers {
				target, err := netip.ParseAddrPort(plugin.NormalizeDNSServer(server))
				if err != nil {
					return nil, fmt.Errorf("Host server assignment requires a DNS resolver plugin")
				}
				targets = append(targets, target)
			}
			return resolvePlainDNSServers(ctx, request, targets, nil, next)
		}
		return nil, fmt.Errorf("Host server assignment requires a DNS resolver plugin")
	}
	return request.Resolve(ctx, servers)
}

func resolvePlainDNSServers(ctx context.Context, request *plugin.DNSExchange, targets []netip.AddrPort, serverStrings []string, next plugin.DNSHandler) (*plugin.DNSResponse, error) {
	servers := serverStrings
	if len(servers) != len(targets) {
		servers = make([]string, len(targets))
		for i, target := range targets {
			servers[i] = target.String()
		}
	}
	return plugin.RaceDNSServers(ctx, request, servers, func(ctx context.Context, query *plugin.DNSExchange, server string) (*plugin.DNSResponse, error) {
		target, err := netip.ParseAddrPort(server)
		if err != nil {
			return nil, err
		}
		query.Destination, query.ServerAssigned = target, true
		return next(ctx, query)
	})
}

var systemResolvConfPath = "/etc/resolv.conf"

func systemResolvConf() (*dns.ClientConfig, error) {
	return dns.ClientConfigFromFile(systemResolvConfPath)
}

func resolveSystemDNS(ctx context.Context, request *plugin.DNSExchange) (*plugin.DNSResponse, error) {
	conf, err := systemResolvConf()
	if err != nil {
		return nil, err
	}
	if len(conf.Servers) == 0 {
		return nil, fmt.Errorf("system resolver has no nameservers")
	}
	dial := net.DefaultResolver.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, request.Network, net.JoinHostPort(conf.Servers[0], conf.Port))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	message, _, err := (&dns.Client{Net: request.Network}).ExchangeWithConnContext(ctx, request.MessageCopy(), &dns.Conn{Conn: conn})
	if err != nil {
		return nil, err
	}
	return &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(message), ReceivedAt: time.Now(), Origin: "surge:system"}, nil
}

func (e *Engine) runDNSScript(ctx context.Context, module *Module, script *Script, name string, request *plugin.DNSExchange, next plugin.DNSHandler) (_ *plugin.DNSResponse, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if script == nil {
		for i := range module.Scripts {
			if module.Scripts[i].Name == name && module.Scripts[i].Type == "dns" {
				script = &module.Scripts[i]
				break
			}
		}
	}
	if script == nil {
		return nil, fmt.Errorf("missing DNS script %q", name)
	}
	ctx, cancel := context.WithTimeout(ctx, e.scriptTimeout(script))
	defer cancel()
	scope := ScriptScope{Kind: ScriptScopeLocal}
	if e.isolateLAN(script) {
		scope = e.identifyScope(ctx, request.SourceOrigin, request.Source.Addr(), request.SourceMAC)
	}
	if err := ctx.Err(); err != nil {
		e.traceScript(nil, script).finish(err)
		return nil, err
	}
	key := dnsScriptKey(script, request)
	key.scope = scope
	if scope.Kind == ScriptScopeDevice && scope.valid() {
		key.generation = e.options.Runtime.data.generation.Load()
	}
	if cached := e.dnsCache.get(key, request); cached != nil {
		return cached, nil
	}
	execution := e.traceScript(nil, script)
	execution.scope = scope
	defer func() { execution.finish(err) }()
	value, err := func() (DNSResult, error) {
		release, err := e.acquire(ctx, "dns")
		if err != nil {
			return DNSResult{}, err
		}
		defer release()
		execution.start(ctx)
		question, _ := request.Question()
		result, err := e.runInvocation(ctx, module, script, Invocation{
			Domain: strings.TrimSuffix(question.Name, "."), HTTPClient: request.Client, Scope: scope,
		})
		if err != nil {
			return DNSResult{}, err
		}
		defer result.Close()
		// DNS scalars and slices are Go-owned. Release the invocation and its
		// body buffers before waiting on any subsequent DNS handler or server.
		return result.DNS, nil
	}()
	if err != nil {
		return nil, err
	}
	forms := 0
	if value.Address != "" {
		forms++
	}
	if value.Addresses != nil {
		forms++
	}
	if value.Server != "" {
		forms++
	}
	if value.Servers != nil {
		forms++
	}
	if forms == 0 {
		execution.finish(nil)
		return next(ctx, request)
	}
	if forms != 1 {
		return nil, fmt.Errorf("DNS script must return exactly one address/addresses/server/servers field")
	}
	if value.Address != "" {
		value.Addresses = []string{value.Address}
	}
	if value.Server != "" {
		value.Servers = []string{value.Server}
	}
	if value.Servers != nil {
		for _, server := range value.Servers {
			if err := validateHostServer(server); err != nil {
				return nil, err
			}
		}
		execution.outcome = "success"
		execution.finish(nil)
		return resolveHostServersPreparsed(ctx, request, value.Servers, nil, nil, next)
	}
	if len(value.Addresses) > 256 {
		return nil, fmt.Errorf("DNS script returned more than 256 addresses")
	}
	var addresses []netip.Addr
	for _, raw := range value.Addresses {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("DNS script returned invalid address %q", raw)
		}
		addresses = append(addresses, ip.Unmap())
	}
	var ttl uint32
	if value.TTL != nil {
		ttl = *value.TTL
	}
	execution.outcome = "synthetic"
	response := hostAddressResponse(request, addresses, ttl)
	e.dnsCache.put(key, addresses, ttl, response.ReceivedAt)
	return response, nil
}
