// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/mitm/verify"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/daeuniverse/dae/plugins/surge"
	dnsmessage "github.com/miekg/dns"
)

// Cover DNS response acceptance and production map publication as well as the
// classifier. HTTP capture must work on its own, without a DNAT or bump rule.
// These private programs/maps are never attached to a network interface.
func TestMITMDNSCaptureKernelIntegration(t *testing.T) {
	testHTTPKernelCapture(t, false)
}

func TestMITMRequestRoutingKernelIntegration(t *testing.T) {
	testHTTPKernelCapture(t, true)
}

func testHTTPKernelCapture(t *testing.T, requestRouting bool) {
	collection, state := dnsKernelCollection(t)
	prepared := prepareFlowRulesForTest(t, "", "")
	dir := t.TempDir()
	moduleContent := `#!requirement=CORE_VERSION>=999
[MITM]
#!REQUIREMENT SYSTEM='linux' hostname = grpc.biliapi.net, app.bilibili.com, api.bilibili.com, www.bilibili.com
hostname = %APPEND% outside.example, 10.0.0.1:22 #!MACOS-ONLY
hostname = %APPEND% * #!REQUIREMENT CORE_VERSION>=20 OR SYSTEM='iOS'
[Body Rewrite]
http-request . old new // request body rewriting keeps the declared capture scope
`
	if err := os.WriteFile(filepath.Join(dir, "main.sgmodule"), []byte(moduleContent), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "disabled.sgmodule"), []byte("#!system=ios\n[MITM]\nhostname = *\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sections, err := config_parser.Parse("surge { module { 'file:main.sgmodule' 'file:disabled.sgmodule' } }")
	if err != nil {
		t.Fatal(err)
	}
	configured, err := surge.Plugin.Configure(plugin.Spec{ID: "surge", Type: "surge", Config: sections[0]})
	if err != nil {
		t.Fatal(err)
	}
	preparedSurge, err := configured.Prepare(t.Context(), plugin.ResourceServices{BaseDir: dir, HTTPClient: http.DefaultClient})
	if err != nil {
		t.Fatal(err)
	}
	plan := preparedSurge.Plan
	if requestRouting {
		// An old-target block/must/mark cannot precede request transformations.
		prepared = prepareFlowRulesForTest(t, "dport(80,443) -> must", "domain(full: grpc.biliapi.net, full: app.bilibili.com, full: api.bilibili.com, full: www.bilibili.com) && dport(80,443) -> block(mark:37)")
		for i := range plan.HTTP {
			plan.HTTP[i].PreserveRoute = false
		}
	}
	prepared.enableMITMPlan(plan)
	prepared.enableMITMPlan(plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: plugin.Scope{
		{Host: "service.example", Ports: []uint16{8443}},
		{Host: "192.0.2.10", Ports: []uint16{8443}},
		{Host: "2001:db8::10", Ports: []uint16{443}},
	}, PreserveRoute: !requestRouting}}})
	addresses := []net.Addr{
		&net.IPNet{IP: net.ParseIP("10.0.0.2"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("10.0.0.1"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("fd00::1"), Mask: net.CIDRMask(64, 128)},
	}
	targets, err := mitmverify.ParseTargets("", "")
	if err != nil {
		t.Fatal(err)
	}
	diagnostics, err := mitmverify.New("", targets, addresses)
	if err != nil {
		t.Fatal(err)
	}
	prepared.enableMITMPlan(diagnostics.Plan())
	prepared.bypassAPI(443, addresses)
	matcher, _ := routingMatcherForTest(t, prepared)
	matcher.bpf = state
	if err := matcher.BuildKernspace(); err != nil {
		t.Fatal(err)
	}
	core := &controlPlaneCore{bpf: state}
	registry := newDomainRegistry(int(state.DomainRoutingMap.MaxEntries()), consts.DefaultDNSRetentionWindow, core.writeDomainBitmaps, core.deleteDomainBitmaps)
	for i, test := range []struct {
		name, destination, host string
		cname, capture          bool
	}{
		{"gRPC A", "198.51.100.1:443", "grpc.biliapi.net", false, true},
		{"gRPC CNAME", "198.51.100.2:443", "grpc.biliapi.net", true, true},
		{"app CNAME", "198.51.100.3:443", "app.bilibili.com", true, true},
		{"API HTTP", "198.51.100.4:80", "api.bilibili.com", true, true},
		{"web HTTPS", "198.51.100.5:443", "www.bilibili.com", false, true},
		{"gRPC AAAA", "[2001:db8::2]:443", "grpc.biliapi.net", false, true},
		{"gRPC CNAME AAAA", "[2001:db8::3]:443", "grpc.biliapi.net", true, true},
		{"SSH", "10.0.0.1:22", "grpc.biliapi.net", false, false},
		{"unrelated HTTPS", "198.51.100.6:443", "outside.example", false, false},
		{"missing DNS", "198.51.100.7:443", "", false, false},
		{"missing DNS AAAA", "[2001:db8::4]:443", "", false, false},
		{"wrong port", "198.51.100.8:8443", "grpc.biliapi.net", false, false},
		{"API bypass", "10.0.0.1:443", "grpc.biliapi.net", false, false},
		{"custom port", "198.51.100.9:8443", "service.example", false, true},
		{"custom domain wrong port", "198.51.100.10:443", "service.example", false, false},
		{"literal IPv4", "192.0.2.10:8443", "", false, true},
		{"literal IPv4 wrong port", "192.0.2.10:443", "", false, false},
		{"literal IPv6", "[2001:db8::10]:443", "", false, true},
		{"literal IPv6 wrong port", "[2001:db8::10]:8443", "", false, false},
		{"certificate MITM IPv4", "203.0.113.254:443", "", false, true},
		{"certificate MITM IPv6", "[2001:db8:ffff::254]:443", "", false, true},
		{"certificate trust IPv4", "10.0.0.2:443", "", false, false},
		{"certificate trust IPv6", "[fd00::1]:443", "", false, false},
		{"certificate wrong IP", "203.0.113.253:443", "", false, false},
		{"certificate wrong IPv6", "[2001:db8:ffff::253]:443", "", false, false},
		{"certificate wrong port", "203.0.113.254:80", "", false, false},
		{"certificate wrong IPv6 port", "[2001:db8:ffff::254]:8443", "", false, false},
		{"certificate API", "10.0.0.2:443", "", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, network := range []consts.L4ProtoStr{consts.L4ProtoStr_TCP, consts.L4ProtoStr_UDP} {
				proto := network.ToL4ProtoType()
				t.Run(string(network), func(t *testing.T) {
					destination := netip.MustParseAddrPort(test.destination)
					sourceIP := netip.MustParseAddr("192.0.2.1")
					qtype := uint16(dnsmessage.TypeA)
					if destination.Addr().Is6() {
						sourceIP, qtype = netip.MustParseAddr("2001:db8::1"), dnsmessage.TypeAAAA
					}
					if test.host != "" {
						name := dnsmessage.Fqdn(test.host)
						request := new(dnsmessage.Msg).SetQuestion(name, qtype)
						response := new(dnsmessage.Msg).SetReply(request)
						owner := name
						if test.cname {
							owner = "edge.cdn.example."
							response.Answer = append(response.Answer, testCNAMERecord(name, owner))
						}
						header := dnsmessage.RR_Header{Name: owner, Rrtype: qtype, Class: dnsmessage.ClassINET, Ttl: 60}
						if qtype == dnsmessage.TypeA {
							response.Answer = append(response.Answer, &dnsmessage.A{Hdr: header, A: net.IP(destination.Addr().AsSlice())})
						} else {
							response.Answer = append(response.Answer, &dnsmessage.AAAA{Hdr: header, AAAA: net.IP(destination.Addr().AsSlice())})
						}
						observeDNSRegistry(registry, matcher.domainMatcher.MatchDomainBitmap,
							&plugin.DNSExchange{DNSPacket: plugin.DNSMessage(request)}, &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(response), ReceivedAt: time.Now()})
					}
					// The management API listens only on TCP. Its bypass must not
					// prevent a declared HTTP/3 target from being captured on UDP.
					capture := test.capture || test.name == "API bypass" && proto == consts.L4ProtoType_UDP
					for n, name := range []string{"lan_ingress_l2", "tproxy_wan_egress_l2"} {
						// Separate UDP lifetimes so policy tests do not trigger source-ownership conflicts.
						source := netip.AddrPortFrom(sourceIP, uint16(41000+i+n*1000))
						packet, ipProto := routingKernelPacket(source, destination, proto)
						key := bpfTuplesKey{Sport: common.Htons(source.Port()), Dport: common.Htons(destination.Port()), L4proto: ipProto}
						key.Sip.U6Addr8, key.Dip.U6Addr8 = source.Addr().As16(), destination.Addr().As16()
						want := ^uint32(0) // TCX_NEXT: kernel direct, no proxy connection.
						if capture {
							want = 7 // TC_ACT_REDIRECT
						}
						status, err := collection.Programs[name].Run(&ebpf.RunOptions{Data: packet, Context: make([]byte, 256), Repeat: 1})
						if err != nil || status != want {
							t.Fatalf("%s: verdict=%d err=%v, want=%d", name, status, err, want)
						}
						var result bpfRoutingResult
						err = lookupKernelHandoff(collection.Maps["routing_tuples_map"], key, &result)
						if !capture {
							if !errors.Is(err, ebpf.ErrKeyNotExist) {
								t.Fatalf("kernel direct retained proxy state: %+v, %v", result, err)
							}
							continue
						}
						flags, outbound := captureHTTP, uint8(consts.OutboundDirect)
						if requestRouting || destination.Addr() == targets[0] || destination.Addr() == targets[1] {
							flags, outbound = captureHTTP|captureHTTPRequest, uint8(consts.OutboundControlPlaneRouting)
						}
						if err != nil || result.CaptureFlags != flags || result.Outbound != outbound || result.Mark != 0 || result.Must != 0 {
							t.Fatalf("%s: HTTP capture changed original route: %+v, %v", name, result, err)
						}
					}
				})
			}
		})
	}
}
