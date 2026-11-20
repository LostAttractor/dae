/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

type stubInterfaceScope struct {
	links map[string]plugin.NetworkLink
}

func (s *stubInterfaceScope) NameByIndex(index int) string {
	for _, link := range s.links {
		if link.Index == index {
			return link.Name
		}
	}
	return ""
}
func (s *stubInterfaceScope) MatchingLinks([]string) []plugin.NetworkLink { return nil }
func (s *stubInterfaceScope) RegisterSync(name string, initial func(plugin.NetworkLink) error, _, _ func(plugin.NetworkLink)) error {
	if link, ok := s.links[name]; ok && initial != nil {
		return initial(link)
	}
	return nil
}
func (s *stubInterfaceScope) RegisterWithPatternSync(string, func(plugin.NetworkLink) error, func(plugin.NetworkLink), func(plugin.NetworkLink)) error {
	return nil
}
func (s *stubInterfaceScope) SetChangeCallback(func()) {}
func (s *stubInterfaceScope) SetResetCallback(func())  {}
func (s *stubInterfaceScope) Close() error             { return nil }

func buildIPRequestMatcher(t *testing.T, functionName, value string) *RequestMatcher {
	t.Helper()

	builder, err := NewRequestMatcherBuilder(
		[]*config_parser.RoutingRule{{
			AndFunctions: []*config_parser.Function{{
				Name:   functionName,
				Params: []*config_parser.Param{{Val: value}},
			}},
			Outbound: config_parser.Function{Name: "matched"},
		}},
		map[string]uint8{"matched": 1},
		&config_parser.Function{Name: DnsRequestOutboundIndex_AsIs.String()},
		nil,
	)
	if err != nil {
		t.Fatalf("NewRequestMatcherBuilder: %v", err)
	}
	matcher, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return matcher
}

func matchRequest(t *testing.T, matcher *RequestMatcher, dip, sip string) DnsRequestOutboundIndex {
	t.Helper()

	upstream, err := matcher.Match("", 0, 0, netip.MustParseAddr(dip), netip.MustParseAddr(sip))
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	return upstream
}

func TestRequestMatcherBareIPv6Address(t *testing.T) {
	tests := []struct {
		name         string
		functionName string
		matchingDip  string
		matchingSip  string
		differentDip string
		differentSip string
	}{
		{
			name:         "dip",
			functionName: consts.Function_DestIp,
			matchingDip:  "2001:db8::1",
			matchingSip:  "2001:db8:ffff::1",
			differentDip: "2001:db8::2",
			differentSip: "2001:db8:ffff::1",
		},
		{
			name:         "sip",
			functionName: consts.Function_SourceIp,
			matchingDip:  "2001:db8:ffff::1",
			matchingSip:  "2001:db8::1",
			differentDip: "2001:db8:ffff::1",
			differentSip: "2001:db8::2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matcher := buildIPRequestMatcher(t, tt.functionName, "2001:db8::1")
			if got := matchRequest(t, matcher, tt.matchingDip, tt.matchingSip); got != 1 {
				t.Errorf("matching address selected upstream %v, want 1", got)
			}
			if got := matchRequest(t, matcher, tt.differentDip, tt.differentSip); got != DnsRequestOutboundIndex_AsIs {
				t.Errorf("different host selected upstream %v, want %v", got, DnsRequestOutboundIndex_AsIs)
			}
		})
	}
}

func TestRequestMatcherIPv6ZeroLengthPrefix(t *testing.T) {
	for _, functionName := range []string{consts.Function_DestIp, consts.Function_SourceIp} {
		t.Run(functionName, func(t *testing.T) {
			matcher := buildIPRequestMatcher(t, functionName, "::/0")
			if got := matchRequest(t, matcher, "2001:db8::1", "2001:db8:ffff::1"); got != 1 {
				t.Errorf("IPv6 address selected upstream %v, want 1", got)
			}
		})
	}
}

func TestRequestMatcherResolvesInterfaceName(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	if len(interfaces) == 0 {
		t.Fatal("no network interface available")
	}
	iface := interfaces[0]

	ifmgr := &stubInterfaceScope{links: map[string]plugin.NetworkLink{
		iface.Name: {Index: iface.Index, Name: iface.Name, Flags: iface.Flags, HardwareAddr: iface.HardwareAddr},
	}}
	t.Cleanup(func() { _ = ifmgr.Close() })
	builder, err := NewRequestMatcherBuilder(
		[]*config_parser.RoutingRule{{
			AndFunctions: []*config_parser.Function{{
				Name:   consts.Function_Interface,
				Params: []*config_parser.Param{{Val: iface.Name}},
			}},
			Outbound: config_parser.Function{Name: "matched"},
		}},
		map[string]uint8{"matched": 1},
		&config_parser.Function{Name: DnsRequestOutboundIndex_AsIs.String()},
		ifmgr,
	)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := matcher.Match(
		"",
		0,
		uint32(iface.Index),
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("192.0.2.2"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if upstream != 1 {
		t.Fatalf("interface %q selected upstream %v, want 1", iface.Name, upstream)
	}
}

func TestRequestMatcherConcurrentIfindexUpdate(t *testing.T) {
	matcher := &RequestMatcher{
		matches: []requestMatchSet{
			{
				Type:     consts.MatchType_IfIndex,
				Upstream: uint8(DnsRequestOutboundIndex_Reject),
			},
			{
				Type:     consts.MatchType_Fallback,
				Upstream: uint8(DnsRequestOutboundIndex_AsIs),
			},
		},
	}

	upstream, err := matcher.Match("", 0, 0, netip.IPv4Unspecified(), netip.IPv4Unspecified())
	if err != nil || upstream != DnsRequestOutboundIndex_AsIs {
		t.Fatalf("daemon DNS matched an unresolved interface: upstream %v, error %v", upstream, err)
	}

	const iterations = 10_000
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		<-start
		for i := range iterations {
			matcher.matches[0].Ifindex.Store(uint32(i%2 + 1))
		}
	})
	wg.Go(func() {
		<-start
		for range iterations {
			upstream, err := matcher.Match(
				"",
				0,
				1,
				netip.MustParseAddr("192.0.2.1"),
				netip.MustParseAddr("192.0.2.2"),
			)
			if err != nil {
				t.Errorf("Match: %v", err)
				return
			}
			if upstream != DnsRequestOutboundIndex_Reject && upstream != DnsRequestOutboundIndex_AsIs {
				t.Errorf("unexpected upstream %v", upstream)
				return
			}
		}
	})
	close(start)
	wg.Wait()
}
