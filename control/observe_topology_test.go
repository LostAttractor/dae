// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
)

func TestObserveTopologySeparatesWANSourceInterfaces(t *testing.T) {
	now := time.Now()
	flows := []*api.FlowRecord{
		{FlowID: 1, UpdatedAt: now, State: "active", Direction: "inbound", SourceIP: "2001:db8::1", DestIP: "2001:db8:1::1", IngressInterface: "pppoe-a", Interface: "legacy"},
		{FlowID: 2, UpdatedAt: now, State: "active", Direction: "inbound", SourceIP: "2001:db8::1", DestIP: "2001:db8:2::1", Interface: "pppoe-b"},
	}
	for range 2 {
		topo, err := BuildObserveTopology(api.TopologyRequest{Window: "all"}, flows, nil, 0, now)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			iface  string
			destIP string
		}{
			{"pppoe-a", "2001:db8:1::1"},
			{"pppoe-b", "2001:db8:2::1"},
		} {
			src := "in:wan:" + tc.iface + "/2001:db8::1"
			dst := "src:local:" + tc.destIP
			if !slices.ContainsFunc(topo.Nodes, func(n api.TopologyNode) bool {
				return n.ID == src && n.Kind == "inbound" && n.Origin == "wan" && n.Interface == tc.iface && n.TotalFlows == 1
			}) {
				t.Errorf("missing independent WAN source for %s: %+v", tc.iface, topo.Nodes)
			}
			if !slices.ContainsFunc(topo.ContractedEdges, func(e api.TopologyEdge) bool {
				return e.Source == src && e.Target == dst && e.Direction == "inbound" && e.Interface == tc.iface && e.TotalFlows == 1
			}) {
				t.Errorf("missing direct WAN->Local edge for %s: %+v", tc.iface, topo.ContractedEdges)
			}
		}
		slices.Reverse(flows)
	}
}

func TestObserveTopologyPreservesDirectionInCollapsedTail(t *testing.T) {
	now := time.Now()
	var flows []*api.FlowRecord
	for _, dir := range []string{"inbound", "outbound"} {
		for i := range 5 {
			flows = append(flows, &api.FlowRecord{
				FlowID: uint64(len(flows) + 1), UpdatedAt: now, State: "active", Direction: dir,
				SourceIP: fmt.Sprintf("203.0.113.%d", i+1), DestIP: fmt.Sprintf("192.0.2.%d", i+1),
				UploadBytes: 100, DownloadBytes: 200,
			})
		}
	}
	for _, tc := range []struct {
		name  string
		flows []*api.FlowRecord
		want  map[string]uint64
	}{
		{"mixed", flows, map[string]uint64{"inbound": 5, "outbound": 5}},
		{"inbound majority", flows[:6], map[string]uint64{"inbound": 5, "outbound": 1}},
		{"inbound only", flows[:5], map[string]uint64{"inbound": 5}},
		{"outbound only", flows[5:], map[string]uint64{"outbound": 5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, limit := range []int{1, 2, 4} {
				topo, err := BuildObserveTopology(api.TopologyRequest{
					Window: "all", ColumnLimits: map[string]int{"inbound": limit, "source": limit, "destination": limit},
				}, tc.flows, nil, 0, now)
				if err != nil {
					t.Fatal(err)
				}
				directions := make(map[string]string, len(topo.Nodes))
				for _, n := range topo.Nodes {
					directions[n.ID] = n.Direction
				}
				var wanNodes, internalNodes, dstNodes int
				wanTotals := make(map[string]uint64)
				internalTotals := make(map[string]uint64)
				dstTotals := make(map[string]uint64)
				for _, n := range topo.Nodes {
					if n.UploadBytes != n.TotalFlows*100 || n.DownloadBytes != n.TotalFlows*200 {
						t.Errorf("column limit %d: incorrect bytes on %+v", limit, n)
					}
					switch {
					case n.Kind == "inbound" || n.ID == "collapsed:inbound":
						wanNodes++
						wanTotals[n.Direction] += n.TotalFlows
					case n.Column == "source":
						internalNodes++
						internalTotals[n.Direction] += n.TotalFlows
					case n.Column == "destination":
						dstNodes++
						dstTotals[n.Direction] += n.TotalFlows
					}
				}
				if tc.want["inbound"] > 0 && (wanNodes != minTopologyColumnNodes || wanTotals["inbound"] != tc.want["inbound"]) {
					t.Errorf("column limit %d: inbound WAN pool has %d cards and totals %v, want %d and %d", limit, wanNodes, wanTotals, minTopologyColumnNodes, tc.want["inbound"])
				}
				if internalNodes != minTopologyColumnNodes || internalTotals["inbound"] != tc.want["inbound"] || internalTotals["outbound"] != tc.want["outbound"] {
					t.Errorf("column limit %d: internal source has %d cards and totals %v, want %d and %v", limit, internalNodes, internalTotals, minTopologyColumnNodes, tc.want)
				}
				if tc.want["outbound"] > 0 && (dstNodes > minTopologyColumnNodes || dstTotals["outbound"] != tc.want["outbound"]) {
					t.Errorf("column limit %d: destination has %d cards and totals %v, want <=%d and %d", limit, dstNodes, dstTotals, minTopologyColumnNodes, tc.want["outbound"])
				}
				if tc.want["outbound"] == 0 && dstNodes != 0 {
					t.Errorf("column limit %d: inbound-only topology should have zero destination nodes, got %d", limit, dstNodes)
				}
				for _, edges := range [][]api.TopologyEdge{topo.Edges, topo.ContractedEdges} {
					for _, e := range edges {
						if e.Source == e.Target {
							t.Errorf("column limit %d: self-loop edge %+v", limit, e)
						}
						if e.Direction != directions[e.Source] || e.Direction != directions[e.Target] {
							t.Errorf("column limit %d: cross-direction edge %+v", limit, e)
						}
					}
				}
			}
		})
	}
}

func TestObserveTopologyServiceCardMetadata(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

	flows := []*api.FlowRecord{
		// Source device (LAN) -> proxy node (userspace + mitm) -> api.example.com (multiple ports + L7 + ASN + MITM)
		{
			FlowID: 1, State: "active", Verdict: "proxy", Datapath: "mitm", Protocol: "tcp",
			StartedAt: now.Add(-10 * time.Second), UpdatedAt: now,
			Origin: "LAN", SourceIP: "192.168.1.42", MAC: "aa:bb:cc:dd:ee:01", Hostname: "macbook",
			ClientSets: []string{"work", "lan-trusted", "work"}, Interface: "br-lan",
			DestIP: "1.1.1.1", DestPort: 443, Domain: "api.example.com", SNI: "api.example.com",
			L7Protocol: "h2", MITM: true,
			Outbound: "proxy-us", NodeID: "node-us-1", NodeName: "us-west-01",
			Rule:          &api.FlowRuleAttribution{Policy: "default", RuleID: "r-api", Expression: "domain(example.com) -> proxy-us"},
			DestGeo:       &api.GeoLocation{CountryCode: "US", ASN: 13335, ASOrg: "Cloudflare, Inc."},
			UploadBytes:   1000,
			DownloadBytes: 5000,
		},
		// Second flow to same destination on 443/tcp without L7Protocol: explicit "h2" must still win.
		{
			FlowID: 2, State: "active", Verdict: "proxy", Datapath: "userspace", Protocol: "tcp",
			StartedAt: now.Add(-9 * time.Second), UpdatedAt: now,
			Origin: "lan", SourceIP: "192.168.1.42", MAC: "aa:bb:cc:dd:ee:01", Hostname: "macbook",
			Interface: "br-lan",
			DestIP:    "1.1.1.1", DestPort: 443, Domain: "api.example.com",
			Outbound: "proxy-us", NodeID: "node-us-1", NodeName: "us-west-01",
			Rule:          &api.FlowRuleAttribution{Policy: "default", RuleID: "r-api", Expression: "domain(example.com) -> proxy-us"},
			UploadBytes:   500,
			DownloadBytes: 2000,
		},
		// 443/udp -> quic (active=1, flows=1)
		{
			FlowID: 3, State: "active", Verdict: "proxy", Datapath: "userspace", Protocol: "udp",
			StartedAt: now.Add(-8 * time.Second), UpdatedAt: now,
			Origin: "lan", SourceIP: "192.168.1.42", MAC: "aa:bb:cc:dd:ee:01", Hostname: "macbook",
			DestIP: "1.1.1.1", DestPort: 443, Domain: "api.example.com",
			Outbound: "proxy-us", NodeID: "node-us-1", NodeName: "us-west-01",
			Rule: &api.FlowRuleAttribution{Policy: "default", RuleID: "r-quic", Expression: "l4proto(udp) -> proxy-us"},
		},
		// 80/tcp -> http (closed, flows=2)
		{
			FlowID: 4, State: "closed", Verdict: "proxy", Datapath: "userspace", Protocol: "tcp",
			StartedAt: now.Add(-7 * time.Second), UpdatedAt: now,
			Origin: "lan", SourceIP: "192.168.1.42", MAC: "aa:bb:cc:dd:ee:01", Hostname: "macbook",
			DestIP: "1.1.1.1", DestPort: 80, Domain: "api.example.com",
			Outbound: "proxy-us", NodeID: "node-us-1", NodeName: "us-west-01",
			Rule: &api.FlowRuleAttribution{Policy: "fallback-pol"},
		},
		{
			FlowID: 5, State: "closed", Verdict: "proxy", Datapath: "userspace", Protocol: "tcp",
			StartedAt: now.Add(-6 * time.Second), UpdatedAt: now,
			Origin: "lan", SourceIP: "192.168.1.42", MAC: "aa:bb:cc:dd:ee:01", Hostname: "macbook",
			DestIP: "1.1.1.1", DestPort: 80, Domain: "api.example.com",
			Outbound: "proxy-us", NodeID: "node-us-1", NodeName: "us-west-01",
			Rule: &api.FlowRuleAttribution{Policy: "fallback-pol"},
		},
		// 53/udp -> dns (closed, flows=1)
		{
			FlowID: 6, State: "closed", Verdict: "proxy", Datapath: "userspace", Protocol: "udp",
			StartedAt: now.Add(-5 * time.Second), UpdatedAt: now,
			Origin: "lan", SourceIP: "192.168.1.42", MAC: "aa:bb:cc:dd:ee:01", Hostname: "macbook",
			DestIP: "1.1.1.1", DestPort: 53, Domain: "api.example.com",
			Outbound: "proxy-us", NodeID: "node-us-1", NodeName: "us-west-01",
		},
		// 853/tcp -> dot (closed, flows=1)
		{
			FlowID: 7, State: "closed", Verdict: "proxy", Datapath: "userspace", Protocol: "tcp",
			StartedAt: now.Add(-4 * time.Second), UpdatedAt: now,
			Origin: "lan", SourceIP: "192.168.1.42", MAC: "aa:bb:cc:dd:ee:01", Hostname: "macbook",
			DestIP: "1.1.1.1", DestPort: 853, Domain: "api.example.com",
			Outbound: "proxy-us", NodeID: "node-us-1", NodeName: "us-west-01",
		},
		// 22/tcp -> ssh (closed, flows=1) - should be truncated beyond top 4 ports (53 < 853, wait 22 < 53 < 853 so 22 wins port asc tie-break!)
		{
			FlowID: 8, State: "closed", Verdict: "proxy", Datapath: "userspace", Protocol: "tcp",
			StartedAt: now.Add(-3 * time.Second), UpdatedAt: now,
			Origin: "lan", SourceIP: "192.168.1.42", MAC: "aa:bb:cc:dd:ee:01", Hostname: "macbook",
			DestIP: "1.1.1.1", DestPort: 22, Domain: "api.example.com",
			Outbound: "proxy-us", NodeID: "node-us-1", NodeName: "us-west-01",
		},
		// Local process flow via direct kernel datapath to a second destination testing 853/tcp, 853/udp, 8443+SNI.
		{
			FlowID: 9, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-2 * time.Second), UpdatedAt: now,
			Origin: "LOCAL", ProcessName: "curl", SourceIP: "127.0.0.1", Interface: "lo",
			DestIP: "9.9.9.9", DestPort: 853, Domain: "dns.quad9.net",
			Outbound: "direct",
			Rule:     &api.FlowRuleAttribution{Policy: "direct-policy"},
		},
		{
			FlowID: 10, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "udp",
			StartedAt: now.Add(-2 * time.Second), UpdatedAt: now,
			Origin: "local", ProcessName: "curl", SourceIP: "127.0.0.1", Interface: "lo",
			DestIP: "9.9.9.9", DestPort: 853, Domain: "dns.quad9.net",
			Outbound: "direct",
			Rule:     &api.FlowRuleAttribution{Policy: "direct-policy"},
		},
		{
			FlowID: 11, State: "closed", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-2 * time.Second), UpdatedAt: now,
			Origin: "local", ProcessName: "curl", SourceIP: "127.0.0.1", Interface: "lo",
			DestIP: "9.9.9.9", DestPort: 8443, Domain: "dns.quad9.net", SNI: "dns.quad9.net",
			Outbound: "direct",
			Rule:     &api.FlowRuleAttribution{Policy: "direct-policy"},
		},
	}

	topo, err := BuildObserveTopology(api.TopologyRequest{Window: "1m"}, flows, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildObserveTopology failed: %v", err)
	}

	nodeByID := make(map[string]api.TopologyNode, len(topo.Nodes))
	for _, n := range topo.Nodes {
		nodeByID[n.ID] = n
	}

	// 1. Source device node: normalized Origin, sorted client_sets, primary SourceIP (not label/sublabel), Interface.
	macbook, ok := nodeByID["src:dev:aa:bb:cc:dd:ee:01"]
	if !ok {
		t.Fatalf("missing macbook source node: %+v", topo.Nodes)
	}
	if macbook.Origin != "lan" {
		t.Fatalf("macbook.Origin = %q, want lan", macbook.Origin)
	}
	wantMacbookTags := []string{"set:lan-trusted", "set:work", "192.168.1.42", "br-lan"}
	if !slices.Equal(macbook.Tags, wantMacbookTags) {
		t.Fatalf("macbook.Tags = %v, want %v", macbook.Tags, wantMacbookTags)
	}

	// 2. Source process node: Origin normalized, SourceIP NOT duplicated (already Sublabel), Interface included.
	curlNode, ok := nodeByID["src:proc:curl"]
	if !ok {
		t.Fatalf("missing curl source node")
	}
	if curlNode.Origin != "local" {
		t.Fatalf("curl.Origin = %q, want local", curlNode.Origin)
	}
	wantCurlTags := []string{"lo"}
	if !slices.Equal(curlNode.Tags, wantCurlTags) {
		t.Fatalf("curl.Tags = %v, want %v", curlNode.Tags, wantCurlTags)
	}

	// 3. Outbound proxy node: group:<outbound> + observed datapaths in deterministic order.
	usNode, ok := nodeByID["out:node:node-us-1"]
	if !ok {
		t.Fatalf("missing us-west-01 outbound node")
	}
	wantOutTags := []string{"group:proxy-us", "datapath:userspace", "datapath:mitm"}
	if !slices.Equal(usNode.Tags, wantOutTags) {
		t.Fatalf("usNode.Tags = %v, want %v", usNode.Tags, wantOutTags)
	}

	directNode, ok := nodeByID["out:direct:kernel"]
	if !ok {
		t.Fatalf("missing direct (kernel) outbound node")
	}
	if directNode.Label != "direct (kernel)" || directNode.Sublabel != "eBPF fast path" {
		t.Fatalf("directNode = %+v, want label='direct (kernel)' sublabel='eBPF fast path'", directNode)
	}
	if !slices.Equal(directNode.Tags, []string{"datapath:kernel"}) {
		t.Fatalf("directNode.Tags = %v, want [datapath:kernel]", directNode.Tags)
	}

	// 3b. MITM gateway node emitted for FlowID 1 (MITM=true) before outbound.
	mitmNode, ok := nodeByID["mitm:gateway"]
	if !ok {
		t.Fatalf("missing mitm:gateway node")
	}
	if mitmNode.Column != "mitm" || mitmNode.Kind != "mitm" || mitmNode.Label != "MITM" || mitmNode.Sublabel != "L7 & Plugins" ||
		mitmNode.TotalFlows != 1 || mitmNode.ActiveFlows != 1 || mitmNode.MITMFlows != 1 {
		t.Fatalf("unexpected mitm:gateway node: %+v", mitmNode)
	}
	wantMITMPorts := []api.TopologyPort{
		{Port: 443, Protocol: "tcp", L7: "h2", Flows: 1, ActiveFlows: 1},
	}
	if !slices.Equal(mitmNode.Ports, wantMITMPorts) {
		t.Fatalf("mitmNode.Ports = %+v, want %+v", mitmNode.Ports, wantMITMPorts)
	}
	if !slices.Equal(mitmNode.Tags, []string{"rule:domain(example.com) -> proxy-us"}) {
		t.Fatalf("mitmNode.Tags = %v, want [rule:domain(example.com) -> proxy-us]", mitmNode.Tags)
	}

	// 4. Destination node api.example.com:
	// Ports sorted by (active desc, flows desc, port asc) and capped at 4:
	// - 443/tcp (active=2, flows=2, l7="h2")
	// - 443/udp (active=1, flows=1, l7="quic")
	// - 80/tcp  (active=0, flows=2, l7="http")
	// - 22/tcp  (active=0, flows=1, l7="ssh")  [beats 53 and 853 on port asc]
	apiDst, ok := nodeByID["dst:domain:api.example.com"]
	if !ok {
		t.Fatalf("missing api.example.com destination node")
	}
	wantPorts := []api.TopologyPort{
		{Port: 443, Protocol: "tcp", L7: "h2", Flows: 2, ActiveFlows: 2},
		{Port: 443, Protocol: "udp", L7: "quic", Flows: 1, ActiveFlows: 1},
		{Port: 80, Protocol: "tcp", L7: "http", Flows: 2, ActiveFlows: 0},
		{Port: 22, Protocol: "tcp", L7: "ssh", Flows: 1, ActiveFlows: 0},
	}
	if !slices.Equal(apiDst.Ports, wantPorts) {
		t.Fatalf("apiDst.Ports = %+v, want %+v", apiDst.Ports, wantPorts)
	}
	// Tags capped at 4, reserving AS<asn> <org> and mitm:
	// Top 2 rules by frequency (tie-break lex): "policy:fallback-pol" (2), "rule:domain(example.com) -> proxy-us" (2)
	wantDstTags := []string{
		"policy:fallback-pol",
		"rule:domain(example.com) -> proxy-us",
		"AS13335 Cloudflare, Inc.",
		"mitm",
	}
	if !slices.Equal(apiDst.Tags, wantDstTags) {
		t.Fatalf("apiDst.Tags = %v, want %v", apiDst.Tags, wantDstTags)
	}

	// 5. Destination node dns.quad9.net: 853/tcp -> dot, 853/udp -> doq, 8443/tcp+SNI -> tls.
	quad9, ok := nodeByID["dst:domain:dns.quad9.net"]
	if !ok {
		t.Fatalf("missing dns.quad9.net destination node")
	}
	wantQuad9Ports := []api.TopologyPort{
		{Port: 853, Protocol: "tcp", L7: "dot", Flows: 1, ActiveFlows: 1},
		{Port: 853, Protocol: "udp", L7: "doq", Flows: 1, ActiveFlows: 1},
		{Port: 8443, Protocol: "tcp", L7: "tls", Flows: 1, ActiveFlows: 0},
	}
	if !slices.Equal(quad9.Ports, wantQuad9Ports) {
		t.Fatalf("quad9.Ports = %+v, want %+v", quad9.Ports, wantQuad9Ports)
	}
	if !slices.Equal(quad9.Tags, []string{"policy:direct-policy"}) {
		t.Fatalf("quad9.Tags = %v, want [policy:direct-policy]", quad9.Tags)
	}

	// 6. Edge Rules & Ports:
	// - out:node:node-us-1 -> dst:domain:api.example.com carries top 3 distinct rules and top 4 ports.
	// - Intermediate edges carry only the ports of flows crossing that specific edge.
	edgeByID := make(map[string]api.TopologyEdge, len(topo.Edges))
	for _, e := range topo.Edges {
		edgeByID[e.ID] = e
	}
	outToAPI, ok := edgeByID["out:node:node-us-1->dst:domain:api.example.com"]
	if !ok {
		t.Fatalf("missing edge out:node:node-us-1->dst:domain:api.example.com")
	}
	wantEdgeRules := []string{
		"domain(example.com) -> proxy-us",
		"fallback-pol",
		"l4proto(udp) -> proxy-us",
	}
	if !slices.Equal(outToAPI.Rules, wantEdgeRules) {
		t.Fatalf("outToAPI.Rules = %v, want %v", outToAPI.Rules, wantEdgeRules)
	}
	if !slices.Equal(outToAPI.Ports, wantPorts) {
		t.Fatalf("outToAPI.Ports = %+v, want %+v", outToAPI.Ports, wantPorts)
	}

	// src:macbook -> pol:r-api only carries FlowID 1 & 2 (443/tcp h2), not 443/udp or 80/tcp.
	srcToRAPI, ok := edgeByID["src:dev:aa:bb:cc:dd:ee:01->pol:rule:default:r-api"]
	if !ok {
		t.Fatalf("missing edge src:dev:aa:bb:cc:dd:ee:01->pol:rule:default:r-api")
	}
	wantRAPIPorts := []api.TopologyPort{
		{Port: 443, Protocol: "tcp", L7: "h2", Flows: 2, ActiveFlows: 2},
	}
	if !slices.Equal(srcToRAPI.Ports, wantRAPIPorts) {
		t.Fatalf("srcToRAPI.Ports = %+v, want %+v", srcToRAPI.Ports, wantRAPIPorts)
	}

	// pol:r-quic -> out:node:node-us-1 only carries FlowID 3 (443/udp quic).
	rQuicToOut, ok := edgeByID["pol:rule:default:r-quic->out:node:node-us-1"]
	if !ok {
		t.Fatalf("missing edge pol:rule:default:r-quic->out:node:node-us-1")
	}
	wantQuicPorts := []api.TopologyPort{
		{Port: 443, Protocol: "udp", L7: "quic", Flows: 1, ActiveFlows: 1},
	}
	if !slices.Equal(rQuicToOut.Ports, wantQuicPorts) {
		t.Fatalf("rQuicToOut.Ports = %+v, want %+v", rQuicToOut.Ports, wantQuicPorts)
	}

	// out:direct:kernel -> dst:domain:dns.quad9.net carries quad9 ports with protocol asc tie-break (853/tcp before 853/udp).
	directToQuad9, ok := edgeByID["out:direct:kernel->dst:domain:dns.quad9.net"]
	if !ok {
		t.Fatalf("missing edge out:direct:kernel->dst:domain:dns.quad9.net")
	}
	if !slices.Equal(directToQuad9.Ports, wantQuad9Ports) {
		t.Fatalf("directToQuad9.Ports = %+v, want %+v", directToQuad9.Ports, wantQuad9Ports)
	}

	// FlowID 1 traverses pol:r-api -> mitm:gateway -> out:node:node-us-1.
	polToMITM, ok := edgeByID["pol:rule:default:r-api->mitm:gateway"]
	if !ok || polToMITM.TotalFlows != 1 || polToMITM.MITMFlows != 1 || !slices.Equal(polToMITM.Ports, wantMITMPorts) {
		t.Fatalf("unexpected pol->mitm edge: ok=%v edge=%+v", ok, polToMITM)
	}
	mitmToOut, ok := edgeByID["mitm:gateway->out:node:node-us-1"]
	if !ok || mitmToOut.TotalFlows != 1 || mitmToOut.MITMFlows != 1 || !slices.Equal(mitmToOut.Ports, wantMITMPorts) {
		t.Fatalf("unexpected mitm->out edge: ok=%v edge=%+v", ok, mitmToOut)
	}
}

func TestObserveTopologyEdgeRulesTailCollapseAndCaps(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

	// Build 8 destinations so MaxNodes=16 (perColumn=4) keeps 3 and collapses 5 into +5 more.
	// The 5 tail destinations carry 4 distinct rules with varying counts to verify merging and max-3 cap.
	var flows []*api.FlowRecord
	ruleSpec := []struct {
		expr  string
		count int
	}{
		{"rule-alpha -> proxy", 1}, // dst 0 (kept)
		{"rule-beta -> proxy", 1},  // dst 1 (kept)
		{"rule-gamma -> proxy", 1}, // dst 2 (kept)
		{"tail-rule-1 -> proxy", 4},
		{"tail-rule-2 -> proxy", 3},
		{"tail-rule-3 -> proxy", 2},
		{"tail-rule-4 -> proxy", 1},
		{"tail-rule-2 -> proxy", 1}, // adds another count to tail-rule-2 -> total 4
	}
	var nextID uint64 = 1
	for i, spec := range ruleSpec {
		dlBytes := uint64(100)
		if i < 3 {
			dlBytes = uint64((10 - i) * 100000)
		}
		for range spec.count {
			flows = append(flows, &api.FlowRecord{
				FlowID:        nextID,
				State:         "active",
				Verdict:       "proxy",
				Datapath:      "userspace",
				Protocol:      "tcp",
				StartedAt:     now.Add(-5 * time.Second),
				UpdatedAt:     now,
				Origin:        "lan",
				SourceIP:      "192.168.1.10",
				MAC:           "aa:bb:cc:dd:ee:99",
				Hostname:      "host-cap",
				ClientSets:    []string{"s1", "s2", "s3", "s4", "s5"},
				Interface:     "eth0",
				DestIP:        fmt.Sprintf("198.51.100.%d", i+1),
				DestPort:      443,
				Domain:        fmt.Sprintf("dst-%d.example.com", i),
				Outbound:      "proxy",
				NodeID:        "node-1",
				NodeName:      "sg-01",
				Rule:          &api.FlowRuleAttribution{Policy: "default", RuleID: fmt.Sprintf("r-%d", i), Expression: spec.expr},
				DownloadBytes: dlBytes,
			})
			nextID++
		}
	}

	topo, err := BuildObserveTopology(api.TopologyRequest{Window: "1m", MaxNodes: 16}, flows, nil, 2, now)
	if err != nil {
		t.Fatalf("BuildObserveTopology failed: %v", err)
	}

	// Verify source Tags cap of 4 is respected even with 5 client sets + IP + Interface.
	for _, n := range topo.Nodes {
		if n.ID == "src:dev:aa:bb:cc:dd:ee:99" {
			if len(n.Tags) != 4 {
				t.Fatalf("source Tags len = %d (%v), want 4", len(n.Tags), n.Tags)
			}
			want := []string{"set:s1", "set:s2", "192.168.1.10", "eth0"}
			if !slices.Equal(n.Tags, want) {
				t.Fatalf("source Tags = %v, want %v", n.Tags, want)
			}
		}
	}

	// Verify merged edge into collapsed:destination keeps top 3 rules by combined count:
	// tail-rule-1 (4), tail-rule-2 (4), tail-rule-3 (2); tail-rule-4 (1) capped out.
	var collapsedEdge *api.TopologyEdge
	for i := range topo.Edges {
		if topo.Edges[i].Target == "collapsed:destination" {
			collapsedEdge = &topo.Edges[i]
			break
		}
	}
	if collapsedEdge == nil {
		t.Fatalf("missing edge targeting collapsed:destination")
	}
	wantCollapsedRules := []string{
		"tail-rule-1 -> proxy",
		"tail-rule-2 -> proxy",
		"tail-rule-3 -> proxy",
	}
	if !slices.Equal(collapsedEdge.Rules, wantCollapsedRules) {
		t.Fatalf("collapsedEdge.Rules = %v, want %v", collapsedEdge.Rules, wantCollapsedRules)
	}
}

func TestObserveTopologyEdgePortsTailCollapseAndPerEdgeSpecificity(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

	// MaxNodes=16 -> perColumnLimit=4 -> keeps top 3 destinations, collapses remaining 5 into collapsed:destination.
	// Kept destinations (high bytes):
	// - dst-0 (shared destination reached via two different outbounds on different ports!)
	//   - out:direct -> dst-0 uses 80/tcp (http)
	//   - out:node:node-1 -> dst-0 uses 443/tcp (grpc)
	// - dst-1: 22/tcp (ssh)
	// - dst-2: 53/udp (dns)
	// Collapsed tail destinations (5 destinations, all via out:node:node-1, merged into one edge):
	// - dst-3: 443/tcp active (plain -> https), 853/udp active (doq)
	// - dst-4: 443/tcp active (L7Protocol="h2" -> must win over https when merged!), 853/tcp active (dot -> ties 853/udp on active=1,flows=1,port=853; tcp < udp!)
	// - dst-5: 443/tcp closed (plain -> https -> merged total 443/tcp: active=2, flows=3, l7="h2")
	// - dst-6: 80/tcp closed x2 (active=0, flows=2, l7="http")
	// - dst-7: 53/udp closed (active=0, flows=1, l7="dns") and 22/tcp closed (active=0, flows=1, l7="ssh")
	// Merged collapsed edge top 4 ports:
	//   1. 443/tcp (active=2, flows=3, l7="h2")
	//   2. 853/tcp (active=1, flows=1, l7="dot")
	//   3. 853/udp (active=1, flows=1, l7="doq")
	//   4. 80/tcp  (active=0, flows=2, l7="http")
	//   (22/tcp and 53/udp capped out at <= 4)
	baseFlow := func(id uint64, state, verdict, out, nodeID, nodeName, domain, proto string, port int, l7 string, bytes uint64) *api.FlowRecord {
		return &api.FlowRecord{
			FlowID:        id,
			State:         state,
			Verdict:       verdict,
			Datapath:      "userspace",
			Protocol:      proto,
			StartedAt:     now.Add(-5 * time.Second),
			UpdatedAt:     now,
			Origin:        "lan",
			SourceIP:      "192.168.1.20",
			MAC:           "aa:bb:cc:dd:ee:20",
			Hostname:      "workstation",
			DestIP:        "198.51.100.1",
			DestPort:      port,
			Domain:        domain,
			L7Protocol:    l7,
			Outbound:      out,
			NodeID:        nodeID,
			NodeName:      nodeName,
			Rule:          &api.FlowRuleAttribution{Policy: "default", RuleID: "r-main", Expression: "default -> " + out},
			DownloadBytes: bytes,
		}
	}

	flows := []*api.FlowRecord{
		// Kept dst-0 via two distinct outbounds & ports
		baseFlow(1, "active", "direct", "direct", "", "", "shared.example.com", "tcp", 80, "", 500000),
		baseFlow(2, "active", "proxy", "proxy", "node-1", "sg-01", "shared.example.com", "tcp", 443, "grpc", 500000),
		// Kept dst-1 & dst-2 (explicit L7 + high bytes so they remain top-3 ahead of tail-2's low-byte h2 flow)
		baseFlow(3, "active", "proxy", "proxy", "node-1", "sg-01", "kept-1.example.com", "tcp", 22, "ssh", 400000),
		baseFlow(4, "active", "proxy", "proxy", "node-1", "sg-01", "kept-2.example.com", "udp", 53, "dns", 300000),
		// Tail destinations (low bytes -> collapsed)
		baseFlow(5, "active", "proxy", "proxy", "node-1", "sg-01", "tail-1.example.com", "tcp", 443, "", 100),
		baseFlow(6, "active", "proxy", "proxy", "node-1", "sg-01", "tail-1.example.com", "udp", 853, "", 100),
		baseFlow(7, "active", "proxy", "proxy", "node-1", "sg-01", "tail-2.example.com", "tcp", 443, "h2", 100),
		baseFlow(8, "active", "proxy", "proxy", "node-1", "sg-01", "tail-2.example.com", "tcp", 853, "", 100),
		baseFlow(9, "closed", "proxy", "proxy", "node-1", "sg-01", "tail-3.example.com", "tcp", 443, "", 100),
		baseFlow(10, "closed", "proxy", "proxy", "node-1", "sg-01", "tail-4.example.com", "tcp", 80, "", 100),
		baseFlow(11, "closed", "proxy", "proxy", "node-1", "sg-01", "tail-4.example.com", "tcp", 80, "", 100),
		baseFlow(12, "closed", "proxy", "proxy", "node-1", "sg-01", "tail-5.example.com", "udp", 53, "", 100),
		baseFlow(13, "closed", "proxy", "proxy", "node-1", "sg-01", "tail-5.example.com", "tcp", 22, "", 100),
	}

	topo, err := BuildObserveTopology(api.TopologyRequest{Window: "1m", MaxNodes: 16}, flows, nil, 3, now)
	if err != nil {
		t.Fatalf("BuildObserveTopology failed: %v", err)
	}

	edgeByID := make(map[string]api.TopologyEdge, len(topo.Edges))
	for _, e := range topo.Edges {
		edgeByID[e.ID] = e
	}

	// Verify per-edge specificity on shared destination:
	// direct (userspace) -> shared.example.com has only 80/tcp; node-1 -> shared.example.com has only 443/tcp (grpc).
	directShared, ok := edgeByID["out:direct:userspace->dst:domain:shared.example.com"]
	if !ok {
		t.Fatalf("missing edge out:direct:userspace->dst:domain:shared.example.com")
	}
	wantDirectShared := []api.TopologyPort{
		{Port: 80, Protocol: "tcp", L7: "http", Flows: 1, ActiveFlows: 1},
	}
	if !slices.Equal(directShared.Ports, wantDirectShared) {
		t.Fatalf("directShared.Ports = %+v, want %+v", directShared.Ports, wantDirectShared)
	}

	proxyShared, ok := edgeByID["out:node:node-1->dst:domain:shared.example.com"]
	if !ok {
		t.Fatalf("missing edge out:node:node-1->dst:domain:shared.example.com")
	}
	wantProxyShared := []api.TopologyPort{
		{Port: 443, Protocol: "tcp", L7: "grpc", Flows: 1, ActiveFlows: 1},
	}
	if !slices.Equal(proxyShared.Ports, wantProxyShared) {
		t.Fatalf("proxyShared.Ports = %+v, want %+v", proxyShared.Ports, wantProxyShared)
	}

	// Verify merged tail-collapsed edge ports:
	// - summed active/flows across tail edges
	// - higher-priority L7 ("h2") beats inferred "https"
	// - sorted by (active desc, flows desc, port asc, protocol asc)
	// - capped at 4 (22/tcp and 53/udp dropped)
	collapsedEdge, ok := edgeByID["out:node:node-1->collapsed:destination"]
	if !ok {
		t.Fatalf("missing edge out:node:node-1->collapsed:destination; edges=%+v", topo.Edges)
	}
	wantCollapsedPorts := []api.TopologyPort{
		{Port: 443, Protocol: "tcp", L7: "h2", Flows: 3, ActiveFlows: 2},
		{Port: 853, Protocol: "tcp", L7: "dot", Flows: 1, ActiveFlows: 1},
		{Port: 853, Protocol: "udp", L7: "doq", Flows: 1, ActiveFlows: 1},
		{Port: 80, Protocol: "tcp", L7: "http", Flows: 2, ActiveFlows: 0},
	}
	if !slices.Equal(collapsedEdge.Ports, wantCollapsedPorts) {
		t.Fatalf("collapsedEdge.Ports = %+v, want %+v", collapsedEdge.Ports, wantCollapsedPorts)
	}
}

func TestObserveTopologyWeightedDisplayPriority(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

	// 5 huge bare-IP country transfers (BitTorrent-like) plus 3 low-byte high-signal destinations:
	// - active L7/MITM domain
	// - recently closed MITM/L7 domain
	// - blocked domain (State="blocked", ActiveFlows=0)
	// With MaxNodes=16 (perColumn=4 -> keeps top 3 + collapsed), all 3 high-signal nodes
	// must surface ahead of the huge bare-IP country buckets.
	flows := []*api.FlowRecord{
		{
			FlowID: 1, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "udp",
			StartedAt: now.Add(-30 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "198.51.100.1", DestPort: 51413,
			DestGeo:  &api.GeoLocation{CountryCode: "DE", CountryName: "Germany"},
			Outbound: "direct", UploadBytes: 200 << 20, DownloadBytes: 500 << 20, DownloadRateBPS: 10 << 20,
		},
		{
			FlowID: 2, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "udp",
			StartedAt: now.Add(-30 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "198.51.100.2", DestPort: 51413,
			DestGeo:  &api.GeoLocation{CountryCode: "NL", CountryName: "Netherlands"},
			Outbound: "direct", UploadBytes: 150 << 20, DownloadBytes: 400 << 20, DownloadRateBPS: 8 << 20,
		},
		{
			FlowID: 3, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "udp",
			StartedAt: now.Add(-30 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "198.51.100.3", DestPort: 51413,
			DestGeo:  &api.GeoLocation{CountryCode: "FR", CountryName: "France"},
			Outbound: "direct", UploadBytes: 120 << 20, DownloadBytes: 300 << 20, DownloadRateBPS: 6 << 20,
		},
		{
			FlowID: 4, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "udp",
			StartedAt: now.Add(-30 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "198.51.100.4", DestPort: 51413,
			DestGeo:  &api.GeoLocation{CountryCode: "SG", CountryName: "Singapore"},
			Outbound: "direct", UploadBytes: 100 << 20, DownloadBytes: 250 << 20, DownloadRateBPS: 5 << 20,
		},
		{
			FlowID: 5, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "udp",
			StartedAt: now.Add(-30 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "198.51.100.5", DestPort: 51413,
			DestGeo:  &api.GeoLocation{CountryCode: "JP", CountryName: "Japan"},
			Outbound: "direct", UploadBytes: 80 << 20, DownloadBytes: 200 << 20, DownloadRateBPS: 4 << 20,
		},
		// Tiny active L7/MITM domain
		{
			FlowID: 6, State: "active", Verdict: "proxy", Datapath: "mitm", Protocol: "tcp",
			StartedAt: now.Add(-5 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "203.0.113.10", DestPort: 443, Domain: "api.mitm.example",
			MITM: true, L7Count: 2, L7Protocol: "h2", Outbound: "proxy", NodeID: "n1", NodeName: "us-1",
			UploadBytes: 256, DownloadBytes: 512,
		},
		// Tiny recently closed L7/MITM domain
		{
			FlowID: 7, State: "closed", Verdict: "mitm", Datapath: "mitm", Protocol: "tcp",
			StartedAt: now.Add(-10 * time.Second), UpdatedAt: now.Add(-2 * time.Second), ClosedAt: now.Add(-2 * time.Second),
			SourceIP: "192.168.1.10", DestIP: "203.0.113.11", DestPort: 443, Domain: "recent.mitm.example",
			MITM: true, L7Count: 1, L7Protocol: "http", Outbound: "direct",
			UploadBytes: 128, DownloadBytes: 256,
		},
		// Blocked destination (always State="blocked", ActiveFlows=0)
		{
			FlowID: 8, State: "blocked", Verdict: "block", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-3 * time.Second), UpdatedAt: now.Add(-3 * time.Second),
			SourceIP: "192.168.1.10", DestIP: "203.0.113.12", DestPort: 443, Domain: "tracker.blocked.example",
			Outbound: "block",
		},
	}

	topo, err := BuildObserveTopology(api.TopologyRequest{Window: "1m", MaxNodes: 16}, flows, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildObserveTopology failed: %v", err)
	}

	var dstIDs []string
	var collapsedCount int
	for _, n := range topo.Nodes {
		if n.Column == "destination" {
			dstIDs = append(dstIDs, n.ID)
			if n.Kind == "collapsed" {
				collapsedCount = n.CollapsedCount
			}
		}
	}
	wantTop := []string{
		"dst:domain:api.mitm.example",
		"dst:domain:recent.mitm.example",
		"dst:domain:tracker.blocked.example",
		"collapsed:destination",
	}
	if !slices.Equal(dstIDs, wantTop) || collapsedCount != 5 {
		t.Fatalf("destination order = %v (collapsed=%d), want %v (collapsed=5)", dstIDs, collapsedCount, wantTop)
	}

	// Sub-check: smooth scoring avoids a binary ActiveFlows cliff (high-volume recently-closed
	// domain stays ahead of a tiny active flow), bare IP with GeoIP emits dst:ip:<ip> with
	// Sublabel == CountryCode, and named domains still outrank comparable active bare IPs.
	domainVsBareIP := []*api.FlowRecord{
		{
			FlowID: 10, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "udp",
			StartedAt: now.Add(-5 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "198.51.100.10", DestPort: 443,
			DestGeo:  &api.GeoLocation{CountryCode: "US", CountryName: "United States"},
			Outbound: "direct", DownloadBytes: 1 << 20,
		},
		{
			FlowID: 11, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-5 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "198.51.100.11", DestPort: 443, Domain: "named.example.com",
			Outbound: "direct", DownloadBytes: 1024,
		},
		{
			FlowID: 12, State: "closed", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-15 * time.Second), UpdatedAt: now.Add(-10 * time.Second), ClosedAt: now.Add(-10 * time.Second),
			SourceIP: "192.168.1.10", DestIP: "198.51.100.12", DestPort: 443, Domain: "inactive-huge.example.com",
			Outbound: "direct", DownloadBytes: 100 << 20,
		},
	}
	topo2, err := BuildObserveTopology(api.TopologyRequest{Window: "1m"}, domainVsBareIP, nil, 2, now)
	if err != nil {
		t.Fatalf("BuildObserveTopology(domainVsBareIP) failed: %v", err)
	}
	var dstOrder2 []string
	var bareIPNode *api.TopologyNode
	for i := range topo2.Nodes {
		n := &topo2.Nodes[i]
		if n.Column == "destination" {
			dstOrder2 = append(dstOrder2, n.ID)
			if n.ID == "dst:ip:198.51.100.10" {
				bareIPNode = n
			}
		}
	}
	wantOrder2 := []string{
		"dst:domain:inactive-huge.example.com",
		"dst:domain:named.example.com",
		"dst:ip:198.51.100.10",
	}
	if !slices.Equal(dstOrder2, wantOrder2) {
		t.Fatalf("smooth domain vs bare-IP order = %v, want %v", dstOrder2, wantOrder2)
	}
	if bareIPNode == nil || bareIPNode.Kind != "ip" || bareIPNode.Label != "198.51.100.10" ||
		bareIPNode.Sublabel != "US" || bareIPNode.Geo == nil || bareIPNode.Geo.CountryCode != "US" {
		t.Fatalf("unexpected bare IP node with GeoIP: %+v", bareIPNode)
	}
}

func TestObserveTopologySmoothScoringNoActiveCliff(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

	// 1. High-volume recently-closed node (ActiveFlows=0) must NOT be violently demoted below
	// a tiny 1-packet active node (ActiveFlows=1, 64 bytes) by a binary ActiveFlows cliff.
	flows := []*api.FlowRecord{
		{
			FlowID: 1, State: "closed", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-12 * time.Second), UpdatedAt: now.Add(-1 * time.Second), ClosedAt: now.Add(-1 * time.Second),
			SourceIP: "192.168.1.10", DestIP: "198.51.100.20", DestPort: 443, Domain: "heavy-recent.example.com",
			Outbound: "direct", DownloadBytes: 50 << 20,
		},
		{
			FlowID: 2, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "udp",
			StartedAt: now.Add(-1 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "198.51.100.21", DestPort: 53, Domain: "tiny-active.example.com",
			Outbound: "direct", UploadBytes: 32, DownloadBytes: 32,
		},
		// High-traffic active bare IP (e.g., VPS/SSH/game server) should outrank a tiny idle domain.
		{
			FlowID: 3, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-20 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "203.0.113.50", DestPort: 22,
			DestGeo:  &api.GeoLocation{CountryCode: "SG", CountryName: "Singapore"},
			Outbound: "direct", DownloadBytes: 10 << 20, DownloadRateBPS: 512 << 10,
		},
		{
			FlowID: 4, State: "closed", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-15 * time.Second), UpdatedAt: now.Add(-5 * time.Second), ClosedAt: now.Add(-5 * time.Second),
			SourceIP: "192.168.1.10", DestIP: "198.51.100.22", DestPort: 443, Domain: "tiny-idle.example.com",
			Outbound: "direct", DownloadBytes: 512,
		},
		// High-volume recently-closed bare IP vs tiny 1-packet active bare IP.
		{
			FlowID: 5, State: "closed", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-10 * time.Second), UpdatedAt: now.Add(-2 * time.Second), ClosedAt: now.Add(-2 * time.Second),
			SourceIP: "192.168.1.10", DestIP: "203.0.113.60", DestPort: 443,
			DestGeo:  &api.GeoLocation{CountryCode: "JP", CountryName: "Japan"},
			Outbound: "direct", DownloadBytes: 50 << 20,
		},
		{
			FlowID: 6, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "udp",
			StartedAt: now.Add(-1 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "203.0.113.61", DestPort: 53,
			DestGeo:  &api.GeoLocation{CountryCode: "JP", CountryName: "Japan"},
			Outbound: "direct", UploadBytes: 32, DownloadBytes: 32,
		},
	}

	topo, err := BuildObserveTopology(api.TopologyRequest{Window: "1m"}, flows, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildObserveTopology failed: %v", err)
	}

	rank := make(map[string]int)
	idx := 0
	for _, n := range topo.Nodes {
		if n.Column == "destination" {
			rank[n.ID] = idx
			idx++
		}
	}
	if rank["dst:domain:heavy-recent.example.com"] >= rank["dst:domain:tiny-active.example.com"] {
		t.Fatalf("recently-closed heavy domain demoted below tiny active domain: ranks=%v", rank)
	}
	if rank["dst:ip:203.0.113.50"] >= rank["dst:domain:tiny-idle.example.com"] {
		t.Fatalf("high-traffic active bare IP buried below tiny idle domain: ranks=%v", rank)
	}
	if rank["dst:ip:203.0.113.60"] >= rank["dst:ip:203.0.113.61"] {
		t.Fatalf("recently-closed heavy bare IP demoted below tiny active bare IP: ranks=%v", rank)
	}
}

func TestObserveTopologyBareIPPreservationWithGeoIP(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

	flows := []*api.FlowRecord{
		// Two distinct bare IPs in CN must NOT collapse into dst:country:CN.
		{
			FlowID: 1, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "udp",
			StartedAt: now.Add(-10 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "223.5.5.5", DestPort: 53,
			DestGeo:  &api.GeoLocation{CountryCode: "cn", CountryName: "China", ASN: 37963, ASOrg: "Alibaba"},
			Outbound: "direct", DownloadBytes: 2 << 20, DownloadRateBPS: 100 << 10,
		},
		{
			FlowID: 2, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "udp",
			StartedAt: now.Add(-10 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "114.114.114.114", DestPort: 53,
			DestGeo:  &api.GeoLocation{CountryCode: "CN", CountryName: "China"},
			Outbound: "direct", DownloadBytes: 1 << 20, DownloadRateBPS: 50 << 10,
		},
		// Bare IP without GeoIP keeps empty Sublabel.
		{
			FlowID: 3, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-10 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "10.0.0.5", DestPort: 22,
			Outbound: "direct", DownloadBytes: 512,
		},
		// Empty DestIP with GeoIP falls back to dst:country:<CC>.
		{
			FlowID: 4, State: "closed", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-10 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "", DestPort: 443,
			DestGeo:  &api.GeoLocation{CountryCode: "jp", CountryName: "Japan"},
			Outbound: "direct", DownloadBytes: 1024,
		},
		// Empty DestIP without GeoIP falls back to dst:ip:unknown.
		{
			FlowID: 5, State: "closed", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-10 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "", DestPort: 443,
			Outbound: "direct", DownloadBytes: 256,
		},
		// Tiny closed MITM/L7 bare IP and Blocked bare IP must still outrank high-traffic active CN bare IPs.
		{
			FlowID: 6, State: "closed", Verdict: "mitm", Datapath: "mitm", Protocol: "tcp",
			StartedAt: now.Add(-5 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "198.51.100.77", DestPort: 443,
			DestGeo: &api.GeoLocation{CountryCode: "CN", CountryName: "China"},
			MITM:    true, L7Count: 1, L7Protocol: "h2", Outbound: "direct",
			DownloadBytes: 128,
		},
		{
			FlowID: 7, State: "blocked", Verdict: "block", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-5 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "198.51.100.88", DestPort: 443,
			DestGeo:  &api.GeoLocation{CountryCode: "CN", CountryName: "China"},
			Outbound: "block",
		},
	}

	topo, err := BuildObserveTopology(api.TopologyRequest{Window: "1m"}, flows, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildObserveTopology failed: %v", err)
	}

	dstNodes := make(map[string]api.TopologyNode)
	var dstOrder []string
	for _, n := range topo.Nodes {
		if n.Column == "destination" {
			dstNodes[n.ID] = n
			dstOrder = append(dstOrder, n.ID)
		}
	}

	if _, collapsed := dstNodes["dst:country:CN"]; collapsed {
		t.Fatalf("bare CN IPs must not collapse into dst:country:CN; got nodes=%v", dstOrder)
	}

	aliDNS, ok := dstNodes["dst:ip:223.5.5.5"]
	if !ok || aliDNS.Kind != "ip" || aliDNS.Label != "223.5.5.5" || aliDNS.Sublabel != "CN" ||
		aliDNS.Geo == nil || aliDNS.Geo.CountryCode != "cn" || aliDNS.Geo.ASN != 37963 {
		t.Fatalf("unexpected 223.5.5.5 node: ok=%v node=%+v", ok, aliDNS)
	}
	dns114, ok := dstNodes["dst:ip:114.114.114.114"]
	if !ok || dns114.Kind != "ip" || dns114.Label != "114.114.114.114" || dns114.Sublabel != "CN" ||
		dns114.Geo == nil || dns114.Geo.CountryCode != "CN" {
		t.Fatalf("unexpected 114.114.114.114 node: ok=%v node=%+v", ok, dns114)
	}
	lanIP, ok := dstNodes["dst:ip:10.0.0.5"]
	if !ok || lanIP.Kind != "ip" || lanIP.Label != "10.0.0.5" || lanIP.Sublabel != "" || lanIP.Geo != nil {
		t.Fatalf("unexpected 10.0.0.5 node: ok=%v node=%+v", ok, lanIP)
	}
	jpFallback, ok := dstNodes["dst:country:JP"]
	if !ok || jpFallback.Kind != "country" || jpFallback.Label != "Japan" || jpFallback.Sublabel != "JP" {
		t.Fatalf("unexpected dst:country:JP fallback node: ok=%v node=%+v", ok, jpFallback)
	}
	unknownFallback, ok := dstNodes["dst:ip:unknown"]
	if !ok || unknownFallback.Kind != "ip" || unknownFallback.Label != "unknown" {
		t.Fatalf("unexpected dst:ip:unknown fallback node: ok=%v node=%+v", ok, unknownFallback)
	}

	// MITM/L7 and Blocked nodes must retain top priority ahead of high-traffic active CN bare IPs.
	if len(dstOrder) < 4 || dstOrder[0] != "dst:ip:198.51.100.77" || dstOrder[1] != "dst:ip:198.51.100.88" {
		t.Fatalf("MITM/Blocked priority order mismatch: got %v, want MITM (198.51.100.77) then Blocked (198.51.100.88) first", dstOrder)
	}
}

func TestObserveTopologyDirectSplitAndMITMGateway(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

	// 1. Non-MITM topology: direct splits cleanly into kernel vs userspace, proxy/block stay untouched,
	// and NO mitm:gateway node is emitted.
	nonMITM := []*api.FlowRecord{
		{
			FlowID: 1, State: "active", Verdict: "direct", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-5 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "1.1.1.1", DestPort: 443, Domain: "fast.example.com",
			Outbound: "direct", Rule: &api.FlowRuleAttribution{Policy: "default", RuleID: "r-kern", Expression: "dip(geoip:cn) -> direct"},
			DownloadBytes: 1000,
		},
		{
			FlowID: 2, State: "active", Verdict: "direct", Datapath: "userspace", Protocol: "tcp",
			StartedAt: now.Add(-5 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "1.1.1.2", DestPort: 443, Domain: "slow.example.com",
			Outbound: "direct", Rule: &api.FlowRuleAttribution{Policy: "default", RuleID: "r-user", Expression: "domain(slow.example.com) -> direct"},
			DownloadBytes: 2000,
		},
		{
			FlowID: 3, State: "active", Verdict: "proxy", Datapath: "userspace", Protocol: "tcp",
			StartedAt: now.Add(-5 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "1.1.1.3", DestPort: 443, Domain: "proxied.example.com",
			Outbound: "proxy-us", NodeID: "node-us", NodeName: "us-01",
			Rule:          &api.FlowRuleAttribution{Policy: "default", RuleID: "r-proxy", Expression: "fallback -> proxy-us"},
			DownloadBytes: 3000,
		},
		{
			FlowID: 4, State: "blocked", Verdict: "block", Datapath: "kernel", Protocol: "tcp",
			StartedAt: now.Add(-5 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "1.1.1.4", DestPort: 443, Domain: "ads.example.com",
			Outbound: "block", Rule: &api.FlowRuleAttribution{Policy: "default", RuleID: "r-block", Expression: "domain(ads.example.com) -> block"},
		},
	}

	topoNoMITM, err := BuildObserveTopology(api.TopologyRequest{Window: "1m"}, nonMITM, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildObserveTopology(nonMITM) failed: %v", err)
	}
	noMITMNodes := make(map[string]api.TopologyNode, len(topoNoMITM.Nodes))
	for _, n := range topoNoMITM.Nodes {
		noMITMNodes[n.ID] = n
		if n.Column == "mitm" || n.ID == "mitm:gateway" {
			t.Fatalf("unexpected MITM node when no MITM flows exist: %+v", n)
		}
	}
	if n, ok := noMITMNodes["out:direct:kernel"]; !ok || n.Kind != "direct" || n.Label != "direct (kernel)" || n.Sublabel != "eBPF fast path" {
		t.Fatalf("unexpected out:direct:kernel node: ok=%v node=%+v", ok, n)
	}
	if n, ok := noMITMNodes["out:direct:userspace"]; !ok || n.Kind != "direct" || n.Label != "direct (userspace)" || n.Sublabel != "userspace" {
		t.Fatalf("unexpected out:direct:userspace node: ok=%v node=%+v", ok, n)
	}
	if _, ok := noMITMNodes["out:node:node-us"]; !ok {
		t.Fatalf("missing out:node:node-us")
	}
	if _, ok := noMITMNodes["out:block"]; !ok {
		t.Fatalf("missing out:block")
	}

	// 2. Mixed topology with MITM flows (proxy node, direct userspace, and plugin local termination without upstream outbound).
	mixed := append(slices.Clone(nonMITM),
		&api.FlowRecord{
			FlowID: 5, State: "active", Verdict: "proxy", Datapath: "mitm", Protocol: "tcp",
			StartedAt: now.Add(-4 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "2.2.2.1", DestPort: 443, Domain: "mitm-proxy.example.com",
			MITM: true, L7Count: 3, L7Protocol: "h2", Outbound: "proxy-us", NodeID: "node-us", NodeName: "us-01",
			Rule:        &api.FlowRuleAttribution{Policy: "default", RuleID: "r-mitm-proxy", Expression: "domain(mitm-proxy.example.com) -> proxy-us"},
			UploadBytes: 400, DownloadBytes: 800,
		},
		&api.FlowRecord{
			FlowID: 6, State: "active", Verdict: "mitm", Datapath: "mitm", Protocol: "tcp",
			StartedAt: now.Add(-3 * time.Second), UpdatedAt: now,
			SourceIP: "192.168.1.10", DestIP: "2.2.2.2", DestPort: 443, Domain: "mitm-direct.example.com",
			MITM: true, L7Count: 1, L7Protocol: "http", Outbound: "direct",
			Rule:        &api.FlowRuleAttribution{Policy: "default", RuleID: "r-mitm-direct", Expression: "domain(mitm-direct.example.com) -> direct"},
			UploadBytes: 200, DownloadBytes: 600,
		},
		&api.FlowRecord{
			FlowID: 7, State: "closed", Verdict: "mitm", Datapath: "mitm", Protocol: "tcp",
			StartedAt: now.Add(-2 * time.Second), UpdatedAt: now, ClosedAt: now,
			SourceIP: "192.168.1.10", DestIP: "2.2.2.3", DestPort: 8443, Domain: "mitm-local.example.com",
			MITM: true, L7Count: 1, L7Protocol: "http",
			Rule:        &api.FlowRuleAttribution{Policy: "default", RuleID: "r-mitm-local", Expression: "domain(mitm-local.example.com) -> mitm"},
			UploadBytes: 100, DownloadBytes: 300,
		},
		&api.FlowRecord{
			FlowID: 8, State: "closed", Verdict: "mitm", Datapath: "mitm", Protocol: "tcp",
			StartedAt: now.Add(-1 * time.Second), UpdatedAt: now, ClosedAt: now,
			SourceIP: "192.168.1.10", DestIP: "2.2.2.4", DestPort: 8443, Domain: "mitm-self.example.com",
			MITM: true, L7Count: 1, L7Protocol: "http", Outbound: "mitm",
			Rule:        &api.FlowRuleAttribution{Policy: "default", RuleID: "r-mitm-self", Expression: "domain(mitm-self.example.com) -> mitm"},
			UploadBytes: 50, DownloadBytes: 150,
		},
	)

	topoMixed, err := BuildObserveTopology(api.TopologyRequest{Window: "1m"}, mixed, nil, 2, now)
	if err != nil {
		t.Fatalf("BuildObserveTopology(mixed) failed: %v", err)
	}
	mixedNodes := make(map[string]api.TopologyNode, len(topoMixed.Nodes))
	for _, n := range topoMixed.Nodes {
		mixedNodes[n.ID] = n
	}
	mixedEdges := make(map[string]api.TopologyEdge, len(topoMixed.Edges))
	for _, e := range topoMixed.Edges {
		mixedEdges[e.ID] = e
	}

	gw, ok := mixedNodes["mitm:gateway"]
	if !ok {
		t.Fatalf("missing mitm:gateway node in mixed topology")
	}
	if gw.Column != "mitm" || gw.Kind != "mitm" || gw.Label != "MITM" || gw.Sublabel != "L7 & Plugins" ||
		gw.TotalFlows != 4 || gw.ActiveFlows != 2 || gw.MITMFlows != 4 || gw.UploadBytes != 750 || gw.DownloadBytes != 1850 {
		t.Fatalf("unexpected mitm:gateway node: %+v", gw)
	}
	wantGWPorts := []api.TopologyPort{
		{Port: 443, Protocol: "tcp", L7: "h2", Flows: 2, ActiveFlows: 2},
		{Port: 8443, Protocol: "tcp", L7: "http", Flows: 2, ActiveFlows: 0},
	}
	if !slices.Equal(gw.Ports, wantGWPorts) {
		t.Fatalf("mitm:gateway Ports = %+v, want %+v", gw.Ports, wantGWPorts)
	}
	if len(gw.Tags) != 4 {
		t.Fatalf("mitm:gateway rule tags = %v, want 4 rule tags", gw.Tags)
	}

	// Local-terminated MITM flows must NOT create a duplicate out:mitm:local outbound card!
	if localOut, ok := mixedNodes["out:mitm:local"]; ok {
		t.Fatalf("unexpected duplicate out:mitm:local node: %+v", localOut)
	}
	if groupMITM, ok := mixedNodes["out:group:mitm"]; ok {
		t.Fatalf("unexpected duplicate out:group:mitm node: %+v", groupMITM)
	}

	// Verify MITM flows with upstream outbound wire policy -> mitm:gateway -> outbound -> dst,
	// while MITM flows with local termination wire policy -> mitm:gateway -> dst directly.
	for _, edgeID := range []string{
		"pol:rule:default:r-mitm-proxy->mitm:gateway",
		"mitm:gateway->out:node:node-us",
		"out:node:node-us->dst:domain:mitm-proxy.example.com",
		"pol:rule:default:r-mitm-direct->mitm:gateway",
		"mitm:gateway->out:direct:mitm",
		"out:direct:mitm->dst:domain:mitm-direct.example.com",
		"pol:rule:default:r-mitm-local->mitm:gateway",
		"mitm:gateway->dst:domain:mitm-local.example.com",
		"pol:rule:default:r-mitm-self->mitm:gateway",
		"mitm:gateway->dst:domain:mitm-self.example.com",
		// Non-MITM flows still bypass mitm:gateway directly
		"pol:rule:default:r-kern->out:direct:kernel",
		"pol:rule:default:r-user->out:direct:userspace",
		"pol:rule:default:r-proxy->out:node:node-us",
		"pol:rule:default:r-block->out:block",
	} {
		if _, ok := mixedEdges[edgeID]; !ok {
			t.Fatalf("missing expected edge %q; got edges: %v", edgeID, topoMixed.Edges)
		}
	}
	// Ensure MITM policy rules do NOT bypass mitm:gateway or route through out:mitm:local
	for _, forbidden := range []string{
		"pol:rule:default:r-mitm-proxy->out:node:node-us",
		"pol:rule:default:r-mitm-direct->out:direct:mitm",
		"pol:rule:default:r-mitm-local->out:mitm:local",
		"mitm:gateway->out:mitm:local",
		"out:mitm:local->dst:domain:mitm-local.example.com",
		"mitm:gateway->out:group:mitm",
	} {
		if _, ok := mixedEdges[forbidden]; ok {
			t.Fatalf("MITM flow produced forbidden edge %q", forbidden)
		}
	}
}

func TestObserveTopologyContractsActualPathsAndKeepsRuleGeneration(t *testing.T) {
	now := time.Now()
	flows := []*api.FlowRecord{
		{FlowID: 1, SourceIP: "192.0.2.1", DestIP: "198.51.100.1", NodeID: "west", Verdict: "proxy", UpdatedAt: now, UploadBytes: 120,
			Rule: &api.FlowRuleAttribution{Generation: 1, Policy: "default", RuleID: "7", Expression: "old rule"}},
		{FlowID: 2, SourceIP: "192.0.2.2", DestIP: "198.51.100.1", NodeID: "east", Verdict: "proxy", UpdatedAt: now, UploadBytes: 60,
			Rule: &api.FlowRuleAttribution{Generation: 2, Policy: "default", RuleID: "7", Expression: "new rule"}},
		{FlowID: 3, SourceIP: "192.0.2.3", DestIP: "198.51.100.1", NodeID: "west", Verdict: "proxy", UpdatedAt: now, UploadBytes: 30,
			Rule: &api.FlowRuleAttribution{Generation: 2, Policy: "default", RuleID: "7", Expression: "new rule"}},
	}
	resp, err := BuildObserveTopology(api.TopologyRequest{Window: "all"}, nil, flows, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint64{
		"src:ip:192.0.2.1->out:node:west": 120,
		"src:ip:192.0.2.2->out:node:east": 60,
		"src:ip:192.0.2.3->out:node:west": 30,
	}
	for _, edge := range resp.ContractedEdges {
		if edge.TotalFlows != 1 || want[edge.ID] != edge.UploadBytes {
			t.Fatalf("wrong contracted edge: %+v", edge)
		}
		delete(want, edge.ID)
	}
	if len(want) != 0 {
		t.Fatalf("missing contracted edges: %v", want)
	}
	rules := 0
	for _, node := range resp.Nodes {
		if node.Rule == nil {
			continue
		}
		rules++
		f, err := CompileFlowFilter(api.FlowFilter{Rule: node.Rule})
		if err != nil {
			t.Fatal(err)
		}
		var matches uint64
		for _, flow := range flows {
			if f.Match(flow) {
				matches++
			}
		}
		if matches != node.TotalFlows {
			t.Fatalf("rule %s selects %d flows, graph counts %d", node.ID, matches, node.TotalFlows)
		}
	}
	if rules != 2 {
		t.Fatalf("got %d rule nodes, want two generations", rules)
	}
}

func TestObserveFlowFilterExcludesOnlyMatchingPath(t *testing.T) {
	filter, err := CompileFlowFilter(api.FlowFilter{ExcludePaths: []api.FlowFilterExclude{{
		SourceIPs: []string{"192.0.2.1"}, EffectiveOutbounds: []string{"direct"}, MITMOnly: true,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flow api.FlowRecord
		want bool
	}{
		{api.FlowRecord{SourceIP: "192.0.2.1", Outbound: "direct", Verdict: "mitm"}, false},
		{api.FlowRecord{SourceIP: "192.0.2.1", Outbound: "proxy", OriginalOutbound: "direct", Verdict: "mitm"}, true},
		{api.FlowRecord{SourceIP: "192.0.2.1", Outbound: "direct", Verdict: "direct"}, true},
		{api.FlowRecord{SourceIP: "192.0.2.2", Outbound: "direct", Verdict: "mitm"}, true},
	} {
		if got := filter.Match(&tc.flow); got != tc.want {
			t.Fatalf("flow %+v matched=%v, want %v", tc.flow, got, tc.want)
		}
	}
}

func TestObserveTopologyBoundsRequestBudgets(t *testing.T) {
	req := api.TopologyRequest{Window: "all", MaxNodes: 10000, ColumnLimits: map[string]int{" Source ": 201, "source": 12}}
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 256})
	defer h.Close()
	const perColumn = 500 / topologyPrimaryColumns
	for i := range perColumn + 1 {
		h.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp", Verdict: "direct", SourceIP: "192.0.2.1", DestIP: fmt.Sprintf("198.51.100.%d", i+1)})
	}
	check := func(topo *api.TopologyResponse) {
		t.Helper()
		if topo == nil {
			t.Fatal("missing topology")
		}
		count := 0
		for _, n := range topo.Nodes {
			if n.Column == "destination" {
				count++
			}
		}
		if count != perColumn {
			t.Fatalf("got %d destination nodes, want %d", count, perColumn)
		}
	}
	snapshot, err := h.Topology(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	check(&snapshot)
	ch, err := h.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"topology"}, Window: req.Window, TopologyMaxNodes: req.MaxNodes}, "")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case event := <-ch:
		check(event.Topology)
	case <-time.After(3 * time.Second):
		t.Fatal("missing initial topology event")
	}
}
