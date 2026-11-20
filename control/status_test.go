/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/stats"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

type statusTestDialer struct{}

func (statusTestDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, fmt.Errorf("not implemented")
}
func (statusTestDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, fmt.Errorf("not implemented")
}

func TestPathStatsAggregateByGroupAndNode(t *testing.T) {
	snapshot := map[stats.Path]api.PathStats{
		{NodeID: "shared-id", Outbound: "group", Subtag: "sub", Dialer: "alias-a", Network: common.NetworkTCP4}: {
			ActiveConnections: 2, TotalConnections: 3,
			TrafficCounters: api.TrafficCounters{UploadBytes: 1000, DownloadBytes: 2000},
			History: api.TrafficHistory{
				UploadBytesPerSecond: []uint64{10, 100}, DownloadBytesPerSecond: []uint64{20, 200},
			},
		},
		{NodeID: "alias-b-id", Outbound: "group", Subtag: "sub", Dialer: "alias-b", Network: common.NetworkUDP4}: {
			ActiveConnections: 5, TotalConnections: 7,
			TrafficCounters: api.TrafficCounters{UploadBytes: 3000, DownloadBytes: 4000},
			History: api.TrafficHistory{
				UploadBytesPerSecond: []uint64{30, 300}, DownloadBytesPerSecond: []uint64{40, 400},
			},
		},
		{NodeID: "shared-id", Outbound: "other", Dialer: "node", Network: common.NetworkTCP6}: {
			ActiveConnections: 1, TotalConnections: 2,
			TrafficCounters: api.TrafficCounters{UploadBytes: 5000, DownloadBytes: 6000},
			History: api.TrafficHistory{
				UploadBytesPerSecond: []uint64{50, 500}, DownloadBytesPerSecond: []uint64{60, 600},
			},
		},
		{NodeID: "ignored-id", Outbound: "group", Dialer: "ignored", Network: common.NetworkIndex(-1)}: {
			ActiveConnections: 11, TotalConnections: 11,
		},
	}
	index := indexTrafficStats(stats.TrafficSnapshot{Paths: snapshot})

	if got := sumNetworkStats(index.groups["group"]); !reflect.DeepEqual(got, api.PathStats{
		ActiveConnections: 7, TotalConnections: 10,
		TrafficCounters: api.TrafficCounters{UploadBytes: 4000, DownloadBytes: 6000},
		History: api.TrafficHistory{
			UploadBytesPerSecond: []uint64{40, 400}, DownloadBytesPerSecond: []uint64{60, 600},
		},
	}) {
		t.Fatalf("group path stats = %+v", got)
	}
	if got := index.nodes[groupNodeKey{group: "group", nodeID: "shared-id"}]; got.ActiveConnections != 2 || got.UploadBytes != 1000 {
		t.Fatalf("alias A path stats = %+v", got)
	}
	if got := index.nodes[groupNodeKey{group: "group", nodeID: "alias-b-id"}]; got.ActiveConnections != 5 || got.UploadBytes != 3000 {
		t.Fatalf("alias B path stats = %+v", got)
	}
	if got := index.nodes[groupNodeKey{group: "other", nodeID: "shared-id"}]; got.ActiveConnections != 1 || got.UploadBytes != 5000 {
		t.Fatalf("same node ID in other group stats = %+v", got)
	}
}

func TestStatusSnapshotReportsServerUptime(t *testing.T) {
	startedAt := stats.DefaultStore.StartedAt()
	before := time.Since(startedAt)
	snapshot := (&ControlPlane{}).StatusSnapshot("test")
	after := time.Since(startedAt)
	if snapshot.StartedAt != startedAt || snapshot.Uptime < before || snapshot.Uptime > after {
		t.Fatalf("status start = %s, uptime = %s; want %s and [%s, %s]", snapshot.StartedAt, snapshot.Uptime, startedAt, before, after)
	}
}

func TestStatusSnapshotReportsDomainRegistryCounts(t *testing.T) {
	domainRegistry, _ := newTestRegistry(1, time.Minute)
	// Evidence is overdue by wall time but has not been swept: status must not
	// run GC, advance the registry clock or extend any retention deadline.
	now := time.Now().Add(-5 * time.Minute)
	domainRegistry.Upsert("first.example.", netip.MustParseAddr("192.0.2.1"), testBitmap(0), 60, now)
	domainRegistry.Upsert("first.example.", netip.MustParseAddr("2001:db8::1"), testBitmap(0), 120, now)
	domainRegistry.Upsert("second.example.", netip.MustParseAddr("192.0.2.1"), testBitmap(), 120, now)
	// A repeated observation and a mapped IPv4 spelling are still one pair.
	domainRegistry.Upsert("second.example.", netip.MustParseAddr("::ffff:192.0.2.1"), testBitmap(), 180, now)
	// Zero-bit evidence is counted even though this IP is not a kernel candidate.
	domainRegistry.Upsert("third.example.", netip.MustParseAddr("192.0.2.2"), testBitmap(), 60, now)

	plane := &ControlPlane{
		core: &controlPlaneCore{domainRegistry: domainRegistry},
	}
	for _, test := range []struct {
		elapsed                   time.Duration
		pairs, kernel, candidates int
		counts                    api.TableUsageBreakdown
		kernelAlert               api.GroupHealth
	}{
		{0, 4, 1, 2, api.TableUsageBreakdown{Pairs: 4, Domains: 3, IPs: 3, IPv4: 2, IPv6: 1}, api.GroupHealthDegraded},
		{61 * time.Second, 2, 1, 1, api.TableUsageBreakdown{Pairs: 2, Domains: 2, IPs: 2, IPv4: 1, IPv6: 1, GC: 2}, api.GroupHealthWarning},
		{181 * time.Second, 0, 0, 0, api.TableUsageBreakdown{GC: 4}, ""},
	} {
		domainRegistry.Sweep(now.Add(test.elapsed))
		evidence, evaluatedAt := domainRegistry.evidence(), domainRegistry.evaluatedAt
		tables := plane.StatusSnapshot("test").Tables
		if !maps.EqualFunc(domainRegistry.evidence(), evidence, maps.Equal) || domainRegistry.evaluatedAt != evaluatedAt {
			t.Fatal("status read mutated registry evidence or its clock")
		}
		if len(tables) != 2 {
			t.Fatalf("table count = %d, want 2", len(tables))
		}
		kernel, history := tables[0], tables[1]
		if kernel.Used != int64(test.kernel) || kernel.Candidates != test.candidates || kernel.Limit != 1 {
			t.Fatalf("kernel counts = %+v", kernel)
		}
		var level api.GroupHealth
		if kernel.Alert != nil {
			level = kernel.Alert.Level
		}
		if level != test.kernelAlert || history.Alert != nil {
			t.Fatalf("alerts: kernel=%+v, registry=%+v; want kernel %q only", kernel.Alert, history.Alert, test.kernelAlert)
		}
		if history.Name != "domain-registry" || history.OnFull != "omit" || history.Used != domainRegistry.Usage().MemoryUsed || (history.Used == 0) != (test.pairs == 0) || history.Limit != consts.DefaultDNSRegistryMemoryLimit || history.Breakdown == nil || *history.Breakdown != test.counts {
			t.Fatalf("elapsed=%s table=%+v counts=%+v, want %+v", test.elapsed, history, history.Breakdown, test.counts)
		}
	}
}

func newStatusTestSelector(t *testing.T, option *dialer.GlobalOption) *outbound.DialerGroup {
	t.Helper()
	node := dialer.NewDialer(netproxy.NewRuntime(netproxy.Layer{Data: statusTestDialer{}}), option, &dialer.Property{
		Name: t.Name(),
		Link: "test://" + t.Name(),
	}, true, "")
	group := outbound.NewDialerGroup(option, t.Name(), outbound.GroupKindSelector,
		[]*dialer.Dialer{node}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed})
	t.Cleanup(func() { _ = group.Close() })
	return group
}

func BenchmarkSelectorGroupStatus(b *testing.B) {
	for _, trackAll := range []bool{false, true} {
		b.Run(fmt.Sprintf("track_all=%t", trackAll), func(b *testing.B) {
			option := new(dialer.GlobalOption)
			var nodes []*dialer.Dialer
			var annotations []*dialer.Annotation
			for i := range 96 {
				name := fmt.Sprintf("node-%d", i)
				nodes = append(nodes, dialer.NewDialer(netproxy.NewRuntime(netproxy.Layer{Data: statusTestDialer{}}), option,
					&dialer.Property{Name: name, Link: "test://" + name}, true, ""))
				annotations = append(annotations, &dialer.Annotation{})
			}
			group := outbound.NewDialerGroup(option, "proxy", outbound.GroupKindSelector, nodes, annotations,
				dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Selector, TrackAll: trackAll})
			b.Cleanup(func() { _ = group.Close() })
			want := 1
			if trackAll {
				want = len(nodes)
			}
			b.ReportAllocs()
			for b.Loop() {
				status := newGroupStatus(pathStatsIndex{}, group, false, false)
				if len(status.Nodes) != want {
					b.Fatalf("got %d visible nodes, want %d", len(status.Nodes), want)
				}
			}
		})
	}
}

func TestStatusSnapshotAggregatesGroupHealth(t *testing.T) {
	option := &dialer.GlobalOption{}
	directDialer := dialer.NewDialer(netproxy.NewRuntime(netproxy.Layer{Data: statusTestDialer{}}), option, &dialer.Property{
		Name: "direct",
		Link: "direct://",
	}, false, "")
	blockDialer := dialer.NewDialer(netproxy.NewRuntime(netproxy.Layer{Data: statusTestDialer{}}), option, &dialer.Property{
		Name: "block",
		Link: "block://",
	}, false, "")
	direct := outbound.NewDialerGroup(option, "direct", outbound.GroupKindSingleAlwaysAlive,
		[]*dialer.Dialer{directDialer}, []*dialer.Annotation{{}}, dialer.DialerSelectionPolicy{}).SetTargetMetadata(outbound.TargetKindBuiltin)
	block := outbound.NewDialerGroup(option, "block", outbound.GroupKindInvisible,
		[]*dialer.Dialer{blockDialer}, []*dialer.Annotation{{}}, dialer.DialerSelectionPolicy{}).SetTargetMetadata(outbound.TargetKindBuiltin)
	t.Cleanup(func() {
		_ = direct.Close()
		_ = block.Close()
	})

	group := newStatusTestSelector(t, option)

	plane := &ControlPlane{
		outbounds:         []*outbound.DialerGroup{direct, block, group},
		criticalOutbounds: []bool{false, false, true},
	}
	before := stats.DefaultStore.DirectFallbackConnections()
	stats.DefaultStore.OpenConnection(directDialer.StatsPath("direct", common.NetworkTCP4.NetworkType()), true).Close()
	snapshot := plane.StatusSnapshot("test")
	if snapshot.DirectFallbackConnections != before+1 {
		t.Fatalf("snapshot lost the direct fallback counter: %d", snapshot.DirectFallbackConnections)
	}
	if directStatus := snapshot.Groups[0]; directStatus.ChecksConnectivity || directStatus.Policy != "" || directStatus.Availability.Seen || len(directStatus.Availability.Recent.States) != 0 {
		t.Fatalf("direct status = %+v, want singleton without connectivity or policy", directStatus)
	}
	if groupStatus := snapshot.Groups[1]; !groupStatus.Critical || !groupStatus.ChecksConnectivity || groupStatus.Connectivity != api.GroupStateChecking {
		t.Fatalf("checked group status = %+v, want critical and checking", groupStatus)
	}
	availability := snapshot.Groups[1].Availability
	if len(availability.Recent.States) != api.GroupStateBucketCount {
		t.Fatalf("recent group availability = %+v, want ten buckets", availability)
	}
	if availability.Seen {
		t.Fatalf("unobserved group has availability: %+v", availability)
	}
	if got := snapshot.Groups[1].Nodes[0].Support[0]; got != api.NetworkSupportUnknown {
		t.Fatalf("tcp4 support state = %q, want unknown", got)
	}

	plane.criticalOutbounds[2] = false
	snapshot = plane.StatusSnapshot("test")
	if len(snapshot.Groups) != 2 || snapshot.DirectFallbackConnections != before+1 {
		t.Fatal("status exposed block or duplicated fallback accounting")
	}
	if snapshot.Groups[1].Critical {
		t.Fatal("non-critical group remained critical")
	}
}

func TestStatusSnapshotDoesNotSelectUnknownNetwork(t *testing.T) {
	option := &dialer.GlobalOption{}
	group := newStatusTestSelector(t, option)

	plane := &ControlPlane{
		outbounds:         []*outbound.DialerGroup{group},
		criticalOutbounds: []bool{true},
	}
	snapshot := plane.StatusSnapshot("test")
	status := snapshot.Groups[0]
	if status.Nodes[0].Support[common.NetworkUDP4] != api.NetworkSupportUnknown {
		t.Fatalf("udp4 status = %+v, want unknown and not advertised as supported", status.Nodes[0].Support)
	}
	if status.SelectedNodeIDs[common.NetworkUDP4] != "" {
		t.Fatalf("unknown capability exposed tentative selection %q", status.SelectedNodeIDs[common.NetworkUDP4])
	}
	if status.Connectivity == api.GroupStateAvailable {
		t.Fatal("unknown network capability made the group available")
	}
}

func TestStatusSnapshotReportsSingletonNodeMetadata(t *testing.T) {
	option := &dialer.GlobalOption{}
	property := &dialer.Property{
		Name: "entry -> exit", Protocol: "socks -> ss", Address: "entry -> exit", Link: "path",
	}
	node := dialer.NewDialer(netproxy.NewRuntime(netproxy.Layer{Data: statusTestDialer{}}), option, property, true, "")
	group := outbound.NewDialerGroup(
		option,
		"direct node target",
		outbound.GroupKindSelector,
		[]*dialer.Dialer{node},
		[]*dialer.Annotation{{
			AddLatency: 30 * time.Millisecond,
			Priority:   2,
			PriorityTerms: []*dialer.PriorityTerm{{
				Default:     2,
				Conditional: []*dialer.Priority{{Pri: 4, Low: 100 * time.Millisecond}},
			}},
		}},
		dialer.DialerSelectionPolicy{},
	).SetTargetMetadata(outbound.TargetKindNode)
	t.Cleanup(func() {
		_ = group.Close()
	})
	plane := &ControlPlane{outbounds: []*outbound.DialerGroup{group}, outboundCheckAsync: []bool{true}}
	status := plane.StatusSnapshot("test").Groups[0]
	if status.TargetKind != "node" || status.Policy != "" || !status.CheckAsync {
		t.Fatalf("target metadata = kind %q, policy %q, check_async %v", status.TargetKind, status.Policy, status.CheckAsync)
	}
	annotation := status.Nodes[0].Annotation
	if annotation == nil || annotation.AddLatency != "30ms" || annotation.Priority == nil || *annotation.Priority != 2 || !annotation.PriorityConditional {
		t.Fatalf("node annotation = %+v", annotation)
	}
}
