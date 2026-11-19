// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/jedib0t/go-pretty/v6/text"
)

func realisticRouterSnapshot(now time.Time) *api.StatusSnapshot {
	allConfirmed := api.NetworkValues[api.NetworkSupportState]{
		api.NetworkSupportConfirmed, api.NetworkSupportConfirmed,
		api.NetworkSupportConfirmed, api.NetworkSupportConfirmed,
	}
	tcpOnly := api.NetworkValues[api.NetworkSupportState]{
		api.NetworkSupportConfirmed, api.NetworkSupportConfirmed,
		api.NetworkSupportUnsupported, api.NetworkSupportUnsupported,
	}
	p1 := 1
	failCause := func(msg string) *api.FailureSnapshot {
		return &api.FailureSnapshot{
			Layer: "smux", Scope: "operation", Reason: "deadline",
			Message: msg,
		}
	}
	makeDown := func(id, name, sub, proto string, retrySec float64, verifying bool, msg string) api.NodeStatus {
		rec := api.RecoverySnapshot{
			Phase:   api.RecoveryBackoff,
			Attempt: 18,
			RetryAt: now.Add(time.Duration(retrySec * float64(time.Second))),
		}
		if verifying {
			rec = api.RecoverySnapshot{Phase: api.RecoveryVerifying, Action: "verify"}
		}
		return api.NodeStatus{
			ID:                 id,
			Name:               name,
			Subtag:             sub,
			Protocol:           proto,
			ChecksConnectivity: true,
			Health:             api.NodeHealthUnhealthy,
			SessionDetail:      &api.SessionStatus{State: "disconnected"},
			Availability: api.Availability{
				Seen:                 true,
				LastFailureStartedAt: now.Add(-28 * time.Minute),
				LastFailureDuration:  28 * time.Minute,
				LastCheckAt:          now.Add(-2 * time.Minute),
				UpRatio:              0,
				ChecksTotal:          18,
				ChecksFailed:         18,
				Recent24h:            api.AvailabilityWindow{UpRatio: 0, ChecksTotal: 18, ChecksFailed: 18},
			},
			Recovery: rec,
			Failure:  failCause(msg),
			Selection: &api.SelectionStatus{
				Degraded: true,
			},
		}
	}

	lightsailNodes := make([]api.NodeStatus, 0, 15)
	for i := 1; i <= 12; i++ {
		lightsailNodes = append(lightsailNodes, makeDown(
			fmt.Sprintf("ls-down-%d", i),
			fmt.Sprintf("日本标准 IEPL 专线 %d -> lightsail", i),
			"",
			"shadowsocks -> shadowsocks(smux)",
			float64(30*i),
			false,
			fmt.Sprintf("[simpleobfs]: dial to e3585sh0-3ad5.aws-agent.org:%d: context deadline exceeded", 11010+i),
		))
	}
	lsCU := api.NodeStatus{
		ID:                 "ls-cu",
		Name:               "lightsail [interface=cu]",
		Protocol:           "shadowsocks(smux)",
		Annotation:         &api.NodeAnnotationStatus{Priority: &p1},
		ChecksConnectivity: true,
		Healthy:            true,
		Health:             api.NodeHealthHealthy,
		SessionDetail:      &api.SessionStatus{State: "connected"},
		Support:            allConfirmed,
		Latency:            &api.LatencyStats{Last: 60 * time.Millisecond, Avg10: 62 * time.Millisecond, MovingAvg: 62 * time.Millisecond},
		Recovery:           api.RecoverySnapshot{Phase: api.RecoveryReady},
		Availability: api.Availability{
			Seen: true, Alive: true, AliveSince: now.Add(-28 * time.Minute),
			LastCheckAt: now, LastConnFailAt: now,
			UpRatio: 1, ChecksTotal: 1404, ChecksSinceAlive: 1404,
			Recent24h: api.AvailabilityWindow{UpRatio: 1, ChecksTotal: 1404},
		},
		Stats: api.PathStats{
			ActiveConnections: 127,
			TotalConnections:  10743,
			TrafficCounters:   api.TrafficCounters{UploadBytes: 172 << 20, DownloadBytes: 4137 << 20},
			History: api.TrafficHistory{
				UploadBytesPerSecond:   []uint64{100 << 10, 180 << 10, 220 << 10, 250 << 10, 200 << 10, 190 << 10, 230 << 10, 240 << 10, 210 << 10, 225 << 10, 215 << 10, 230 << 10},
				DownloadBytesPerSecond: []uint64{2500 << 10, 3000 << 10, 3500 << 10, 3800 << 10, 3400 << 10, 3200 << 10, 3300 << 10, 3100 << 10, 3600 << 10, 3900 << 10, 4200 << 10, 3700 << 10},
			},
		},
	}
	lsV4 := lsCU
	lsV4.ID, lsV4.Name, lsV4.Annotation, lsV4.Stats = "ls-v4", "lightsail [IPv4]", nil, api.PathStats{}
	lsV4.Latency = &api.LatencyStats{Last: 60 * time.Millisecond, Avg10: 60 * time.Millisecond, MovingAvg: 60 * time.Millisecond}
	lsV6 := lsV4
	lsV6.ID, lsV6.Name = "ls-v6", "lightsail [IPv6]"
	lsV6.Latency = &api.LatencyStats{Last: 47 * time.Millisecond, Avg10: 47 * time.Millisecond, MovingAvg: 47 * time.Millisecond}
	lightsailNodes = append(lightsailNodes, lsV4, lsV6, lsCU)

	jpNodes := make([]api.NodeStatus, 0, 12)
	for i := 1; i <= 12; i++ {
		jpNodes = append(jpNodes, makeDown(
			fmt.Sprintf("jp-%d", i),
			fmt.Sprintf("日本标准 IEPL 专线 %d", i),
			"flowercloud",
			"shadowsocks",
			float64(25*i),
			false,
			"context deadline exceeded",
		))
	}

	twNodes := make([]api.NodeStatus, 0, 6)
	for i := 1; i <= 6; i++ {
		twNodes = append(twNodes, makeDown(
			fmt.Sprintf("tw-%d", i),
			fmt.Sprintf("台湾高级 IEPL 专线 %d", i),
			"flowercloud",
			"shadowsocks",
			float64(32*i),
			i == 2,
			"context deadline exceeded",
		))
	}

	torNode := api.NodeStatus{
		ID:                 "tor",
		Name:               "tor",
		Protocol:           "socks5",
		ChecksConnectivity: true,
		Healthy:            true,
		Health:             api.NodeHealthHealthy,
		SessionDetail:      &api.SessionStatus{State: "connected"},
		Support:            tcpOnly,
		Latency:            &api.LatencyStats{Last: 826 * time.Millisecond, Avg10: 823 * time.Millisecond, MovingAvg: 819 * time.Millisecond},
		Recovery:           api.RecoverySnapshot{Phase: api.RecoveryReady},
		Availability: api.Availability{
			Seen: true, Alive: true, AliveSince: now.Add(-18 * time.Minute),
			LastFailureStartedAt: now.Add(-18*time.Minute - 16*time.Second), LastFailureDuration: 16 * time.Second,
			UpRatio: 0.99, ChecksTotal: 18, ChecksFailed: 3, ChecksSinceAlive: 12,
			Recent24h: api.AvailabilityWindow{UpRatio: 0.99, ChecksTotal: 18, ChecksFailed: 3},
		},
	}

	statesAllUp := make([]api.GroupHistoryState, api.GroupStateBucketCount)
	statesAllDown := make([]api.GroupHistoryState, api.GroupStateBucketCount)
	for i := 5; i < api.GroupStateBucketCount; i++ {
		statesAllUp[i] = api.GroupHistoryAvailable
		statesAllDown[i] = api.GroupHistoryUnavailable
	}

	directGroup := api.GroupStatus{
		Name:       "direct",
		TargetKind: "builtin",
		Stats: api.PathStats{
			ActiveConnections: 3,
			TotalConnections:  9643,
			TrafficCounters:   api.TrafficCounters{UploadBytes: 662 << 10, DownloadBytes: 1770 << 10},
			History: api.TrafficHistory{
				UploadBytesPerSecond:   []uint64{400, 500, 600, 5800, 400, 400, 400, 400, 400, 400, 400, 400},
				DownloadBytesPerSecond: []uint64{1000, 1200, 1500, 11200, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000},
			},
		},
	}
	directGroup.Networks[api.NetworkTCP4] = api.PathStats{TotalConnections: 77}
	directGroup.Networks[api.NetworkTCP6] = api.PathStats{TotalConnections: 27}
	directGroup.Networks[api.NetworkUDP4] = api.PathStats{ActiveConnections: 3, TotalConnections: 9234}
	directGroup.Networks[api.NetworkUDP6] = api.PathStats{TotalConnections: 305}

	lightsailGroup := api.GroupStatus{
		Name:               "lightsail",
		TargetKind:         "group",
		Policy:             "min_moving_avg",
		ChecksConnectivity: true,
		Connectivity:       api.GroupStateAvailable,
		Health:             api.GroupHealthHealthy,
		SelectedNodeIDs:    api.NetworkValues[string]{"ls-cu", "ls-cu", "ls-cu", "ls-cu"},
		Nodes:              lightsailNodes,
		Stats:              lsCU.Stats,
		Availability: api.GroupAvailability{
			Availability: api.Availability{Seen: true, Alive: true, AliveSince: now.Add(-28 * time.Minute), UpRatio: 1, Recent24h: api.AvailabilityWindow{UpRatio: 1}},
			Recent:       api.GroupStateWindow{States: statesAllUp},
		},
	}
	lightsailGroup.Networks[api.NetworkTCP4] = api.PathStats{ActiveConnections: 79, TotalConnections: 7050}
	lightsailGroup.Networks[api.NetworkTCP6] = api.PathStats{ActiveConnections: 34, TotalConnections: 3132}
	lightsailGroup.Networks[api.NetworkUDP4] = api.PathStats{ActiveConnections: 13, TotalConnections: 525}
	lightsailGroup.Networks[api.NetworkUDP6] = api.PathStats{ActiveConnections: 1, TotalConnections: 36}

	kernelDirect := &api.TrafficStats{
		TrafficCounters: api.TrafficCounters{UploadBytes: 221 << 20, DownloadBytes: 1004 << 20},
		History: api.TrafficHistory{
			UploadBytesPerSecond:   []uint64{40 << 10, 60 << 10, 180 << 10, 90 << 10, 50 << 10, 200 << 10, 110 << 10, 40 << 10, 40 << 10, 40 << 10, 40 << 10, 100 << 10},
			DownloadBytesPerSecond: []uint64{20 << 10, 25 << 10, 80 << 10, 20 << 10, 20 << 10, 20 << 10, 20 << 10, 20 << 10, 20 << 10, 20 << 10, 20 << 10, 20 << 10},
		},
	}

	tables := []api.TableUsage{
		{Name: "domain-registry", Scope: "userspace", OnFull: "omit", Used: 29150000, Limit: 64 << 20, Breakdown: &api.TableUsageBreakdown{Pairs: 123592, Domains: 8833, IPs: 23073, IPv4: 14813, IPv6: 8260, GC: 2711}},
		{Name: "domain-kernel", Scope: "kernel", OnFull: "omit", Used: 1445, Limit: 65536, Candidates: 1445},
		{Name: "tcp_flow_map", Scope: "kernel", OnFull: "evict", Used: 33209, Limit: 262144},
		{Name: "routing_tuples_map", Scope: "kernel", OnFull: "evict", Used: 430, Limit: 16384},
		{Name: "udp_conn_state_map", Scope: "kernel", OnFull: "reject", Used: 22462, Limit: 131072},
		{Name: "udp_routing_cache_map", Scope: "kernel", OnFull: "reject", Used: 117, Limit: 65536},
		{Name: "udp_bindings_map", Scope: "kernel", OnFull: "reject", Used: 17, Limit: 65536},
		{Name: "udp_inbound_pending_map", Scope: "kernel", OnFull: "evict", Used: 5917, Limit: 16384},
		{Name: "redirect_track", Scope: "kernel", OnFull: "evict", Used: 690, Limit: 65536},
		{Name: "api_client_map", Scope: "kernel", OnFull: "evict", Used: 19, Limit: 1024},
		{Name: "fallback_lease_map", Scope: "kernel", OnFull: "reject", Used: 0, Limit: 2048},
		{Name: "outbound_connectivity_map", Scope: "kernel", OnFull: "reject", Used: 20, Limit: 1024},
		{Name: "routing_profile_map", Scope: "kernel", OnFull: "reject", Used: 2, Limit: 257},
		{Name: "routing_interface_map", Scope: "kernel", OnFull: "reject", Used: 1, Limit: 256},
		{Name: "routing_map", Scope: "kernel", OnFull: "reject", Used: 64, Limit: 1024},
		{Name: "lpm_array_map", Scope: "kernel", OnFull: "reject", Used: 19, Limit: 1032},
		{Name: "udp-sources", Scope: "userspace", OnFull: "reject", Used: 17, Limit: 4096},
		{Name: "udp-packet-resources", Scope: "userspace", OnFull: "reject", Used: 17, Limit: 2048},
		{Name: "udp-reply-sockets", Scope: "userspace", OnFull: "reject", Used: 5, Limit: 4096},
	}

	snap := &api.StatusSnapshot{
		Version:      "unstable-20261119.r2011.d4cf0d6f5",
		StartedAt:    now.Add(-28*time.Minute - 17*time.Second),
		Uptime:       28*time.Minute + 17*time.Second,
		KernelDirect: kernelDirect,
		Stats: api.PathStats{
			ActiveConnections: 130,
			TotalConnections:  20386,
			TrafficCounters:   api.TrafficCounters{UploadBytes: 394 << 20, DownloadBytes: 5140 << 20},
			History: api.TrafficHistory{
				UploadBytesPerSecond:   []uint64{140 << 10, 240 << 10, 400 << 10, 340 << 10, 250 << 10, 390 << 10, 340 << 10, 280 << 10, 250 << 10, 265 << 10, 255 << 10, 330 << 10},
				DownloadBytesPerSecond: []uint64{2520 << 10, 3025 << 10, 3580 << 10, 3830 << 10, 3420 << 10, 3220 << 10, 3320 << 10, 3120 << 10, 3620 << 10, 3920 << 10, 4220 << 10, 3720 << 10},
			},
		},
		Tables: tables,
		Groups: []api.GroupStatus{
			directGroup,
			lightsailGroup,
			{
				Name: "proxy_jp", TargetKind: "group", Policy: "min_moving_avg", CheckAsync: true,
				ChecksConnectivity: true, Connectivity: api.GroupStateUnavailable, Health: api.GroupHealthWarning,
				Nodes:        jpNodes,
				Availability: api.GroupAvailability{Availability: api.Availability{Seen: true, LastFailureStartedAt: now.Add(-28 * time.Minute), LastFailureDuration: 28 * time.Minute}, Recent: api.GroupStateWindow{States: statesAllDown}},
			},
			{
				Name: "proxy_tw", TargetKind: "group", Policy: "min_moving_avg", CheckAsync: true,
				ChecksConnectivity: true, Connectivity: api.GroupStateUnavailable, Health: api.GroupHealthWarning,
				Nodes:        twNodes,
				Availability: api.GroupAvailability{Availability: api.Availability{Seen: true, LastFailureStartedAt: now.Add(-28 * time.Minute), LastFailureDuration: 28 * time.Minute}, Recent: api.GroupStateWindow{States: statesAllDown}},
			},
			{
				Name: "proxy_game", TargetKind: "group", Policy: "selector", CheckAsync: true,
				ChecksConnectivity: true, Connectivity: api.GroupStateAvailable, Health: api.GroupHealthHealthy,
				SelectedNodeIDs: api.NetworkValues[string]{"ls-cu", "ls-cu", "ls-cu", "ls-cu"},
				Nodes: []api.NodeStatus{
					makeDown("tw-2", "台湾高级 IEPL 专线 2", "flowercloud", "shadowsocks", 0, true, "context deadline exceeded"),
					{
						ID: "ls-cu", Name: "lightsail [interface=cu]", Protocol: "shadowsocks(smux)",
						Annotation: &api.NodeAnnotationStatus{Priority: &p1}, ChecksConnectivity: true, Healthy: true, Health: api.NodeHealthHealthy,
						SessionDetail: &api.SessionStatus{State: "connected"}, Support: allConfirmed,
						Latency:  &api.LatencyStats{Last: 60 * time.Millisecond, Avg10: 62 * time.Millisecond, MovingAvg: 62 * time.Millisecond},
						Recovery: api.RecoverySnapshot{Phase: api.RecoveryReady},
						Availability: api.Availability{
							Seen: true, Alive: true, AliveSince: now.Add(-28 * time.Minute),
							UpRatio: 1, ChecksTotal: 1404, Recent24h: api.AvailabilityWindow{UpRatio: 1, ChecksTotal: 1404},
						},
					},
				},
				Availability: api.GroupAvailability{Availability: api.Availability{Seen: true, Alive: true, AliveSince: now.Add(-28 * time.Minute), UpRatio: 1, Recent24h: api.AvailabilityWindow{UpRatio: 1}}, Recent: api.GroupStateWindow{States: statesAllUp}},
			},
			{
				Name: "tor", TargetKind: "group", CheckAsync: true,
				ChecksConnectivity: true, Connectivity: api.GroupStateAvailable, Health: api.GroupHealthHealthy,
				SelectedNodeIDs: api.NetworkValues[string]{"tor", "tor", "", ""},
				Nodes:           []api.NodeStatus{torNode},
				Availability: api.GroupAvailability{
					Availability: api.Availability{Seen: true, Alive: true, AliveSince: now.Add(-18 * time.Minute), LastFailureStartedAt: now.Add(-18*time.Minute - 16*time.Second), LastFailureDuration: 16 * time.Second, UpRatio: 0.99, Recent24h: api.AvailabilityWindow{UpRatio: 0.99}},
					Recent:       api.GroupStateWindow{States: statesAllUp},
				},
			},
		},
	}
	snap.Networks[api.NetworkTCP4] = api.PathStats{ActiveConnections: 79}
	snap.Networks[api.NetworkTCP6] = api.PathStats{ActiveConnections: 34}
	snap.Networks[api.NetworkUDP4] = api.PathStats{ActiveConnections: 16}
	snap.Networks[api.NetworkUDP6] = api.PathStats{ActiveConnections: 1}
	return snap
}

func TestRealisticStatusLayouts(t *testing.T) {
	now := time.Now()
	snapshot := realisticRouterSnapshot(now)

	for _, color := range []bool{false, true} {
		colorsEnabled = color
		for _, width := range []int{64, 80, 100, 120, 160} {
			withStatusTerminalWidth(t, width)
			for _, tc := range []struct {
				name   string
				render func() string
			}{
				{"status", func() string {
					var b strings.Builder
					Print(&b, snapshot, false)
					return b.String()
				}},
				{"status --verbose", func() string {
					var b strings.Builder
					Print(&b, snapshot, true)
					return b.String()
				}},
				{"status --recent", func() string {
					var b strings.Builder
					PrintRecent(&b, snapshot)
					return b.String()
				}},
			} {
				out := tc.render()
				for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
					if actual := text.StringWidthWithoutEscSequences(line); actual > width {
						t.Fatalf("color=%v width=%d %s overflowed (%d > %d): %q", color, width, tc.name, actual, width, line)
					}
				}
				if !color && width == 120 {
					t.Logf("\n=== %s (width=%d) ===\n%s", tc.name, width, out)
				}
			}
		}
	}

	withoutStatusColors(t)
	withStatusTerminalWidth(t, 120)

	var ordinary strings.Builder
	Print(&ordinary, snapshot, false)
	ordText := ordinary.String()
	for _, want := range []string{
		"── Groups", "── Traffic",
		"日本标准 IEPL 专线 1 -> lightsail", "日本标准 IEPL 专线 12 ->",
		"日本标准 IEPL 专线 12", "台湾高级 IEPL 专线 6",
		"AVG/MAX ↑", "AVG/MAX ↓", "TOTAL ↑", "TOTAL ↓",
		"221M (56%)", "1004M (20%)", "662K (0.2%)", "1.73M (<0.1%)",
		"ss(smux)", "lightsail [interface=cu]",
	} {
		if !strings.Contains(ordText, want) {
			t.Errorf("ordinary 120-col status missing %q:\n%s", want, ordText)
		}
	}
	if strings.Contains(ordText, "lightsail · lightsail") {
		t.Errorf("ordinary status repeated group prefix in Traffic:\n%s", ordText)
	}
	if strings.Contains(ordText, "--verbose for all") {
		t.Errorf("ordinary status unexpectedly collapsed paths:\n%s", ordText)
	}
	if strings.Index(ordText, "* lightsail [interface=cu] [p=1]") > strings.Index(ordText, "日本标准 IEPL 专线 1 -> lightsail") {
		t.Errorf("selected path was not ordered ahead of unavailable paths:\n%s", ordText)
	}
	if got := compactProtocol("shadowsocks -> shadowsocks(smux)"); got != "ss→ss(smux)" {
		t.Fatalf("compactProtocol() = %q, want ss→ss(smux)", got)
	}

	var verbose strings.Builder
	Print(&verbose, snapshot, true)
	verbText := verbose.String()
	for _, want := range []string{
		"── Tables", " │ ", "── Groups", "── Traffic",
		"cause: smux/operation/deadline:", "context deadline exceeded",
		"Idle (0B): proxy_jp (12), proxy_tw (6), proxy_game (2), tor (1)",
	} {
		if !strings.Contains(verbText, want) {
			t.Errorf("verbose 120-col status missing %q:\n%s", want, verbText)
		}
	}
	if strings.Contains(verbText, "excee…") {
		t.Fatalf("verbose cause remained clipped at 80 chars:\n%s", verbText)
	}
}
