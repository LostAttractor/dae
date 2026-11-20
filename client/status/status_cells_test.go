// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

func TestVerboseStatusKeepsEachNodeWithItsMetadata(t *testing.T) {
	withoutStatusColors(t)
	withStatusTerminalWidth(t, 0)
	const firstName = "first\n\x1b[31msegment\x1b[0m"
	snapshot := &api.StatusSnapshot{Groups: []api.GroupStatus{{
		Name: "proxy", ChecksConnectivity: true,
		Nodes: []api.NodeStatus{
			{ID: "first", Name: firstName, Subtag: "first-sub"},
			{ID: "second", Address: "second\taddress", Subtag: "second-sub"},
		},
	}}}
	var out strings.Builder
	Print(&out, snapshot, true)
	_, paths, _ := strings.Cut(out.String(), "  PATH")
	_, paths, _ = strings.Cut(paths, "\n")
	next := strings.SplitN(paths, "\n", 5)
	want := []string{"first segment", "sub first-sub", "second address", "sub second-sub"}
	for i, label := range want {
		if i >= len(next) || !strings.Contains(next[i], label) {
			t.Fatalf("row %d should contain %q:\n%s", i, label, out.String())
		}
	}
	if strings.ContainsRune(out.String(), '\x1b') || snapshot.Groups[0].Nodes[0].Name != firstName {
		t.Fatalf("terminal controls leaked or the status snapshot was modified:\n%s", out.String())
	}
}

func TestStatusSanitizesGroupAndFailureText(t *testing.T) {
	withoutStatusColors(t)
	withStatusTerminalWidth(t, 120)
	snapshot := &api.StatusSnapshot{
		Groups: []api.GroupStatus{{
			Name: "proxy\x1b[31m\nbad\x1b[0m", Health: api.GroupHealthWarning, ChecksConnectivity: true,
			Nodes: []api.NodeStatus{{
				ID: "n1", Name: "node", Protocol: "ss\x1b[31m", Subtag: "sub\t\x1b[2Jtag",
				Health: api.NodeHealthUnhealthy, ChecksConnectivity: true,
				Failure: &api.FailureSnapshot{Layer: "tcp", Scope: "dial", Reason: "timeout", Message: "dial \x1b[31mfailed\nline2"},
			}},
		}},
	}
	var out strings.Builder
	Print(&out, snapshot, true)
	if strings.ContainsRune(out.String(), '\x1b') {
		t.Fatalf("ANSI escape leaked into status output:\n%q", out.String())
	}
	if !strings.Contains(out.String(), "dial failed line2") {
		t.Fatalf("sanitized failure message missing:\n%s", out.String())
	}
}

func TestStatusCompositeMetricsAlign(t *testing.T) {
	withoutStatusColors(t)
	withStatusTerminalWidth(t, 0)
	now := time.Now()
	first, second := testNodeStatus(now), testNodeStatus(now)
	first.Name, second.Name = "日本节点", "short"
	first.Stats.ActiveConnections, first.Stats.TotalConnections = 47, 89296
	second.Stats.ActiveConnections, second.Stats.TotalConnections = 8, 402
	first.Availability.LastFailureStartedAt, first.Availability.LastFailureDuration = now.Add(-time.Hour), 0
	second.Availability.LastFailureStartedAt, second.Availability.LastFailureDuration = now.Add(-2*time.Hour), 85*time.Second
	first.Health, second.Health = api.NodeHealthConfirming, api.NodeHealthUnhealthy
	first.Recovery = api.RecoverySnapshot{Phase: api.RecoveryBackoff, Action: "verify", RetryAt: now.Add(3 * time.Second)}
	second.Recovery = api.RecoverySnapshot{Phase: api.RecoveryBackoff, Attempt: 1, RetryAt: now.Add(15 * time.Second)}
	first.Latency.Last, first.Latency.Avg10, first.Latency.MovingAvg = 9*time.Millisecond, 1020*time.Millisecond, 40*time.Millisecond
	first.Health = api.NodeHealthHealthy
	second.Health = api.NodeHealthHealthy
	first.Availability.UpRatio = 1
	first.Availability.ChecksFailed, first.Availability.ChecksTotal = 1, 20000
	second.Availability.ChecksFailed, second.Availability.ChecksTotal = 12, 999
	first.Stats.History = api.TrafficHistory{UploadBytesPerSecond: []uint64{0, 1250000}, DownloadBytesPerSecond: []uint64{100, 100}}
	second.Stats.History = api.TrafficHistory{UploadBytesPerSecond: []uint64{10, 110}, DownloadBytesPerSecond: []uint64{0, 12500000}}
	first.Stats.UploadBytes, first.Stats.DownloadBytes = 8800000, 270000000
	second.Stats.UploadBytes, second.Stats.DownloadBytes = 0, 1
	group := api.GroupStatus{Name: "proxy", ChecksConnectivity: true, Nodes: []api.NodeStatus{first, second}}
	column := func(line, label string) int {
		line = text.StripEscape(line)
		position := strings.Index(line, label)
		if position < 0 {
			t.Fatalf("missing %q in %q", label, line)
		}
		return text.StringWidthWithoutEscSequences(line[:position])
	}
	for _, verbose := range []bool{false, true} {
		for _, color := range []bool{false, true} {
			colorsEnabled = color
			var out strings.Builder
			printGroupStatus(&out, group, api.PathStats{}, verbose)
			rendered := out.String()
			var lines []string
			for line := range strings.SplitSeq(rendered, "\n") {
				plain := strings.TrimSpace(text.StripEscape(line))
				if strings.HasPrefix(plain, "PATH ") || strings.HasPrefix(plain, first.Name) || strings.HasPrefix(plain, second.Name) {
					lines = append(lines, line)
				}
			}
			if len(lines) != 3 {
				t.Fatalf("unexpected table lines: %s", rendered)
			}
			// Verify both column starts and internal "/" separators align across rows.
			for _, check := range []struct {
				name   string
				header string
				row1   string
				row2   string
			}{
				{"LAT(ms) first /", "", "/1020", "/20"},
				{"LAT(ms) second /", "", "/40", "/30"},
				{"UP/24H /", "/24H", "/98.0%", "/98.0%"},
				{"CONNS /", "", "/89296", "/402"},
			} {
				r1Col := column(lines[1], check.row1)
				r2Col := column(lines[2], check.row2)
				if r1Col != r2Col {
					t.Fatalf("verbose=%t color=%t %s misaligned (r1=%d, r2=%d):\n%s",
						verbose, color, check.name, r1Col, r2Col, rendered)
				}
				if check.header != "" && column(lines[0], check.header) != r1Col {
					t.Fatalf("verbose=%t color=%t %s header misaligned:\n%s", verbose, color, check.name, rendered)
				}
			}
			if !verbose {
				if column(lines[0], "/DUR") != column(lines[1], "/0s") || column(lines[1], "/0s") != column(lines[2], "/1m25s") {
					t.Fatalf("color=%t FAIL/DUR / misaligned:\n%s", color, rendered)
				}
				if column(lines[1], " (recheck") != column(lines[2], " (retry") {
					t.Fatalf("color=%t STATE (detail) misaligned:\n%s", color, rendered)
				}
			}
		}
	}
}

func TestUncheckedNetworkConnections(t *testing.T) {
	withoutStatusColors(t)
	group := api.GroupStatus{}
	group.Networks[0] = api.PathStats{ActiveConnections: 47, TotalConnections: 89296}
	group.Networks[1] = api.PathStats{ActiveConnections: 8, TotalConnections: 402}
	for _, verbose := range []bool{false, true} {
		var out strings.Builder
		printGroupNetworkSubLines(&out, group, verbose, 0)
		if got := out.String(); !strings.Contains(got, "tcp4 47/89296") || !strings.Contains(got, "tcp6 8/402") {
			t.Fatalf("verbose=%t: missing network counts:\n%s", verbose, got)
		}
	}
}

func TestTableUsageAlignParts(t *testing.T) {
	withoutStatusColors(t)
	usage := []table.Row{
		tableUsageRow(api.TableUsage{Name: "one", Used: 20000}),
		tableUsageRow(api.TableUsage{Name: "two", Used: 4}),
	}
	got := clitable.AlignRows(usage)
	if got[0][1] != "20000/unlimited" || got[1][1] != "4    /unlimited" {
		t.Fatalf("usage counts: %+v", got)
	}
}

func TestNodeTablesKeepHealthSeparateFromTraffic(t *testing.T) {
	withoutStatusColors(t)
	for _, verbose := range []bool{false, true} {
		for _, color := range []bool{false, true} {
			t.Run(fmt.Sprintf("verbose=%v/color=%v", verbose, color), func(t *testing.T) {
				colorsEnabled = color
				now := time.Now()
				node := testNodeStatus(now)
				node.Name = "日本高级 IEPL 专线 1 -> lightsail"
				idle := node
				idle.ID, idle.Name, idle.Stats = "idle", "idle", api.PathStats{}
				group := api.GroupStatus{Name: "proxy", ChecksConnectivity: true,
					Nodes: []api.NodeStatus{node, idle}, SelectedNodeIDs: api.NetworkValues[string]{node.ID}}
				for _, width := range []int{0, 40, 80, 160} {
					withStatusTerminalWidth(t, width)
					var out strings.Builder
					printGroupStatus(&out, group, api.PathStats{}, verbose)
					output := out.String()
					idx := strings.Index(output, "  PATH")
					if idx < 0 {
						t.Fatalf("node table missing:\n%s", output)
					}
					rendered := strings.TrimSuffix(output[idx:], "\n")
					if strings.Contains(output, "Traffic:") || strings.Contains(rendered, "TOTAL") || strings.Contains(rendered, "bps") {
						t.Fatalf("health table retained traffic fields:\n%s", output)
					}
					if width > 0 && text.LongestLineLen(output) > width {
						t.Fatalf("width=%d: lines overflowed terminal:\n%s", width, output)
					}
					if !verbose && len(strings.Split(rendered, "\n")) != 3 {
						t.Fatalf("compact node rows wrapped:\n%s", rendered)
					}
					if width == 0 && (!strings.Contains(rendered, node.Name) || !strings.Contains(rendered, "CONNS") || !strings.Contains(rendered, "healthy")) {
						t.Fatalf("health information missing:\n%s", rendered)
					}
				}
			})
		}
	}
}
