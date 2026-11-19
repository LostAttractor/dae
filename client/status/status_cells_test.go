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

func TestStatusCompositeMetricsAlign(t *testing.T) {
	withoutStatusColors(t)
	now := time.Now()
	first, second := testNodeStatus(now), testNodeStatus(now)
	first.Name, second.Name = "日本节点", "short"
	first.Stats.ActiveConnections, first.Stats.TotalConnections = 47, 89296
	second.Stats.ActiveConnections, second.Stats.TotalConnections = 8, 402
	first.Availability.LastFailureStartedAt, first.Availability.LastFailureDuration = now.Add(-31*time.Second), 0
	second.Availability.LastFailureStartedAt, second.Availability.LastFailureDuration = now.Add(-85*time.Second), 85*time.Second
	first.Latency.Last, first.Latency.Avg10, first.Latency.MovingAvg = 9*time.Millisecond, 1020*time.Millisecond, 40*time.Millisecond
	first.Availability.UpRatio = 1
	first.Availability.ChecksFailed, first.Availability.ChecksTotal = 1, 20000
	second.Availability.ChecksFailed, second.Availability.ChecksTotal = 12, 999
	first.Stats.History = api.TrafficHistory{UploadBytesPerSecond: []uint64{0, 1250000}, DownloadBytesPerSecond: []uint64{100, 100}}
	second.Stats.History = api.TrafficHistory{UploadBytesPerSecond: []uint64{10, 110}, DownloadBytesPerSecond: []uint64{0, 12500000}}
	first.Stats.UploadBytes, first.Stats.DownloadBytes = 8800000, 270000000
	second.Stats.UploadBytes, second.Stats.DownloadBytes = 0, 1
	group := api.GroupStatus{Nodes: []api.NodeStatus{first, second}}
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
			header, rows := nodeTable(group, verbose, now)
			rendered := renderStatusTable(header, rows, nil, 0)
			lines := strings.Split(rendered, "\n")
			if len(lines) != 3 {
				t.Fatalf("unexpected table lines: %s", rendered)
			}
			for _, check := range []struct {
				header string
				row1   string
				row2   string
			}{
				{"LAT(ms)", "9/1020/40", "10/20/30"},
				{"UP/24H", "100.0/98.0%", "99.0/98.0%"},
				{"CONNS", "47/89296", "8/402"},
			} {
				hCol := column(lines[0], check.header)
				r1Col := column(lines[1], check.row1)
				r2Col := column(lines[2], check.row2)
				if hCol != r1Col || hCol != r2Col {
					t.Fatalf("verbose=%t color=%t column %s misaligned (hdr=%d, r1=%d, r2=%d):\n%s",
						verbose, color, check.header, hCol, r1Col, r2Col, rendered)
				}
			}
			if !verbose {
				hCol := column(lines[0], "FAIL/DUR")
				if column(lines[1], "31s/0s") != hCol || column(lines[2], "1m25s/1m25s") != hCol {
					t.Fatalf("color=%t FAIL/DUR misaligned:\n%s", color, rendered)
				}
			}
		}
	}
}

func TestNetworkConnectionsAndUsageAlignParts(t *testing.T) {
	withoutStatusColors(t)
	group := api.GroupStatus{}
	group.Networks[0] = api.PathStats{ActiveConnections: 47, TotalConnections: 89296}
	group.Networks[1] = api.PathStats{ActiveConnections: 8, TotalConnections: 402}
	rows := clitable.AlignRows(uncheckedNetworkRows(group))
	if rows[0][1] != "47/89296" || rows[1][1] != "8/402" {
		t.Fatalf("network counts: %+v", rows)
	}
	usage := []table.Row{
		tableUsageRow(api.TableUsage{Name: "one", Used: 20000}),
		tableUsageRow(api.TableUsage{Name: "two", Used: 4}),
	}
	got := clitable.AlignRows(usage)
	if got[0][1] != "20000/unlimited" || got[1][1] != "4/unlimited" {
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
