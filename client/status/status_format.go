/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package status

import (
	"fmt"
	"github.com/daeuniverse/dae/api"
	"math/bits"
	"os"
	"strings"
	"time"

	"github.com/jedib0t/go-pretty/v6/text"
	"golang.org/x/term"
)

type healthStatus = api.GroupHealth

const (
	healthHealthy  = api.GroupHealthHealthy
	healthWarning  = api.GroupHealthWarning
	healthDegraded = api.GroupHealthDegraded

	nodeHealthUnknown    = "not tested"
	nodeHealthHealthy    = "healthy"
	nodeHealthConfirming = "confirming failure"
	nodeHealthUnhealthy  = "unavailable"
)

func groupHealth(group api.GroupStatus) healthStatus {
	return group.Health
}

func statusHealth(groups []api.GroupStatus) healthStatus {
	health := healthHealthy
	for _, group := range groups {
		switch groupHealth(group) {
		case healthDegraded:
			return healthDegraded
		case healthWarning:
			health = healthWarning
		}
	}
	return health
}

// NodeHealthLabel renders the canonical observation for status and selectors.
func NodeHealthLabel(health api.NodeHealth) string {
	switch health {
	case api.NodeHealthUnknown:
		return nodeHealthUnknown
	case api.NodeHealthHealthy:
		return nodeHealthHealthy
	case api.NodeHealthConfirming:
		return nodeHealthConfirming
	case api.NodeHealthUnhealthy:
		return nodeHealthUnhealthy
	default:
		return string(health)
	}
}

func nodeHealth(status api.NodeStatus) string {
	return NodeHealthLabel(status.Health)
}

func formatUptime(duration time.Duration) string {
	if duration <= 0 {
		return "-"
	}
	duration = duration.Truncate(time.Second)
	days := int(duration / (24 * time.Hour))
	duration -= time.Duration(days) * 24 * time.Hour
	hours := int(duration / time.Hour)
	duration -= time.Duration(hours) * time.Hour
	minutes := int(duration / time.Minute)
	duration -= time.Duration(minutes) * time.Minute
	seconds := int(duration / time.Second)
	switch {
	case days > 0:
		return fmt.Sprintf("%dd%dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh%dm", hours, minutes)
	case minutes > 0:
		return fmt.Sprintf("%dm%ds", minutes, seconds)
	default:
		return fmt.Sprintf("%ds", seconds)
	}
}

func formatAgo(timestamp time.Time) string {
	if timestamp.IsZero() {
		return "-"
	}
	duration := time.Since(timestamp)
	if duration < time.Second {
		return "just now"
	}
	return formatUptime(duration) + " ago"
}

func formatRatio(ratio float64) string {
	return fmt.Sprintf("%.1f%%", ratio*100)
}

var colorsEnabled bool

// SetColorMode configures process-wide status colors before rendering.
// Auto respects terminal detection and the environment; always and never override both.
func SetColorMode(mode string) error {
	switch mode {
	case "auto":
		forceColor, noColor := os.Getenv("FORCE_COLOR"), os.Getenv("NO_COLOR")
		forced := forceColor != "" && forceColor != "0" && forceColor != "false"
		disabled := noColor != "" && noColor != "0"
		colorsEnabled = forced || (!disabled && os.Getenv("TERM") != "dumb" && term.IsTerminal(int(os.Stdout.Fd())))
	case "always":
		colorsEnabled = true
	case "never":
		colorsEnabled = false
	default:
		return fmt.Errorf("invalid --color value %q: expected auto, always, or never", mode)
	}
	return nil
}

var getStatusTerminalWidth = func() int {
	width, _, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil {
		return 0
	}
	return width
}

const (
	healthyUpRatio  = 0.99
	degradedUpRatio = 0.9
	fastLatencyMs   = 200
	slowLatencyMs   = 500
)

func colorize(value string, colors ...text.Color) string {
	if !colorsEnabled {
		return value
	}
	return text.Escape(value, text.Colors(colors).EscapeSeq())
}

func dim(value string) string {
	return colorize(value, text.FgHiBlack)
}

func colorHealth(health healthStatus) string {
	switch health {
	case healthHealthy:
		return colorize(string(health), text.FgGreen)
	case healthWarning:
		return colorize(string(health), text.FgYellow)
	case healthDegraded:
		return colorize(string(health), text.FgRed)
	default:
		return emptyDash(string(health))
	}
}

func colorNodeState(state, detail string) string {
	if state == "" {
		return "-"
	}
	value := state
	if detail != "" {
		value += " (" + detail + ")"
	}
	color := text.FgYellow
	switch state {
	case nodeHealthHealthy, "connected":
		color = text.FgGreen
	case nodeHealthUnhealthy, "disconnected", "closed":
		color = text.FgRed
	}
	return colorize(value, color)
}

func colorNetworkSupport(support api.NetworkSupportState) string {
	switch support {
	case "":
		return "-"
	case api.NetworkSupportConfirmed:
		return colorize(string(support), text.FgGreen)
	case api.NetworkSupportUnknown:
		return colorize(string(support), text.FgYellow)
	case api.NetworkSupportUnsupported:
		return colorize(string(support), text.FgHiBlack)
	default:
		return string(support)
	}
}

func colorSelected(value string, selected bool) string {
	if !selected {
		return value
	}
	return colorize(value, text.FgCyan, text.Bold)
}

func colorRatio(ratio float64, value string) string {
	switch {
	case ratio >= healthyUpRatio:
		return colorize(value, text.FgGreen)
	case ratio >= degradedUpRatio:
		return colorize(value, text.FgYellow)
	default:
		return colorize(value, text.FgRed)
	}
}

func colorLatency(latencyMs float64, value string) string {
	switch {
	case latencyMs < fastLatencyMs:
		return colorize(value, text.FgGreen)
	case latencyMs < slowLatencyMs:
		return colorize(value, text.FgYellow)
	default:
		return colorize(value, text.FgRed)
	}
}

func formatGroupConnectivityState(group api.GroupStatus) string {
	if !group.ChecksConnectivity {
		return colorize("N/A", text.FgHiBlack)
	}
	switch group.Connectivity {
	case api.GroupStateAvailable:
		return colorize("UP", text.FgGreen)
	case api.GroupStateUnavailable:
		return colorize("DOWN", text.FgRed)
	case api.GroupStateChecking:
		return colorize("CHECKING", text.FgYellow)
	default:
		return string(group.Connectivity)
	}
}

func compactNetworks(mask uint8) string {
	switch mask {
	case 0:
		return "-"
	case 0b1111:
		return "all"
	case 0b0011:
		return "all tcp"
	case 0b1100:
		return "all udp"
	case 0b0101:
		return "all ipv4"
	case 0b1010:
		return "all ipv6"
	}
	parts := make([]string, 0, api.NetworkTypeCount)
	for index := range api.NetworkIndex(api.NetworkTypeCount) {
		if mask&(1<<index) != 0 {
			parts = append(parts, index.String())
		}
	}
	return strings.Join(parts, ",")
}

func compactNetworksShort(mask uint8) string {
	return strings.TrimPrefix(compactNetworks(mask), "all ")
}

func compactProtocol(proto string) string {
	if proto == "" {
		return "-"
	}
	parts := strings.Split(proto, " -> ")
	for i, part := range parts {
		parts[i] = shortenProtocolHop(part)
	}
	return strings.Join(parts, "→")
}

func shortenProtocolHop(hop string) string {
	name, suffix, hasSuffix := strings.Cut(hop, "(")
	switch name {
	case "shadowsocks":
		name = "ss"
	case "shadowsocksr":
		name = "ssr"
	case "hysteria2":
		name = "hy2"
	case "wireguard":
		name = "wg"
	}
	if hasSuffix {
		return name + "(" + suffix
	}
	return name
}

func nodeNetworks(status api.NodeStatus, selected api.NetworkValues[string]) (string, bool) {
	var support, selection uint8
	for network, state := range status.Support {
		// A failing network keeps its capability but serves nothing.
		if state == api.NetworkSupportConfirmed && !status.Failing[network] {
			support |= 1 << network
		}
		if status.ID != "" && selected[network] == status.ID {
			selection |= 1 << network
		}
	}
	base := compactNetworks(support)
	if selection == 0 {
		return base, false
	}
	selectionText := "*"
	if selection != support {
		parts := make([]string, 0, api.NetworkTypeCount)
		for index := range api.NetworkIndex(api.NetworkTypeCount) {
			if selection&(1<<index) != 0 {
				parts = append(parts, index.String()+"*")
			}
		}
		selectionText = strings.Join(parts, ",")
	}
	return colorSelected(base+"("+selectionText+")", true), true
}

func nodeNetworksClean(status api.NodeStatus, selected api.NetworkValues[string]) (string, bool) {
	var support, selection uint8
	for network, state := range status.Support {
		// A failing network keeps its capability but serves nothing.
		if state == api.NetworkSupportConfirmed && !status.Failing[network] {
			support |= 1 << network
		}
		if status.ID != "" && selected[network] == status.ID {
			selection |= 1 << network
		}
	}
	base := compactNetworksShort(support)
	if selection == 0 {
		return base, false
	}
	if selection == support {
		return colorSelected(base, true), true
	}
	selText := compactNetworksShort(selection) + "*"
	if support == 0 {
		return colorSelected(selText, true), true
	}
	return colorSelected(base+"("+selText+")", true), true
}

func emptyDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func formatAgoWithChecks(timestamp time.Time, checks int64) string {
	formatted := formatAgo(timestamp)
	if timestamp.IsZero() || checks <= 0 {
		return formatted
	}
	return fmt.Sprintf("%s (+%d chk)", formatted, checks)
}

func formatFailure(startedAt time.Time, duration time.Duration) string {
	return failureCell(startedAt, duration).String()
}

func formatIECBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := [...]string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	power := (bits.Len64(uint64(n)) - 1) / 10
	size := float64(n) / float64(uint64(1)<<(10*power))
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", size), "0"), ".") + " " + units[power]
}

func formatBytes(bytes uint64) string {
	if bytes == 0 {
		return "0"
	}
	if bytes < 1024 {
		return fmt.Sprint(bytes) + "B"
	}

	value := float64(bytes) / 1024
	unit := "K"
	for _, nextUnit := range []string{"M", "G", "T", "P", "E"} {
		if value < 1024 {
			break
		}
		value /= 1024
		unit = nextUnit
	}
	format := "%.2f"
	if value >= 100 {
		format = "%.0f"
	} else if value >= 10 {
		format = "%.1f"
	}
	return fmt.Sprintf(format, value) + unit
}

func formatBitRateParts(bytesPerSecond uint64) (string, string) {
	if bytesPerSecond == 0 {
		return "0", "bps"
	}
	value := float64(bytesPerSecond) * 8
	unit := "bps"
	for _, nextUnit := range []string{"Kbps", "Mbps", "Gbps", "Tbps", "Pbps", "Ebps"} {
		if value < 1000 {
			break
		}
		value /= 1000
		unit = nextUnit
	}
	format := "%.2f"
	if value >= 100 {
		format = "%.0f"
	} else if value >= 10 {
		format = "%.1f"
	}
	return fmt.Sprintf(format, value), unit
}

func trafficMaximum(values []uint64) uint64 {
	var maximum uint64
	for _, value := range values {
		maximum = max(maximum, value)
	}
	return maximum
}

func trafficAverage(values []uint64) uint64 {
	if len(values) == 0 {
		return 0
	}
	var high, low uint64
	for _, value := range values {
		var carry uint64
		low, carry = bits.Add64(low, value, 0)
		high += carry
	}
	average, _ := bits.Div64(high, low, uint64(len(values)))
	return average
}

var trafficSparklineGlyphs = []rune("▁▂▃▄▅▆▇█")

func trafficSpeedColor(bytesPerSecond uint64) text.Color {
	switch {
	case bytesPerSecond >= 100_000_000/8:
		return text.FgRed
	case bytesPerSecond >= 10_000_000/8:
		return text.FgYellow
	case bytesPerSecond > 0:
		return text.FgGreen
	default:
		return text.FgHiBlack
	}
}

func trafficSparkline(values []uint64, scale uint64, incomplete []bool) string {
	var line strings.Builder
	if padding := max(api.TrafficHistorySampleCount-len(values), 0); padding > 0 {
		line.WriteString(colorize(strings.Repeat(".", padding), text.FgHiBlack))
	}
	for i, value := range values {
		if i < len(incomplete) && incomplete[i] {
			line.WriteString(colorize(".", text.FgHiBlack))
			continue
		}
		level := 0
		if value > 0 && scale > 0 {
			level = 1 + int(float64(value)*6/float64(scale))
			level = min(level, 7)
		}
		line.WriteString(colorize(string(trafficSparklineGlyphs[level]), trafficSpeedColor(value)))
	}
	return line.String()
}
