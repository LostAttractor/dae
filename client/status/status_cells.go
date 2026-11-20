// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"fmt"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
)

func formatConnCounts(value api.PathStats) clitable.Cell {
	return clitable.Slash(fmt.Sprint(value.ActiveConnections), fmt.Sprint(value.TotalConnections))
}

func connCountsWithShareCell(value, total api.PathStats, includeShare bool) clitable.Cell {
	cell := formatConnCounts(value)
	if !includeShare || (value.ActiveConnections == 0 && value.TotalConnections == 0) ||
		(total.ActiveConnections == 0 && total.TotalConnections == 0) {
		return cell
	}
	return cell.WithParen(
		formatShare(float64(value.ActiveConnections), float64(total.ActiveConnections)),
		"/",
		formatShare(float64(value.TotalConnections), float64(total.TotalConnections)),
	)
}

func formatShare(value, total float64) string {
	if total <= 0 {
		return "-"
	}
	return formatRatio(value / total)
}

func formatInlineShareValue(value, total float64) string {
	if value <= 0 || total <= 0 {
		return ""
	}
	pct := value * 100 / total
	switch {
	case pct < 0.05:
		return "<0.1%"
	case pct < 10:
		return fmt.Sprintf("%.1f%%", pct)
	default:
		return fmt.Sprintf("%.0f%%", pct)
	}
}

func formatOptionalShare(value, total api.PathStats) string {
	if (value.ActiveConnections == 0 && value.TotalConnections == 0) ||
		(total.ActiveConnections == 0 && total.TotalConnections == 0) {
		return ""
	}
	return " (" + formatShare(float64(value.ActiveConnections), float64(total.ActiveConnections)) + "/" +
		formatShare(float64(value.TotalConnections), float64(total.TotalConnections)) + ")"
}

func failureDuration(duration time.Duration) string {
	if duration <= 0 {
		return "0s"
	}
	return formatUptime(duration)
}
