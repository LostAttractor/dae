// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"fmt"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
)

func formatConnCounts(value api.PathStats) string {
	return fmt.Sprintf("%d/%d", value.ActiveConnections, value.TotalConnections)
}

func formatShare(value, total float64) string {
	if total <= 0 {
		return "-"
	}
	return formatRatio(value / total)
}

func formatInlineShare(value, total float64) string {
	if value <= 0 || total <= 0 {
		return ""
	}
	pct := value * 100 / total
	switch {
	case pct < 0.05:
		return " (<0.1%)"
	case pct < 10:
		return fmt.Sprintf(" (%.1f%%)", pct)
	default:
		return fmt.Sprintf(" (%.0f%%)", pct)
	}
}

func connectionShare(value, total api.PathStats) string {
	if total.ActiveConnections == 0 && total.TotalConnections == 0 {
		return ""
	}
	return " (" + formatShare(float64(value.ActiveConnections), float64(total.ActiveConnections)) + "/" +
		formatShare(float64(value.TotalConnections), float64(total.TotalConnections)) + ")"
}

func formatOptionalShare(value, total api.PathStats) string {
	if value.ActiveConnections == 0 && value.TotalConnections == 0 {
		return ""
	}
	return connectionShare(value, total)
}

func availabilityCell(ratio float64, failed, total int64) clitable.Cell {
	if total == 0 {
		return clitable.Parts(formatRatio(ratio))
	}
	return clitable.Parts(formatRatio(ratio), " (", fmt.Sprint(failed), "/", fmt.Sprintf("%d)", total))
}

func failureCell(startedAt time.Time, duration time.Duration) clitable.Cell {
	if startedAt.IsZero() {
		return clitable.Parts("-")
	}
	return clitable.Parts(formatAgo(startedAt), " / ", failureDuration(duration))
}

func failureDuration(duration time.Duration) string {
	if duration <= 0 {
		return "0s"
	}
	return formatUptime(duration)
}
