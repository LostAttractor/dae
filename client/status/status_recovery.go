package status

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/terminaltext"
)

func formatRetryCountdown(d time.Duration) string {
	if d <= 0 {
		return "0.0s"
	}
	secs := d.Seconds()
	if secs < 10 {
		return fmt.Sprintf("%.1fs", secs)
	}
	if secs < 59.5 {
		return fmt.Sprintf("%ds", int(math.Round(secs)))
	}
	return formatUptime(d.Round(time.Second))
}

func formatRecoveryCompact(r api.RecoverySnapshot, now time.Time) string {
	switch r.Phase {
	case api.RecoveryCleanup:
		return "cleanup"
	case api.RecoveryWaitingDependency:
		return "waiting parent"
	case api.RecoveryBackoff:
		if r.RetryAt.IsZero() {
			return "retry ?"
		}
		countdown := formatRetryCountdown(r.RetryAt.Sub(now))
		switch r.Action {
		case "replenish":
			return "replenish " + countdown
		case "verify":
			return "recheck " + countdown
		default:
			return fmt.Sprintf("retry #%d, %s", r.Attempt+1, countdown)
		}
	case api.RecoveryConnecting:
		if r.Action == "replenish" {
			return fmt.Sprintf("replenishing #%d", r.Attempt)
		}
		if r.Executor == "library_managed" {
			return "reconnecting"
		}
		return fmt.Sprintf("connecting #%d", r.Attempt)
	case api.RecoveryQueued:
		if r.BlockedBy == "failure_confirmation" {
			return "recheck queued"
		}
		if r.BlockedBy == "connectivity_slot" {
			if r.Action == "verify" {
				return "check queued"
			}
			return "slot queued"
		}
		return "queued"
	case api.RecoveryVerifying:
		return "verifying"
	case api.RecoveryBlocked:
		return "blocked: " + r.BlockedBy
	case api.RecoveryReady:
		if r.Verification == "disabled" {
			return "ready (no verify)"
		}
		return "ready"
	case api.RecoveryStopped:
		return "stopped"
	default:
		return "-"
	}
}

func formatRecovery(r api.RecoverySnapshot, now time.Time) string {
	switch r.Phase {
	case api.RecoveryCleanup:
		return "cleaning up previous connection"
	case api.RecoveryWaitingDependency:
		return "waiting for parent connection"
	case api.RecoveryBackoff:
		if r.RetryAt.IsZero() {
			return "retry time unknown"
		}
		action := fmt.Sprintf("retry #%d", r.Attempt+1)
		switch r.Action {
		case "replenish":
			action = "replenish capacity"
		case "verify":
			action = "recheck"
		}
		return fmt.Sprintf("%s in %s", action, formatRetryCountdown(r.RetryAt.Sub(now)))
	case api.RecoveryConnecting:
		if r.Action == "replenish" {
			return fmt.Sprintf("replenishing capacity #%d", r.Attempt)
		}
		if r.Executor == "library_managed" {
			return "protocol reconnecting (time unknown)"
		}
		return fmt.Sprintf("connecting #%d", r.Attempt)
	case api.RecoveryQueued:
		if r.BlockedBy == "failure_confirmation" {
			return "recheck queued"
		}
		if r.BlockedBy == "connectivity_slot" {
			if r.Action == "verify" {
				return "queued for check slot"
			}
			return "queued for connection slot"
		}
		return "recovery queued"
	case api.RecoveryVerifying:
		return "verifying connectivity"
	case api.RecoveryBlocked:
		return "blocked: " + r.BlockedBy + "; check configuration"
	case api.RecoveryReady:
		if r.Verification == "disabled" {
			return "ready (verification disabled)"
		}
		return "ready"
	case api.RecoveryStopped:
		return "stopped"
	default:
		return "-"
	}
}

func formatRecoveryFailure(f *api.FailureSnapshot) string {
	if f == nil {
		return "-"
	}
	parts := []string{string(f.Layer), string(f.Scope), string(f.Reason)}
	if f.Code != "" {
		parts = append(parts, f.Code)
	}
	summary := strings.Join(parts, "/")
	if f.Message != "" {
		summary += ": " + terminaltext.Compact(f.Message)
	}
	return summary
}
