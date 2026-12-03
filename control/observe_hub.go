// SPDX-License-Identifier: AGPL-3.0-only

package control

import "time"

type discardedFlowHistory struct {
	earliestStart time.Time
	latestEnd     time.Time
}
