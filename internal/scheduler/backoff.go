// SPDX-License-Identifier: AGPL-3.0-or-later

package scheduler

import (
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
)

// transientBackoff is indexed by attempt_count - 1 and capped at 15 minutes.
var transientBackoff = []time.Duration{
	30 * time.Second,
	1 * time.Minute,
	2 * time.Minute,
	5 * time.Minute,
	10 * time.Minute,
	15 * time.Minute, // cap
}

// actionRequiredBackoff retries failures requiring a member's DNS change,
// such as a conflicting _atproto record or SPF +all.
const actionRequiredBackoff = 30 * time.Minute

// nextCheckAt schedules verified rows at driftCadence, action-required failures
// at a fixed interval and other failures on the clamped transient retry ladder.
// newAttempt is the post-evaluation count; the first failure uses the first rung.
func nextCheckAt(now time.Time, outcome label.Outcome, newAttempt int, driftCadence time.Duration) time.Time {
	switch outcome {
	case label.OutcomeVerified:
		return now.Add(driftCadence)
	case label.OutcomeActionRequired:
		return now.Add(actionRequiredBackoff)
	default: // OutcomeTransient
		idx := newAttempt - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(transientBackoff) {
			idx = len(transientBackoff) - 1
		}
		return now.Add(transientBackoff[idx])
	}
}
