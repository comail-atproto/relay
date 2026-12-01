// SPDX-License-Identifier: AGPL-3.0-or-later

package scheduler

import (
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
)

func TestNextCheckBackoffTable(t *testing.T) {
	driftCadence := 6 * time.Hour
	cases := []struct {
		name       string
		outcome    label.Outcome
		newAttempt int // attempt_count AFTER this evaluation
		wantDelay  time.Duration
	}{
		// transient ladder: 30s, 1m, 2m, 5m, 10m, 15m (cap), indexed by attempt
		{"transient attempt 1", label.OutcomeTransient, 1, 30 * time.Second},
		{"transient attempt 2", label.OutcomeTransient, 2, 1 * time.Minute},
		{"transient attempt 3", label.OutcomeTransient, 3, 2 * time.Minute},
		{"transient attempt 4", label.OutcomeTransient, 4, 5 * time.Minute},
		{"transient attempt 5", label.OutcomeTransient, 5, 10 * time.Minute},
		{"transient attempt 6", label.OutcomeTransient, 6, 15 * time.Minute},
		{"transient attempt 7 caps", label.OutcomeTransient, 7, 15 * time.Minute},
		{"transient attempt 99 caps", label.OutcomeTransient, 99, 15 * time.Minute},
		// action_required: steady 30m regardless of attempt
		{"action_required attempt 1", label.OutcomeActionRequired, 1, 30 * time.Minute},
		{"action_required attempt 50", label.OutcomeActionRequired, 50, 30 * time.Minute},
		// verified: drift cadence
		{"verified", label.OutcomeVerified, 0, driftCadence},
	}
	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := nextCheckAt(now, c.outcome, c.newAttempt, driftCadence)
			want := now.Add(c.wantDelay)
			if !got.Equal(want) {
				t.Errorf("nextCheckAt(%s, attempt=%d) = %v (delay %v), want %v (delay %v)",
					c.outcome, c.newAttempt, got, got.Sub(now), want, c.wantDelay)
			}
		})
	}
}

func TestNextCheckBackoffAttemptZeroTransient(t *testing.T) {
	// Defensive: attempt 0 should behave like the first rung, not panic/underflow.
	now := time.Now().UTC()
	got := nextCheckAt(now, label.OutcomeTransient, 0, time.Hour)
	if got.Before(now) {
		t.Errorf("nextCheckAt with attempt 0 returned a past time: %v", got)
	}
}
