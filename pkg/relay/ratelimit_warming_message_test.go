// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"strings"
	"testing"
	"time"
)

// The 429 a sender sees on a per-domain warming reject must explain the
// warming ramp, not the opaque "domain_hourly limit 2" that confused the
// locale.at sender (chainlink #1219). Non-warming rejects keep the technical
// form (some tooling parses it).
func TestRateLimitError_WarmingAwareMessage(t *testing.T) {
	tests := []struct {
		name        string
		err         RateLimitError
		wantWarming bool // expect the friendly warming copy
		wantSubstrs []string
	}{
		{
			name:        "domain hourly warming reject → friendly copy",
			err:         RateLimitError{LimitType: "domain_hourly", Limit: 2, Current: 2, Tier: TierWarming},
			wantWarming: true,
			wantSubstrs: []string{"warming up", "2 emails/hour", "two weeks", "comail.at/account"},
		},
		{
			name:        "domain daily ramping reject → friendly copy, per-day",
			err:         RateLimitError{LimitType: "domain_daily", Limit: 50, Current: 50, Tier: TierRamping},
			wantWarming: true,
			wantSubstrs: []string{"warming up", "50 emails/day"},
		},
		{
			name:        "account hourly reject → technical form (not a domain gate)",
			err:         RateLimitError{LimitType: "hourly", Limit: 100, Current: 100, Tier: TierWarmed},
			wantWarming: false,
			wantSubstrs: []string{"rate limit exceeded", "hourly limit 100"},
		},
		{
			name:        "domain reject but already warmed → technical form (no warming to explain)",
			err:         RateLimitError{LimitType: "domain_hourly", Limit: 100, Current: 100, Tier: TierWarmed},
			wantWarming: false,
			wantSubstrs: []string{"rate limit exceeded", "domain_hourly limit 100"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.err.Error()
			isWarming := strings.Contains(got, "warming up")
			if isWarming != tt.wantWarming {
				t.Fatalf("warming-copy = %v, want %v; msg=%q", isWarming, tt.wantWarming, got)
			}
			for _, s := range tt.wantSubstrs {
				if !strings.Contains(got, s) {
					t.Errorf("message missing %q; got %q", s, got)
				}
			}
		})
	}
}

// retry_after stays machine-parseable in the warming form too.
func TestRateLimitError_WarmingMessageKeepsRetryAfter(t *testing.T) {
	when := time.Date(2026, 6, 30, 15, 0, 0, 0, time.UTC)
	e := RateLimitError{LimitType: "domain_hourly", Limit: 2, Current: 2, Tier: TierWarming, RetryAfter: when}
	got := e.Error()
	if !strings.Contains(got, "retry_after="+when.Format(time.RFC3339)) {
		t.Errorf("warming message dropped retry_after token; got %q", got)
	}
}
