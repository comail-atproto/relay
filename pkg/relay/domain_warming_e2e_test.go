// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Integration proof (chainlink #933) that chains exactly what the send path
// does: WarmingLimitsForPolicy(domain.created_at) -> CheckBatchAndRecordSend.
// It demonstrates the load-bearing safety property end-to-end at the limiter
// boundary: a brand-new (cold) domain on an old, fully-warmed account is gated
// to its OWN day-1 warming curve, not the account's warmth.

import (
	"context"
	"testing"
	"time"
)

func TestDomainWarming_ColdDomainGatedToOwnCurve_OnWarmedAccount(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now().UTC()
	longAgo := now.AddDate(0, 0, -60) // account fully past the warming window

	// Account warming caps (old created_at) vs the cold domain's caps
	// (created today). Same member hourly/daily inputs; only age differs —
	// exactly the two WarmingLimitsForPolicy calls submission.go makes.
	warmHourly, _ := WarmingLimitsForPolicy(cfg, longAgo, now, 100, 1000, nil)
	coldHourly, coldDaily := WarmingLimitsForPolicy(cfg, now, now, 100, 1000, nil)
	if coldHourly >= warmHourly {
		t.Fatalf("precondition: cold hourly (%d) must be below warmed hourly (%d) — warming curve not reducing for a day-1 domain", coldHourly, warmHourly)
	}

	rl := NewRateLimiter(testRateLimitStore(t), RateLimiterConfig{
		DefaultHourlyLimit: 100, DefaultDailyLimit: 1000, GlobalPerMinute: 500,
	})
	ctx := context.Background()
	const did = "did:plc:warmedaccount"
	const coldDomain = "cold.example"

	// Send up to the cold domain's OWN hourly cap — allowed.
	if err := rl.CheckBatchAndRecordSend(ctx, did, coldDomain, coldHourly, coldHourly, coldDaily, 1000000, 1000000, now); err != nil {
		t.Fatalf("sending up to the cold domain's day-1 cap (%d) should pass: %v", coldHourly, err)
	}
	// One more send is gated — by the cold domain's curve, NOT the account.
	// The account ceiling (warmHourly=%d) is nowhere near hit, proving the
	// gate is the per-domain warming curve, not account warmth.
	if err := rl.CheckBatchAndRecordSend(ctx, did, coldDomain, 1, coldHourly, coldDaily, 1000000, 1000000, now); err == nil {
		t.Fatalf("a cold domain on a warmed account must be gated at its own cap of %d (account hourly cap is %d)", coldHourly, warmHourly)
	}
}
