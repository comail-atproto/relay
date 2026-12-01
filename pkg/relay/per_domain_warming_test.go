// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// PROTOTYPE (#929) per-domain warming gate — safety proofs.
// The load-bearing guarantee Scott asked for: a member's domains do NOT cap
// each other. Per-(DID,domain) counters make each domain's warming gate fully
// independent, while the per-account ceiling intentionally sums across domains.

import (
	"context"
	"testing"
	"time"
)

func newDomainRL(t *testing.T) *RateLimiter {
	t.Helper()
	return NewRateLimiter(testRateLimitStore(t), RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  1000,
		GlobalPerMinute:    500,
	})
}

// TestDomainWarming_DomainsAreIndependent is THE requirement: maxing one
// domain's per-domain warming cap leaves another domain's headroom fully
// intact. One domain can never cap another.
func TestDomainWarming_DomainsAreIndependent(t *testing.T) {
	rl := newDomainRL(t)
	ctx := context.Background()
	const did = "did:plc:multi"
	const hourlyCap, dailyCap = 5, 50

	// Fill domain A to its hourly cap.
	if err := rl.CheckBatchAndRecordSend(ctx, did, "a.example", 5, hourlyCap, dailyCap, 1000000, 1000000, time.Now().UTC()); err != nil {
		t.Fatalf("filling domain A to cap should pass: %v", err)
	}
	// Domain A is now exhausted for the hour.
	if err := rl.CheckBatchAndRecordSend(ctx, did, "a.example", 1, hourlyCap, dailyCap, 1000000, 1000000, time.Now().UTC()); err == nil {
		t.Fatal("domain A over its hourly cap should be rejected")
	}

	// Domain B (same account) must still have its FULL headroom — A's usage
	// must not have consumed any of B's per-domain allowance.
	if err := rl.CheckBatchAndRecordSend(ctx, did, "b.example", 5, hourlyCap, dailyCap, 1000000, 1000000, time.Now().UTC()); err != nil {
		t.Fatalf("domain B must be independent of domain A's usage, got: %v", err)
	}
}

// TestDomainWarming_EnforcesDomainCap pins that the per-domain gate actually
// rejects a cold domain past its (low) warming cap — the blast-radius control.
func TestDomainWarming_EnforcesDomainCap(t *testing.T) {
	rl := newDomainRL(t)
	ctx := context.Background()
	const did = "did:plc:cold"

	// A brand-new domain with a day-1 warming cap of 2/hr.
	if err := rl.CheckBatchAndRecordSend(ctx, did, "cold.example", 2, 2, 10, 1000000, 1000000, time.Now().UTC()); err != nil {
		t.Fatalf("first 2 within day-1 cap should pass: %v", err)
	}
	err := rl.CheckBatchAndRecordSend(ctx, did, "cold.example", 1, 2, 10, 1000000, 1000000, time.Now().UTC())
	if err == nil {
		t.Fatal("3rd send on a 2/hr domain should be rejected")
	}
	rle, ok := err.(*RateLimitError)
	if !ok || rle.LimitType != "domain_hourly" {
		t.Errorf("expected domain_hourly RateLimitError, got %T %v", err, err)
	}
}

// TestDomainWarming_CheckIsAdvisoryNoRecord pins that the check-only advisory
// gate does not consume budget — it reflects recorded counts but never writes.
func TestDomainWarming_CheckIsAdvisoryNoRecord(t *testing.T) {
	rl := newDomainRL(t)
	ctx := context.Background()
	const did = "did:plc:advisory"

	// Advisory check many times under cap — must not itself record.
	for i := 0; i < 10; i++ {
		if err := rl.CheckDomainWarming(ctx, did, "adv.example", 2, 10); err != nil {
			t.Fatalf("advisory check #%d should pass (no recording): %v", i, err)
		}
	}
	// Now actually record up to cap; advisory must then reject.
	if err := rl.CheckBatchAndRecordSend(ctx, did, "adv.example", 2, 2, 10, 1000000, 1000000, time.Now().UTC()); err != nil {
		t.Fatalf("recording 2 should pass: %v", err)
	}
	if err := rl.CheckDomainWarming(ctx, did, "adv.example", 2, 10); err == nil {
		t.Fatal("advisory check should reject once the domain hourly cap is reached")
	}
}

// TestDomainWarming_AccountCeilingHoldsAcrossDomains pins that the per-account
// ceiling (per-DID) intentionally sums across domains — this is the
// "limits apply account-wide" requirement, distinct from the per-domain gate.
func TestDomainWarming_AccountCeilingHoldsAcrossDomains(t *testing.T) {
	rl := newDomainRL(t)
	ctx := context.Background()
	const did = "did:plc:acct"
	const acctHourly, acctDaily = 5, 50

	// Domain A sends 3 (account counter -> 3).
	if err := rl.CheckBatchAndRecordSend(ctx, did, "a.example", 3, 1000000, 1000000, acctHourly, acctDaily, time.Now().UTC()); err != nil {
		t.Fatalf("account send of 3 should pass: %v", err)
	}
	// Domain B sends 3 (account counter would be 6 > 5) -> rejected at the
	// ACCOUNT ceiling even though domain B's own per-domain budget is fresh.
	if err := rl.CheckBatchAndRecordSend(ctx, did, "b.example", 3, 1000000, 1000000, acctHourly, acctDaily, time.Now().UTC()); err == nil {
		t.Fatal("account ceiling must sum across domains and reject the 6th send")
	}
}
