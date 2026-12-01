// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func testRateLimitStore(t *testing.T) *relaystore.Store {
	t.Helper()
	s, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestRateLimiterAllowsUnderLimit(t *testing.T) {
	store := testRateLimitStore(t)
	rl := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  1000,
		GlobalPerMinute:    500,
	})

	ctx := context.Background()
	err := rl.Check(ctx, "did:plc:test", "", 100, 1000)
	if err != nil {
		t.Fatalf("first check should pass: %v", err)
	}
}

func TestRateLimiterHourlyLimit(t *testing.T) {
	store := testRateLimitStore(t)
	rl := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 3,
		DefaultDailyLimit:  1000,
		GlobalPerMinute:    500,
	})

	ctx := context.Background()
	did := "did:plc:hourly"

	// First 3 should pass
	for i := 0; i < 3; i++ {
		if err := rl.Check(ctx, did, "", 3, 1000); err != nil {
			t.Fatalf("check %d should pass: %v", i, err)
		}
		if err := rl.CheckBatchAndRecordSend(ctx, did, "rate.example", 1, 1000000, 1000000, 1000000, 1000000, time.Now().UTC()); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}

	// 4th should be rejected
	err := rl.Check(ctx, did, "", 3, 1000)
	if err == nil {
		t.Fatal("4th check should fail (hourly limit)")
	}
	if _, ok := err.(*RateLimitError); !ok {
		t.Fatalf("expected RateLimitError, got %T: %v", err, err)
	}
}

func TestRateLimiterDailyLimit(t *testing.T) {
	store := testRateLimitStore(t)
	rl := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  3,
		GlobalPerMinute:    500,
	})

	ctx := context.Background()
	did := "did:plc:daily"

	for i := 0; i < 3; i++ {
		if err := rl.Check(ctx, did, "", 100, 3); err != nil {
			t.Fatalf("check %d should pass: %v", i, err)
		}
		if err := rl.CheckBatchAndRecordSend(ctx, did, "rate.example", 1, 1000000, 1000000, 1000000, 1000000, time.Now().UTC()); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}

	err := rl.Check(ctx, did, "", 100, 3)
	if err == nil {
		t.Fatal("4th check should fail (daily limit)")
	}
}

func TestRateLimiterGlobalLimit(t *testing.T) {
	store := testRateLimitStore(t)
	rl := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  1000,
		GlobalPerMinute:    2,
	})

	ctx := context.Background()

	// Use different DIDs to avoid per-member limits
	for i := 0; i < 2; i++ {
		did := "did:plc:global" + string(rune('a'+i))
		if err := rl.CheckBatchAndRecordSend(ctx, did, "rate.example", 1, 1000000, 1000000, 1000000, 1000000, time.Now().UTC()); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}

	// 3rd from any DID should be rejected by global limit
	err := rl.Check(ctx, "did:plc:globalc", "", 100, 1000)
	if err == nil {
		t.Fatal("3rd check should fail (global limit)")
	}
}

func TestRateLimiterUsesPerMemberLimits(t *testing.T) {
	store := testRateLimitStore(t)
	rl := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  1000,
		GlobalPerMinute:    500,
	})

	ctx := context.Background()
	did := "did:plc:custom"

	// Custom limits: 2/hr, 5/day
	for i := 0; i < 2; i++ {
		if err := rl.Check(ctx, did, "", 2, 5); err != nil {
			t.Fatalf("check %d: %v", i, err)
		}
		if err := rl.CheckBatchAndRecordSend(ctx, did, "rate.example", 1, 1000000, 1000000, 1000000, 1000000, time.Now().UTC()); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}

	err := rl.Check(ctx, did, "", 2, 5)
	if err == nil {
		t.Fatal("should fail with custom hourly limit of 2")
	}
}

func TestRateLimitErrorMessage(t *testing.T) {
	err := &RateLimitError{
		LimitType: "hourly",
		Limit:     100,
		Current:   100,
	}

	msg := err.Error()
	if msg == "" {
		t.Fatal("error message is empty")
	}

	// Should contain limit info
	if !strings.Contains(msg, "hourly") {
		t.Errorf("error should mention limit type: %q", msg)
	}
}

func TestRateLimiterCheckBatchWithinBudget(t *testing.T) {
	store := testRateLimitStore(t)
	rl := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  1000,
		GlobalPerMinute:    500,
	})

	ctx := context.Background()

	// Batch of 5 should pass when limit is 100
	if err := rl.CheckBatchAndRecordSend(ctx, "did:plc:batch", "rate.example", 5, 1000000, 1000000, 100, 1000, time.Now().UTC()); err != nil {
		t.Fatalf("batch of 5 should pass: %v", err)
	}
}

func TestRateLimiterCheckBatchExceedsHourly(t *testing.T) {
	store := testRateLimitStore(t)
	rl := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 10,
		DefaultDailyLimit:  1000,
		GlobalPerMinute:    500,
	})

	ctx := context.Background()
	did := "did:plc:batch-hourly"

	// Record 8 sends
	for i := 0; i < 8; i++ {
		if err := rl.CheckBatchAndRecordSend(ctx, did, "rate.example", 1, 1000000, 1000000, 1000000, 1000000, time.Now().UTC()); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}

	// Batch of 3 should fail: 8 + 3 = 11 > 10
	err := rl.CheckBatchAndRecordSend(ctx, did, "rate.example", 3, 1000000, 1000000, 10, 1000, time.Now().UTC())
	if err == nil {
		t.Fatal("batch of 3 should fail (8+3 > 10 hourly)")
	}
	rle, ok := err.(*RateLimitError)
	if !ok {
		t.Fatalf("expected RateLimitError, got %T", err)
	}
	if rle.LimitType != "hourly" {
		t.Errorf("limit type = %q, want 'hourly'", rle.LimitType)
	}

	// Batch of 2 should pass: 8 + 2 = 10 <= 10
	if err := rl.CheckBatchAndRecordSend(ctx, did, "rate.example", 2, 1000000, 1000000, 10, 1000, time.Now().UTC()); err != nil {
		t.Fatalf("batch of 2 should pass (8+2=10): %v", err)
	}
}

func TestRateLimiterCheckBatchExceedsDaily(t *testing.T) {
	store := testRateLimitStore(t)
	rl := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  5,
		GlobalPerMinute:    500,
	})

	ctx := context.Background()
	did := "did:plc:batch-daily"

	// Record 4 sends
	for i := 0; i < 4; i++ {
		if err := rl.CheckBatchAndRecordSend(ctx, did, "rate.example", 1, 1000000, 1000000, 1000000, 1000000, time.Now().UTC()); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}

	// Batch of 2 should fail: 4 + 2 = 6 > 5
	err := rl.CheckBatchAndRecordSend(ctx, did, "rate.example", 2, 1000000, 1000000, 100, 5, time.Now().UTC())
	if err == nil {
		t.Fatal("batch of 2 should fail (4+2 > 5 daily)")
	}
}

func TestRateLimiterCheckBatchExceedsGlobal(t *testing.T) {
	store := testRateLimitStore(t)
	rl := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  1000,
		GlobalPerMinute:    3,
	})

	ctx := context.Background()

	// Record 2 sends from different DIDs
	rl.CheckBatchAndRecordSend(ctx, "did:plc:globala", "rate.example", 1, 1000000, 1000000, 1000000, 1000000, time.Now().UTC())
	rl.CheckBatchAndRecordSend(ctx, "did:plc:globalb", "rate.example", 1, 1000000, 1000000, 1000000, 1000000, time.Now().UTC())

	// Batch of 2 should fail: 2 + 2 = 4 > 3
	err := rl.CheckBatchAndRecordSend(ctx, "did:plc:globalc", "rate.example", 2, 1000000, 1000000, 100, 1000, time.Now().UTC())
	if err == nil {
		t.Fatal("batch of 2 should fail (2+2 > 3 global)")
	}
}

func TestRateLimiterCheckBatchMultiRecipientBypassPrevented(t *testing.T) {
	// This test verifies the specific attack: a member with a 10/hr warming
	// limit sends to 50 recipients in one SMTP transaction.
	store := testRateLimitStore(t)
	rl := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  1000,
		GlobalPerMinute:    500,
	})

	ctx := context.Background()
	did := "did:plc:attacker"

	// Warming limit is 10/hr. Batch of 50 should be rejected.
	err := rl.CheckBatchAndRecordSend(ctx, did, "rate.example", 50, 1000000, 1000000, 10, 100, time.Now().UTC())
	if err == nil {
		t.Fatal("batch of 50 should fail against 10/hr warming limit")
	}
}

func TestRateLimiterCleanup(t *testing.T) {
	store := testRateLimitStore(t)
	rl := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  1000,
		GlobalPerMinute:    500,
	})

	ctx := context.Background()

	// Record some sends
	for i := 0; i < 5; i++ {
		rl.CheckBatchAndRecordSend(ctx, "did:plc:cleanup", "rate.example", 1, 1000000, 1000000, 1000000, 1000000, time.Now().UTC())
	}

	// Cleanup should not error
	cutoff := time.Now().UTC().Add(-24 * time.Hour)
	deleted, err := rl.Cleanup(ctx, cutoff)
	if err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	// Nothing old to clean up — all just created
	if deleted != 0 {
		t.Errorf("deleted = %d, want 0 (nothing old)", deleted)
	}
}

func TestRateLimitErrorMessageIncludesTier(t *testing.T) {
	cases := []struct {
		name        string
		tier        string
		wantSubstr  string
		wantExclude string
	}{
		{"warming tier surfaces in message", TierWarming, "tier=warming", ""},
		{"ramping tier surfaces in message", TierRamping, "tier=ramping", ""},
		{"warmed tier omits tier suffix", TierWarmed, "hourly limit 5", "tier="},
		{"empty tier omits tier suffix", "", "hourly limit 5", "tier="},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := &RateLimitError{LimitType: "hourly", Limit: 5, Current: 5, Tier: tc.tier}
			got := e.Error()
			if !strings.Contains(got, tc.wantSubstr) {
				t.Errorf("Error() = %q, want substring %q", got, tc.wantSubstr)
			}
			if tc.wantExclude != "" && strings.Contains(got, tc.wantExclude) {
				t.Errorf("Error() = %q, should not contain %q", got, tc.wantExclude)
			}
		})
	}
}

func TestRateLimitErrorMessageIncludesRetryAfter(t *testing.T) {
	cases := []struct {
		name       string
		err        RateLimitError
		wantSubstr string
	}{
		{
			"hourly with retry hint",
			RateLimitError{LimitType: "hourly", Limit: 5, Current: 5, Tier: TierWarming, RetryAfter: time.Date(2026, 4, 20, 15, 0, 0, 0, time.UTC)},
			"retry_after=2026-04-20T15:00:00Z",
		},
		{
			"daily with retry hint",
			RateLimitError{LimitType: "daily", Limit: 20, Current: 20, RetryAfter: time.Date(2026, 4, 21, 0, 0, 0, 0, time.UTC)},
			"retry_after=2026-04-21T00:00:00Z",
		},
		{
			"global with retry hint",
			RateLimitError{LimitType: "global", Limit: 500, Current: 500, RetryAfter: time.Date(2026, 4, 20, 14, 31, 0, 0, time.UTC)},
			"retry_after=2026-04-20T14:31:00Z",
		},
		{
			"omitted when zero",
			RateLimitError{LimitType: "hourly", Limit: 5, Current: 5},
			"",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.err.Error()
			if tc.wantSubstr != "" {
				if !strings.Contains(got, tc.wantSubstr) {
					t.Errorf("Error() = %q, want substring %q", got, tc.wantSubstr)
				}
			} else {
				if strings.Contains(got, "retry_after=") {
					t.Errorf("Error() = %q, should not contain retry_after when unset", got)
				}
			}
		})
	}
}

func TestRateLimiter_HourlyRejectionStampsNextHourBoundary(t *testing.T) {
	store := testRateLimitStore(t)
	rl := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 1,
		DefaultDailyLimit:  100,
		GlobalPerMinute:    500,
	})
	ctx := context.Background()
	did := "did:plc:retryafter1"

	// Saturate the hourly window.
	if err := rl.CheckBatchAndRecordSend(ctx, did, "rate.example", 1, 1000000, 1000000, 1, 100, time.Now().UTC()); err != nil {
		t.Fatalf("first send should succeed: %v", err)
	}
	// Second check hits the hourly cap — the error must carry a
	// RetryAfter pinned to the next top-of-hour boundary.
	before := time.Now().UTC()
	err := rl.Check(ctx, did, "", 1, 100)
	if err == nil {
		t.Fatal("expected rate limit error on second send")
	}
	rle, ok := err.(*RateLimitError)
	if !ok {
		t.Fatalf("error type = %T, want *RateLimitError", err)
	}
	if rle.LimitType != "hourly" {
		t.Fatalf("limit type = %q, want hourly", rle.LimitType)
	}
	// Next boundary is between [before..next-hour] and no later than an
	// hour after `before`. Exact equality would be flaky across minute
	// rollovers; a range is the right assertion shape.
	nextHour := before.Truncate(time.Hour).Add(time.Hour)
	if !rle.RetryAfter.Equal(nextHour) {
		t.Errorf("RetryAfter = %v, want %v (next top-of-hour boundary)", rle.RetryAfter, nextHour)
	}
}

func TestRateLimiterGlobalBudgetAfterRejectionAndMinuteRollover(t *testing.T) {
	store := testRateLimitStore(t)
	synctest.Test(t, func(t *testing.T) {
		rl := NewRateLimiter(store, RateLimiterConfig{GlobalPerMinute: 5})
		at := time.Now().UTC()
		for _, domainDaily := range []int{1, 10} {
			accountDaily := 10
			want := "domain_daily"
			if domainDaily == 10 {
				accountDaily = 1
				want = "daily"
			}
			err := rl.CheckBatchAndRecordSend(t.Context(), "did:plc:rejected", "a.example", 2, 10, domainDaily, 10, accountDaily, at)
			rle, ok := err.(*RateLimitError)
			if !ok || rle.LimitType != want {
				t.Fatalf("rejection = %v, want %s", err, want)
			}
		}
		if err := rl.CheckBatchAndRecordSend(t.Context(), "did:plc:accepted", "b.example", 5, 10, 10, 10, 10, at); err != nil {
			t.Fatalf("rejection consumed global budget: %v", err)
		}
		for _, domainHourly := range []int{5, 10} {
			want := "domain_hourly"
			if domainHourly == 10 {
				want = "domain_daily"
			}
			err := rl.CheckBatchAndRecordSend(t.Context(), "did:plc:accepted", "b.example", 1, domainHourly, 5, 10, 10, at)
			rle, ok := err.(*RateLimitError)
			if !ok || rle.LimitType != want {
				t.Fatalf("full domain and global rejection = %v, want %s", err, want)
			}
		}
		time.Sleep(time.Minute)
		if err := rl.CheckBatchAndRecordSend(t.Context(), "did:plc:nextminute", "c.example", 5, 10, 10, 10, 10, time.Now()); err != nil {
			t.Fatalf("new minute did not restore global budget: %v", err)
		}
		err := rl.CheckBatchAndRecordSend(t.Context(), "did:plc:overflow", "d.example", 1, 10, 10, 10, 10, time.Now())
		rle, ok := err.(*RateLimitError)
		if !ok || rle.LimitType != "global" || rle.Current != 5 {
			t.Errorf("rejection = %v, want exhausted global budget of 5", err)
		}
	})
}

func TestRefundSendDoesNotChangeNewGlobalMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := testRateLimitStore(t)
		rl := NewRateLimiter(store, RateLimiterConfig{GlobalPerMinute: 10})
		old := time.Now().UTC()
		if err := rl.CheckBatchAndRecordSend(t.Context(), "did:plc:test", "rate.example", 2, 10, 10, 10, 10, old); err != nil {
			t.Fatal(err)
		}
		if err := rl.RefundSend(t.Context(), "did:plc:test", "rate.example", old); err != nil {
			t.Fatal(err)
		}
		if rl.globalCount != 1 {
			t.Fatalf("same-minute global count=%d, want 1", rl.globalCount)
		}
		time.Sleep(time.Minute)
		if err := rl.CheckBatchAndRecordSend(t.Context(), "did:plc:test", "rate.example", 1, 10, 10, 10, 10, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if err := rl.RefundSend(t.Context(), "did:plc:test", "rate.example", old); err != nil {
			t.Fatal(err)
		}
		if rl.globalCount != 1 {
			t.Fatalf("new-minute global count=%d, want 1", rl.globalCount)
		}
	})
}

func TestInboxPDSSendsUseOnlyTheirOwnSafetyBudget(t *testing.T) {
	store := relaystoretest.NewWithPIIKey(t, relaystore.PIIKey(bytes.Repeat([]byte{7}, 32)))
	limiter := NewRateLimiter(store, RateLimiterConfig{GlobalPerMinute: 4})
	ctx := t.Context()
	now := time.Now().UTC()
	rcpts := []string{"to@example.test"}
	for _, actor := range []string{"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"} {
		if err := limiter.CheckBatchAndRecordSend(ctx, actor, "comail.at", 1, 1, 1, 1, 1, now); err != nil {
			t.Fatal(err)
		}
		if _, err := store.PreparePDSAccounting(ctx, actor, "first", 1, rcpts); err != nil {
			t.Fatal(err)
		}
		if err := limiter.RecordInboxPDSSend(ctx, actor, "first", rcpts, 4, 4, 4, 4, now); err != nil {
			t.Fatal(err)
		}
		count, err := store.GetRateCount(ctx, actor, relaystore.WindowHourly, now.Truncate(time.Hour))
		if err != nil || count != 1 {
			t.Fatalf("hosted send changed product usage: %d, %v", count, err)
		}
	}
	actor := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := store.PreparePDSAccounting(ctx, actor, "second", 1, rcpts); err != nil {
		t.Fatal(err)
	}
	var limit *RateLimitError
	if err := limiter.RecordInboxPDSSend(ctx, actor, "second", rcpts, 4, 4, 4, 4, now); !errors.As(err, &limit) || limit.LimitType != "global" {
		t.Fatalf("global budget: %v", err)
	}
}
