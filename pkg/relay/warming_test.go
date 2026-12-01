// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"testing"
	"time"
)

func TestDefaultWarmingConfig(t *testing.T) {
	cfg := DefaultWarmingConfig()
	if cfg.WarmingPeriod != 7*24*time.Hour {
		t.Errorf("WarmingPeriod = %v, want 7 days", cfg.WarmingPeriod)
	}
	if cfg.WarmingHourly != 2 {
		t.Errorf("WarmingHourly = %d, want 2", cfg.WarmingHourly)
	}
	if cfg.WarmingDaily != 10 {
		t.Errorf("WarmingDaily = %d, want 10", cfg.WarmingDaily)
	}
	if cfg.RampingPeriod != 14*24*time.Hour {
		t.Errorf("RampingPeriod = %v, want 14 days", cfg.RampingPeriod)
	}
	if cfg.RampingHourly != 10 {
		t.Errorf("RampingHourly = %d, want 10", cfg.RampingHourly)
	}
	if cfg.RampingDaily != 50 {
		t.Errorf("RampingDaily = %d, want 50", cfg.RampingDaily)
	}
}

// --- MemberTier ---

func TestMemberTier_WarmingWhenJustCreated(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now()
	if got := MemberTier(cfg, now.Add(-1*time.Hour), now); got != TierWarming {
		t.Errorf("1h old member tier = %q, want %q", got, TierWarming)
	}
}

func TestMemberTier_WarmingAtExactBoundary(t *testing.T) {
	// Just shy of 7 days is still warming (age < period).
	cfg := DefaultWarmingConfig()
	now := time.Now()
	created := now.Add(-cfg.WarmingPeriod + time.Second)
	if got := MemberTier(cfg, created, now); got != TierWarming {
		t.Errorf("just-under-7d tier = %q, want %q", got, TierWarming)
	}
}

func TestMemberTier_RampingJustPastWarming(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now()
	created := now.Add(-cfg.WarmingPeriod - time.Second)
	if got := MemberTier(cfg, created, now); got != TierRamping {
		t.Errorf("just-past-7d tier = %q, want %q", got, TierRamping)
	}
}

func TestMemberTier_RampingMiddle(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now()
	created := now.Add(-10 * 24 * time.Hour)
	if got := MemberTier(cfg, created, now); got != TierRamping {
		t.Errorf("10d old tier = %q, want %q", got, TierRamping)
	}
}

func TestMemberTier_WarmedPastRamping(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now()
	created := now.Add(-cfg.RampingPeriod - time.Second)
	if got := MemberTier(cfg, created, now); got != TierWarmed {
		t.Errorf("just-past-14d tier = %q, want %q", got, TierWarmed)
	}
}

func TestMemberTier_ClockSkewFutureDatedCollapsesToWarming(t *testing.T) {
	// A future CreatedAt (clock skew or malicious import) must not let a
	// member skip warming. Collapse to warming is the safe default.
	cfg := DefaultWarmingConfig()
	now := time.Now()
	if got := MemberTier(cfg, now.Add(24*time.Hour), now); got != TierWarming {
		t.Errorf("future-dated tier = %q, want %q", got, TierWarming)
	}
}

// --- TierCaps ---

func TestTierCaps_Warming(t *testing.T) {
	cfg := DefaultWarmingConfig()
	h, d := TierCaps(cfg, TierWarming)
	if h != 2 || d != 10 {
		t.Errorf("TierCaps(warming) = (%d,%d), want (2,10)", h, d)
	}
}

func TestTierCaps_Ramping(t *testing.T) {
	cfg := DefaultWarmingConfig()
	h, d := TierCaps(cfg, TierRamping)
	if h != 10 || d != 50 {
		t.Errorf("TierCaps(ramping) = (%d,%d), want (10,50)", h, d)
	}
}

func TestTierCaps_WarmedIsZero(t *testing.T) {
	// Warmed tier has no tier-imposed cap — caller uses member's own limits.
	cfg := DefaultWarmingConfig()
	h, d := TierCaps(cfg, TierWarmed)
	if h != 0 || d != 0 {
		t.Errorf("TierCaps(warmed) = (%d,%d), want (0,0)", h, d)
	}
}

// --- WarmingLimits (integration of tier + min-compose) ---

func TestWarmingLimits_NewMember_CapsToWarmingTier(t *testing.T) {
	cfg := DefaultWarmingConfig()
	created := time.Now().Add(-1 * time.Hour)
	hourly, daily := WarmingLimits(cfg, created, time.Now().UTC(), 100, 1000)
	if hourly != 2 || daily != 10 {
		t.Errorf("new-member limits = (%d,%d), want (2,10)", hourly, daily)
	}
}

func TestWarmingLimits_RampingMember_CapsToRampingTier(t *testing.T) {
	cfg := DefaultWarmingConfig()
	created := time.Now().Add(-10 * 24 * time.Hour) // mid-ramping
	hourly, daily := WarmingLimits(cfg, created, time.Now().UTC(), 100, 1000)
	if hourly != 10 || daily != 50 {
		t.Errorf("ramping-member limits = (%d,%d), want (10,50)", hourly, daily)
	}
}

func TestWarmingLimits_EstablishedMember_UsesMemberLimits(t *testing.T) {
	cfg := DefaultWarmingConfig()
	created := time.Now().Add(-30 * 24 * time.Hour)
	hourly, daily := WarmingLimits(cfg, created, time.Now().UTC(), 100, 1000)
	if hourly != 100 || daily != 1000 {
		t.Errorf("warmed-member limits = (%d,%d), want (100,1000)", hourly, daily)
	}
}

func TestWarmingLimits_MemberLimitLowerThanTierCap_MemberWins(t *testing.T) {
	// Operator has already set a tight per-member cap; warming must not
	// raise it. Ramping tier cap is 20/100, but member is 3/10 → member wins.
	cfg := DefaultWarmingConfig()
	created := time.Now().Add(-10 * 24 * time.Hour)
	hourly, daily := WarmingLimits(cfg, created, time.Now().UTC(), 3, 10)
	if hourly != 3 || daily != 10 {
		t.Errorf("tighter-member limits = (%d,%d), want (3,10)", hourly, daily)
	}
}

// --- WarmingLimitsForPolicy ---

func TestWarmingLimitsForPolicy_NilPolicyMatchesBaseBehavior(t *testing.T) {
	cfg := DefaultWarmingConfig()
	newMember := time.Now().Add(-1 * time.Hour)
	baseH, baseD := WarmingLimits(cfg, newMember, time.Now().UTC(), 100, 1000)
	h, d := WarmingLimitsForPolicy(cfg, newMember, time.Now().UTC(), 100, 1000, nil)
	if h != baseH || d != baseD {
		t.Errorf("nil policy must match WarmingLimits; got (%d,%d) want (%d,%d)", h, d, baseH, baseD)
	}
}

func TestWarmingLimitsForPolicy_SkipWarmingUsesMemberLimits(t *testing.T) {
	cfg := DefaultWarmingConfig()
	newMember := time.Now().Add(-1 * time.Hour) // well within warming
	policy := &LabelPolicy{SkipWarming: true, HourlyLimitMultiplier: 1.0}
	h, d := WarmingLimitsForPolicy(cfg, newMember, time.Now().UTC(), 100, 1000, policy)
	if h != 100 || d != 1000 {
		t.Errorf("highly_trusted should bypass warming; got (%d,%d) want (100,1000)", h, d)
	}
}

func TestWarmingLimitsForPolicy_SkipWarmingAlsoSkipsRamping(t *testing.T) {
	// A highly_trusted member mid-ramping should also skip the ramping cap.
	cfg := DefaultWarmingConfig()
	rampingMember := time.Now().Add(-10 * 24 * time.Hour)
	policy := &LabelPolicy{SkipWarming: true, HourlyLimitMultiplier: 1.0}
	h, d := WarmingLimitsForPolicy(cfg, rampingMember, time.Now().UTC(), 100, 1000, policy)
	if h != 100 || d != 1000 {
		t.Errorf("highly_trusted should bypass ramping too; got (%d,%d) want (100,1000)", h, d)
	}
}

func TestWarmingLimitsForPolicy_MultiplierScalesHourlyOnly(t *testing.T) {
	cfg := DefaultWarmingConfig()
	established := time.Now().Add(-30 * 24 * time.Hour) // past warming
	policy := &LabelPolicy{HourlyLimitMultiplier: 0.5}
	h, d := WarmingLimitsForPolicy(cfg, established, time.Now().UTC(), 100, 1000, policy)
	if h != 50 {
		t.Errorf("hourly should be scaled to 50, got %d", h)
	}
	if d != 1000 {
		t.Errorf("daily should NOT be scaled (label throttles are sub-hour), got %d", d)
	}
}

func TestWarmingLimitsForPolicy_MultiplierNeverZero(t *testing.T) {
	// Label throttling must not produce a zero limit — that would be a
	// silent suspension disguised as a rate throttle. Suspension should
	// only happen via the explicit LabelPolicy.Suspended flag.
	cfg := DefaultWarmingConfig()
	established := time.Now().Add(-30 * 24 * time.Hour)
	policy := &LabelPolicy{HourlyLimitMultiplier: 0.01} // would round to 0
	h, _ := WarmingLimitsForPolicy(cfg, established, time.Now().UTC(), 10, 1000, policy)
	if h < 1 {
		t.Errorf("hourly must never drop to zero via multiplier; got %d", h)
	}
}

func TestWarmingLimitsForPolicy_ComposesSkipWarmingAndMultiplier(t *testing.T) {
	// highly_trusted (SkipWarming=true) AND burst_warming (mult=0.5) —
	// the trusted sender bursting still gets throttled.
	cfg := DefaultWarmingConfig()
	newMember := time.Now().Add(-1 * time.Hour)
	policy := &LabelPolicy{SkipWarming: true, HourlyLimitMultiplier: 0.5}
	h, d := WarmingLimitsForPolicy(cfg, newMember, time.Now().UTC(), 100, 1000, policy)
	if h != 50 {
		t.Errorf("SkipWarming→100 then ×0.5 = 50, got %d", h)
	}
	if d != 1000 {
		t.Errorf("daily unaffected by multiplier, got %d", d)
	}
}

// --- WarmingTotalDays / WarmingDay (chainlink #849) ---

func TestWarmingTotalDays_DefaultIs14(t *testing.T) {
	if got := WarmingTotalDays(DefaultWarmingConfig()); got != 14 {
		t.Errorf("WarmingTotalDays = %d, want 14", got)
	}
}

func TestWarmingDay_FirstDayIsOne(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now()
	if got := WarmingDay(cfg, now.Add(-1*time.Hour), now); got != 1 {
		t.Errorf("1h old → day %d, want 1", got)
	}
	if got := WarmingDay(cfg, now, now); got != 1 {
		t.Errorf("0s old → day %d, want 1", got)
	}
}

func TestWarmingDay_RollsOverAt24h(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now()
	if got := WarmingDay(cfg, now.Add(-24*time.Hour), now); got != 2 {
		t.Errorf("exactly 24h old → day %d, want 2", got)
	}
	if got := WarmingDay(cfg, now.Add(-(24*time.Hour - time.Second)), now); got != 1 {
		t.Errorf("just under 24h old → day %d, want 1", got)
	}
}

// The graduation-day edge case the acceptance pins: at exactly
// RampingPeriod (and beyond) the counter shows the final day, never one
// past it. floor(14d/24h)+1 would be 15 without the clamp.
func TestWarmingDay_GraduationDayShows14Not15(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now()
	if got := WarmingDay(cfg, now.Add(-cfg.RampingPeriod), now); got != 14 {
		t.Errorf("exactly 14d old (graduation) → day %d, want 14 (not 15)", got)
	}
	// The whole final ramping day reads Day 14 of 14.
	if got := WarmingDay(cfg, now.Add(-(cfg.RampingPeriod - time.Hour)), now); got != 14 {
		t.Errorf("13d23h old (last ramping day) → day %d, want 14", got)
	}
}

func TestWarmingDay_ClampsAfterGraduation(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now()
	if got := WarmingDay(cfg, now.Add(-30*24*time.Hour), now); got != 14 {
		t.Errorf("30d old (long warmed) → day %d, want 14", got)
	}
}

func TestWarmingDay_FutureCreatedAtCollapsesToDayOne(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now()
	if got := WarmingDay(cfg, now.Add(48*time.Hour), now); got != 1 {
		t.Errorf("future-dated createdAt → day %d, want 1", got)
	}
}

// The day counter must never disagree with the tier the relay enforces,
// since both derive from the same (cfg, createdAt, now). Sweep the window.
func TestWarmingDay_ConsistentWithMemberTier(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now()
	for h := 0; h <= 14*24+24; h++ {
		created := now.Add(-time.Duration(h) * time.Hour)
		day := WarmingDay(cfg, created, now)
		tier := MemberTier(cfg, created, now)
		if day < 1 || day > 14 {
			t.Fatalf("age %dh: day %d out of [1,14]", h, day)
		}
		// A warmed member is always pinned to the final day.
		if tier == TierWarmed && day != 14 {
			t.Errorf("age %dh: tier warmed but day %d (want 14)", h, day)
		}
		// A still-warming/ramping member is never reported past the total.
		if tier != TierWarmed && day == 14 && h < 13*24 {
			t.Errorf("age %dh: day 14 while tier %q before the final day", h, tier)
		}
	}
}

// TierAtLeast orders warming < ramping < warmed for the advance-only override
// guard (chainlink #1224): an override at or above the natural tier is allowed
// (advance/hold); below it (demotion) is not.
func TestTierAtLeast(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{TierWarmed, TierWarming, true},   // advance
		{TierWarmed, TierWarmed, true},    // hold
		{TierRamping, TierWarming, true},  // advance
		{TierWarming, TierWarming, true},  // hold
		{TierWarming, TierWarmed, false},  // demote — forbidden
		{TierRamping, TierWarmed, false},  // demote — forbidden
		{TierWarming, TierRamping, false}, // demote — forbidden
	}
	for _, c := range cases {
		if got := TierAtLeast(c.a, c.b); got != c.want {
			t.Errorf("TierAtLeast(%q,%q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
