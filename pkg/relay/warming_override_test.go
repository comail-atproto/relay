// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"testing"
	"time"
)

// Operator warming-tier override (chainlink #665 / gitea #1410): an
// explicit per-member override must take precedence over the age-based
// tier curve in MemberTier/WarmingLimits resolution. These tests pin
// the override-aware variants; the legacy functions keep their exact
// behavior via the empty-override path.

func TestValidWarmingTier(t *testing.T) {
	valid := []string{TierWarming, TierRamping, TierWarmed}
	for _, tier := range valid {
		if !ValidWarmingTier(tier) {
			t.Errorf("ValidWarmingTier(%q) = false, want true", tier)
		}
	}
	invalid := []string{"", "WARMED", "Warming", "trusted", "warmed ", "none"}
	for _, tier := range invalid {
		if ValidWarmingTier(tier) {
			t.Errorf("ValidWarmingTier(%q) = true, want false", tier)
		}
	}
}

func TestMemberTierWithOverride(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now().UTC()
	newMember := now.Add(-1 * time.Hour)       // age-based: warming
	midMember := now.Add(-10 * 24 * time.Hour) // age-based: ramping
	oldMember := now.Add(-30 * 24 * time.Hour) // age-based: warmed

	tests := []struct {
		name      string
		override  string
		createdAt time.Time
		want      string
	}{
		{"override warmed beats new-member age", TierWarmed, newMember, TierWarmed},
		{"override ramping beats new-member age", TierRamping, newMember, TierRamping},
		{"override warming beats old-member age", TierWarming, oldMember, TierWarming},
		{"empty override falls back to age (new)", "", newMember, TierWarming},
		{"empty override falls back to age (mid)", "", midMember, TierRamping},
		{"empty override falls back to age (old)", "", oldMember, TierWarmed},
		{"invalid override falls back to age", "bogus", oldMember, TierWarmed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := MemberTierWithOverride(cfg, tt.override, tt.createdAt, now)
			if got != tt.want {
				t.Errorf("MemberTierWithOverride(override=%q) = %q, want %q", tt.override, got, tt.want)
			}
		})
	}
}

func TestWarmingLimitsWithOverride(t *testing.T) {
	cfg := DefaultWarmingConfig() // warming 2/10, ramping 10/50
	now := time.Now().UTC()
	newMember := now.Add(-1 * time.Hour)
	oldMember := now.Add(-30 * 24 * time.Hour)

	tests := []struct {
		name             string
		override         string
		createdAt        time.Time
		memberH, memberD int
		wantH, wantD     int
	}{
		{"override warmed lifts new member to configured limits", TierWarmed, newMember, 100, 1000, 100, 1000},
		{"override warming demotes old member to warming caps", TierWarming, oldMember, 100, 1000, 2, 10},
		{"override ramping demotes old member to ramping caps", TierRamping, oldMember, 100, 1000, 10, 50},
		{"override never raises member's own tighter limit", TierRamping, oldMember, 1, 5, 1, 5},
		{"empty override keeps age-based warming caps", "", newMember, 100, 1000, 2, 10},
		{"invalid override keeps age-based warmed limits", "bogus", oldMember, 100, 1000, 100, 1000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotH, gotD := WarmingLimitsWithOverride(cfg, tt.override, tt.createdAt, now, tt.memberH, tt.memberD)
			if gotH != tt.wantH || gotD != tt.wantD {
				t.Errorf("WarmingLimitsWithOverride(override=%q) = (%d, %d), want (%d, %d)",
					tt.override, gotH, gotD, tt.wantH, tt.wantD)
			}
		})
	}
}

func TestWarmingLimitsForPolicyWithOverride(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Now().UTC()
	newMember := now.Add(-1 * time.Hour)
	oldMember := now.Add(-30 * 24 * time.Hour)

	t.Run("operator override beats SkipWarming label policy", func(t *testing.T) {
		// An explicit operator demotion must win over the label-derived
		// highly_trusted bypass — manual action outranks heuristics.
		policy := &LabelPolicy{SkipWarming: true}
		h, d := WarmingLimitsForPolicyWithOverride(cfg, TierWarming, oldMember, now, 100, 1000, policy)
		if h != 2 || d != 10 {
			t.Errorf("got (%d, %d), want (2, 10) — override must beat SkipWarming", h, d)
		}
	})

	t.Run("hourly multiplier still composes after override", func(t *testing.T) {
		policy := &LabelPolicy{HourlyLimitMultiplier: 0.5}
		h, d := WarmingLimitsForPolicyWithOverride(cfg, TierWarmed, newMember, now, 100, 1000, policy)
		if h != 50 {
			t.Errorf("hourly = %d, want 50 (override warmed → 100, then ×0.5)", h)
		}
		if d != 1000 {
			t.Errorf("daily = %d, want 1000 (multiplier never scales daily)", d)
		}
	})

	t.Run("no override and nil policy matches WarmingLimits", func(t *testing.T) {
		h, d := WarmingLimitsForPolicyWithOverride(cfg, "", newMember, now, 100, 1000, nil)
		wantH, wantD := WarmingLimits(cfg, newMember, now, 100, 1000)
		if h != wantH || d != wantD {
			t.Errorf("got (%d, %d), want (%d, %d)", h, d, wantH, wantD)
		}
	})

	t.Run("no override keeps SkipWarming bypass", func(t *testing.T) {
		policy := &LabelPolicy{SkipWarming: true}
		h, d := WarmingLimitsForPolicyWithOverride(cfg, "", newMember, now, 100, 1000, policy)
		if h != 100 || d != 1000 {
			t.Errorf("got (%d, %d), want (100, 1000) — SkipWarming still works without override", h, d)
		}
	})
}

func TestWarmingLimitsAndTierForPolicy(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Date(2020, 1, 15, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name          string
		age           time.Duration
		override      string
		policy        *LabelPolicy
		tier          string
		hourly, daily int
	}{
		{"new", time.Hour, "", nil, TierWarming, 2, 10},
		{"future", -time.Hour, "", nil, TierWarming, 2, 10},
		{"ramping boundary", cfg.WarmingPeriod, "", nil, TierRamping, 10, 50},
		{"warmed boundary", cfg.RampingPeriod, "", nil, TierWarmed, 100, 1000},
		{"trusted", time.Hour, "", &LabelPolicy{SkipWarming: true}, TierWarmed, 100, 1000},
		{"invalid trusted override", time.Hour, "invalid", &LabelPolicy{SkipWarming: true}, TierWarmed, 100, 1000},
		{"manual warming", cfg.RampingPeriod, TierWarming, &LabelPolicy{SkipWarming: true}, TierWarming, 2, 10},
		{"manual ramping", time.Hour, TierRamping, &LabelPolicy{SkipWarming: true}, TierRamping, 10, 50},
		{"manual warmed", time.Hour, TierWarmed, nil, TierWarmed, 100, 1000},
		{"hourly throttle", time.Hour, "", &LabelPolicy{HourlyLimitMultiplier: 0.5}, TierWarming, 1, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hourly, daily, tier := WarmingLimitsAndTierForPolicy(cfg, tc.override, now.Add(-tc.age), now, 100, 1000, tc.policy)
			if hourly != tc.hourly || daily != tc.daily || tier != tc.tier {
				t.Errorf("got (%d, %d, %s), want (%d, %d, %s)", hourly, daily, tier, tc.hourly, tc.daily, tc.tier)
			}
		})
	}
}
