// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// baseCtx builds a RuleContext suitable for testing rules in isolation.
// Maturity reached, no overrides, default thresholds, generous send floor.
func baseCtx() RuleContext {
	return RuleContext{
		Profile: relaystore.SentinelProfile{
			CompletedWindows: 100, // past maturity
		},
		Now:                   time.Date(2026, 5, 20, 14, 0, 0, 0, time.UTC),
		Thresholds:            DefaultThresholds(),
		MinWindowsForEmaRules: 48,
		MinSendsForDetection:  10,
		ListWashingMinUnique:  10,
		ThresholdMult:         1.0,
	}
}

func TestRuleVolumeSpike(t *testing.T) {
	tests := []struct {
		name        string
		windowSends int64
		emaVolume   float64
		wantTier    string
	}{
		{"clean 1x baseline", 50, 50.0, ""},
		{"2x baseline (under yellow)", 100, 50.0, ""},
		{"3x = yellow", 150, 50.0, TierYellow},
		{"6x = orange", 300, 50.0, TierOrange},
		{"12x = red", 600, 50.0, TierRed},
		{"below send floor", 5, 1.0, ""},
		{"zero baseline (cold sender)", 100, 0.0, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := baseCtx()
			rc.Profile.WindowSends = tc.windowSends
			rc.Profile.EMAHourlyVolume = tc.emaVolume
			got := ruleVolumeSpike(rc)
			if tc.wantTier == "" {
				if got != nil {
					t.Errorf("expected nil, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("expected tier %s, got nil", tc.wantTier)
			}
			if got.Tier != tc.wantTier {
				t.Errorf("tier = %s, want %s", got.Tier, tc.wantTier)
			}
		})
	}
}

func TestRuleVolumeSpikeMaturityGate(t *testing.T) {
	rc := baseCtx()
	rc.Profile.CompletedWindows = 10 // under maturity (48)
	rc.Profile.WindowSends = 600
	rc.Profile.EMAHourlyVolume = 50
	if got := ruleVolumeSpike(rc); got != nil {
		t.Errorf("volume_spike fired before maturity: %+v", got)
	}
}

func TestRuleBounceSurgeAbsoluteRedAlwaysFires(t *testing.T) {
	rc := baseCtx()
	rc.Profile.CompletedWindows = 0 // brand-new sender
	rc.Profile.WindowSends = 100
	rc.Profile.WindowBounces = 20 // 20% bounce rate
	got := ruleBounceSurge(rc)
	if got == nil {
		t.Fatalf("expected red, got nil")
	}
	if got.Tier != TierRed {
		t.Errorf("tier = %s, want red (absolute threshold should fire even pre-maturity)", got.Tier)
	}
}

func TestRuleBounceSurgeBelowAbsolute(t *testing.T) {
	rc := baseCtx()
	rc.Profile.CompletedWindows = 0
	rc.Profile.WindowSends = 100
	rc.Profile.WindowBounces = 7 // 7% — below absolute 15%
	if got := ruleBounceSurge(rc); got != nil {
		t.Errorf("expected nil before maturity & below absolute, got %+v", got)
	}
}

func TestRuleBounceSurgeYellowOrange(t *testing.T) {
	rc := baseCtx()
	rc.Profile.WindowSends = 100
	rc.Profile.EMABounceRate = 0.02 // 2% baseline
	// yellow: rate >= 2x ema AND rate >= 5% (need >= 5%, set 5%)
	rc.Profile.WindowBounces = 5
	got := ruleBounceSurge(rc)
	if got == nil || got.Tier != TierYellow {
		t.Errorf("expected yellow, got %+v", got)
	}
	// orange: rate >= 3x ema AND rate >= 8%
	rc.Profile.WindowBounces = 10
	got = ruleBounceSurge(rc)
	if got == nil || got.Tier != TierOrange {
		t.Errorf("expected orange, got %+v", got)
	}
}

func TestRuleComplaintSurgeAbsoluteRed(t *testing.T) {
	rc := baseCtx()
	rc.Profile.CompletedWindows = 0
	rc.Profile.WindowSends = 1000
	rc.Profile.WindowComplaints = 6 // 0.6% > 0.5% absolute
	got := ruleComplaintSurge(rc)
	if got == nil || got.Tier != TierRed {
		t.Errorf("expected red on 0.6%% complaint rate, got %+v", got)
	}
}

func TestRuleContentDuplication(t *testing.T) {
	rc := baseCtx()
	rc.Profile.WindowSends = 100
	tests := []struct {
		name        string
		total       int64
		unique      int64
		windowSends int64
		wantTier    string
	}{
		{"high diversity", 100, 90, 100, ""},
		{"moderate dupes (yellow)", 100, 25, 100, TierYellow},
		{"high dupes (orange)", 100, 5, 100, TierOrange},
		{"extreme dupes + volume (red)", 100, 2, 60, TierRed},
		{"below send floor", 5, 1, 5, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := baseCtx()
			rc.Profile.WindowTotalFingerprints = tc.total
			rc.Profile.WindowUniqueFingerprints = tc.unique
			rc.Profile.WindowSends = tc.windowSends
			got := ruleContentDuplication(rc)
			if tc.wantTier == "" {
				if got != nil {
					t.Errorf("expected nil, got %+v", got)
				}
				return
			}
			if got == nil || got.Tier != tc.wantTier {
				t.Errorf("got %+v, want tier=%s", got, tc.wantTier)
			}
		})
	}
}

func TestRuleNewSenderVelocity(t *testing.T) {
	tests := []struct {
		name     string
		age      time.Duration
		sends    int64
		wantTier string
	}{
		{"established sender no fire", 72 * time.Hour, 20, ""},
		{"new sender yellow", 12 * time.Hour, 5, TierYellow},
		{"new sender orange", 12 * time.Hour, 9, TierOrange},
		{"new sender red", 12 * time.Hour, 12, TierRed},
		{"new sender below floor", 12 * time.Hour, 3, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := baseCtx()
			rc.MemberAge = tc.age
			rc.Profile.WindowSends = tc.sends
			got := ruleNewSenderVelocity(rc)
			if tc.wantTier == "" {
				if got != nil {
					t.Errorf("expected nil, got %+v", got)
				}
				return
			}
			if got == nil || got.Tier != tc.wantTier {
				t.Errorf("got %+v, want tier=%s", got, tc.wantTier)
			}
		})
	}
}

func TestRuleListWashing(t *testing.T) {
	tests := []struct {
		name     string
		attempts int64
		bounces  int64
		wantTier string
	}{
		{"below min unique", 5, 5, ""},
		{"clean", 100, 5, ""},
		{"yellow (30%)", 100, 30, TierYellow},
		{"orange (55%)", 100, 55, TierOrange},
		{"red (75%)", 100, 75, TierRed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := baseCtx()
			rc.ListWashingUniqueAttempts = tc.attempts
			rc.ListWashingUniqueBounces = tc.bounces
			got := ruleListWashing(rc)
			if tc.wantTier == "" {
				if got != nil {
					t.Errorf("expected nil, got %+v", got)
				}
				return
			}
			if got == nil || got.Tier != tc.wantTier {
				t.Errorf("got %+v, want tier=%s", got, tc.wantTier)
			}
		})
	}
}

func TestRuleRecipientConcentration(t *testing.T) {
	tests := []struct {
		name     string
		baseline float64
		live     float64
		wantTier string
	}{
		{"no baseline yet", 0, 1.5, ""},
		{"clean (live close to baseline)", 3.0, 2.5, ""},
		{"yellow (40% of baseline)", 3.0, 1.2, TierYellow},
		{"orange (20% of baseline)", 3.0, 0.6, TierOrange},
		{"collapsed (live=0)", 3.0, 0, TierRed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := baseCtx()
			rc.Profile.WindowSends = 50
			rc.Profile.EMARecipientEntropy = tc.baseline
			rc.CurrentRecipientEntropy = tc.live
			got := ruleRecipientConcentration(rc)
			if tc.wantTier == "" {
				if got != nil {
					t.Errorf("expected nil, got %+v", got)
				}
				return
			}
			if got == nil || got.Tier != tc.wantTier {
				t.Errorf("got %+v, want tier=%s", got, tc.wantTier)
			}
		})
	}
}

func TestRuleRecipientConcentrationSuppressedBeforeMaturity(t *testing.T) {
	rc := baseCtx()
	rc.Profile.CompletedWindows = 5 // under maturity
	rc.Profile.WindowSends = 100
	rc.Profile.EMARecipientEntropy = 3.0
	rc.CurrentRecipientEntropy = 0
	if got := ruleRecipientConcentration(rc); got != nil {
		t.Errorf("rule should be suppressed pre-maturity, got %+v", got)
	}
}

func TestRuleOffHoursBurst(t *testing.T) {
	rc := baseCtx()
	rc.Profile.WindowSends = 50
	rc.HourlyBaseline = &relaystore.SentinelHourlyBaseline{
		HourOfDay:    14,
		EMAVolume:    5.0,
		Observations: 100,
	}
	rc.BaselineHasObservation = true
	// 50 sends / 5 baseline = 10x → orange
	got := ruleOffHoursBurst(rc)
	if got == nil || got.Tier != TierOrange {
		t.Errorf("expected orange at 10x baseline, got %+v", got)
	}
}

func TestRuleOffHoursBurstColdBaselineSkips(t *testing.T) {
	rc := baseCtx()
	rc.Profile.WindowSends = 50
	// no baseline set
	if got := ruleOffHoursBurst(rc); got != nil {
		t.Errorf("expected nil on cold baseline, got %+v", got)
	}
}

func TestEvaluateAllAllowlistedReturnsNothing(t *testing.T) {
	rc := baseCtx()
	rc.Allowlisted = true
	rc.Profile.WindowSends = 1000
	rc.Profile.WindowBounces = 500 // would trigger red bounce_surge
	if got := EvaluateAll(rc); len(got) != 0 {
		t.Errorf("allowlisted sender should fire zero rules, got %d", len(got))
	}
}

func TestPickTierHighestWins(t *testing.T) {
	cases := []struct {
		name string
		in   []RuleResult
		want string
	}{
		{"empty", nil, TierGreen},
		{"yellow only", []RuleResult{{Tier: TierYellow}}, TierYellow},
		{"yellow + orange", []RuleResult{{Tier: TierYellow}, {Tier: TierOrange}}, TierOrange},
		{"red wins", []RuleResult{{Tier: TierYellow}, {Tier: TierRed}, {Tier: TierOrange}}, TierRed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := PickTier(tc.in); got != tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestThresholdMultiplierLoosens(t *testing.T) {
	rc := baseCtx()
	rc.Profile.WindowSends = 150
	rc.Profile.EMAHourlyVolume = 50 // 3x = yellow at default
	rc.ThresholdMult = 2.0          // doubles thresholds → 6x needed for yellow now
	if got := ruleVolumeSpike(rc); got != nil {
		t.Errorf("multiplier should suppress fire, got %+v", got)
	}
}

// TestThresholdMultiplierLoosensRatioRules verifies the ratio-style
// rules (content_duplication, recipient_concentration) correctly
// SHRINK their thresholds under a loosen multiplier, rather than
// expanding them (which would make the rule fire MORE eagerly — the
// opposite of operator intent).
func TestThresholdMultiplierLoosensRatioRules(t *testing.T) {
	t.Run("content_duplication", func(t *testing.T) {
		rc := baseCtx()
		// ratio = 0.20 (80% dupes) — fires yellow at default 0.30 threshold.
		rc.Profile.WindowTotalFingerprints = 100
		rc.Profile.WindowUniqueFingerprints = 20
		rc.Profile.WindowSends = 100
		if got := ruleContentDuplication(rc); got == nil || got.Tier != TierYellow {
			t.Fatalf("baseline: want yellow, got %+v", got)
		}
		// With mult=2.0, yellow threshold shrinks to 0.15. ratio 0.20 should
		// no longer trip yellow.
		rc.ThresholdMult = 2.0
		if got := ruleContentDuplication(rc); got != nil {
			t.Errorf("mult=2 should suppress yellow at ratio=0.20, got %+v", got)
		}
	})
	t.Run("recipient_concentration", func(t *testing.T) {
		rc := baseCtx()
		rc.Profile.WindowSends = 100
		rc.Profile.EMARecipientEntropy = 3.0
		rc.CurrentRecipientEntropy = 1.4 // 47% of baseline → yellow at default
		if got := ruleRecipientConcentration(rc); got == nil || got.Tier != TierYellow {
			t.Fatalf("baseline: want yellow, got %+v", got)
		}
		// mult=2 shrinks yellow threshold from 0.50→0.25 of baseline (0.75
		// bits) — 1.4 bits no longer collapses enough.
		rc.ThresholdMult = 2.0
		if got := ruleRecipientConcentration(rc); got != nil {
			t.Errorf("mult=2 should suppress, got %+v", got)
		}
	})
}

func TestRuleTransactionalBypass(t *testing.T) {
	tests := []struct {
		name     string
		sends    int64
		bypasses int64
		wantTier string
	}{
		{"below bypass floor", 4, 4, ""},
		{"low share", 100, 10, ""},
		{"yellow share and floor", 100, 25, TierYellow},
		{"orange share and floor", 100, 50, TierOrange},
		{"red share and floor", 100, 75, TierRed},
		{"high volume but low share", 1000, 20, ""},
		{"red share below the red floor", 40, 30, TierOrange},
		{"no sends", 0, 10, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := baseCtx()
			rc.Profile.WindowSends = tc.sends
			rc.Profile.WindowSuppressionBypasses = tc.bypasses
			got := ruleTransactionalBypass(rc)
			if tc.wantTier == "" {
				if got != nil {
					t.Errorf("expected nil, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("expected tier %s, got nil", tc.wantTier)
			}
			if got.Tier != tc.wantTier {
				t.Errorf("tier = %s, want %s", got.Tier, tc.wantTier)
			}
		})
	}
}

// The bypass alarm must not wait for EMA maturity: a fresh sender can abuse
// transactional tags immediately.
func TestRuleTransactionalBypassIgnoresMaturity(t *testing.T) {
	rc := baseCtx()
	rc.Profile.CompletedWindows = 0
	rc.Profile.WindowSends = 100
	rc.Profile.WindowSuppressionBypasses = 75
	if got := ruleTransactionalBypass(rc); got == nil || got.Tier != TierRed {
		t.Fatalf("fresh sender with 75%% bypasses: got %+v, want red", got)
	}
}
