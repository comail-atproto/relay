// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"testing"
	"time"
)

func TestEffectiveDomainLimits(t *testing.T) {
	tests := []struct {
		name                          string
		accountHourly, accountDaily   int
		overrideHourly, overrideDaily int
		wantHourly, wantDaily         int
	}{
		{"inherits account ceiling", 500, 2500, 0, 0, 500, 2500},
		{"domain may be tighter", 500, 2500, 120, 800, 120, 800},
		{"domain cannot raise account ceiling", 500, 2500, 900, 9000, 500, 2500},
		{"partial corrupt override fails conservative", 500, 2500, 400, 0, 400, 2500},
		{"daily below hourly also lowers hourly", 500, 2500, 400, 200, 200, 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hourly, daily := EffectiveDomainLimits(tt.accountHourly, tt.accountDaily, tt.overrideHourly, tt.overrideDaily)
			if hourly != tt.wantHourly || daily != tt.wantDaily {
				t.Fatalf("EffectiveDomainLimits() = %d/%d, want %d/%d", hourly, daily, tt.wantHourly, tt.wantDaily)
			}
		})
	}
}

func TestDomainLimitsComposeWithWarmingByTakingTheStrictestCap(t *testing.T) {
	cfg := DefaultWarmingConfig()
	now := time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC)
	domainHourly, domainDaily := EffectiveDomainLimits(500, 2500, 120, 800)

	hourly, daily := WarmingLimitsForPolicyWithOverride(cfg, "", now.Add(-24*time.Hour), now, domainHourly, domainDaily, nil)
	if hourly != cfg.WarmingHourly || daily != cfg.WarmingDaily {
		t.Fatalf("new domain limits = %d/%d, want warming cap %d/%d", hourly, daily, cfg.WarmingHourly, cfg.WarmingDaily)
	}

	hourly, daily = WarmingLimitsForPolicyWithOverride(cfg, "", now.Add(-30*24*time.Hour), now, domainHourly, domainDaily, nil)
	if hourly != 120 || daily != 800 {
		t.Fatalf("warmed domain limits = %d/%d, want configured domain cap 120/800", hourly, daily)
	}

	tightHourly, tightDaily := EffectiveDomainLimits(500, 2500, 1, 5)
	hourly, daily = WarmingLimitsForPolicyWithOverride(cfg, "", now.Add(-24*time.Hour), now, tightHourly, tightDaily, nil)
	if hourly != 1 || daily != 5 {
		t.Fatalf("tighter manual limits = %d/%d, want 1/5", hourly, daily)
	}
}
