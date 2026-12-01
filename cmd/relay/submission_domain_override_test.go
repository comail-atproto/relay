// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// The harness only wires rate checks. Rejection assertions avoid later
// unstubbed label/signing dependencies.

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func TestCheck_PerDomainOverride_AppliedAndPrecedence(t *testing.T) {
	h := newWarmClockHandler(t)
	now := time.Now()
	ctx := context.Background()
	const from, to = "alice@warm.example.test", "bob@dest.test"

	t.Run("baseline: cold domain gated, tier warming", func(t *testing.T) {
		m := memberWithClocks(now.Add(-60*24*time.Hour), now.Add(-1*time.Hour), time.Time{})
		rle := asRateLimitError(t, h.Check(ctx, m, from, to))
		if rle.LimitType != "domain_hourly" || rle.Tier != relay.TierWarming {
			t.Fatalf("baseline: LimitType=%q Tier=%q, want domain_hourly/warming", rle.LimitType, rle.Tier)
		}
	})

	t.Run("per-domain 'warming' DEMOTES a domain that is warmed by age", func(t *testing.T) {
		m := memberWithClocks(now.Add(-60*24*time.Hour), now.Add(-60*24*time.Hour), time.Time{})
		m.DomainWarmingOverride = relay.TierWarming
		rle := asRateLimitError(t, h.Check(ctx, m, from, to))
		if rle.LimitType != "domain_hourly" || rle.Tier != relay.TierWarming {
			t.Fatalf("demote: LimitType=%q Tier=%q, want domain_hourly/warming", rle.LimitType, rle.Tier)
		}
	})

	t.Run("per-domain override PRECEDES the account override", func(t *testing.T) {
		m := memberWithClocks(now.Add(-60*24*time.Hour), now.Add(-60*24*time.Hour), time.Time{})
		m.WarmingOverride = relay.TierWarmed
		m.DomainWarmingOverride = relay.TierWarming
		rle := asRateLimitError(t, h.Check(ctx, m, from, to))
		if rle.LimitType != "domain_hourly" || rle.Tier != relay.TierWarming {
			t.Fatalf("precedence: LimitType=%q Tier=%q, want domain_hourly/warming (per-domain must beat account 'warmed')", rle.LimitType, rle.Tier)
		}
	})

	t.Run("no per-domain override → account override still governs (backward compat)", func(t *testing.T) {
		m := memberWithClocks(now.Add(-60*24*time.Hour), now.Add(-60*24*time.Hour), time.Time{})
		m.WarmingOverride = relay.TierWarming
		rle := asRateLimitError(t, h.Check(ctx, m, from, to))
		if rle.LimitType != "domain_hourly" || rle.Tier != relay.TierWarming {
			t.Fatalf("fallback: LimitType=%q Tier=%q, want domain_hourly/warming", rle.LimitType, rle.Tier)
		}
	})
}

func TestEffectiveDomainOverride(t *testing.T) {
	cases := []struct{ dom, acct, want string }{
		{relay.TierWarmed, relay.TierWarming, relay.TierWarmed},  // domain wins (lift)
		{relay.TierWarming, relay.TierWarmed, relay.TierWarming}, // domain wins (demote)
		{"", relay.TierWarming, relay.TierWarming},               // fall back to account
		{"", "", ""}, // neither → age-based
		{"bogus", relay.TierWarmed, relay.TierWarmed}, // invalid domain override ignored
	}
	for _, c := range cases {
		if got := relay.EffectiveDomainOverride(c.dom, c.acct); got != c.want {
			t.Errorf("EffectiveDomainOverride(%q,%q) = %q, want %q", c.dom, c.acct, got, c.want)
		}
	}
}

func TestCheckReadsStoredWarmingOverrides(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	rig.h.warmingCfg = warmClockTestConfig()
	ctx := t.Context()
	if err := rig.store.SetMemberWarmingOverride(ctx, rig.did, relay.TierWarmed); err != nil {
		t.Fatal(err)
	}
	if err := rig.store.SetDomainWarmingOverride(ctx, rig.did, rig.domain, relay.TierWarming); err != nil {
		t.Fatal(err)
	}
	member, err := rig.h.Lookup(ctx, rig.did)
	if err != nil {
		t.Fatal(err)
	}
	rle := asRateLimitError(t, rig.h.Check(ctx, buildSendAuthMember(member, &member.Domains[0]), "alice@"+rig.domain, "bob@example.test"))
	if rle.LimitType != "domain_hourly" || rle.Tier != relay.TierWarming {
		t.Fatalf("stored override: limit = %q, tier = %q", rle.LimitType, rle.Tier)
	}
}
