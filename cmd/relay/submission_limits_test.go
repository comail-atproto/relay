// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestEffectiveAccountLimits_FounderFloor(t *testing.T) {
	h := &submissionHandler{}

	cases := []struct {
		name     string
		founding bool
		storedH  int
		storedD  int
		wantH    int
		wantD    int
	}{
		{"non-founder keeps stored free default", false, relaystore.DefaultHourlyLimit, relaystore.DefaultDailyLimit, 50, 500},
		{"runtime-stamped founder floored to founder grant (the #989 bug)", true, relaystore.DefaultHourlyLimit, relaystore.DefaultDailyLimit, admin.FounderAccountHourly, admin.FounderAccountDaily},
		{"founder above the floor keeps the higher stored value (never lowered)", true, 250, 2500, 250, 2500},
		{"founder already at the grant", true, 100, 1000, 100, 1000},
		{"non-founder with a custom operator-raised limit is untouched", false, 250, 2500, 250, 2500},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &relay.AuthMember{
				FoundingMember: c.founding,
				Plan:           relaystore.PlanSelfHost,
				HourlyLimit:    c.storedH,
				DailyLimit:     c.storedD,
			}
			gotH, gotD := h.effectiveAccountLimits(m)
			if gotH != c.wantH || gotD != c.wantD {
				t.Errorf("effectiveAccountLimits = %d/%d, want %d/%d", gotH, gotD, c.wantH, c.wantD)
			}
		})
	}
}

func TestBuildSendAuthMemberCarriesDomainLimitOverrides(t *testing.T) {
	mwd := &relay.MemberWithDomains{DID: "did:plc:domainlimits", HourlyLimit: 500, DailyLimit: 2500}
	domain := &relay.DomainInfo{Domain: "limited.example", HourlyLimitOverride: 120, DailyLimitOverride: 800}

	got := buildSendAuthMember(mwd, domain)
	if got.DomainHourlyLimitOverride != 120 || got.DomainDailyLimitOverride != 800 {
		t.Fatalf("domain limit overrides = %d/%d, want 120/800", got.DomainHourlyLimitOverride, got.DomainDailyLimitOverride)
	}
}
