// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestResolveEntitlements_NonFounder_PaidTiersOff(t *testing.T) {
	// Steady state today: paid tiers off → every plan collapses to the
	// free 1-domain cap; account limits pass through unchanged.
	for _, plan := range []string{relaystore.PlanSelfHost, relaystore.PlanBusiness, relaystore.PlanAgency, "", "bogus"} {
		got := ResolveEntitlements(false, plan, 50, 500)
		want := Entitlements{DomainCap: 1, AccountHourly: 50, AccountDaily: 500}
		if got != want {
			t.Errorf("plan=%q paidOff: got %+v, want %+v", plan, got, want)
		}
	}
}

func TestResolveEntitlements_Founder_GetsGrant(t *testing.T) {
	// Founder on the free tier with paid tiers off: domain cap 3, account
	// floor 100/1000 — the headline founder grant.
	got := ResolveEntitlements(true, relaystore.PlanSelfHost, 100, 1000)
	want := Entitlements{DomainCap: 3, AccountHourly: 100, AccountDaily: 1000}
	if got != want {
		t.Errorf("founder: got %+v, want %+v", got, want)
	}
}

func TestResolveEntitlements_Founder_FloorAppliesWhenStoredLimitsLower(t *testing.T) {
	// A founder whose stored limits somehow drifted below the grant still
	// gets at least the founder floor — founder status is authoritative.
	got := ResolveEntitlements(true, relaystore.PlanSelfHost, 10, 100)
	want := Entitlements{DomainCap: 3, AccountHourly: 100, AccountDaily: 1000}
	if got != want {
		t.Errorf("founder floor: got %+v, want %+v", got, want)
	}
}

func TestResolveEntitlements_Founder_HigherStoredLimitsKept(t *testing.T) {
	// If a founder's stored account limits exceed the founder floor, keep them.
	got := ResolveEntitlements(true, relaystore.PlanSelfHost, 500, 5000)
	if got.AccountHourly != 500 || got.AccountDaily != 5000 {
		t.Errorf("founder with higher stored limits: got %+v, want hourly=500 daily=5000", got)
	}
	if got.DomainCap != 3 {
		t.Errorf("founder DomainCap=%d, want 3", got.DomainCap)
	}
}

func TestEffectiveDomainCapForMember_FounderGrantFromStoredStatus(t *testing.T) {
	// The founder cap derives directly from stored founding status; the
	// founder-multi-domain flag argument is no longer consulted.
	cap, msg := EffectiveDomainCapForMember(true, relaystore.PlanSelfHost, 0, 0)
	if cap != 3 {
		t.Errorf("cap = %d, want 3 (founder grant from stored founding status)", cap)
	}
	if !strings.Contains(msg, "Founding members") {
		t.Errorf("msg = %q, want it to contain %q", msg, "Founding members")
	}
}

func TestEffectiveDomainCapForMember(t *testing.T) {
	for _, plan := range []string{relaystore.PlanSelfHost, relaystore.PlanPersonal, relaystore.PlanBusiness, relaystore.PlanAgency, "", "unknown"} {
		for _, founding := range []bool{false, true} {
			cap, message := EffectiveDomainCapForMember(founding, plan, 0, 0)
			want := 1
			keyword := "free tier"
			if founding {
				want = 3
				keyword = "Founding members"
			}
			if cap != want || !strings.Contains(message, keyword) {
				t.Errorf("plan=%q founding=%v cap=%d message=%q", plan, founding, cap, message)
			}
		}
	}
}
