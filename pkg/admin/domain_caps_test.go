// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestCapForPlan_KnownTiers(t *testing.T) {
	cases := []struct {
		plan string
		want int
	}{
		{plan: relaystore.PlanSelfHost, want: 1},
		{plan: relaystore.PlanPersonal, want: 1},
		{plan: relaystore.PlanBusiness, want: 5},
		{plan: relaystore.PlanAgency, want: 25},
	}

	for _, tc := range cases {
		t.Run(tc.plan, func(t *testing.T) {
			got := CapForPlan(tc.plan)
			if got != tc.want {
				t.Errorf("CapForPlan(%q) = %d, want %d", tc.plan, got, tc.want)
			}
		})
	}
}

// TestCapForPlan_UnknownPlanFallsBackToSelfHost asserts the defensive
// behavior for the empty / mis-spelled / future-tier case. An unknown
// plan is treated as the most-cautious tier (self-host = 1) so an
// in-flight code path can never accidentally unlock more domains than
// the lowest paid tier allows. The empty string in particular is the
// shape a freshly-inserted member has if the schema default ever
// regressed; we want that to behave like self-host, not unlimited.
func TestCapForPlan_UnknownPlanFallsBackToSelfHost(t *testing.T) {
	cases := []string{
		"",
		"enterprise",                  // not a real tier yet
		"SELF-HOST",                   // wrong case — closed set is lower-case
		"self_host",                   // wrong separator
		"future_tier_we_havent_named", // defensive default
	}
	want := CapForPlan(relaystore.PlanSelfHost)
	for _, p := range cases {
		t.Run(p, func(t *testing.T) {
			got := CapForPlan(p)
			if got != want {
				t.Errorf("CapForPlan(%q) = %d, want self-host fallback %d", p, got, want)
			}
		})
	}
}
