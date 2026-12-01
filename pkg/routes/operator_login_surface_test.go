// SPDX-License-Identifier: AGPL-3.0-or-later

package routes

import "testing"

// TestOperatorLoginIsTailnetOnly is a regression guard for chainlink #1227.
//
// The operator atproto-OAuth sign-in entry (/operator/login) must live on the
// private network admin mux (MuxRelayAdmin), NEVER on a public mux. A publicly-served
// /operator/login on comail.at is exactly the bug that forced the revert of
// #1585: an operator-auth surface must not be exposed on the public marketing
// site. The actual registration is operatorHandler.RegisterRoutes(deps.adminMux)
// in cmd/relay/public.go; this test pins the documented intent so a careless
// move back onto MuxWebPublic (or any non-admin group) fails loudly in CI.
func TestOperatorLoginIsTailnetOnly(t *testing.T) {
	const pat = "/operator/login"
	found := false
	for _, r := range Inventory() {
		if r.Pattern != pat {
			continue
		}
		found = true
		if r.Group != MuxRelayAdmin {
			t.Errorf("%s Group = %q, want %q (private network admin) — operator auth must never be on a public mux (#1227)", pat, r.Group, MuxRelayAdmin)
		}
	}
	if !found {
		t.Fatalf("%s missing from Inventory()", pat)
	}
}
