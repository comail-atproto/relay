// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
)

// redirectEnrollToSignup is the handler bound at the bare /enroll path
// after account-first onboarding replaced the legacy entry. It 302-redirects to
// /signup so any inbound bookmark, tweet, or member-onboarding email
// referencing the old URL still works — landing the user on the new,
// friendlier flow.
//
// We use 302 (Found) rather than 308 (Permanent) on purpose:
//   - The behavior change is recent and we want easy revert if the new
//     flow has a regression. 308 would be aggressively cached by
//     browsers and could outlive a revert.
//   - This route only sees GET in steady state (the bare entry page);
//     308's method-preservation property doesn't buy us anything.
//
// Query-string passthrough preserves any tracking or referral params
// callers attach to /enroll links so the existing analytics keep
// working without a separate migration.
//
// Required sub-paths under /enroll/ are still served by EnrollHandler so the
// atproto OAuth callback URL
// /enroll/attest/callback (registered in the OAuth client metadata
// document) and the AJAX endpoints /enroll/resolve and
// /enroll/label-status keep working.
func redirectEnrollToSignup(w http.ResponseWriter, r *http.Request) {
	target := "/signup"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusFound)
}
