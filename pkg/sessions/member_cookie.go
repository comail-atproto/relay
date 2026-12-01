// SPDX-License-Identifier: AGPL-3.0-or-later

package sessions

import (
	"net/http"
	"strings"
	"time"
)

// AccountSessionCookieName carries the FlowEnrollAuth JWT, scoped to / so
// both account pages and their /api/v1 requests receive it.
const AccountSessionCookieName = "atmos_account_session"

// RecoveryCookieName carries the short-lived, non-refreshing recovery purpose.
const RecoveryCookieName = "atmos_account_ticket"

const buildersLogoutIntentCookieName = "builders_logout_intent"

// BuildersLogoutRequested reports the browser's local opt-out from automatic
// cookie restoration. It never treats the marker as authentication.
func BuildersLogoutRequested(r *http.Request) bool {
	if r == nil {
		return false
	}
	for _, cookie := range r.Cookies() {
		if cookie.Name == buildersLogoutIntentCookieName && strings.TrimSpace(cookie.Value) == "1" {
			return true
		}
	}
	return false
}

// accountSessionMaxAge is 30 days. Valid enrollment sessions refresh on use.
const accountSessionMaxAge = int(30 * 24 * time.Hour / time.Second)

// SetAccountSessionCookie writes the enrollment JWT with Path=/, HttpOnly,
// Secure, and SameSite=Lax. The root path lets account pages call /api/v1.
func SetAccountSessionCookie(w http.ResponseWriter, jwt string) {
	http.SetCookie(w, &http.Cookie{
		Name:     AccountSessionCookieName,
		Value:    jwt,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   accountSessionMaxAge,
	})
}
