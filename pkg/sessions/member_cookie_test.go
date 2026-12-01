// SPDX-License-Identifier: AGPL-3.0-or-later

package sessions

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSetAccountSessionCookieAttributes(t *testing.T) {
	rec := httptest.NewRecorder()
	SetAccountSessionCookie(rec, "signed-member-proof")
	c := cookieAttributes(t, rec.Result(), AccountSessionCookieName)
	if c.Value != "signed-member-proof" || c.Path != "/" || c.Domain != "" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 30*24*60*60 {
		t.Fatalf("member cookie = %+v", c)
	}
}
