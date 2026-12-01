// SPDX-License-Identifier: AGPL-3.0-or-later

package sessions

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func cookieAttributes(t *testing.T, w *http.Response, name string) *http.Cookie {
	t.Helper()
	for _, c := range w.Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %s cookie in response", name)
	return nil
}

func TestSetOperatorCookieAttributes(t *testing.T) {
	rec := httptest.NewRecorder()
	SetOperatorCookie(rec, "ticket")
	c := cookieAttributes(t, rec.Result(), OperatorCookieName)
	if c.Value != "ticket" || c.Path != "/" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie attributes = %+v", c)
	}
	if want := int(OperatorTicketTTL / time.Second); c.MaxAge != want {
		t.Fatalf("MaxAge = %d, want %d", c.MaxAge, want)
	}
}

func TestRefreshOperatorSessionReissuesBoundTicket(t *testing.T) {
	issuer, verifier := newTestIssuer(t)
	rec := httptest.NewRecorder()
	RefreshOperatorSession(rec, issuer, "did:plc:op", "UA/1")
	c := cookieAttributes(t, rec.Result(), OperatorCookieName)
	v, err := verifier.Verify(c.Value, "UA/1", FlowOperator)
	if err != nil {
		t.Fatalf("verify refreshed ticket: %v", err)
	}
	if v.DID != "did:plc:op" {
		t.Fatalf("DID = %q", v.DID)
	}
}

func TestRefreshOperatorSessionRequiresDIDAndUA(t *testing.T) {
	issuer, _ := newTestIssuer(t)
	for _, tc := range []struct{ did, ua string }{
		{"", "UA/1"}, {"did:plc:op", ""}, {"", ""},
	} {
		rec := httptest.NewRecorder()
		RefreshOperatorSession(rec, issuer, tc.did, tc.ua)
		if c := rec.Result(); len(c.Cookies()) != 0 {
			t.Fatalf("RefreshOperatorSession(did=%q, ua=%q) wrote cookies", tc.did, tc.ua)
		}
	}
}

func newTestIssuer(t *testing.T) (*Issuer, *Verifier) {
	t.Helper()
	secret := mustSecret(t)
	issuer, err := NewIssuer(secret, OperatorTicketTTL)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(secret)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, verifier
}
