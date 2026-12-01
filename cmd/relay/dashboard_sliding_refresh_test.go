// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Sliding-refresh tests for the operator dashboard gate (chainlink #1816). The
// refresh re-mints the operator cookie ONLY after Verify + OperatorRole have
// both already passed, and only when the ticket is past half its lifetime — it
// never grants a session that did not already authenticate. These tests drive
// both arms deterministically via IssueWithTTL: a 12h ticket is past the 7d/2
// half-life (refresh fires); a full-7d ticket is not (no refresh). The reused
// helpers (newDashGateAuth, reachRecorder, dashTestUA) live in
// admin_dashboard_auth_test.go.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/operator"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

// operatorSetCookieValue returns the value the response plants for the operator
// cookie, or "" when no fresh cookie was set. A sliding re-mint sets a
// non-empty value (setOperatorCookie); no refresh sets no header at all.
func operatorSetCookieValue(rec *httptest.ResponseRecorder) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessions.OperatorCookieName && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

func TestDashboardGate_SlidingRefresh(t *testing.T) {
	const did = "did:plc:slideoperator12345678"

	t.Run("past half-life re-mints a fresh cookie", func(t *testing.T) {
		store, iss, ver := newDashGateAuth(t)
		if err := relaystoretest.GrantOperatorRole(context.Background(), store, did, string(operator.RoleAdmin), "test"); err != nil {
			t.Fatalf("grant: %v", err)
		}
		// 12h remaining << 3.5d half-life ⇒ refresh must fire.
		tok, err := iss.IssueWithTTL(did, "", "", dashTestUA, sessions.FlowOperator, 12*time.Hour)
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
		req.Header.Set("User-Agent", dashTestUA)
		req.AddCookie(&http.Cookie{Name: sessions.OperatorCookieName, Value: tok})

		inner, reached := reachRecorder()
		rec := httptest.NewRecorder()
		requireDashboardAuthWithIdentity(ver, store, iss, nil, inner).ServeHTTP(rec, req)

		if !*reached {
			t.Fatal("valid operator request must be granted")
		}
		fresh := operatorSetCookieValue(rec)
		if fresh == "" {
			t.Fatal("past-half-life session must re-mint a fresh operator cookie (sliding refresh)")
		}
		if fresh == tok {
			t.Fatal("re-minted cookie must be a NEW ticket, not the original")
		}
		// The re-minted ticket must itself verify for the same operator+UA.
		v, verr := ver.Verify(fresh, dashTestUA, sessions.FlowOperator)
		if verr != nil {
			t.Fatalf("re-minted ticket does not verify: %v", verr)
		}
		if v.DID != did {
			t.Fatalf("re-minted ticket DID = %q, want %q", v.DID, did)
		}
		// And its lifetime is extended well past the original 12h.
		if time.Until(v.ExpiresAt) < 24*time.Hour {
			t.Fatalf("re-minted ticket expiry not extended: %v remaining", time.Until(v.ExpiresAt))
		}
	})

	t.Run("fresh session does NOT re-mint", func(t *testing.T) {
		store, iss, ver := newDashGateAuth(t)
		if err := relaystoretest.GrantOperatorRole(context.Background(), store, did, string(operator.RoleAdmin), "test"); err != nil {
			t.Fatalf("grant: %v", err)
		}
		// Full 7d remaining > 3.5d half-life ⇒ no refresh.
		tok, err := iss.IssueWithTTL(did, "", "", dashTestUA, sessions.FlowOperator, 7*24*time.Hour)
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
		req.Header.Set("User-Agent", dashTestUA)
		req.AddCookie(&http.Cookie{Name: sessions.OperatorCookieName, Value: tok})

		inner, reached := reachRecorder()
		rec := httptest.NewRecorder()
		requireDashboardAuthWithIdentity(ver, store, iss, nil, inner).ServeHTTP(rec, req)

		if !*reached {
			t.Fatal("valid operator request must be granted")
		}
		if got := operatorSetCookieValue(rec); got != "" {
			t.Fatal("a fresh (pre-half-life) session must NOT re-mint the cookie")
		}
	})

	t.Run("nil issuer never re-mints (gate still valid)", func(t *testing.T) {
		store, iss, ver := newDashGateAuth(t)
		if err := relaystoretest.GrantOperatorRole(context.Background(), store, did, string(operator.RoleAdmin), "test"); err != nil {
			t.Fatalf("grant: %v", err)
		}
		tok, err := iss.IssueWithTTL(did, "", "", dashTestUA, sessions.FlowOperator, 12*time.Hour)
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
		req.Header.Set("User-Agent", dashTestUA)
		req.AddCookie(&http.Cookie{Name: sessions.OperatorCookieName, Value: tok})

		inner, reached := reachRecorder()
		rec := httptest.NewRecorder()
		// nil issuer: the session is still served, just not refreshed.
		requireDashboardAuthWithIdentity(ver, store, nil, nil, inner).ServeHTTP(rec, req)

		if !*reached {
			t.Fatal("valid operator request must still be granted with a nil issuer")
		}
		if got := operatorSetCookieValue(rec); got != "" {
			t.Fatal("nil issuer must not re-mint a cookie")
		}
	})
}
