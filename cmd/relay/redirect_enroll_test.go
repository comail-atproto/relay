// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The bare /enroll URL must redirect to /signup so anyone clicking an
// old bookmark, tweet, or onboarding-email link lands on the new
// account-first flow. Load-bearing for Phase 3 of the spec.
func TestRedirectEnrollToSignup_BareGET(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/enroll", nil)
	rec := httptest.NewRecorder()
	redirectEnrollToSignup(rec, req)

	if rec.Code != http.StatusFound {
		t.Errorf("expected 302 Found, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/signup" {
		t.Errorf("Location = %q, want /signup", loc)
	}
}

// Query-string passes through verbatim so analytics referral params
// (utm_*, ref=, etc.) survive the deprecation. Any partner that
// stamped /enroll links with tracking continues to work without a
// separate migration on their side.
func TestRedirectEnrollToSignup_PreservesQueryString(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/enroll?utm_source=twitter&ref=blogpost", nil)
	rec := httptest.NewRecorder()
	redirectEnrollToSignup(rec, req)

	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "/signup?") {
		t.Fatalf("Location = %q, want prefix /signup?", loc)
	}
	if !strings.Contains(loc, "utm_source=twitter") {
		t.Errorf("Location = %q, missing utm_source param", loc)
	}
	if !strings.Contains(loc, "ref=blogpost") {
		t.Errorf("Location = %q, missing ref param", loc)
	}
}

// HEAD must redirect just like GET. Some link-checkers (Slack
// unfurling, Twitter card validators) probe with HEAD before
// following.
func TestRedirectEnrollToSignup_HEAD(t *testing.T) {
	req := httptest.NewRequest(http.MethodHead, "/enroll", nil)
	rec := httptest.NewRecorder()
	redirectEnrollToSignup(rec, req)

	if rec.Code != http.StatusFound {
		t.Errorf("expected 302 Found, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/signup" {
		t.Errorf("Location = %q, want /signup", loc)
	}
}

// POST also redirects — the legacy wizard's POST entry path was
// /enroll/auth (a sub-path), but if any old form somehow POSTs to bare
// /enroll we 302 to /signup. The browser will downgrade method to GET
// per RFC 7231 §6.4.3, which is what we want — POSTing legacy form
// fields to /signup would fail validation anyway, but a redirect to
// the new form lets the user re-fill it.
func TestRedirectEnrollToSignup_POSTRedirects(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/enroll", strings.NewReader("did=foo&domain=bar"))
	rec := httptest.NewRecorder()
	redirectEnrollToSignup(rec, req)

	if rec.Code != http.StatusFound {
		t.Errorf("expected 302 Found, got %d", rec.Code)
	}
}

// The bare /enroll path was
// being redirected, but `/enroll/` (with trailing slash) — which the
// legacy EnrollHandler.handleLanding accepts as a synonym — fell
// through to the prefix handler and hit the legacy form. Reproduce
// the production wiring (siteMux with the wrapper from public.go) and
// pin the contract:
//
//   - /enroll/  → 302 to /signup
//   - /enroll/attest/callback → routes to EnrollHandler subtree
//
// This test lives at the mux level (not the bare handler) because the
// bug is in the routing seam, not in redirectEnrollToSignup itself.
func TestEnrollSlashRedirects(t *testing.T) {
	subtreeRan := false
	enrollSubtree := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		subtreeRan = true
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("subtree-handler-ran"))
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/enroll", redirectEnrollToSignup)
	// Mirror public.go: wrap the subtree so bare `/enroll/` redirects
	// while sub-paths route into the legacy handler.
	mux.Handle("/enroll/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/enroll/" {
			redirectEnrollToSignup(w, r)
			return
		}
		enrollSubtree.ServeHTTP(w, r)
	}))

	t.Run("/enroll/ trailing slash redirects to /signup", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/enroll/", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusFound {
			t.Errorf("expected 302 Found, got %d (body=%q)", rec.Code, rec.Body.String())
		}
		if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/signup") {
			t.Errorf("Location = %q, want prefix /signup", loc)
		}
		if subtreeRan {
			t.Errorf("subtree handler ran for /enroll/ — must redirect instead")
		}
	})

	t.Run("/enroll/attest/callback unaffected", func(t *testing.T) {
		subtreeRan = false
		req := httptest.NewRequest(http.MethodGet, "/enroll/attest/callback", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code == http.StatusFound {
			t.Errorf("/enroll/attest/callback was redirected — OAuth callback must stay routed")
		}
		if !subtreeRan {
			t.Errorf("subtree handler did not run for /enroll/attest/callback (status=%d body=%q)",
				rec.Code, rec.Body.String())
		}
	})
}

// Sub-paths under /enroll/ are NOT this handler's responsibility —
// they're routed by the http.ServeMux prefix handler to the legacy
// EnrollHandler so /enroll/attest/callback (the atproto OAuth callback
// URL, can't move) and /enroll/resolve (AJAX) keep working.
//
// We assert this contract by mounting both routes and confirming that
// /enroll/attest/callback does NOT redirect — it would be a regression
// breaking every in-flight OAuth round-trip if it did.
func TestRedirectEnrollToSignup_SubPathsUnaffected(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/enroll", redirectEnrollToSignup)
	// Stand in for EnrollHandler — any non-302 response proves the
	// subtree handler ran instead of the redirect.
	mux.HandleFunc("/enroll/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("subtree-handler-ran"))
	})

	for _, path := range []string{"/enroll/attest/callback", "/enroll/resolve", "/enroll/auth"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code == http.StatusFound {
				t.Errorf("path=%s was redirected — must stay routed to EnrollHandler subtree", path)
			}
			if rec.Body.String() != "subtree-handler-ran" {
				t.Errorf("path=%s did not reach the subtree handler (body=%q, status=%d)", path, rec.Body.String(), rec.Code)
			}
		})
	}
}
