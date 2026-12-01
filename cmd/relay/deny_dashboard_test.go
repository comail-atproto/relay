// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestDenyDashboard pins the "logged out → sign-in screen, not a bare 401"
// behavior (chainlink #1252) without changing how API/machine callers are
// denied: only a browser GET navigation (Accept: text/html) redirects.
func TestDenyDashboard(t *testing.T) {
	// Browser navigation → 303 to the sign-in page.
	br := httptest.NewRequest("GET", "/ui/", nil)
	br.Header.Set("Accept", "text/html,application/xhtml+xml")
	rec := httptest.NewRecorder()
	denyDashboard(rec, br, "no-cookie", nil, "")
	if rec.Code != http.StatusSeeOther {
		t.Errorf("browser GET = %d, want 303", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/operator/login" {
		t.Errorf("redirect Location = %q, want /operator/login", loc)
	}

	// API/machine GET (no text/html Accept) → 401, unchanged.
	api := httptest.NewRequest("GET", "/ui/", nil)
	recAPI := httptest.NewRecorder()
	denyDashboard(recAPI, api, "no-cookie", nil, "")
	if recAPI.Code != http.StatusUnauthorized {
		t.Errorf("api GET (no html accept) = %d, want 401", recAPI.Code)
	}

	// POST (mutation/API), even with an html Accept → 401: only GET navigations
	// redirect, so a logged-out POST never silently turns into a sign-in GET.
	post := httptest.NewRequest("POST", "/admin/x", nil)
	post.Header.Set("Accept", "text/html")
	recPost := httptest.NewRecorder()
	denyDashboard(recPost, post, "no-cookie", nil, "")
	if recPost.Code != http.StatusUnauthorized {
		t.Errorf("POST = %d, want 401", recPost.Code)
	}
}
