// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPreparedPrivacyRejectsMissingOrForeignProof(t *testing.T) {
	for _, operation := range []string{"data-export", "deletion", "deletion/cancel"} {
		for _, did := range []string{"", "did:plc:foreign"} {
			w := httptest.NewRecorder()
			(&API{}).serveMemberPrivacy(w, consolePreparationRequest(http.MethodPost, "/", did), "did:plc:owner", operation)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("%s proof %q: status = %d, want 401", operation, did, w.Code)
			}
		}
	}
}

func TestPreparedMembershipRefusesUnprovenSubject(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/?did=did:plc:chosen", nil)
	if buildersMembershipSubject(r) != "" {
		t.Fatal("query DID was treated as a verified membership assertion")
	}
	(&API{}).handleBuildersMembership(w, r)
	if w.Code != http.StatusUnauthorized || w.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("status/cache = %d/%q", w.Code, w.Header().Get("Cache-Control"))
	}
}

func TestPreparedPolicyAndGrantsRejectUnsupportedRequests(t *testing.T) {
	a := &API{}
	w := httptest.NewRecorder()
	a.serveConsolePolicy(w, httptest.NewRequest(http.MethodPost, "/", nil), "did:plc:owner")
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("policy POST status = %d, want 405", w.Code)
	}
	for _, suffix := range []string{"/0", "/not-a-number", "/1/other"} {
		w := httptest.NewRecorder()
		a.serveMemberAppGrants(w, httptest.NewRequest(http.MethodDelete, "/", nil), "did:plc:owner", suffix)
		if w.Code != http.StatusNotFound {
			t.Fatalf("grant suffix %q: status = %d, want 404", suffix, w.Code)
		}
	}
}
