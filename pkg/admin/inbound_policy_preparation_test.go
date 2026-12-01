// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPreparedInboundPolicyRequiresProof(t *testing.T) {
	w := httptest.NewRecorder()
	(&API{}).serveInboundPolicy(w, httptest.NewRequest(http.MethodPut, "/", nil), "owned.example")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

func TestPreparedInboundStateRejectsAmbiguousOwner(t *testing.T) {
	a, _ := testAccountAPI(t)
	for _, query := range []string{"", "?did=", "?did=one&did=two", "?did=one&extra=two"} {
		r := authedRequest(http.MethodGet, "/admin/account/domains/owned.example/inbound-mode"+query, nil)
		w := httptest.NewRecorder()
		a.handleAccountDomainInbound(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("query %q: status = %d, want 400", query, w.Code)
		}
	}
	w := httptest.NewRecorder()
	a.handleAccountDomainInbound(w, httptest.NewRequest(http.MethodGet, "/admin/account/domains/owned.example/inbound-mode?did=one", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("uncredentialed status = %d, want 401", w.Code)
	}
}
