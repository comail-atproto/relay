// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicStylesRemainAvailableWithoutOperatorAssets(t *testing.T) {
	mux := buildAccountsSiteMux(publicDeps{cfg: &RelayConfig{}}, http.NotFoundHandler(), http.NotFoundHandler(), nil)
	for _, tc := range []struct{ path, content string }{
		{"/ui/static/app.css", "--font-display"},
		{"/ui/styles/public.css", "--brand-background"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/css") {
				t.Fatalf("stylesheet response: %d %q", response.Code, response.Header().Get("Content-Type"))
			}
			if !strings.Contains(response.Body.String(), tc.content) {
				t.Fatal("stylesheet content missing")
			}
		})
	}
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ui/styles/admin.css", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("Operator stylesheet response: %d", response.Code)
	}
}
