// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPublicRouter_BuildersMarkerDoesNotOverrideSession(t *testing.T) {
	r := NewPublicRouter(map[string]HostRoute{"build.comail.at": {Role: RoleConsole}}, makeHandler("site"), makeHandler("infra"), makeHandler("fallback"))
	r.SetConsoleAccess(func(*http.Request) bool { return true })
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		t.Run(method, func(t *testing.T) {
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, httptest.NewRequest(method, "https://build.comail.at/?signed_out=1", nil))
			if got := rec.Body.String(); got != "site|/account/console" {
				t.Fatalf("logout landing = %q, query alone must not bypass a valid session", got)
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("logout landing must not be cached")
			}
		})
	}
}

func TestPublicRouter_RecoveryURLsKeepTheirHandlers(t *testing.T) {
	router := NewPublicRouter(map[string]HostRoute{"build.comail.at": {Role: RoleConsole}}, makeHandler("site"), makeHandler("infra"), makeHandler("fallback"))
	router.SetConsoleAccess(func(*http.Request) bool { return true })
	for _, path := range []string{"/recover", "/recover/", "/recover/sign-out"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://build.comail.at"+path, nil))
		if rec.Body.String() != "site|"+path {
			t.Fatalf("recovery path %q rewritten to %q", path, rec.Body.String())
		}
	}
}
