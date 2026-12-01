// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicRouterRetiredBuildersDoNotRequireClassicAccess(t *testing.T) {
	for _, host := range []string{"comail.at", "build.comail.at"} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			for path, target := range map[string]string{
				"/account/aliases": "/aliases", "/account/api-keys": "/api-keys",
				"/account/bounces": "/bounces", "/account/deliverability": "/deliverability",
				"/account/dmarc": "/deliverability", "/account/dmarc/42": "/dmarc/42",
				"/account/events": "/events", "/account/reputation": "/reputation",
				"/account/sent-emails": "/sent", "/account/suppressions": "/suppressions",
				"/account/webhooks": "/webhooks", "/account/domains": "/domains",
				"/account/domains/add": "/domains/add", "/account/domains/example.test": "/domains/example.test",
				"/account/domains/example.test/verify": "/domains/example.test/verify",
				"/account/marque-consent":              "/marque-consent",
			} {
				router := NewPublicRouter(map[string]HostRoute{
					"comail.at": {Role: RoleSite}, "build.comail.at": {Role: RoleConsole},
				}, makeHandler("site"), makeHandler("infra"), makeHandler("fallback"))
				router.SetConsoleRedirect("https://build.comail.at")
				response := httptest.NewRecorder()
				router.ServeHTTP(response, httptest.NewRequest(method, "https://"+host+path+"?domain=example.test", nil))
				if response.Code != http.StatusFound || response.Header().Get("Location") != "https://build.comail.at"+target+"?domain=example.test" {
					t.Errorf("%s %s%s: retired bookmark = %d %q", method, host, path, response.Code, response.Header().Get("Location"))
				}
			}
		}
	}
}

func TestPublicRouterRetiredBookmarksKeepAccountActions(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		for _, path := range []string{
			"/account/email", "/account/settings/delete", "/account/settings/data-export",
			"/account/app-passwords", "/account/vacation", "/recover", "/account/sign-out",
			"/account/domains/example.test/test-send", "/enroll/attest/callback",
			"/account/domains/add", "/account/domains/marque-publish",
			"/account/domains/example.test/test-results", "/account/domains/example.test/unknown",
			"/api/v1/account", "/api/v1/account/domains/example.test",
		} {
			if (path == "/account/sign-out" || path == "/account/domains/add") && method == http.MethodGet {
				continue
			}
			t.Run(method+path, func(t *testing.T) {
				site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, err := io.ReadAll(r.Body)
					if err != nil || r.Method != method || string(body) != "value=synthetic" {
						t.Fatal("routing changed the account request's method or body")
					}
					makeHandler("site").ServeHTTP(w, r)
				})
				r := NewPublicRouter(map[string]HostRoute{"build.comail.at": {Role: RoleConsole}}, site, makeHandler("infra"), makeHandler("fallback"))
				r.SetConsoleRedirect("https://build.comail.at")
				r.SetConsoleAccess(func(*http.Request) bool { return true })
				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, httptest.NewRequest(method, "https://build.comail.at"+path, strings.NewReader("value=synthetic")))
				if got := rec.Body.String(); got != "site|"+path {
					t.Fatalf("required account flow = %q, want original handler path", got)
				}
			})
		}
	}
}

func TestPublicRouterAccountBookmarksUseCurrentEntrance(t *testing.T) {
	for _, host := range []string{"comail.at", "build.comail.at"} {
		for _, path := range []string{"/account", "/account/"} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				router := NewPublicRouter(map[string]HostRoute{
					"comail.at": {Role: RoleSite}, "build.comail.at": {Role: RoleConsole},
				}, makeHandler("site"), makeHandler("infra"), makeHandler("fallback"))
				router.SetConsoleRedirect("https://build.comail.at")
				response := httptest.NewRecorder()
				router.ServeHTTP(response, httptest.NewRequest(method, "https://"+host+path, nil))
				target := "https://build.comail.at/"
				if host == "comail.at" {
					target += "auth/session"
				}
				if response.Code != http.StatusSeeOther || response.Header().Get("Location") != target || response.Header().Get("Cache-Control") != "no-store" {
					t.Errorf("%s %s%s: account bookmark = %d %q", method, host, path, response.Code, response.Header().Get("Location"))
				}
			}
		}
	}
}

func TestPublicRouterRulesBookmarkKeepsMailboxOwnership(t *testing.T) {
	router := NewPublicRouter(map[string]HostRoute{
		"comail.at": {Role: RoleSite}, "build.comail.at": {Role: RoleConsole},
	}, makeHandler("site"), makeHandler("infra"), makeHandler("fallback"))
	router.SetConsoleRedirect("https://build.comail.at")
	for _, host := range []string{"comail.at", "build.comail.at"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://"+host+"/account/rules?tab=history", nil))
		if host == "build.comail.at" {
			if response.Code != http.StatusFound || response.Header().Get("Location") != "https://build.comail.at/rules?tab=history" {
				t.Errorf("Builder rules bookmark = %d %q", response.Code, response.Header().Get("Location"))
			}
		} else if response.Body.String() != "site|/account/rules" {
			t.Errorf("claimed the mailbox owner's route: %d %q", response.Code, response.Body.String())
		}
	}
}
