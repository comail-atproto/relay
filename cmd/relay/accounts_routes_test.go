// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestSiteMuxAccountPathsRequireConfiguredAccountsOrigin(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	mux := buildAccountsSiteMux(publicDeps{
		cfg:          &RelayConfig{SiteBaseURL: "https://relay.example.test"},
		unsubscriber: relay.NewUnsubscriber(make([]byte, 32), store, "https://relay.example.test"),
	}, http.NotFoundHandler(), http.NotFoundHandler(), nil)

	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://relay.example.test/account", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("GET /account without BuildConsoleBaseURL = %d, want 404 (Location %q)", response.Code, response.Header().Get("Location"))
	}
	if response.Header().Get("Location") != "" {
		t.Fatalf("GET /account without BuildConsoleBaseURL redirected to %q", response.Header().Get("Location"))
	}
}

func TestSiteMuxAccountRedirectsPreserveLegacyPathAndQuery(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	const accountsOrigin = "https://build.example.test"
	mux := buildAccountsSiteMux(publicDeps{
		cfg:          &RelayConfig{SiteBaseURL: "https://relay.example.test", BuildConsoleBaseURL: accountsOrigin},
		unsubscriber: relay.NewUnsubscriber(make([]byte, 32), store, "https://relay.example.test"),
	}, http.NotFoundHandler(), http.NotFoundHandler(), nil)

	for _, path := range []string{
		"/account?view=mail",
		"/account/email?view=mail",
		"/auth/login?view=mail",
		"/signup?view=mail",
		"/recover?view=mail",
		"/enroll?view=mail",
		"/account/domains/example.test?tab=dns",
		"/account/domains/team%2Falias?return=a%26b",
		"/account/domains/team%252Falias",
		"/signup/contact?ref=welcome",
		"/recover/confirm?token=opaque",
		"/enroll/step-one?source=bookmark",
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			t.Run(method+path, func(t *testing.T) {
				response := httptest.NewRecorder()
				mux.ServeHTTP(response, httptest.NewRequest(method, "https://relay.example.test"+path, nil))
				if response.Code != http.StatusSeeOther {
					t.Fatalf("%s %s = %d, want 303", method, path, response.Code)
				}
				if got, want := response.Header().Get("Location"), accountsOrigin+path; got != want {
					t.Fatalf("%s %s Location = %q, want %q", method, path, got, want)
				}
				for key, want := range map[string]string{"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"} {
					if got := response.Header().Get(key); got != want {
						t.Errorf("%s = %q, want %q", key, got, want)
					}
				}
			})
		}
	}
}
