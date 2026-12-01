// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestSiteRoutingServesPublicBuildWithoutWebProxy(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "new-page"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "new-page", "index.html"), []byte("page"), 0o644); err != nil {
		t.Fatal(err)
	}
	mux := buildPublicArtifactHandler(&RelayConfig{PublicFrontendDistDir: root})
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(method, "/new-page/", nil))
		if rr.Code != http.StatusOK || method == http.MethodGet && rr.Body.String() != "page" {
			t.Errorf("%s public route: status=%d body=%q", method, rr.Code, rr.Body.String())
		}
	}
	unseeded := buildPublicArtifactHandler(&RelayConfig{})
	rr := httptest.NewRecorder()
	unseeded.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/new-page", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("unconfigured static root status=%d, want 404", rr.Code)
	}
}

func TestRetiredBookmarksKeepSessionsHostOnlyAndRespectLogout(t *testing.T) {
	const userAgent = "bookmark-test"
	issuer, err := sessions.NewIssuer([]byte(strings.Repeat("s", 32)), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sessions.NewVerifier([]byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	token, err := issuer.Issue("did:plc:bookmark-fixture", "", "", userAgent, sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	builders, _ := url.Parse("https://build.example.test/")
	public, _ := url.Parse("https://public.example.test/")
	cookieResponse := httptest.NewRecorder()
	sessions.SetAccountSessionCookie(cookieResponse, token)
	jar.SetCookies(builders, cookieResponse.Result().Cookies())
	if len(jar.Cookies(public)) != 0 {
		t.Fatal("Builders session escaped to the public host")
	}

	cfg := &RelayConfig{
		PublicHTTPAddr: "127.0.0.1:8090", BuildConsoleBaseURL: builders.Scheme + "://" + builders.Host,
		PublicDomains: []PublicDomain{{Host: public.Host, Role: "site"}, {Host: builders.Host, Role: "console"}},
	}
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(r.URL.Path)) })
	router, _ := buildPublicHandlerAndTLS(cfg, nil, site, http.NotFoundHandler(), newBuilderConsoleSessionAllowed(verifier))
	request := func(raw string) *httptest.ResponseRecorder {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, raw, nil)
		req.Header.Set("User-Agent", userAgent)
		for _, cookie := range jar.Cookies(u) {
			req.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if len(response.Result().Cookies()) != 0 {
			t.Fatal("retired bookmark created a session or nonce")
		}
		return response
	}
	if response := request(builders.String()); response.Code != http.StatusOK || response.Body.String() != "/account/console" {
		t.Fatal("verified Builders session did not reach the console")
	}
	jar.SetCookies(builders, []*http.Cookie{{Name: "builders_logout_intent", Value: "1", Path: "/", Secure: true}})
	if response := request(builders.String()); response.Code != http.StatusOK || response.Body.String() != "/for-builders" {
		t.Fatal("logout intent allowed the saved session to reopen the console")
	}
	for _, path := range []string{"/account", "/account/"} {
		response := request(public.Scheme + "://" + public.Host + path)
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != cfg.BuildConsoleBaseURL+"/auth/session" {
			t.Fatal("public bookmark bypassed the Accounts session entrance")
		}
		response = request(builders.Scheme + "://" + builders.Host + path)
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != cfg.BuildConsoleBaseURL+"/" {
			t.Fatal("Builders bookmark bypassed its current entrance")
		}
	}
	if len(jar.Cookies(public)) != 0 || len(jar.Cookies(builders)) != 2 {
		t.Fatal("bookmark changed the host-only session or created a nonce")
	}
}
