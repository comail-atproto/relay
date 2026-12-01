// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestProductionInfraHostRoutesMemberStatus(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	defer store.Close()
	unsubscriber := relay.NewUnsubscriber(make([]byte, 32), store, "https://smtp.atmos.email")
	health := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	memberStatus := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/member/status" {
			t.Fatalf("member status path = %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	infraMux := buildInfraMux(unsubscriber, nil, health, memberStatus)
	router := relay.NewPublicRouter(map[string]relay.HostRoute{
		"smtp.atmos.email": {Role: relay.RoleInfra},
	}, http.NotFoundHandler(), infraMux, http.NotFoundHandler())

	req := httptest.NewRequest(http.MethodGet, "https://smtp.atmos.email/member/status?did=did:plc:test", nil)
	req.Host = "smtp.atmos.email"
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("GET https://smtp.atmos.email/member/status status = %d, want member handler response 401", rr.Code)
	}
}

func TestProductionInfraHostUnsubscribeNeedsNoAssets(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	key := make([]byte, 32)
	unsubscriber := relay.NewUnsubscriber(key, store, "https://smtp.example.test")
	token := relay.SignUnsubToken(key, relay.UnsubToken{
		MemberDID: "did:plc:synthetic", Recipient: "reader@example.test", ExpiresAt: time.Now().Add(time.Hour),
	})
	infra := buildInfraMux(unsubscriber, nil, http.NotFoundHandler(), nil)
	router := relay.NewPublicRouter(map[string]relay.HostRoute{
		"smtp.example.test": {Role: relay.RoleInfra},
	}, http.NotFoundHandler(), infra, http.NotFoundHandler())
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://smtp.example.test/u/"+token, nil))
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "<main>") || strings.Contains(body, "/ui/") {
		t.Fatalf("infra confirmation must render without site assets: status=%d", response.Code)
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://smtp.example.test/ui/static/app.css", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("infra asset route widened: status=%d", response.Code)
	}
}

func TestSupportedSiteRoutingModesRouteMemberStatus(t *testing.T) {
	withStagingProbe(t, true, true)
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	unsubscriber := relay.NewUnsubscriber(make([]byte, 32), store, "https://staging.example.test")
	health := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	memberStatus := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/member/status" {
			t.Fatalf("member status path = %q", r.URL.Path)
		}
		w.Header().Set("X-Member-Status-Test", "reached")
		w.WriteHeader(http.StatusUnauthorized)
	})
	deps := publicDeps{
		cfg:          &RelayConfig{Environment: EnvironmentStaging, SiteBaseURL: "https://staging.example.test", PublicHTTPAddr: "127.0.0.1:8090"},
		unsubscriber: unsubscriber,
	}
	siteMux := buildAccountsSiteMux(deps, http.NotFoundHandler(), health, memberStatusSiteHandler(deps.cfg, memberStatus))

	t.Run("staging plain HTTP listener", func(t *testing.T) {
		withStagingProbe(t, true, true)
		cfg := &RelayConfig{Environment: EnvironmentStaging, PublicHTTPAddr: "127.0.0.1:8090"}
		handler, gotTLS := buildPublicHandlerAndTLS(cfg, nil, siteMux, http.NotFoundHandler(), nil)
		if handler == nil || gotTLS != nil {
			t.Fatal("HTTP-only staging requires a handler without local TLS")
		}
		assertMemberStatusRoute(t, handler, "http://127.0.0.1/member/status?did=did:plc:test")
	})

	t.Run("legacy single certificate listener", func(t *testing.T) {
		handler, gotTLS := buildPublicHandlerAndTLS(&RelayConfig{}, &tls.Config{}, siteMux, http.NotFoundHandler(), nil)
		if handler == nil || gotTLS == nil {
			t.Fatal("legacy routing did not produce a public handler and TLS config")
		}
		assertMemberStatusRoute(t, handler, "https://legacy.example.test/member/status?did=did:plc:test")
	})
}

func TestMemberStatusSiteHandlerDoesNotWidenProductionSNIHost(t *testing.T) {
	withStagingProbe(t, true, true)
	memberStatus := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, tc := range []struct {
		name string
		cfg  *RelayConfig
		want bool
	}{
		{name: "staging direct listener", cfg: &RelayConfig{Environment: EnvironmentStaging, PublicHTTPAddr: "127.0.0.1:8090", PublicDomains: []PublicDomain{{Host: "staging.example.test"}}}, want: true},
		{name: "legacy single certificate", cfg: &RelayConfig{}, want: true},
		{name: "production SNI", cfg: &RelayConfig{PublicDomains: []PublicDomain{{Host: "comail.at"}, {Host: "smtp.atmos.email"}}}, want: false},
		{name: "production loopback behind ingress", cfg: &RelayConfig{Environment: EnvironmentProduction, PublicHTTPAddr: "127.0.0.1:8090", PublicDomains: []PublicDomain{{Host: "comail.at", Role: "site"}, {Host: "smtp.atmos.email", Role: "infra"}}}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := memberStatusSiteHandler(tc.cfg, memberStatus)
			if (got != nil) != tc.want {
				t.Fatalf("memberStatusSiteHandler() present = %v, want %v", got != nil, tc.want)
			}
		})
	}
}

func TestProductionLoopbackMemberStatusRemainsOnInfraHost(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := &RelayConfig{
		Environment: EnvironmentProduction, PublicHTTPAddr: "127.0.0.1:8090",
		SiteBaseURL:   "https://comail.at",
		PublicDomains: []PublicDomain{{Host: "comail.at", Role: "site"}, {Host: "smtp.atmos.email", Role: "infra"}},
	}
	memberStatus := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	site := buildAccountsSiteMux(publicDeps{cfg: cfg, unsubscriber: relay.NewUnsubscriber(make([]byte, 32), store, "https://comail.at")}, http.NotFoundHandler(), http.NotFoundHandler(), memberStatusSiteHandler(cfg, memberStatus))
	router, transportTLS := buildPublicHandlerAndTLS(cfg, nil, site, memberStatus, nil)
	if transportTLS != nil {
		t.Fatal("loopback backend unexpectedly requires local TLS")
	}
	for _, tc := range []struct {
		host string
		want int
	}{{"comail.at", http.StatusNotFound}, {"smtp.atmos.email", http.StatusUnauthorized}} {
		request := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/member/status", nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != tc.want {
			t.Fatalf("%s member status %d, want %d", tc.host, response.Code, tc.want)
		}
	}
}

func assertMemberStatusRoute(t *testing.T, handler http.Handler, rawURL string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized || rr.Header().Get("X-Member-Status-Test") != "reached" {
		t.Fatalf("GET %s = status %d marker %q, want member handler 401", rawURL, rr.Code, rr.Header().Get("X-Member-Status-Test"))
	}
}

func TestBuilderConsoleErrorAllowedRequiresOriginAndSession(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	issuer, err := sessions.NewIssuer(secret, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sessions.NewVerifier(secret)
	if err != nil {
		t.Fatal(err)
	}
	const (
		did = "did:plc:consoleerrors"
		ua  = "console-error-test/1.0"
	)
	token, err := issuer.Issue(did, "builder.test", "", ua, sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	allowed := newBuilderConsoleErrorAllowed(verifier, "https://build.comail.at")
	sessionAllowed := newBuilderConsoleSessionAllowed(verifier)

	request := func(host, userAgent string, withCookie bool) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://"+host+"/missing", nil)
		r.Host = host
		r.Header.Set("User-Agent", userAgent)
		if withCookie {
			r.AddCookie(&http.Cookie{Name: sessions.AccountSessionCookieName, Value: token})
		}
		return r
	}

	if !allowed(request("build.comail.at:443", ua, true)) {
		t.Fatal("valid builder origin and session should select console errors")
	}
	if allowed(request("comail.at", ua, true)) {
		t.Fatal("marketing origin must not select console errors")
	}
	if !sessionAllowed(request("comail.at", ua, true)) || !sessionAllowed(request("build.comail.at", ua, true)) {
		t.Fatal("legacy domain navigation must recognize a valid account session on either origin")
	}
	if sessionAllowed(request("comail.at", ua, false)) || sessionAllowed(request("comail.at", "different-ua", true)) {
		t.Fatal("legacy navigation must require a valid UA-bound session")
	}
	if allowed(request("build.comail.at", ua, false)) {
		t.Fatal("anonymous builder request must not select console errors")
	}
	if allowed(request("build.comail.at", "different-ua", true)) {
		t.Fatal("invalid session binding must not select console errors")
	}

}

// TestParseHostRole_Proxy verifies the "proxy" role string maps to
// relay.RoleProxy (chainlink #1375), and that the existing roles still
// resolve — a regression here would silently break every public host.
func TestParseHostRole_Proxy(t *testing.T) {
	cases := map[string]relay.HostRole{
		"site":     relay.RoleSite,
		"infra":    relay.RoleInfra,
		"redirect": relay.RoleRedirect,
		"proxy":    relay.RoleProxy,
		"console":  relay.RoleConsole,
		"docs":     relay.RoleDocs,
		"mta-sts":  relay.RoleMTASTS,
		// case + whitespace tolerant, matching the implementation.
		"  Proxy  ": relay.RoleProxy,
	}
	for in, want := range cases {
		got, err := parseHostRole(in)
		if err != nil {
			t.Errorf("parseHostRole(%q) unexpected error: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("parseHostRole(%q) = %d; want %d", in, got, want)
		}
	}
	// Unknown role must error so a typo fails loudly at startup.
	if _, err := parseHostRole("bogus"); err == nil {
		t.Errorf("parseHostRole(\"bogus\") should error")
	}
}

// TestBuildHostReverseProxy_DirectorRewritesHostAndSetsForwardedHeaders
// is the security-critical test for the public reverse proxy (chainlink
// #1375). It exercises the Director on a synthetic request and asserts:
//
//   - req.URL.Scheme/Host + req.Host are rewritten to the upstream, so
//     the upstream server matches its virtual host AND the TLS SNI
//     matches the upstream certificate.
//   - req.URL.Path + RawQuery are preserved verbatim.
//   - X-Forwarded-Host is the ORIGINAL inbound host (public.example.test),
//     NOT the upstream — so Roundcube generates public-facing URLs.
//   - X-Forwarded-Proto is "https".
//   - A client-supplied spoofed X-Forwarded-Host/Proto does NOT survive:
//     the Director overwrites (never appends), so the spoofed value is
//     gone after the Director runs.
func TestBuildHostReverseProxy_DirectorRewritesHostAndSetsForwardedHeaders(t *testing.T) {
	const inboundHost = "public.example.test"
	upstream, err := url.Parse("https://upstream.example.test")
	if err != nil {
		t.Fatalf("parse upstream: %v", err)
	}
	director := newProxyDirector(inboundHost, upstream)

	// Synthesize an inbound request the way the relay receives it: the
	// outbound Scheme/Host are empty (the proxy fills them), the inbound
	// Host is on req.Host, and a client-supplied spoofed forwarded header
	// MUST be overwritten.
	req := httptest.NewRequest("GET", "/?compose=1", nil)
	req.Host = inboundHost
	req.Header.Set("X-Forwarded-Host", "evil.example.com")
	req.Header.Set("X-Forwarded-Proto", "http")

	director(req)

	// URL.Scheme/Host + req.Host must point at the upstream so nginx's
	// serverName vhost matches AND the TLS SNI matches the tailscale cert.
	if req.URL.Scheme != "https" {
		t.Errorf("URL.Scheme = %q; want https", req.URL.Scheme)
	}
	if req.URL.Host != "upstream.example.test" {
		t.Errorf("URL.Host = %q; want upstream.example.test", req.URL.Host)
	}
	if req.Host != "upstream.example.test" {
		t.Errorf("Host = %q; want upstream.example.test (vhost + SNI)", req.Host)
	}
	// Path + RawQuery preserved verbatim.
	if req.URL.Path != "/" {
		t.Errorf("Path = %q; want /", req.URL.Path)
	}
	if req.URL.RawQuery != "compose=1" {
		t.Errorf("RawQuery = %q; want compose=1", req.URL.RawQuery)
	}
	// Anti-spoof: the client's evil values must be gone, replaced by the
	// relay's authoritative forwarded headers (overwrite, not append).
	if got := req.Header.Get("X-Forwarded-Host"); got != inboundHost {
		t.Errorf("X-Forwarded-Host = %q; want %q (spoof not overwritten)", got, inboundHost)
	}
	if got := req.Header.Get("X-Forwarded-Proto"); got != "https" {
		t.Errorf("X-Forwarded-Proto = %q; want https (spoof not overwritten)", got)
	}
	// X-Forwarded-Host must never carry a duplicate appended value.
	if len(req.Header.Values("X-Forwarded-Host")) != 1 {
		t.Errorf("X-Forwarded-Host has %d values; want exactly 1 (no append)", len(req.Header.Values("X-Forwarded-Host")))
	}
}

// TestBuildHostReverseProxy_PreservesPathAndQueryAcrossSegments verifies the
// Director does not munge path segments or a multi-key query string —
// Roundcube uses path-based routes (?_task=mailbox&_action=...) that must
// survive the proxy hop unchanged.
func TestBuildHostReverseProxy_PreservesPathAndQueryAcrossSegments(t *testing.T) {
	upstream, _ := url.Parse("https://upstream.example.test")
	director := newProxyDirector("public.example.test", upstream)

	req := httptest.NewRequest("GET", "/?_task=mail&_mbox=INBOX&_uid=42", nil)
	req.Host = "public.example.test"
	director(req)

	if req.URL.Path != "/" {
		t.Errorf("Path = %q; want /", req.URL.Path)
	}
	wantQ := "_task=mail&_mbox=INBOX&_uid=42"
	if req.URL.RawQuery != wantQ {
		t.Errorf("RawQuery = %q; want %q", req.URL.RawQuery, wantQ)
	}
}

func TestStagingHTTPUsesPublicGates(t *testing.T) {
	withStagingProbe(t, true, true)
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.Addr().String()
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := &RelayConfig{
		Environment:    EnvironmentStaging,
		PublicHTTPAddr: address,
		SiteBaseURL:    "https://staging.example.test",
		StateDir:       t.TempDir(),
	}
	cfg.BuildConsoleBaseURL = "https://builders.staging.example.test"
	cfg.PublicDomains = []PublicDomain{
		{Host: "staging.example.test", Role: "site"},
		{Host: "builders.staging.example.test", Role: "console"},
	}
	if err := os.WriteFile(filepath.Join(cfg.StateDir, "maintenance.flag"), []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(cfg.StateDir, "session.secret")
	if err := os.WriteFile(secretPath, []byte(base64.StdEncoding.EncodeToString([]byte("shared-oauth-bridge-test-secret-32bytes"))), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.SessionSecretFile = secretPath
	setup := setupPublicServer(publicDeps{
		adminAPI:     admin.New(store, "test-admin-token", "example.test"),
		cfg:          cfg,
		store:        store,
		unsubscriber: relay.NewUnsubscriber(make([]byte, 32), store, "https://staging.example.test"),
		metrics:      relay.NewMetrics(prometheus.NewRegistry()),
	})
	if setup.HTTPServer == nil {
		t.Fatal("verified staging must start its HTTP listener")
	}
	t.Cleanup(func() {
		_ = setup.HTTPServer.Close()
	})
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/", http.StatusServiceUnavailable},
		{"/healthz", http.StatusOK},
		{"/version", http.StatusOK},
	} {
		rr := httptest.NewRecorder()
		setup.HTTPServer.Handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "http://staging.example.test"+tc.path, nil))
		if rr.Code != tc.want {
			t.Errorf("maintenance GET %s = %d, want %d", tc.path, rr.Code, tc.want)
		}
	}
	if err := os.Remove(filepath.Join(cfg.StateDir, "maintenance.flag")); err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	setup.HTTPServer.Handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "http://staging.example.test/account/console/domains", nil))
	if rr.Code != http.StatusMovedPermanently || rr.Header().Get("Location") != cfg.BuildConsoleBaseURL+"/domains" {
		t.Fatalf("HTTP listener bypassed console routing: %d location %q", rr.Code, rr.Header().Get("Location"))
	}
}

func TestStagingHTTPBuildsConsoleRouterWithoutLocalTLS(t *testing.T) {
	withStagingProbe(t, true, true)
	cfg := &RelayConfig{
		Environment:         EnvironmentStaging,
		PublicHTTPAddr:      "127.0.0.1:8090",
		BuildConsoleBaseURL: "https://builders.staging.example.test",
		PublicDomains: []PublicDomain{
			{Host: "staging.example.test", Role: "site"},
			{Host: "builders.staging.example.test", Role: "console"},
		},
	}
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Routed-Path", r.URL.Path)
		w.WriteHeader(http.StatusOK)
	})
	handler, gotTLS := buildPublicHandlerAndTLS(cfg, nil, site, http.NotFoundHandler(),
		func(r *http.Request) bool { return r.Header.Get("X-Test-Console-Access") == "allowed" })
	if handler == nil || gotTLS != nil {
		t.Fatal("HTTP-only staging must have a host router and no local TLS config")
	}
	for _, tc := range []struct {
		name, host, path, access string
		status                   int
		routed, location         string
	}{
		{"signed-out landing", "builders.staging.example.test", "/", "", 200, "/for-builders", ""},
		{"signed-in console", "builders.staging.example.test", "/", "allowed", 200, "/account/console", ""},
		{"signed-in domains", "builders.staging.example.test", "/domains", "allowed", 200, "/account/console/domains", ""},
		{"denied domains", "builders.staging.example.test", "/domains", "", 303, "", "/"},
		{"login route", "builders.staging.example.test", "/auth/login", "", 200, "/auth/login", ""},
		{"handoff route", "builders.staging.example.test", "/auth/handoff", "", 200, "/auth/handoff", ""},
		{"OAuth callback", "staging.example.test", "/enroll/attest/callback", "", 200, "/enroll/attest/callback", ""},
		{"legacy console redirect", "staging.example.test", "/account/console/domains?view=all", "", 301, "", "https://builders.staging.example.test/domains?view=all"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://"+tc.host+tc.path, nil)
			r.Header.Set("X-Test-Console-Access", tc.access)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, r)
			if rr.Code != tc.status || rr.Header().Get("X-Routed-Path") != tc.routed || rr.Header().Get("Location") != tc.location {
				t.Fatalf("response = %d path %q location %q; want %d path %q location %q", rr.Code, rr.Header().Get("X-Routed-Path"), rr.Header().Get("Location"), tc.status, tc.routed, tc.location)
			}
		})
	}
}

func TestPublicRoutingRetainsTLSOutsideVerifiedHTTPOnlyStaging(t *testing.T) {
	for _, tc := range []struct {
		name, environment, publicAddr string
		hostname, marker              bool
	}{
		{"production", EnvironmentProduction, ":443", false, false},
		{"missing staging hostname", EnvironmentStaging, "", false, true},
		{"missing staging marker", EnvironmentStaging, "", true, false},
		{"staging with local HTTPS", EnvironmentStaging, ":443", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withStagingProbe(t, tc.hostname, tc.marker)
			cfg := &RelayConfig{
				Environment: tc.environment, PublicAddr: tc.publicAddr, PublicHTTPAddr: "127.0.0.1:8090",
				PublicDomains: []PublicDomain{{Host: "site.example.test", Role: "site", CertFile: "pending.crt", KeyFile: "pending.key"}},
			}
			handler, gotTLS := buildPublicHandlerAndTLS(cfg, nil, http.NotFoundHandler(), http.NotFoundHandler(), nil)
			if handler == nil || gotTLS == nil || gotTLS.GetCertificate == nil || gotTLS.MinVersion != tls.VersionTLS12 {
				t.Fatal("unverified HTTP-only mode must preserve the SNI TLS configuration")
			}
			if cfg.Environment == EnvironmentStaging && !cfg.IsStaging() && startPublicHTTPListener(cfg, nil, handler) != nil {
				t.Fatal("unverified staging must not start a plaintext listener")
			}
		})
	}
}

func TestProductionLoopbackBackendRetainsHostRoutesWithoutLocalCertificates(t *testing.T) {
	cfg := &RelayConfig{Environment: EnvironmentProduction, PublicHTTPAddr: "127.0.0.1:8090", PublicDomains: []PublicDomain{{Host: "relay.example.test", Role: "site", CertFile: "absent", KeyFile: "absent"}, {Host: "smtp.example.test", Role: "infra"}}}
	owner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	infra := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	handler, transportTLS := buildPublicHandlerAndTLS(cfg, nil, owner, infra, nil)
	if handler == nil || transportTLS != nil {
		t.Fatal("loopback backend still requires local TLS")
	}
	for _, tc := range []struct {
		host   string
		status int
	}{{"relay.example.test", http.StatusNoContent}, {"smtp.example.test", http.StatusUnauthorized}} {
		request := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/", nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != tc.status {
			t.Fatalf("host %s status %d", tc.host, response.Code)
		}
	}
}

func TestProductionLoopbackBackendServesAuthenticatedAPIOverTCP(t *testing.T) {
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.Addr().String()
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	api := admin.New(store, "synthetic-admin-token", "example.test")
	cfg := &RelayConfig{Environment: EnvironmentProduction, PublicHTTPAddr: address}
	server := startPublicHTTPListener(cfg, relay.NewMetrics(prometheus.NewRegistry()), api)
	if server == nil {
		t.Fatal("production backend did not start")
	}
	t.Cleanup(func() { _ = server.Close() })
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(5 * time.Second)
	for {
		response, requestErr := client.Get("http://" + address + "/admin/members")
		if requestErr == nil {
			_ = response.Body.Close()
			if response.StatusCode != http.StatusUnauthorized {
				t.Fatalf("anonymous admin API status %d", response.StatusCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("production backend never became ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	request, err := http.NewRequest(http.MethodGet, "http://"+address+"/admin/members", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer synthetic-admin-token")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("authenticated admin API status %d", response.StatusCode)
	}
}

func TestPublicRoutingHonorsBuildersLogoutIntent(t *testing.T) {
	withStagingProbe(t, true, true)
	cfg := &RelayConfig{
		Environment:    EnvironmentStaging,
		PublicHTTPAddr: "127.0.0.1:8090",
		PublicDomains:  []PublicDomain{{Host: "builders.staging.example.test", Role: "console"}},
	}
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Routed-Path", r.URL.Path) })
	handler, _ := buildPublicHandlerAndTLS(cfg, nil, site, http.NotFoundHandler(), func(*http.Request) bool { return true })
	for _, intent := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodGet, "https://builders.staging.example.test/?signed_out=1", nil)
		if intent {
			req.AddCookie(&http.Cookie{Name: "builders_logout_intent", Value: "1"})
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		expected := "/account/console"
		if intent {
			expected = "/for-builders"
		}
		if rec.Header().Get("X-Routed-Path") != expected || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("logout intent=%t route=%q, want %q without caching", intent, rec.Header().Get("X-Routed-Path"), expected)
		}
	}
}
