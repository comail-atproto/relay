// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func makeHandler(tag string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(tag + "|" + r.URL.Path))
	})
}

func TestPublicRouter_SiteHostServesSiteHandler(t *testing.T) {
	routes := map[string]HostRoute{
		"atmospheremail.com":     {Role: RoleSite},
		"www.atmospheremail.com": {Role: RoleSite},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	req := httptest.NewRequest("GET", "http://atmospheremail.com/enroll", nil)
	req.Host = "atmospheremail.com"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if got := rr.Body.String(); got != "site|/enroll" {
		t.Fatalf("site host should route to site handler; got=%s", got)
	}
}

func TestPublicRouter_CanonicalProductEntrances(t *testing.T) {
	routes := map[string]HostRoute{
		"comail.at":       {Role: RoleSite},
		"build.comail.at": {Role: RoleConsole},
		"inbox.comail.at": {Role: RoleProxy, Proxy: makeHandler("inbox")},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))
	r.SetConsoleRedirect("https://build.comail.at")
	r.SetInboxOrigin("https://inbox.comail.at")
	r.SetInboxContinuationCookie("signed_inbox_continuation")

	request := func(host, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+path, nil)
		req.Host = host
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		return rr
	}

	if got := request("comail.at", "/").Body.String(); got != "site|/" {
		t.Fatalf("comail.at root = %q, want public marketing shell", got)
	}
	if rr := request("comail.at", "/signup?plan=builder"); rr.Code != http.StatusPermanentRedirect || rr.Header().Get("Location") != "https://build.comail.at/auth/login?plan=builder" {
		t.Fatalf("legacy builder login = (%d,%q), want 308 to build login", rr.Code, rr.Header().Get("Location"))
	}
	if rr := request("comail.at", "/webmail/login?handle=alice.test"); rr.Code != http.StatusPermanentRedirect || rr.Header().Get("Location") != "https://inbox.comail.at/webmail/login?handle=alice.test" {
		t.Fatalf("legacy inbox login = (%d,%q), want 308 to inbox login", rr.Code, rr.Header().Get("Location"))
	}
	continuationReq := httptest.NewRequest(http.MethodGet, "https://comail.at/webmail/login", nil)
	continuationReq.Host = "comail.at"
	continuationReq.AddCookie(&http.Cookie{Name: "signed_inbox_continuation", Value: "opaque-signed-value"})
	continuationRec := httptest.NewRecorder()
	r.ServeHTTP(continuationRec, continuationReq)
	if got := continuationRec.Body.String(); got != "site|/webmail/login" {
		t.Fatalf("existing inbox continuation = %q, want relay callback handler", got)
	}
	if got := request("inbox.comail.at", "/webmail/login").Body.String(); got != "site|/webmail/login" {
		t.Fatalf("inbox login = %q, want relay login handler", got)
	}
	if got := request("inbox.comail.at", "/").Body.String(); got != "inbox|/" {
		t.Fatalf("inbox app root = %q, want inbox proxy", got)
	}
}

func TestPublicRouter_BuilderRootRoutesByAuthenticatedAccess(t *testing.T) {
	routes := map[string]HostRoute{"build.comail.at": {Role: RoleConsole}}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))
	allowed := false
	r.SetConsoleAccess(func(*http.Request) bool { return allowed })

	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://build.comail.at"+path, nil)
		req.Host = "build.comail.at"
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		return rr
	}

	if got := request("/").Body.String(); got != "site|/for-builders" {
		t.Fatalf("signed-out build root = %q, want builder marketing", got)
	}
	if rr := request("/domains"); rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/" {
		t.Fatalf("signed-out console page = (%d,%q), want 303 to builder landing", rr.Code, rr.Header().Get("Location"))
	}

	allowed = true
	if got := request("/").Body.String(); got != "site|/account/console" {
		t.Fatalf("signed-in build root = %q, want builder console", got)
	}
	if got := request("/domains").Body.String(); got != "site|/account/console/domains" {
		t.Fatalf("signed-in console page = %q, want console shell", got)
	}
}

func TestPublicRouter_InfraHostServesInfraHandler(t *testing.T) {
	routes := map[string]HostRoute{
		"smtp.atmos.email": {Role: RoleInfra},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	req := httptest.NewRequest("GET", "http://smtp.atmos.email/u/abc", nil)
	req.Host = "smtp.atmos.email"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if got := rr.Body.String(); got != "infra|/u/abc" {
		t.Fatalf("infra host should route to infra handler; got=%s", got)
	}
}

func TestPublicRouter_RedirectHostEmits301WithPath(t *testing.T) {
	routes := map[string]HostRoute{
		"atmos.email": {Role: RoleRedirect, RedirectTo: "https://atmospheremail.com"},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	req := httptest.NewRequest("GET", "http://atmos.email/about?x=1", nil)
	req.Host = "atmos.email"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusMovedPermanently {
		t.Fatalf("want 301, got %d", rr.Code)
	}
	loc := rr.Header().Get("Location")
	if loc != "https://atmospheremail.com/about?x=1" {
		t.Fatalf("want redirect to https://atmospheremail.com/about?x=1; got=%s", loc)
	}
}

func TestPublicRouter_RedirectRoot(t *testing.T) {
	routes := map[string]HostRoute{
		"www.atmos.email": {Role: RoleRedirect, RedirectTo: "https://atmospheremail.com"},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	req := httptest.NewRequest("GET", "http://www.atmos.email/", nil)
	req.Host = "www.atmos.email"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if loc := rr.Header().Get("Location"); loc != "https://atmospheremail.com/" {
		t.Fatalf("root redirect should preserve trailing slash; got=%s", loc)
	}
}

func TestPublicRouter_UnknownHostHitsFallback(t *testing.T) {
	routes := map[string]HostRoute{
		"atmospheremail.com": {Role: RoleSite},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	req := httptest.NewRequest("GET", "http://example.com/anything", nil)
	req.Host = "example.com"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if got := rr.Body.String(); got != "fb|/anything" {
		t.Fatalf("unknown host should hit fallback; got=%s", got)
	}
}

func TestPublicRouter_PortIsStrippedFromHost(t *testing.T) {
	routes := map[string]HostRoute{
		"atmospheremail.com": {Role: RoleSite},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	req := httptest.NewRequest("GET", "http://atmospheremail.com/about", nil)
	req.Host = "atmospheremail.com:443"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if got := rr.Body.String(); got != "site|/about" {
		t.Fatalf("host:port should match bare host; got=%s", got)
	}
}

func TestPublicRouter_HostIsCaseInsensitive(t *testing.T) {
	routes := map[string]HostRoute{
		"atmospheremail.com": {Role: RoleSite},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	req := httptest.NewRequest("GET", "http://ATMOSPHEREMAIL.COM/about", nil)
	req.Host = "ATMOSPHEREMAIL.COM"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if got := rr.Body.String(); got != "site|/about" {
		t.Fatalf("uppercase host should match lowercase route; got=%s", got)
	}
}

// TestPublicRouter_RedirectExceptionServesSiteHandler verifies the
// per-host exception list — redirect hosts can carve out specific
// paths that should be served by the site handler instead of issuing
// a 308. The cutover puts atmospheremail.com behind a 308 → comail.at
// but keeps /.well-known/atproto-oauth-client-metadata.json on
// atmospheremail.com (legacy client_id document) so in-flight OAuth
// flows whose PDS resolves the old client_id URL still find a
// document.
func TestPublicRouter_RedirectExceptionServesSiteHandler(t *testing.T) {
	routes := map[string]HostRoute{
		"atmospheremail.com": {
			Role:           RoleRedirect,
			RedirectTo:     "https://comail.at",
			RedirectCode:   308,
			RedirectExcept: []string{"/.well-known/atproto-oauth-client-metadata.json"},
		},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	req := httptest.NewRequest("GET", "http://atmospheremail.com/.well-known/atproto-oauth-client-metadata.json", nil)
	req.Host = "atmospheremail.com"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if got := rr.Body.String(); got != "site|/.well-known/atproto-oauth-client-metadata.json" {
		t.Errorf("excepted path should be served by site handler; got=%s code=%d", got, rr.Code)
	}

	req = httptest.NewRequest("GET", "http://atmospheremail.com/account", nil)
	req.Host = "atmospheremail.com"
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusPermanentRedirect {
		t.Errorf("non-excepted path should 308; got %d", rr.Code)
	}
	if loc := rr.Header().Get("Location"); loc != "https://comail.at/account" {
		t.Errorf("redirect target = %q; want https://comail.at/account", loc)
	}
}

// TestPublicRouter_RedirectCodeDefaultsTo301 keeps the legacy behavior
// for redirect entries that don't set an explicit code — atmos.email →
// atmospheremail.com is a 301 today and shouldn't silently change to
// 308 just because a new option exists.
func TestPublicRouter_RedirectCodeDefaultsTo301(t *testing.T) {
	routes := map[string]HostRoute{
		"atmos.email": {Role: RoleRedirect, RedirectTo: "https://comail.at"},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))
	req := httptest.NewRequest("GET", "http://atmos.email/", nil)
	req.Host = "atmos.email"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusMovedPermanently {
		t.Errorf("default redirect code should be 301; got %d", rr.Code)
	}
}

func TestNormalizeHost_HandlesIPv6Literal(t *testing.T) {
	cases := map[string]string{
		"example.com":        "example.com",
		"example.com:443":    "example.com",
		"EXAMPLE.COM":        "example.com",
		"[::1]":              "::1",
		"[::1]:443":          "::1",
		"[2001:db8::1]:8080": "2001:db8::1",
	}
	for in, want := range cases {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q) = %q; want %q", in, got, want)
		}
	}
}

// TestPublicRouter_ProxyHostDispatchesToProxy verifies a RoleProxy host
// hands the request to the route's Proxy handler (chainlink #1375), and
// that the other roles + fallback remain byte-identical when a proxy
// route is present in the same router.
func TestPublicRouter_ProxyHostDispatchesToProxy(t *testing.T) {
	proxyHits := 0
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits++
		w.WriteHeader(200)
		_, _ = w.Write([]byte("proxy|" + r.URL.Path + "|" + r.Host))
	})
	routes := map[string]HostRoute{
		"comail.at":        {Role: RoleSite},
		"smtp.atmos.email": {Role: RoleInfra},
		"inbox.comail.at":  {Role: RoleProxy, Proxy: proxyHandler},
		"atmos.email":      {Role: RoleRedirect, RedirectTo: "https://comail.at"},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	// Proxy host → its Proxy handler, path + Host preserved. The stub
	// writes tag|path|host; r.URL.Path strips the query (?x=1 lives in
	// RawQuery), so the body is "proxy|/|inbox.comail.at".
	req := httptest.NewRequest("GET", "http://inbox.comail.at/?x=1", nil)
	req.Host = "inbox.comail.at"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if proxyHits != 1 {
		t.Fatalf("proxy handler should be called once; got %d", proxyHits)
	}
	if got := rr.Body.String(); got != "proxy|/|inbox.comail.at" {
		t.Fatalf("proxy body = %q; want proxy|/|inbox.comail.at", got)
	}
	// Query survives the dispatch (router doesn't touch the URL).
	if req.URL.RawQuery != "x=1" {
		t.Fatalf("query should survive dispatch; got RawQuery=%q", req.URL.RawQuery)
	}

	// Site host still routes to the site handler (unchanged behavior).
	req = httptest.NewRequest("GET", "http://comail.at/enroll", nil)
	req.Host = "comail.at"
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if got := rr.Body.String(); got != "site|/enroll" {
		t.Fatalf("site host should still route to site handler; got=%s", got)
	}

	// Infra host still routes to the infra handler.
	req = httptest.NewRequest("GET", "http://smtp.atmos.email/u/abc", nil)
	req.Host = "smtp.atmos.email"
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if got := rr.Body.String(); got != "infra|/u/abc" {
		t.Fatalf("infra host should still route to infra handler; got=%s", got)
	}

	// Redirect host still 301s.
	req = httptest.NewRequest("GET", "http://atmos.email/about", nil)
	req.Host = "atmos.email"
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusMovedPermanently {
		t.Fatalf("redirect host should 301; got %d", rr.Code)
	}
	if loc := rr.Header().Get("Location"); loc != "https://comail.at/about" {
		t.Fatalf("redirect location = %q; want https://comail.at/about", loc)
	}

	// Unknown host still hits fallback.
	req = httptest.NewRequest("GET", "http://example.com/x", nil)
	req.Host = "example.com"
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if got := rr.Body.String(); got != "fb|/x" {
		t.Fatalf("unknown host should hit fallback; got=%s", got)
	}
}

// TestPublicRouter_ProxyHostWithNilProxyFallsBack verifies that a
// RoleProxy host with a nil Proxy handler (a misconfiguration where the
// reverse proxy failed to build at startup) degrades to the fallback
// handler rather than panicking — the failure surfaces as a 404-ish
// page, never a process crash.
func TestPublicRouter_ProxyHostWithNilProxyFallsBack(t *testing.T) {
	routes := map[string]HostRoute{
		"inbox.comail.at": {Role: RoleProxy, Proxy: nil},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	req := httptest.NewRequest("GET", "http://inbox.comail.at/", nil)
	req.Host = "inbox.comail.at"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if got := rr.Body.String(); got != "fb|/" {
		t.Fatalf("nil-proxy host should fall back; got=%s", got)
	}
}

func TestPublicRouter_MTASTSHostServesPolicy(t *testing.T) {
	routes := map[string]HostRoute{
		"mta-sts.atmos.email": {Role: RoleMTASTS},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	// GET on exact path → 200 with policy body + correct headers.
	req := httptest.NewRequest(http.MethodGet, "http://mta-sts.atmos.email/.well-known/mta-sts.txt", nil)
	req.Host = "mta-sts.atmos.email"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET policy: status=%d, want 200", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type=%q, want text/plain; charset=utf-8", ct)
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "public max-age=3600" {
		t.Errorf("Cache-Control=%q, want public max-age=3600", cc)
	}
	wantBody := "version: STSv1\nmode: enforce\nmx: smtp.atmos.email\nmax_age: 604800\n"
	if got := rr.Body.String(); got != wantBody {
		t.Errorf("body=%q, want %q", got, wantBody)
	}

	// HEAD on exact path → 200 with headers, no body.
	req = httptest.NewRequest(http.MethodHead, "http://mta-sts.atmos.email/.well-known/mta-sts.txt", nil)
	req.Host = "mta-sts.atmos.email"
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("HEAD policy: status=%d, want 200", rr.Code)
	}
	if rr.Body.Len() != 0 {
		t.Errorf("HEAD should have empty body; got %d bytes", rr.Body.Len())
	}

	// POST on exact path → 405 with Allow header.
	req = httptest.NewRequest(http.MethodPost, "http://mta-sts.atmos.email/.well-known/mta-sts.txt", nil)
	req.Host = "mta-sts.atmos.email"
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST policy: status=%d, want 405", rr.Code)
	}
	if allow := rr.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Errorf("Allow=%q, want GET, HEAD", allow)
	}

	// Other path → 404.
	req = httptest.NewRequest(http.MethodGet, "http://mta-sts.atmos.email/something", nil)
	req.Host = "mta-sts.atmos.email"
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("other path: status=%d, want 404", rr.Code)
	}
}

func TestConsolePagePath(t *testing.T) {
	cases := []struct {
		in       string
		wantPath string
		wantOK   bool
	}{
		// Console pages → rewritten under /account/console.
		{"/", "/account/console", true},
		{"", "/account/console", true},
		{"/deliverability", "/account/console/deliverability", true},
		{"/sent", "/account/console/sent", true},
		{"/api-keys", "/account/console/api-keys", true},
		{"/account/settings", "/account/console/settings", true},
		{"/account/settings/", "/account/console/settings", true},
		{"/suppressions", "/account/console/suppressions", true},
		{"/receiving", "/account/console/receiving", true},
		{"/receiving/example.com", "/account/console/receiving/example.com", true},
		{"/dmarc/42", "/account/console/dmarc/42", true},
		{"/dmarc/not-a-report", "", false},
		// Exact /account is the legacy-dashboard escape hatch on the builder
		// host; it must not become the nonexistent /account/console/account.
		{"/account", "", false},
		{"/account/", "", false},
		// Per-domain detail keeps its dotted domain.
		{"/domains/operator.example.com", "/account/console/domains/operator.example.com", true},
		{"/domains/cooperative.example.com", "/account/console/domains/cooperative.example.com", true},
		{"/domains/add", "/account/console/domains/add", true},
		{"/domains/operator.example.com/verify", "/account/console/domains/operator.example.com/verify", true},
		// Assets (dotted last segment) pass through unchanged.
		{"/cammie-static.webp", "", false},
		{"/cammie-favicon.png", "", false},
		{"/_astro/index.abc123.js", "", false},
		{"/favicon.ico", "", false},
		// API + auth + oauth + metadata pass through unchanged.
		{"/api/v1/account", "", false},
		{"/api/v1/account/domains/operator.example.com/deliverability", "", false},
		{"/enroll/attest/callback", "", false},
		{"/auth/handoff", "", false},
		{"/.well-known/atproto-oauth-client-metadata.json", "", false},
		// Operator preview routes stay rooted on build.comail.at so the
		// static handler can serve public pages and reject retired paths.
		{"/preview", "", false},
		{"/preview/", "", false},
		{"/home", "", false},
		{"/home/", "", false},
		{"/for-builders", "", false},
		{"/for-builders/", "", false},
		{"/pricing", "", false},
		{"/coop", "", false},
		// /api-keys must NOT be caught by the /api/ passthrough prefix.
		{"/api-keys", "/account/console/api-keys", true},
	}
	for _, c := range cases {
		gotPath, gotOK := consolePagePath(c.in)
		if gotOK != c.wantOK || gotPath != c.wantPath {
			t.Errorf("consolePagePath(%q) = (%q,%v); want (%q,%v)",
				c.in, gotPath, gotOK, c.wantPath, c.wantOK)
		}
	}
}

func TestPublicRouter_ConsoleHostRewritesPageToSiteHandler(t *testing.T) {
	routes := map[string]HostRoute{"build.comail.at": {Role: RoleConsole}}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))
	r.SetConsoleAccess(func(*http.Request) bool { return true })

	// A console page path is rewritten before hitting the site handler.
	req := httptest.NewRequest("GET", "http://build.comail.at/deliverability", nil)
	req.Host = "build.comail.at"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if got := rr.Body.String(); got != "site|/account/console/deliverability" {
		t.Fatalf("console page should rewrite to /account/console/*; got=%s", got)
	}

	// Root → domains home.
	req = httptest.NewRequest("GET", "http://build.comail.at/", nil)
	req.Host = "build.comail.at"
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if got := rr.Body.String(); got != "site|/account/console" {
		t.Fatalf("console root should rewrite to /account/console; got=%s", got)
	}

	// /account is intentionally different from /: it serves the legacy
	// dashboard on the same builder host for members who want the old UI.
	req = httptest.NewRequest(http.MethodGet, "http://build.comail.at/account", nil)
	req.Host = "build.comail.at"
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if got := rr.Body.String(); got != "site|/account" {
		t.Fatalf("builder /account should pass through to legacy dashboard; got=%s", got)
	}
}

func TestPublicRouter_ConsoleHostPassesAssetsAndAPIThrough(t *testing.T) {
	routes := map[string]HostRoute{"build.comail.at": {Role: RoleConsole}}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	for _, p := range []string{"/api/v1/account", "/cammie-static.webp", "/_astro/x.js", "/enroll/attest/callback", "/auth/handoff", "/oauth-client-metadata.json"} {
		req := httptest.NewRequest("GET", "http://build.comail.at"+p, nil)
		req.Host = "build.comail.at"
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if got := rr.Body.String(); got != "site|"+p {
			t.Fatalf("path %q should pass through unchanged to site handler; got=%s", p, got)
		}
	}
}

func TestPublicRouter_ConsoleHostPassesMarketingPathsThrough(t *testing.T) {
	routes := map[string]HostRoute{"build.comail.at": {Role: RoleConsole}}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))

	for _, tc := range []struct {
		path      string
		wantQuery string
	}{
		{path: "/preview"},
		{path: "/home?preview_as=out", wantQuery: "preview_as=out"},
		{path: "/home?preview_as=in", wantQuery: "preview_as=in"},
		{path: "/for-builders?preview_as=out", wantQuery: "preview_as=out"},
		{path: "/for-builders?preview_as=in", wantQuery: "preview_as=in"},
		{path: "/pricing"},
		{path: "/coop"},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://build.comail.at"+tc.path, nil)
		req.Host = "build.comail.at"
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if got := rr.Body.String(); got != "site|"+req.URL.Path {
			t.Fatalf("preview path %q should pass through unchanged to site handler; got=%s", tc.path, got)
		}
		if got := req.URL.RawQuery; got != tc.wantQuery {
			t.Fatalf("preview path %q query changed to %q; want %q", tc.path, got, tc.wantQuery)
		}
	}
}

func TestPublicRouter_ConsoleCutoverRedirect(t *testing.T) {
	routes := map[string]HostRoute{"comail.at": {Role: RoleSite}}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))
	r.SetConsoleRedirect("https://build.comail.at")

	cases := []struct{ path, query, wantLoc string }{
		{"/account/console", "", "https://build.comail.at/"},
		{"/account/console/deliverability", "", "https://build.comail.at/deliverability"},
		{"/account/console/domains/operator.example.com", "", "https://build.comail.at/domains/operator.example.com"},
		{"/account/console/sent", "status=bounced", "https://build.comail.at/sent?status=bounced"},
	}
	for _, c := range cases {
		u := "http://comail.at" + c.path
		if c.query != "" {
			u += "?" + c.query
		}
		req := httptest.NewRequest("GET", u, nil)
		req.Host = "comail.at"
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if rr.Code != http.StatusMovedPermanently {
			t.Fatalf("%s: status=%d want 301", c.path, rr.Code)
		}
		if loc := rr.Header().Get("Location"); loc != c.wantLoc {
			t.Errorf("%s: Location=%q want %q", c.path, loc, c.wantLoc)
		}
	}

	// A non-console path on the site host is served normally (no redirect).
	req := httptest.NewRequest("GET", "http://comail.at/pricing", nil)
	req.Host = "comail.at"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != 200 || rr.Body.String() != "site|/pricing" {
		t.Fatalf("non-console path should serve site handler; code=%d body=%q", rr.Code, rr.Body.String())
	}

	// Without SetConsoleRedirect, /account/console is served in place (legacy).
	r2 := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))
	req2 := httptest.NewRequest("GET", "http://comail.at/account/console/rules", nil)
	req2.Host = "comail.at"
	rr2 := httptest.NewRecorder()
	r2.ServeHTTP(rr2, req2)
	if rr2.Code != 200 || rr2.Body.String() != "site|/account/console/rules" {
		t.Fatalf("no-redirect config should serve legacy path; code=%d body=%q", rr2.Code, rr2.Body.String())
	}
}

func TestPublicRouter_DocsHostIsIsolatedAndLegacyPathsRedirect(t *testing.T) {
	routes := map[string]HostRoute{
		"comail.at":      {Role: RoleSite},
		"docs.comail.at": {Role: RoleDocs, RedirectTo: "https://comail.at"},
	}
	r := NewPublicRouter(routes, makeHandler("site"), makeHandler("infra"), makeHandler("fb"))
	r.SetDocsRedirect("https://docs.comail.at/")

	// Existing marketing-host bookmarks keep their path and query.
	req := httptest.NewRequest(http.MethodGet, "http://comail.at/docs/smtp?from=old", nil)
	req.Host = "comail.at"
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusMovedPermanently || rr.Header().Get("Location") != "https://docs.comail.at/docs/smtp?from=old" {
		t.Fatalf("legacy docs redirect: code=%d location=%q", rr.Code, rr.Header().Get("Location"))
	}

	// The docs host serves docs and their hashed assets from the shared site
	// handler, but never serves an account/API surface on this hostname.
	for _, path := range []string{"/docs", "/docs/smtp", "/_astro/docs.abc.js", "/cammie-favicon.webp"} {
		req = httptest.NewRequest(http.MethodGet, "http://docs.comail.at"+path, nil)
		req.Host = "docs.comail.at"
		rr = httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK || rr.Body.String() != "site|"+path {
			t.Errorf("docs path %q: code=%d body=%q", path, rr.Code, rr.Body.String())
		}
	}

	req = httptest.NewRequest(http.MethodGet, "http://docs.comail.at/account?next=x", nil)
	req.Host = "docs.comail.at"
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusMovedPermanently || rr.Header().Get("Location") != "https://comail.at/account?next=x" {
		t.Fatalf("docs account isolation: code=%d location=%q", rr.Code, rr.Header().Get("Location"))
	}

	// The hostname root is a stable convenience redirect to Starlight's
	// generated overview route.
	req = httptest.NewRequest(http.MethodGet, "http://docs.comail.at/?utm_source=test", nil)
	req.Host = "docs.comail.at"
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusPermanentRedirect || rr.Header().Get("Location") != "/docs?utm_source=test" {
		t.Fatalf("docs root redirect: code=%d location=%q", rr.Code, rr.Header().Get("Location"))
	}
}

func TestPublicRouterLegacyInboxRedirect(t *testing.T) {
	router := NewPublicRouter(map[string]HostRoute{"comail.at": {Role: RoleSite}}, makeHandler("site"), makeHandler("infra"), makeHandler("feedback"))
	router.SetInboxOrigin("https://inbox.comail.at")
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, path := range []string{"/inbox", "/inbox/"} {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(method, "https://comail.at"+path+"?from=bookmark", nil))
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "https://inbox.comail.at/inbox?from=bookmark" {
				t.Fatalf("%s %s status=%d location=%q", method, path, response.Code, response.Header().Get("Location"))
			}
		}
	}
}
