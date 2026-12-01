// SPDX-License-Identifier: AGPL-3.0-or-later

// Package relay — public HTTPS host-based router.
//
// The public listener answers for multiple hostnames with different roles:
//
//   - "site"     — the marketing/enrollment site (atmosphereemail.org): serves
//     the full EnrollHandler including landing, legal pages, and enrollment.
//   - "infra"    — the functional SMTP infrastructure host (smtp.atmos.email):
//     serves operational endpoints only (List-Unsubscribe at /u/, /healthz).
//   - "redirect" — permanent 301 redirect to another host's apex. Used to
//     collapse alternate domains (atmos.email, www.*) onto the canonical site.
//   - "proxy"    — terminates public TLS and forwards to an upstream origin
//     that is not exposed directly.
//   - "mta-sts"  — serves the MTA-STS policy file (RFC 8461) at
//     /.well-known/mta-sts.txt only. Used for mta-sts.atmos.email.
//
// All role dispatch is based on the Host header (lowercased, port stripped).
// Unknown hosts fall through to the "fallback" handler — typically the site
// mux, so misdirected traffic still gets something useful instead of 404.
package relay

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// HostRole identifies the handler set a given Host should receive.
type HostRole int

const (
	RoleSite HostRole = iota
	RoleInfra
	RoleRedirect
	RoleProxy
	// RoleConsole serves the builder console (build.comail.at) at the
	// subdomain root. It rewrites console page paths to their real
	// /account/console/* location and hands the request to the site
	// handler, so the console keeps calling its APIs SAME-ORIGIN on
	// build.comail.at — no CORS or cookie widening. Assets and API/auth
	// paths pass through untouched.
	RoleConsole
	// RoleDocs isolates the documentation hostname from account, API, and
	// enrollment routes. The built Starlight pages live under /docs in the
	// shared static artifact; this role exposes only that subtree.
	RoleDocs
	// RoleMTASTS serves the MTA-STS policy file at
	// /.well-known/mta-sts.txt. It is a dedicated, narrow handler
	// that responds ONLY to GET/HEAD on that exact path with a
	// fixed policy body; all other paths 404 and all other methods
	// 405. Used for mta-sts.atmos.email (RFC 8461).
	RoleMTASTS
)

// HostRoute is a single host → (role, redirect target) mapping.
type HostRoute struct {
	Role       HostRole
	RedirectTo string // only used when Role == RoleRedirect; target URL prefix (no trailing slash)
	// RedirectCode overrides the HTTP status used for a redirect host.
	// Zero defaults to 301 (Moved Permanently). The comail.at cutover
	// uses 308 on atmospheremail.com so any POST that lands during the
	// grace window preserves its method + body.
	RedirectCode int
	// RedirectExcept lists exact request paths that must NOT redirect.
	// Such requests are served by the site handler instead. Used by the
	// comail.at cutover to keep /.well-known/atproto-oauth-client-metadata.json
	// resolvable on atmospheremail.com during the grace period so
	// in-flight OAuth flows whose PDS resolves the legacy client_id URL
	// still receive a metadata document.
	RedirectExcept []string
	// Proxy is the reverse-proxy handler used when Role == RoleProxy.
	// It is populated by the caller (cmd/relay) with an *httputil.ReverseProxy
	// whose Director rewrites the request to the upstream origin and stamps
	// anti-spoof X-Forwarded-* headers. Nil for non-proxy roles; a nil Proxy
	// on a RoleProxy host falls through to the fallback handler so a
	// misconfiguration surfaces as a 404-ish response rather than a panic.
	Proxy http.Handler
}

// PublicRouter dispatches incoming HTTPS requests by Host header.
//
// Siteward traffic (atmosphereemail.org etc.) goes to siteHandler — the full
// EnrollHandler with marketing, legal, and enrollment routes. Infra traffic
// (smtp.atmos.email) goes to infraHandler — unsubscribe + healthz. Redirect
// hosts emit a 301 to RedirectTo + the original request URI.
type PublicRouter struct {
	routes       map[string]HostRoute
	siteHandler  http.Handler
	infraHandler http.Handler
	fallback     http.Handler // used when Host is not in routes
	// consoleRedirectTo, when non-empty, is the build.comail.at origin
	// (e.g. "https://build.comail.at"). Once the builder console lives on
	// its own subdomain, a RoleSite host (comail.at) 301-redirects any
	// /account/console[/*] request to <consoleRedirectTo>/<stripped path>
	// so old links + bookmarks land on the subdomain. Empty leaves the
	// legacy /account/console paths served in place. This never loops with
	// RoleConsole: that is a distinct host/role, handled before this check.
	consoleRedirectTo string
	// docsRedirectTo is the canonical documentation origin. When set, site
	// hosts send their legacy /docs paths there without changing the path.
	docsRedirectTo string
	// consoleAccess reports whether this request carries a valid, currently
	// enabled builder session. Nil fails closed to the public builder landing.
	consoleAccess       func(*http.Request) bool
	consoleLogoutIntent func(*http.Request) bool
	// inboxOrigin/inboxHost identify the one public inbox origin. The login
	// path is served by the relay there while every other request stays on the
	// inbox reverse proxy; legacy site-host login URLs redirect here.
	inboxOrigin string
	inboxHost   string
	// inboxContinuationCookie preserves an already-started, signed onboarding
	// callback on the site host. It is not a login entrance: ordinary requests
	// still redirect to inboxOrigin, and only a request carrying this exact
	// host-only continuation cookie reaches the legacy callback handler.
	inboxContinuationCookie string
}

// SetConsoleRedirect enables the /account/console → subdomain cutover 301 on
// RoleSite hosts. origin is the build console base URL (no trailing slash);
// empty disables the redirect (legacy paths stay served in place).
func (p *PublicRouter) SetConsoleRedirect(origin string) {
	p.consoleRedirectTo = strings.TrimRight(origin, "/")
}

// SetConsoleAccess wires the authenticated builder-console gate used for
// host-root dispatch. Nil or false sends the visitor to the public builder
// landing; true sends the same URL to the console shell.
func (p *PublicRouter) SetConsoleAccess(allowed func(*http.Request) bool) {
	p.consoleAccess = allowed
}

// SetConsoleLogoutIntent supplies the product-owned logout intent check. It
// keeps late session responses on marketing; cookie status controls confirmation.
func (p *PublicRouter) SetConsoleLogoutIntent(requested func(*http.Request) bool) {
	p.consoleLogoutIntent = requested
}

// SetInboxOrigin establishes the canonical personal-inbox login origin.
// The inbox host serves /webmail/login through the relay's OAuth handler;
// the marketing host permanently redirects its legacy login entry there.
func (p *PublicRouter) SetInboxOrigin(origin string) {
	p.inboxOrigin = strings.TrimRight(strings.TrimSpace(origin), "/")
	p.inboxHost = normalizeHost(strings.TrimPrefix(strings.TrimPrefix(p.inboxOrigin, "https://"), "http://"))
}

// SetInboxContinuationCookie names the signed, host-only cookie that may
// finish an inbox onboarding flow already started on the marketing host.
func (p *PublicRouter) SetInboxContinuationCookie(name string) {
	p.inboxContinuationCookie = strings.TrimSpace(name)
}

// SetDocsRedirect enables the /docs → dedicated docs-origin cutover on site
// hosts. Clearing origin restores the legacy in-place behavior.
func (p *PublicRouter) SetDocsRedirect(origin string) {
	p.docsRedirectTo = strings.TrimRight(origin, "/")
}

// NewPublicRouter constructs a router.
//
// routes maps lowercased hostnames (no port) to HostRoute. siteHandler is
// invoked for site hosts, infraHandler for infra hosts. fallback handles
// unknown hosts (pass siteHandler to treat unknown hosts as the site, or
// a 404 handler for stricter rejection).
func NewPublicRouter(routes map[string]HostRoute, siteHandler, infraHandler, fallback http.Handler) *PublicRouter {
	norm := make(map[string]HostRoute, len(routes))
	for h, r := range routes {
		norm[strings.ToLower(h)] = r
	}
	return &PublicRouter{
		routes:       norm,
		siteHandler:  siteHandler,
		infraHandler: infraHandler,
		fallback:     fallback,
	}
}

func (p *PublicRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := normalizeHost(r.Host)
	route, ok := p.routes[host]
	if !ok {
		p.fallback.ServeHTTP(w, r)
		return
	}
	// OAuth returns and saved links can still name the old account pages.
	// Retired page bookmarks use the current UI. Its destination checks the
	// session; actions and APIs retain their method, body, and handler.
	if (route.Role == RoleSite || route.Role == RoleConsole) &&
		(r.Method == http.MethodGet || r.Method == http.MethodHead) && p.consoleRedirectTo != "" {
		if r.URL.Path == "/account" || r.URL.Path == "/account/" {
			target := p.consoleRedirectTo + "/" + querySuffix(r)
			if route.Role == RoleSite {
				target = p.consoleRedirectTo + "/auth/session"
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		// The same path on the site host belongs to mailbox rules.
		if route.Role == RoleConsole && strings.TrimSuffix(r.URL.Path, "/") == "/account/rules" {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, p.consoleRedirectTo+"/rules"+querySuffix(r), http.StatusFound)
			return
		}
		if target, ok := legacyBuilderConsolePath(r.URL.Path); ok {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, p.consoleRedirectTo+target+querySuffix(r), http.StatusFound)
			return
		}
	}
	switch route.Role {
	case RoleRedirect:
		// Path-level exceptions short-circuit the redirect. Used by
		// the cutover to keep specific paths (legacy OAuth client
		// metadata) resolvable on the redirected host.
		for _, exempt := range route.RedirectExcept {
			if r.URL.Path == exempt {
				p.siteHandler.ServeHTTP(w, r)
				return
			}
		}
		code := route.RedirectCode
		if code == 0 {
			code = http.StatusMovedPermanently
		}
		target := route.RedirectTo + r.URL.RequestURI()
		http.Redirect(w, r, target, code)
	case RoleInfra:
		p.infraHandler.ServeHTTP(w, r)
	case RoleSite:
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			strings.TrimSuffix(r.URL.Path, "/") == "/inbox" && p.inboxOrigin != "" {
			http.Redirect(w, r, p.inboxOrigin+"/inbox"+querySuffix(r), http.StatusSeeOther)
			return
		}
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			r.URL.Path == "/signup" && p.consoleRedirectTo != "" {
			http.Redirect(w, r, p.consoleRedirectTo+"/auth/login"+querySuffix(r), http.StatusPermanentRedirect)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/webmail/login" && p.hasInboxContinuation(r) {
			p.siteHandler.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/webmail/login" && p.inboxOrigin != "" {
			http.Redirect(w, r, p.inboxOrigin+r.URL.RequestURI(), http.StatusPermanentRedirect)
			return
		}
		if p.docsRedirectTo != "" &&
			(r.URL.Path == "/docs" || strings.HasPrefix(r.URL.Path, "/docs/")) {
			http.Redirect(w, r, p.docsRedirectTo+r.URL.RequestURI(), http.StatusMovedPermanently)
			return
		}
		// Cutover 301: once the builder console lives on build.comail.at,
		// redirect legacy /account/console[/*] hits on the marketing host to
		// the subdomain so old links + bookmarks resolve. Stripped path maps
		// /account/console → / and /account/console/<x> → /<x>, matching the
		// RoleConsole rewrite in reverse. Query string is preserved.
		if p.consoleRedirectTo != "" &&
			(r.URL.Path == "/account/console" || strings.HasPrefix(r.URL.Path, "/account/console/")) {
			rest := strings.TrimPrefix(r.URL.Path, "/account/console")
			if rest == "" {
				rest = "/"
			}
			target := p.consoleRedirectTo + rest
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
		p.siteHandler.ServeHTTP(w, r)
	case RoleConsole:
		// The builder origin has one entrance: signed-out visitors see its
		// marketing landing at /; a verified, flag-enabled session sees the
		// console at the same URL. No client-side auth flash or third login page.
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == "/" {
			w.Header().Set("Cache-Control", "no-store")
			logoutRequested := p.consoleLogoutIntent != nil && p.consoleLogoutIntent(r)
			if !logoutRequested && r.URL.Query().Get("login_error") != "1" && p.consoleAccess != nil && p.consoleAccess(r) {
				p.serveSitePath(w, r, "/account/console")
			} else {
				p.serveSitePath(w, r, "/for-builders")
			}
			return
		}
		// Rewrite console page paths to their real /account/console/*
		// location, then let the site handler route as normal. Assets
		// (/_astro/*, *.webp, …) and API/auth paths are left untouched so
		// they resolve at root exactly as the built HTML references them.
		if rewritten, ok := consolePagePath(r.URL.Path); ok {
			if p.consoleAccess == nil || !p.consoleAccess(r) {
				if r.Method == http.MethodGet || r.Method == http.MethodHead {
					http.Redirect(w, r, "/", http.StatusSeeOther)
					return
				}
				p.siteHandler.ServeHTTP(w, r)
				return
			}
			r.URL.Path = rewritten
			r.URL.RawPath = "" // force RequestURI() to re-derive from Path
		}
		p.siteHandler.ServeHTTP(w, r)
	case RoleDocs:
		// Keep Starlight's generated /docs paths intact. The host root is a
		// convenience redirect, while assets and docs are served from the same
		// handler/artifact as the marketing host.
		if r.URL.Path == "/" {
			target := "/docs"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusPermanentRedirect)
			return
		}
		if r.URL.Path == "/docs" || strings.HasPrefix(r.URL.Path, "/docs/") ||
			strings.HasPrefix(r.URL.Path, "/_astro/") ||
			strings.HasPrefix(r.URL.Path, "/cammie-favicon.") {
			p.siteHandler.ServeHTTP(w, r)
			return
		}
		// Safety net for any root-relative marketing/account link that remains
		// in a doc: return it to the canonical site rather than serving that
		// sensitive route on the docs hostname.
		if route.RedirectTo != "" {
			http.Redirect(w, r, route.RedirectTo+r.URL.RequestURI(), http.StatusMovedPermanently)
			return
		}
		p.fallback.ServeHTTP(w, r)
	case RoleProxy:
		if host == p.inboxHost && r.URL.Path == "/webmail/login" {
			p.siteHandler.ServeHTTP(w, r)
			return
		}
		// Forward to the per-host reverse proxy. A nil Proxy (e.g. a
		// misconfigured host whose proxyTo failed to build at startup)
		// falls through to the fallback handler rather than panicking —
		// the misconfiguration surfaces as a 404-ish page, not a crash.
		if route.Proxy != nil {
			route.Proxy.ServeHTTP(w, r)
		} else {
			p.fallback.ServeHTTP(w, r)
		}
	case RoleMTASTS:
		serveMTASTS(w, r)
	default:
		p.fallback.ServeHTTP(w, r)
	}
}

// legacyBuilderConsolePath is an allowlist of account pages with console twins.
// In particular, the /account/domains/ prefix also contains form actions and
// HTML partials, which must never be treated as navigable console pages.
func legacyBuilderConsolePath(path string) (string, bool) {
	path = strings.TrimSuffix(path, "/")
	switch path {
	case "/account/aliases":
		return "/aliases", true
	case "/account/api-keys":
		return "/api-keys", true
	case "/account/bounces":
		return "/bounces", true
	case "/account/deliverability", "/account/dmarc":
		return "/deliverability", true
	case "/account/events":
		return "/events", true
	case "/account/reputation":
		return "/reputation", true
	case "/account/sent-emails":
		return "/sent", true
	case "/account/suppressions":
		return "/suppressions", true
	case "/account/webhooks":
		return "/webhooks", true
	case "/account/domains":
		return "/domains", true
	case "/account/domains/add":
		return "/domains/add", true
	case "/account/marque-consent":
		return "/marque-consent", true
	}
	if report := strings.TrimPrefix(path, "/account/dmarc/"); report != path {
		if id, err := strconv.ParseInt(report, 10, 64); err == nil && id > 0 {
			return "/dmarc/" + report, true
		}
		return "", false
	}
	const prefix = "/account/domains/"
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	parts := strings.Split(strings.TrimPrefix(path, prefix), "/")
	if !strings.Contains(parts[0], ".") || parts[0] == "." || parts[0] == ".." || strings.ContainsAny(parts[0], "\\%") {
		return "", false
	}
	if len(parts) == 1 || (len(parts) == 2 && parts[1] == "verify") {
		target := "/domains/" + url.PathEscape(parts[0])
		if len(parts) == 2 {
			target += "/verify"
		}
		return target, true
	}
	return "", false
}

func (p *PublicRouter) serveSitePath(w http.ResponseWriter, r *http.Request, target string) {
	originalPath, originalRawPath := r.URL.Path, r.URL.RawPath
	r.URL.Path, r.URL.RawPath = target, ""
	defer func() {
		r.URL.Path, r.URL.RawPath = originalPath, originalRawPath
	}()
	p.siteHandler.ServeHTTP(w, r)
}

func querySuffix(r *http.Request) string {
	if r == nil || r.URL.RawQuery == "" {
		return ""
	}
	return "?" + r.URL.RawQuery
}

func (p *PublicRouter) hasInboxContinuation(r *http.Request) bool {
	if p.inboxContinuationCookie == "" {
		return false
	}
	cookie, err := r.Cookie(p.inboxContinuationCookie)
	return err == nil && cookie.Value != ""
}

// consolePassthroughPrefixes are request-path prefixes that a RoleConsole
// host (build.comail.at) serves at ROOT, unchanged — they are real
// site/relay routes or static assets referenced by the console HTML at
// their root path. Anything under these must NOT be rewritten into
// /account/console/*.
var consolePassthroughPrefixes = []string{
	"/api/",         // cookie-authed console API (same-origin) + key API
	"/enroll",       // atproto OAuth flow (/enroll/attest/callback, …)
	"/auth/",        // the build.comail.at session handoff (added in Stage 3)
	"/.well-known/", // OAuth client metadata, etc.
	"/_astro/",      // Astro-emitted JS/CSS bundles
}

// consoleMarketingPaths stay at the host root, including retired paths whose
// handlers return 404 instead of opening a similarly named console page.
var consoleMarketingPaths = map[string]struct{}{
	"/coop":         {},
	"/for-builders": {},
	"/home":         {},
	"/preview":      {},
	"/pricing":      {},
}

// consolePagePath maps a build.comail.at root path to the real
// /account/console/* path the site handler serves, returning ok=false
// when the request should pass through unchanged (assets, API, auth, or
// anything that is not a console page).
//
// Console pages are: "/" (domains home), the single-segment pages
// (deliverability, sent, rules, aliases, api-keys, webhooks, bounces,
// suppressions, …) which never contain a "." in the segment, and the
// per-domain detail under "/domains/<domain>" or "/receiving/<domain>" whose
// segment DOES contain dots. The exact /account path keeps its original
// handler for non-page requests. Page bookmarks redirect before this rewrite.
// Domain setup links follow legacyBuilderConsolePath. Assets carry a file
// extension in the last segment, so a single dotted segment outside /domains/
// is treated as an asset and passed through.
func consolePagePath(path string) (string, bool) {
	if path == "/recover" || strings.HasPrefix(path, "/recover/") {
		return "", false
	}
	for _, pre := range consolePassthroughPrefixes {
		if path == pre || strings.HasPrefix(path, pre) {
			return "", false
		}
	}
	if _, ok := consoleMarketingPaths[strings.TrimSuffix(path, "/")]; ok {
		return "", false
	}
	const base = "/account/console"
	// Account mutations remain with their Go handler.
	if path == "/account" || path == "/account/" {
		return "", false
	}
	// Account settings intentionally keeps its stable, explicit URL on the
	// Builder host while using the console shell internally. This avoids
	// conflating it with any one domain's settings tab and leaves the same
	// path on the marketing host untouched.
	if path == "/account/settings" || path == "/account/settings/" {
		return base + "/settings", true
	}
	if path == "/" || path == "" {
		return base, true
	}
	// Per-domain detail: rewrite wholesale so dotted domains survive.
	if strings.HasPrefix(path, "/domains/") {
		return base + path, true
	}
	if strings.HasPrefix(path, "/receiving/") {
		return base + path, true
	}
	// The member-owned DMARC report drill-down retains its report id in the
	// second path segment; the console static handler serves one shell and
	// its API enforces both the independent feature gate and ownership.
	if strings.HasPrefix(path, "/dmarc/") {
		report := strings.TrimPrefix(path, "/dmarc/")
		if id, err := strconv.ParseInt(report, 10, 64); err == nil && id > 0 {
			return base + path, true
		}
	}
	// Single-segment page with no extension → a console page. A dotted
	// single segment (e.g. /cammie-static.webp) is a root asset → pass
	// through unchanged.
	trimmed := strings.Trim(path, "/")
	if trimmed != "" && !strings.Contains(trimmed, "/") && !strings.Contains(trimmed, ".") {
		return base + "/" + trimmed, true
	}
	return "", false
}

// normalizeHost strips the port from a Host header and lowercases the result.
// Handles "example.com", "example.com:443", and IPv6 "[::1]:443" uniformly.
func normalizeHost(h string) string {
	h = strings.ToLower(h)
	// IPv6 literal in brackets: "[::1]:443" → strip bracketed portion + port
	if strings.HasPrefix(h, "[") {
		if end := strings.Index(h, "]"); end != -1 {
			return h[1:end]
		}
		return h
	}
	if i := strings.LastIndex(h, ":"); i != -1 {
		return h[:i]
	}
	return h
}

// mtaSTSPolicy is the exact MTA-STS policy served at
// /.well-known/mta-sts.txt for mta-sts.atmos.email (RFC 8461).
// Lines are LF-terminated.
const mtaSTSPolicy = "version: STSv1\nmode: enforce\nmx: smtp.atmos.email\nmax_age: 604800\n"

// serveMTASTS handles requests for the MTA-STS policy endpoint. It
// responds ONLY to GET/HEAD on the exact path /.well-known/mta-sts.txt
// with Content-Type text/plain; charset=utf-8 and Cache-Control
// public max-age=3600. All other paths return 404; all other methods
// on the exact path return 405 with Allow: GET, HEAD.
func serveMTASTS(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/.well-known/mta-sts.txt" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public max-age=3600")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(mtaSTSPolicy))
}
