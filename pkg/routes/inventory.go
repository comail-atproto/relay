// SPDX-License-Identifier: AGPL-3.0-or-later

// Package routes describes the HTTP routes on the Relay edge.
package routes

// MuxGroup names the logical route family.
type MuxGroup string

const (
	// MuxWebPublic reserves legacy public and account paths at the Relay edge.
	// Their rendering moved to the independently deployed public and Accounts
	// applications.
	MuxWebPublic MuxGroup = "web-public"

	// MuxRelaySite — the relay's siteMux: public-facing 443 surface
	// (signup, enroll-handler in-process, recover, attest, account,
	// /v1/send, /healthz, /u/, /verify-email, embed assets).
	MuxRelaySite MuxGroup = "relay-site"

	// MuxRelayInfra — the relay's narrow infra-host listener (mail
	// domain). Only /u/, /healthz, /v1/send, and a catch-all 404.
	MuxRelayInfra MuxGroup = "relay-infra"

	// MuxRelayAdmin — the relay's adminMux: dashboard, members,
	// events, rules, inbound, review-queue, /metrics. Bearer-token
	// gated; reachable only from private network.
	MuxRelayAdmin MuxGroup = "relay-admin"
)

// Route describes one route contract. Method documents accepted methods; "ANY"
// means the handler gates inside its body. Pattern is the literal http.ServeMux
// pattern, including a trailing slash for a prefix mount.
type Route struct {
	Group   MuxGroup
	Method  string
	Pattern string

	// Notes is a human-readable description, surfaced when a test
	// failure references this route. Optional.
	Notes string
}

// IsPrefix reports whether the pattern is a prefix mount (ends in /).
// Used by the href validator to match templated paths like
// /account/domains/{domain} against the registered /account/domains/
// prefix.
func (r Route) IsPrefix() bool {
	if r.Pattern == "" {
		return false
	}
	return r.Pattern[len(r.Pattern)-1] == '/'
}

// Inventory returns every HTTP route registered by the relay and web
// binaries.
//
// Add a route here when you add a registration site in the codebase.
// The completeness check in inventory_test.go grep-scans the source
// for mux.HandleFunc / mux.Handle calls and will fail if any literal
// path is missing from this list — so this list cannot silently drift
// behind the code.
//
// Conversely, removing a registration without removing the entry here
// is also caught (the same test asserts every entry has a source-side
// registration). The test is bidirectional.
//
// Ordering: grouped by MuxGroup, then alphabetical by pattern within
// each group. New routes should be inserted to preserve this ordering.
func Inventory() []Route {
	inventory := []Route{
		// MuxWebPublic legacy edge reservations.
		{Group: MuxWebPublic, Method: "GET", Pattern: "/", Notes: "Relay marketing shell"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/docs"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/docs/bounces"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/docs/dns"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/docs/labels"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/docs/replies"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/docs/send-api"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/docs/smtp"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/docs/troubleshooting"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/docs/warming"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/about", Notes: "Astro-only shell; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #458)"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/aup", Notes: "Astro-only shell; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #458)"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/faq", Notes: "Astro-only shell; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #458)"},
		// Product marketing landing shells.
		{Group: MuxWebPublic, Method: "GET", Pattern: "/home", Notes: "Retired marketing review route; returns 404"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/for-builders", Notes: "Astro-only public landing for the Comail SMTP relay; canonical host entrance is signed-out build.comail.at/"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/preview", Notes: "Retired marketing review route; returns 404"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/coop", Notes: "Retired marketing review route; returns 404"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/pricing", Notes: "Retired marketing review route; returns 404"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/privacy", Notes: "Astro-only shell; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #458)"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/terms", Notes: "Astro-only shell; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #458)"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/privacy/data-deletion", Notes: "Astro-only shell; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #506)"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/security", Notes: "Astro-only shell; mux entry is 404 fallback since newStaticHandler intercepts"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/robots.txt", Notes: "In-process crawler policy served by handleRobotsTxt"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/sitemap.xml", Notes: "In-process XML sitemap served by handleSitemapXML (chainlink #966)"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/newsletter/unsubscribe", Notes: "Legacy confirmation page served by the public site artifact."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/favicon.ico", Notes: "302 redirect to /cammie-icon.png brand mark; served by handleFaviconICO"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/deliverability", Notes: "PublicRouter redirects page bookmarks to Builders /deliverability; the JSON API retains its own feature and ownership checks."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/console", Notes: "Builder console shell; static serving requires a valid account session. Each data API retains its feature and ownership checks."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/dmarc", Notes: "PublicRouter redirects page bookmarks to Builders /deliverability, which includes DMARC health."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/dmarc/{report}", Notes: "PublicRouter redirects positive numeric report IDs to Builders /dmarc/{report}. The DMARC detail API retains its feature gate and domain ownership checks."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/email", Notes: "Astro-only shell; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #458); JSON twin at /api/v1/account/email"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/sent-emails", Notes: "PublicRouter redirects page bookmarks to Builders /sent; the sent-emails API remains independently gated."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/suppressions", Notes: "PublicRouter redirects page bookmarks to Builders /suppressions; the suppressions API remains independently gated."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/aliases", Notes: "PublicRouter redirects page bookmarks to Builders /aliases; the alias API remains independently gated."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/api/v1/account/email", Notes: "JSON twin — GET returns EmailResponse, POST stages pending change + dispatches verify mail (chainlink #458)"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/api/v1/account/sent-emails", Notes: "JSON twin — GET returns SentEmailsResponse (recipient + delivery status, metadata-only) (chainlink #1000)"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/events", Notes: "PublicRouter redirects page bookmarks to Builders /events; the data API retains its feature and ownership checks."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/api/v1/account/events", Notes: "JSON twin — GET returns MemberEventsResponse (cursor-paginated, DID-scoped per-sender events timeline) (chainlink #1350)"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/api/v1/account/suppressions", Notes: "JSON twin — GET returns SuppressionsResponse (recipient + source + when, metadata-only); DID-scoped to the session (chainlink #1347). Mirrors sent-emails (#1000)."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/bounces", Notes: "PublicRouter redirects page bookmarks to Builders /bounces; the data API retains its feature and ownership checks."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/api/v1/account/bounces", Notes: "JSON twin — GET returns BouncesResponse (recipient + bounce kind + SMTP code + Message-ID + timestamp, metadata-only) (chainlink #1346)"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/reputation", Notes: "PublicRouter redirects page bookmarks to Builders /reputation; the data API retains its feature and ownership checks."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/api/v1/account/reputation", Notes: "JSON twin — GET returns ReputationLandingResponse (overall DID-scoped aggregate + per-owned-domain DMARC pass-rate + deliverability); per-domain table sourced ONLY from ListMemberDomains(session did) (chainlink #1352). Mirrors sent-emails (#1000)."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/api-keys", Notes: "Astro-only shell; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #458); JSON twins at /api/v1/account/api-keys + /api/v1/account/regenerate"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/api/v1/account/api-keys", Notes: "JSON twin — GET returns APIKeysResponse (legacy per-domain rows + per-account keys list + owned-domain scope picker, chainlink #458/#350). POST to the SAME path mints a named key scoped to a domain or all account domains and returns the plaintext once, dispatched by method inside the one handler (chainlink #350)"},
		{Group: MuxWebPublic, Method: "POST", Pattern: "/api/v1/account/api-keys/revoke", Notes: "JSON twin — POST {id} soft-deletes a single key; DID gate is the authz, cross-DID and missing both 404; 204 on success (chainlink #350)"},
		{Group: MuxWebPublic, Method: "POST", Pattern: "/api/v1/account/regenerate", Notes: "JSON twin — POST rotates the API key and returns the new plaintext key exactly once (chainlink #458)"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/api/v1/account/api-key-reveal", Notes: "JSON twin — GET ?token=... non-destructive read for chainlink #576 PRG reveal; 410 Gone on missing/expired; the Astro shell at /account/api-keys/regenerated fetches this after the rotation 303"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/api-keys/regenerated", Notes: "Astro-only PRG shell; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #576); receives 303 redirect from three rotation handlers with ?token=..."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/marque-consent", Notes: "Astro-only consent screen; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #83). Per-domain page redirects here when marqueDetected + attestationPublished + !marqueDNSPublished + !user-dismissed; CTAs call /api/v1/account/domains/{d}/publish-marque-dns or set a per-domain localStorage opt-out flag and return to /account/domains/{d}."},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/verify-email-result", Notes: "Astro-only shell; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #458); receives 303 redirect from /verify-email with ?state= query"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/enroll/attest/published", Notes: "Astro-only shell; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #458); receives 303 redirect from /enroll/attest/callback no-stash branch with ?domain= and ?first= query"},
	}
	inventory = append(inventory, []Route{
		// MuxRelaySite — cmd/relay/public.go + handlers it constructs.
		// Routes from RegisterRoutes implementations on the
		// site mux are duplicated here in literal form (the source
		// scanner finds them in the handler's *.go file, not in
		// public.go itself).
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/", Notes: "catch-all reverse-proxy/site"},
		{Group: MuxRelaySite, Method: "GET", Pattern: "/.well-known/atproto-oauth-client-metadata.json"},
		{Group: MuxRelaySite, Method: "GET/HEAD", Pattern: "/auth/handoff", Notes: "build.comail.at console SSO-bounce handoff consumer — verifies the 60s FlowConsoleHandoff ticket (signature + UA-binding + jti single-use + nonce-hash match against the build_login_nonce cookie), mints a FlowEnrollAuth account session, 303s to /. Only registered when BuildConsoleBaseURL is set (Stage 3 of the console subdomain move)."},
		{Group: MuxRelaySite, Method: "GET/POST", Pattern: "/auth/login", Notes: "build.comail.at console sign-in entry — renders the handle-input form, resolves handle→DID, sets the build_login_nonce cookie, kicks the shared OAuth flow tagged with the build-signin sentinel (carrying the nonce HASH, not the raw nonce). GET with ?handle= auto-advances. Only registered when BuildConsoleBaseURL is set (Stage 3 of the console subdomain move)."},
		{Group: MuxRelaySite, Method: "GET/HEAD", Pattern: "/auth/session", Notes: "build.comail.at existing-account shortcut — sets a host-only login nonce, then 303s through the canonical marketing host so its host-only FlowEnrollAuth cookie can be verified without widening cookie Domain scope. Falls back to /auth/login when no valid account session exists."},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account", Notes: "AccountHandler.handleIndex / RecoverHandler.handleLanding"},
		{Group: MuxRelaySite, Method: "GET", Pattern: "/api/v1/account", Notes: "JSON API — account summary"},
		{Group: MuxRelaySite, Method: "GET", Pattern: "/api/v1/account/domains", Notes: "JSON API — domain list"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/api/v1/account/domains/", Notes: "JSON API — per-domain detail + publish-attestation (chainlink #451)"},
		{Group: MuxRelaySite, Method: "GET", Pattern: "/api/v1/account/marque-purchases", Notes: "JSON API — Marque purchases picker for /account/domains/add (chainlink #672); session-scoped, returns 200 + empty list when no lister wired"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/api/v1/account/webhooks", Notes: "JSON API — outbound webhook endpoint CRUD collection: GET list, POST create (chainlink #482)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/api/v1/account/webhooks/", Notes: "JSON API — per-endpoint operations: GET/PATCH/DELETE /{id}; POST /{id}/rotate-secret; GET /{id}/deliveries; GET /deliveries/{deliveryID}; POST /deliveries/{deliveryID}/replay (chainlink #482)"},
		{Group: MuxWebPublic, Method: "GET", Pattern: "/account/webhooks", Notes: "Astro-only shell; mux entry is 404 fallback since newStaticHandler intercepts (chainlink #779); JSON CRUD twin at /api/v1/account/webhooks{,/}"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/api/v1/account/app-grants", Notes: "JSON API — DID→domain grant CRUD collection: GET list (active+revoked), POST create {appDid,domain} (chainlink #827 issue 1/4)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/api/v1/account/app-grants/", Notes: "JSON API — per-grant operations: DELETE /{id} revoke (idempotent) (chainlink #827 issue 1/4)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/api/v1/account/aliases", Notes: "Authenticated alias collection: list, create, or restore the owner’s matching revoked alias. Catch-all localpart * is supported. Active or cross-owner collisions return 409."},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/api/v1/account/aliases/", Notes: "Owner-scoped alias operations: PATCH updates the destination; DELETE revokes idempotently."},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/api/v1/account/bounce-reporting", Notes: "Session-scoped application reporting status and opt-in; POST requires CSRF protection and changes only the owner's target. Relay keeps operator controls and incoming-mail routes authoritative."},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/api/v1/account/inbound-webhooks", Notes: "Authenticated inbound webhook collection: GET list; POST create {url, payloadMode?, staticHeaders?}. URLs pass SSRF validation."},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/api/v1/account/inbound-webhooks/", Notes: "Owner-scoped endpoint operations: DELETE disables an endpoint. Bind addresses through /inbound-routes."},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/api/v1/account/inbound-routes", Notes: "Authenticated inbound route collection: list, create or restore the owner’s matching revoked route with an active owned endpoint. Catch-all match * is supported. Active or cross-owner collisions return 409."},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/api/v1/account/inbound-routes/", Notes: "Owner-scoped route operations: PATCH assigns an active owned webhook endpoint; DELETE revokes."},
		{Group: MuxRelaySite, Method: "GET", Pattern: "/api/v1/account/send-as", Notes: "Authenticated address discovery for owned aliases on the member’s enrolled sending domains. Forwarding-only aliases are excluded to avoid DMARC misalignment. Submission enforces ownership and anti-spoof checks."},
		{Group: MuxRelaySite, Method: "GET", Pattern: "/api/v1/enroll/resume", Notes: "JSON API — enrollment funnel resume probe (chainlink #451)"},
		{Group: MuxRelaySite, Method: "POST", Pattern: "/api/v1/enroll/marque-probe", Notes: "JSON API — pre-enroll Marque detector (chainlink #512)"},
		{Group: MuxRelaySite, Method: "GET", Pattern: "/api/v1/me", Notes: "JSON API — session identity"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/contact-email", Notes: "redirects to /account/email"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/domains"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/domains/", Notes: "prefix mount for /account/domains/{domain}/*"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/domains/add"},
		{Group: MuxRelaySite, Method: "POST", Pattern: "/account/domains/cancel-pending", Notes: "cancel an in-flight enrollment (chainlink #507)"},
		{Group: MuxRelaySite, Method: "POST", Pattern: "/account/domains/marque-publish", Notes: "Marque 1-click publish kickoff — canonical URL (chainlink #528); legacy /enroll/marque-publish 308s here"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/labels.json"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/manage"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/regenerate"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/resend-verification"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/select-domain", Notes: "RecoverHandler"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/settings/data-export", Notes: "GDPR Phase B — JSON export of account data (chainlink #471)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/settings/delete", Notes: "GDPR Phase B — deletion settings page (chainlink #471)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/settings/delete/reactivate", Notes: "GDPR Phase B — cancel pending deletion (chainlink #471)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/settings/delete/request", Notes: "GDPR Phase B — request account deletion (chainlink #471)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/build-handoff", Notes: "Retired callback returns 404."},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/sign-out"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/start", Notes: "RecoverHandler"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/account/welcome"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll", Notes: "301 → /signup (chainlink #527; wizard retired)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll/", Notes: "trailing-slash redirect to /signup"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll/attest/callback", Notes: "Retired callback returns 404."},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll/attest/start", Notes: "AttestHandler kickoff"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll/credentials/show", Notes: "AttestHandler PRG credentials view (chainlink #395)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll/auth", Notes: "301 → /signup (chainlink #527)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll/label-status", Notes: "301 → /signup (chainlink #527)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll/manage", Notes: "301 → /signup (chainlink #527)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll/reset", Notes: "301 → /signup (chainlink #527)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll/resolve", Notes: "301 → /signup (chainlink #527)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll/marque-publish", Notes: "308 → /account/domains/marque-publish (chainlink #528)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll/start", Notes: "301 → /signup (chainlink #527)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/enroll/verify", Notes: "301 → /signup (chainlink #527)"},
		{Group: MuxRelaySite, Method: "GET", Pattern: "/healthz"},
		{Group: MuxRelaySite, Method: "GET,POST", Pattern: "/preview/login", Notes: "Retired marketing review route; returns 404"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/recover", Notes: "RecoverHandler redirect to /account"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/recover/", Notes: "RecoverHandler prefix redirect"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/signup", Notes: "SignupHandler entry"},
		{Group: MuxRelaySite, Method: "POST", Pattern: "/api/v1/signup", Notes: "JSON twin — POST returns {authorizeUrl} for the OAuth kickoff (chainlink #458)"},
		{Group: MuxRelaySite, Method: "GET", Pattern: "/api/v1/signup/contact", Notes: "JSON twin — GET returns the state-machine snapshot the /signup/contact Astro shell renders against (chainlink #577)"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/signup/contact"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/signup/resend-verification"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/signup/verify-pending"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/u/", Notes: "unsubscriber prefix mount"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/ui/static/", Notes: "embedded frontend assets"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/ui/styles/", Notes: "embedded frontend styles"},
		{Group: MuxRelaySite, Method: "GET", Pattern: "/v1/events", Notes: "member event pull API — cursor pagination (chainlink #483)"},
		{Group: MuxRelaySite, Method: "POST", Pattern: "/v1/send", Notes: "HTTP submission API"},
		{Group: MuxRelaySite, Method: "GET", Pattern: "/version", Notes: "relay build manifest"},
		{Group: MuxRelaySite, Method: "ANY", Pattern: "/verify-email", Notes: "AccountHandler.HandleVerifyEmail dispatch"},
		{Group: MuxRelaySite, Method: "POST", Pattern: "/xrpc/email.atmos.sendMessage", Notes: "service-auth XRPC send — app JWT + active app grant executes as the granting member (chainlink #827 issue 3/4)"},

		// MuxRelayInfra — cmd/relay/public.go.
		{Group: MuxRelayInfra, Method: "ANY", Pattern: "/", Notes: "404 catch-all on infra host"},
		{Group: MuxRelayInfra, Method: "GET", Pattern: "/healthz"},
		{Group: MuxRelayInfra, Method: "GET", Pattern: "/member/status", Notes: "public API-key-authenticated effective sending gate on smtp.atmos.email"},
		{Group: MuxRelayInfra, Method: "ANY", Pattern: "/u/", Notes: "unsubscriber (List-Unsubscribe target)"},
		{Group: MuxRelayInfra, Method: "GET", Pattern: "/v1/events", Notes: "member event pull API (chainlink #483)"},
		{Group: MuxRelayInfra, Method: "POST", Pattern: "/v1/send"},
		{Group: MuxRelayInfra, Method: "GET", Pattern: "/version", Notes: "relay build manifest"},
		{Group: MuxRelayInfra, Method: "POST", Pattern: "/xrpc/email.atmos.sendMessage", Notes: "service-auth XRPC send (chainlink #827 issue 3/4)"},

		// MuxRelayAdmin — cmd/relay/admin.go + handler RegisterRoutes
		// for admin-only surfaces (events, inbound, review-queue,
		// dashboard, members).
		{Group: MuxRelayAdmin, Method: "ANY", Pattern: "/", Notes: "adminAPI catch-all"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/{$}", Notes: "admin index"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/ui/search", Notes: "Dashboard-authenticated Relay search"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/ui/search/suggestions", Notes: "Dashboard-authenticated bounded HTML suggestion fragment for the shared admin omnibox."},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/bounces", Notes: "per-row bounce browser — filterable + paginated (chainlink #911)"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/bounces/{id}/clear", Notes: "soft-clear a bogus bounce — actor+reason, audit row (chainlink #912)"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/events"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/flags", Notes: "read-only Relay feature-flag snapshot; ?format=json for scripting"},
		{Group: MuxRelayAdmin, Method: "POST/DELETE", Pattern: "/admin/flags/override", Notes: "set/replace (POST) or remove (DELETE ?key=/?all=true) a live flag override on the relay-private file (bearer-authed, X-Comail-Reason + audit, TTL); chainlink #877 P3b"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/flags/overrides", Notes: "current live-override snapshot (bearer-authed)"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/flags/ui/override", Notes: "browser flip controls on /admin/flags POST here via HTMX (origin+HX-Request CSRF, not bearer); shares the override write path; chainlink #888"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/inbound"},
		{Group: MuxRelayAdmin, Method: "GET/HEAD/POST", Pattern: "/admin/bounce-reporting/", Notes: "owner reporting status and opt-in; private bearer API"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/inbound/", Notes: "/admin/inbound/{id} detail"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/members/", Notes: "/admin/members/{did}/events"},
		{Group: MuxRelayAdmin, Method: "POST/DELETE", Pattern: "/admin/members/{did}/warming-override", Notes: "pin (POST) or clear (DELETE) a member's warming tier — actor+reason, audit row (chainlink #665)"},
		{Group: MuxRelayAdmin, Method: "POST/DELETE", Pattern: "/admin/members/{did}/limits", Notes: "set (POST {hourlyLimit,dailyLimit}) or reset-to-defaults (DELETE) a member's send limits — actor+reason, audit row (chainlink #1657)"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/reputation", Notes: "reputation dashboard landing (chainlink #739)"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/reputation/dmarc", Notes: "DMARC report list — paginated + filterable (chainlink #739)"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/reputation/dmarc/", Notes: "/admin/reputation/dmarc/{id} detail (chainlink #739)"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/founders", Notes: "founding-alpha member roster (chainlink #887/#1225)"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/founders/grant", Notes: "Admin-only + Origin/Referer CSRF protected. Permanently grants an existing member a founding seat with atomic member-review and operator-action audit rows."},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/review-queue"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/review-queue/", Notes: "review-queue action"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/rules"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/suppressions", Notes: "suppression-list management — filterable + paginated (chainlink #913)"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/suppressions/add", Notes: "manual add (source='admin') + audit (chainlink #913)"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/suppressions/remove", Notes: "remove + audit (chainlink #913)"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/provider-holds", Notes: "durable provider delivery circuit-breaker incidents and prevention counts"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/provider-holds/open", Notes: "operator-role + CSRF protected manual provider hold; reason required and audited"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/provider-holds/{id}/probe", Notes: "operator-role + CSRF protected single-message provider probe; reason required and audited"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/provider-holds/{id}/release", Notes: "operator-role + CSRF protected provider hold release; reason required and audited"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/sentinel", Notes: "Sentinel engine index"},
		{Group: MuxRelayAdmin, Method: "ANY", Pattern: "/admin/sentinel/", Notes: "/admin/sentinel/{did} profile inspection (GET) + CSRF-protected /override + /escalate + /unblock mutations (POST)"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/sentinel/alerts", Notes: "Sentinel alert list — JSON by default; HTML when Accept: text/html or ?format=html; filters tier/rule/active/status/since"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/sentinel/alerts/", Notes: "/admin/sentinel/alerts/{id}/ack — CSRF-protected, idempotent acknowledgement"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/sentinel/alerts/{id}/ack-ui", Notes: "Authenticated operator-portal acknowledgement — actor comes only from the signed request identity; operator-role + Origin/Referer + HX-Request protected; returns the updated HTML row"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/sentinel/csrf-token", Notes: "double-submit token issuance — sets sentinel_csrf cookie + returns token"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/shadow-verdicts"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/audit", Notes: "Operator action audit — 'who did what' trail of admin-portal mutations, attributed to the authenticated operator (not a self-reported field). Behind the dashboard gate (chainlink #1240)"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/admin/warmup", Notes: "operator email-warming dashboard"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/warmup/scheduler/toggle", Notes: "pause/resume the owned-domains shared-platform batch scheduler"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/warmup/seeds", Notes: "add warmup seed address"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/warmup/seeds/delete", Notes: "delete warmup seed address"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/warmup/seeds/toggle", Notes: "activate/deactivate warmup seed address"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/admin/warmup/trigger", Notes: "trigger one-off owned-domains shared-platform batch"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/metrics", Notes: "prometheus scrape"},
		{Group: MuxRelayAdmin, Method: "ANY", Pattern: "/ui/", Notes: "admin dashboard prefix"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/ui/auth/handoff", Notes: "cross-host operator ticket→cookie consumer; on the RAW adminMux, NOT behind the dashboard gate (else login deadlocks); verifies the FlowOperator JWT then plants atmos_operator_session (chainlink #1207)"},
		{Group: MuxRelayAdmin, Method: "GET/POST", Pattern: "/operator/login", Notes: "Operator atproto OAuth sign-in entry — private network ONLY, raw adminMux (NOT public, NOT behind the dashboard gate). GET renders the handle form, POST role-gates on operator_roles BEFORE the shared OAuth flow. Moved off the public site mux in #1227 (the bug that reverted #1585)"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/operator/whoami", Notes: "Operator session page — shows the authenticated identity (handle/login/machine) + role + logout. Behind the dashboard gate; reads the identity the gate injects (chainlink #1238)"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/operator/logout", Notes: "Clears the operator session cookie (atmos_operator_session) + redirects to /operator/login. Behind the gate; only drops the OAuth cookie — Tailscale-identity + bearer remain (chainlink #1238)"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/ui/member/", Notes: "/ui/member/{did}"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/ui/members"},
		{Group: MuxRelayAdmin, Method: "DELETE", Pattern: "/ui/notifications/dead-letter/", Notes: "/ui/notifications/dead-letter/{id}/delete — purge dead-lettered notification"},
		{Group: MuxRelayAdmin, Method: "GET", Pattern: "/ui/operator/pending", Notes: "stripped pending-approval queue — approve/reject only, no PII (chainlink #983)"},
		{Group: MuxRelayAdmin, Method: "POST", Pattern: "/ui/test-page", Notes: "fires a real high-severity ntfy test page; button hidden unless alert channel wired (chainlink #1174)"},
		{Group: MuxRelayAdmin, Method: "ANY", Pattern: "/ui/partials/dashboard"},
		{Group: MuxRelayAdmin, Method: "ANY", Pattern: "/ui/static/"},
		{Group: MuxRelayAdmin, Method: "ANY", Pattern: "/ui/styles/"},

		// cmd/relay/dev_mint.go registers these on the public siteMux
		// AND on the relay adminMux when staging is on; the production
		// builds never reach this branch.
	}...)
	return inventory
}

// AllPatterns returns the de-duplicated set of pattern strings in the
// inventory. Convenience helper for the href validator.
func AllPatterns() []string {
	seen := make(map[string]struct{}, 64)
	for _, r := range Inventory() {
		seen[r.Pattern] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	return out
}
