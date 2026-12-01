// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import "testing"

// TestCollapseRoute_FeatureTaxonomy pins the bounded product-feature
// taxonomy used by the atmos_http_requests_total{path} label. The label
// must stay low-cardinality (a fixed set of named buckets, never a raw
// per-request path) so VictoriaMetrics series count stays bounded — but
// it must be granular enough to drive a product feature-usage dashboard
// (chainlink #826), so the high-traffic account / docs / API surfaces
// no longer all collapse into "/other".
//
// Each case is (input path, expected bucket). Adding a route to the app
// that should show up as its own feature means adding a case here first.
func TestCollapseRoute_FeatureTaxonomy(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		// Pre-existing buckets — kept verbatim for series continuity.
		{"root", "/", "/"},
		{"empty", "", "/"},
		{"enroll landing", "/enroll", "/enroll"},
		{"enroll trailing slash", "/enroll/", "/enroll"},
		{"enroll subpath", "/enroll/auth", "/enroll/*"},
		{"public profile", "/u/alice", "/u/*"},
		{"healthz", "/healthz", "/healthz"},
		{"verify email", "/verify-email", "/verify-email"},
		{"oauth client metadata", "/.well-known/atproto-oauth-client-metadata.json", "/.well-known/atproto-oauth-client-metadata.json"},
		{"other well-known", "/.well-known/security.txt", "/.well-known/*"},
		{"metrics", "/metrics", "/metrics"},
		{"robots", "/robots.txt", "/robots.txt"},
		{"favicon", "/favicon.ico", "/favicon.ico"},

		// New feature buckets — these all used to fall into "/other".
		// Domains is the highest-value account sub-feature, so it gets
		// its own bucket rather than folding into /account/*.
		{"account home", "/account", "/account/*"},
		{"account email", "/account/email", "/account/*"},
		{"account welcome", "/account/welcome", "/account/*"},
		{"domains list", "/account/domains", "/account/domains/*"},
		{"domains trailing", "/account/domains/", "/account/domains/*"},
		{"domains add", "/account/domains/add", "/account/domains/*"},
		{"api keys", "/account/api-keys", "/account/api-keys/*"},
		{"api keys regenerated", "/account/api-keys/regenerated", "/account/api-keys/*"},
		{"webhooks", "/account/webhooks", "/account/webhooks/*"},
		{"settings data export", "/account/settings/data-export", "/account/settings/*"},
		{"settings delete", "/account/settings/delete", "/account/settings/*"},

		// Programmatic API — kept distinct from the UI account pages so
		// "API usage" is separable from "people clicking in the app".
		{"api signup", "/api/v1/signup", "/api/v1/*"},
		{"api account domains", "/api/v1/account/domains", "/api/v1/*"},
		{"api me", "/api/v1/me", "/api/v1/*"},

		// Documentation.
		{"docs index", "/docs", "/docs"},
		{"docs page", "/docs/smtp", "/docs/*"},

		// Operator admin console — one bucket, separate from member-facing.
		{"admin events", "/admin/events", "/admin/*"},
		{"admin sentinel", "/admin/sentinel", "/admin/*"},

		// Static marketing/info pages.
		{"about", "/about", "/about"},
		{"aup", "/aup", "/aup"},

		// Anything unrecognized still collapses to /other.
		{"unknown", "/totally-unknown-path", "/other"},
		{"deep unknown", "/x/y/z", "/other"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := collapseRoute(tc.in); got != tc.want {
				t.Errorf("collapseRoute(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestCollapseRoute_BoundedCardinality guards the cardinality contract:
// the function must only ever return a value from a fixed allowlist. A
// regression that leaked a raw path (e.g. returning the input) would
// blow up the metric series count in VictoriaMetrics, so we assert every
// output for a spread of inputs is a member of the known bucket set.
func TestCollapseRoute_BoundedCardinality(t *testing.T) {
	allowed := map[string]bool{
		"/": true, "/enroll": true, "/enroll/*": true, "/u/*": true,
		"/healthz": true, "/verify-email": true,
		"/.well-known/atproto-oauth-client-metadata.json": true,
		"/.well-known/*": true, "/metrics": true,
		"/robots.txt": true, "/favicon.ico": true,
		"/account/*": true, "/account/domains/*": true,
		"/account/api-keys/*": true, "/account/webhooks/*": true,
		"/account/settings/*": true, "/api/v1/*": true,
		"/docs": true, "/docs/*": true, "/admin/*": true,
		"/about": true, "/aup": true, "/other": true,
	}
	probes := []string{
		"/", "/enroll", "/enroll/auth", "/u/bob", "/account",
		"/account/domains/add", "/account/api-keys", "/account/webhooks",
		"/account/settings/delete", "/api/v1/me", "/docs", "/docs/dns",
		"/admin/rules", "/about", "/aup", "/random", "/account",
		"/accountfoo", "/apiv1", "/doc", // near-misses must not leak
	}
	for _, p := range probes {
		got := collapseRoute(p)
		if !allowed[got] {
			t.Errorf("collapseRoute(%q) = %q, not in the bounded allowlist", p, got)
		}
	}
}
