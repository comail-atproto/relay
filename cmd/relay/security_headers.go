// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"net/http"
	"time"
)

// Use a one-year HSTS policy with subdomains. Omit preload so the
// legacy-host cutover does not create a browser preload commitment.
const hstsMaxAge = 365 * 24 * time.Hour

var hstsHeaderValue = fmt.Sprintf("max-age=%d; includeSubDomains", int(hstsMaxAge.Seconds()))

const (
	contentTypeOptionsValue = "nosniff"
	frameOptionsValue       = "DENY"
	referrerPolicyValue     = "strict-origin-when-cross-origin"
)

// withSecurityHeaders installs defaults before the response is committed.
// It replaces HSTS and preserves existing values for the other three headers;
// inner handlers may set their own values before writing the response.
// Only the direct HTTPS listener uses this wrapper: do not advertise HSTS
// over the loopback HTTP backend. CSP requires a separate asset and inline-code audit.
func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", hstsHeaderValue)
		if h.Get("X-Content-Type-Options") == "" {
			h.Set("X-Content-Type-Options", contentTypeOptionsValue)
		}
		if h.Get("X-Frame-Options") == "" {
			h.Set("X-Frame-Options", frameOptionsValue)
		}
		if h.Get("Referrer-Policy") == "" {
			h.Set("Referrer-Policy", referrerPolicyValue)
		}
		next.ServeHTTP(w, r)
	})
}
