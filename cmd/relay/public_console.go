// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Builder-console session gates used by public routing and error pages.

import (
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

// hostOf extracts the lowercase host portion of a URL (no port). Falls
// back to the raw input when parsing fails — we use it only for log
// strings and host-aware metadata routing, where a parse error becoming
// the raw URL is louder than silently returning empty.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	h := strings.ToLower(u.Host)
	if i := strings.LastIndex(h, ":"); i != -1 {
		return h[:i]
	}
	return h
}

// newBuilderConsoleErrorAllowed selects console error pages for a valid account
// session on the configured Builder origin.
func newBuilderConsoleErrorAllowed(v *sessions.Verifier, builderURL string) func(*http.Request) bool {
	builderHost := hostOf(builderURL)
	sessionAllowed := newBuilderConsoleSessionAllowed(v)
	return func(r *http.Request) bool {
		if v == nil || builderHost == "" || r == nil {
			return false
		}
		requestHost := strings.ToLower(r.Host)
		if host, _, err := net.SplitHostPort(requestHost); err == nil {
			requestHost = host
		}
		if requestHost != builderHost {
			return false
		}
		return sessionAllowed(r)
	}
}

// newBuilderConsoleSessionAllowed evaluates the signed account cookie on its
// current host. It does not share cookies or grant a session on another host.
func newBuilderConsoleSessionAllowed(v *sessions.Verifier) func(*http.Request) bool {
	return func(r *http.Request) bool {
		if v == nil || r == nil {
			return false
		}
		cookie, err := r.Cookie(sessions.AccountSessionCookieName)
		if err != nil || cookie == nil || cookie.Value == "" {
			return false
		}
		verified, err := v.Verify(cookie.Value, r.UserAgent(), sessions.FlowEnrollAuth)
		if err != nil || verified == nil || verified.DID == "" {
			return false
		}
		return true
	}
}
