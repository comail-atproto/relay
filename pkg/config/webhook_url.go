// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ValidateWebhookURL enforces the scheme/host policy for operator webhooks:
//
//   - Empty string is accepted (webhooks disabled / unset).
//   - https:// with any host is allowed — TLS provides confidentiality &
//     integrity even when the target is on an internal network.
//   - http:// is allowed only for loopback targets (127.0.0.1, ::1,
//     localhost). Plaintext webhooks to private/link-local/CGNAT addresses
//     are rejected to prevent accidental SSRF-style misconfigurations and
//     credential leaks on flat overlay networks.
//   - Any other scheme (file://, ftp://, javascript:, ...) is rejected.
//
// Callers SHOULD invoke this at startup and fail hard on error.
func ValidateWebhookURL(raw string) error {
	if raw == "" {
		return nil
	}

	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid webhook URL %q: %w", raw, err)
	}
	if u.Host == "" {
		return fmt.Errorf("invalid webhook URL %q: missing host", raw)
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// TLS protects the payload; any reachable host is acceptable.
		return nil
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("webhook URL %q: http:// is only permitted for loopback hosts (use https:// instead)", raw)
		}
		return nil
	default:
		return fmt.Errorf("webhook URL %q: scheme %q not permitted (must be https, or http to loopback)", raw, u.Scheme)
	}
}

// isLoopbackHost returns true when host refers to a loopback address.
// Accepts the literal name "localhost" and any IP in 127.0.0.0/8 or ::1.
func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}
