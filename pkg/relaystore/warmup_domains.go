// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import "strings"

// NormalizeWarmupSenderDomains canonicalizes a deployment-scoped sender
// allowlist. Domain matching is exact (case-insensitive, with surrounding
// whitespace ignored), so a subdomain never inherits permission from its
// parent. Empty entries are ignored and duplicates collapse in first-seen
// order. The result is safe to retain and mutate by the caller.
func NormalizeWarmupSenderDomains(domains []string) []string {
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		domain := strings.ToLower(strings.TrimSpace(raw))
		if domain == "" {
			continue
		}
		if _, ok := seen[domain]; ok {
			continue
		}
		seen[domain] = struct{}{}
		out = append(out, domain)
	}
	return out
}
