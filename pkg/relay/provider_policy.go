// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import "strings"

// classifyProviderPolicyBlock recognizes only provider responses that
// explicitly describe a block on the shared sending IP/network. It is kept
// deliberately narrow: ambiguous content, authentication, domain-reputation,
// and unknown-recipient 5xx responses must remain ordinary bounces.
//
// The MX-host check prevents an arbitrary receiver from copying Microsoft's
// diagnostic text to escape sender reputation accounting.
func classifyProviderPolicyBlock(mxHost, diagnostic string) (provider, reason string, ok bool) {
	if providerForMXHost(mxHost) != "microsoft" {
		return "", "", false
	}

	msg := strings.ToLower(diagnostic)
	switch {
	case strings.Contains(msg, "s3150") && strings.Contains(msg, "network is on our block list"):
		return "microsoft", "s3150", true
	case strings.Contains(msg, "access denied") && strings.Contains(msg, "banned sending ip"):
		return "microsoft", "banned_ip", true
	case strings.Contains(msg, "5.7.511") && strings.Contains(msg, "banned sender["):
		return "microsoft", "banned_sender_ip", true
	default:
		return "", "", false
	}
}

// providerForMXHost maps an MX host to the closed provider vocabulary used by
// durable holds and provider-block metrics. Match on a DNS-label boundary so a
// hostile host such as notprotection.outlook.com cannot inherit the policy.
func providerForMXHost(mxHost string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(mxHost), "."))
	if host == "protection.outlook.com" || strings.HasSuffix(host, ".protection.outlook.com") {
		return "microsoft"
	}
	return ""
}
