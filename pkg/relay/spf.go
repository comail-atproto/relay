// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"net"
	"strings"
)

// SPFChecker verifies that a member's domain authorizes the relay to send on its behalf.
type SPFChecker struct {
	relayDomain string // e.g. "atmos.email"
	relayIP     string // e.g. "203.0.113.77" (optional, checked if non-empty)
	resolver    SPFResolver
}

// SPFResolver abstracts DNS lookups for testing.
type SPFResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// SPFResult holds the result of an SPF alignment check.
type SPFResult struct {
	Aligned  bool
	Failures []string
}

// NewSPFChecker creates a new SPF alignment checker.
func NewSPFChecker(relayDomain, relayIP string, resolver SPFResolver) *SPFChecker {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &SPFChecker{
		relayDomain: relayDomain,
		relayIP:     relayIP,
		resolver:    resolver,
	}
}

// CheckAlignment verifies the member's domain SPF record includes the relay.
// Looks for include:<relayDomain> or ip4:<relayIP> in the SPF record.
func (sc *SPFChecker) CheckAlignment(ctx context.Context, memberDomain string) SPFResult {
	records, err := sc.resolver.LookupTXT(ctx, memberDomain)
	if err != nil {
		return SPFResult{
			Aligned:  false,
			Failures: []string{"could not look up TXT records for " + memberDomain},
		}
	}

	for _, txt := range records {
		if !strings.HasPrefix(strings.TrimSpace(txt), "v=spf1") {
			continue
		}
		// Found SPF record — check for relay authorization
		mechanisms := strings.Fields(txt)
		for _, mech := range mechanisms {
			// Check include:atmos.email
			if mech == "include:"+sc.relayDomain {
				return SPFResult{Aligned: true}
			}
			// Check ip4:<relay-ip>
			if sc.relayIP != "" && mech == "ip4:"+sc.relayIP {
				return SPFResult{Aligned: true}
			}
		}

		return SPFResult{
			Aligned: false,
			Failures: []string{
				"SPF record found but does not include relay authorization",
				"Add 'include:" + sc.relayDomain + "' to your SPF record",
				"Current SPF: " + txt,
			},
		}
	}

	return SPFResult{
		Aligned: false,
		Failures: []string{
			"no SPF record found for " + memberDomain,
			"Add a TXT record: v=spf1 include:" + sc.relayDomain + " ~all",
		},
	}
}
