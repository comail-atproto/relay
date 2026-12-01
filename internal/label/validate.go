// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import (
	"fmt"
	"regexp"
	"strings"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
)

var (
	// Allow Punycode TLDs (xn--*) as well as letters, digits, and internal
	// hyphens. Require a leading letter and an alphanumeric end.
	domainPattern   = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]([a-zA-Z0-9-]*[a-zA-Z0-9])?$`)
	selectorPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$`)
)

// ValidateAttestation checks that attestation fields are well-formed before processing.
func ValidateAttestation(did, domain string, dkimSelectors []string) error {
	if !didpkg.Valid(did) {
		return fmt.Errorf("invalid DID format: %q", did)
	}

	if len(domain) == 0 || len(domain) > 253 {
		return fmt.Errorf("domain length out of range: %d", len(domain))
	}
	if !domainPattern.MatchString(domain) {
		return fmt.Errorf("invalid domain format: %q", domain)
	}

	if len(dkimSelectors) == 0 {
		return fmt.Errorf("at least one DKIM selector required")
	}
	if len(dkimSelectors) > 10 {
		return fmt.Errorf("too many DKIM selectors: %d (max 10)", len(dkimSelectors))
	}
	for _, sel := range dkimSelectors {
		if len(sel) == 0 || len(sel) > 63 {
			return fmt.Errorf("DKIM selector length out of range: %q", sel)
		}
		if !selectorPattern.MatchString(sel) {
			return fmt.Errorf("invalid DKIM selector: %q", sel)
		}
		if strings.Contains(sel, "..") {
			return fmt.Errorf("invalid DKIM selector: %q", sel)
		}
	}

	return nil
}
