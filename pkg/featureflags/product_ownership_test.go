// SPDX-License-Identifier: AGPL-3.0-or-later
package featureflags

import (
	"strings"
	"testing"
)

func TestRegistryContainsNoInboxPolicy(t *testing.T) {
	forbidden := []string{
		"inbox",
		"domain_offering",
		"groupware",
		"mailbox",
	}
	for _, definition := range Registry {
		for _, term := range forbidden {
			if strings.Contains(definition.Key, term) || strings.Contains(strings.ToLower(definition.Description), term) {
				t.Errorf("Relay feature registry contains Inbox policy %q in %s", term, definition.Key)
			}
		}
		for _, binary := range definition.Binaries {
			if binary != BinaryRelay && binary != BinaryWeb {
				t.Errorf("feature %s has non-Relay binary owner %q", definition.Key, binary)
			}
		}
	}
}

func TestRetiredFlagsCannotBeOverridden(t *testing.T) {
	for _, key := range []string{"marketing_preview", "pricing_preview", "builders_console", "dmarc_health", "dmarc_detail", "sent_emails", "bounces", "suppressions", "reputation_landing", "member_events", "send_as_alias"} {
		t.Run(key, func(t *testing.T) {
			enabled := true
			for _, override := range []Override{{Value: &enabled}, {DIDs: []string{"did:plc:retiredpreview"}}} {
				if err := ValidateOverride(key, override); err == nil {
					t.Fatalf("retired flag %s still accepts a live override", key)
				}
			}
		})
	}
}
