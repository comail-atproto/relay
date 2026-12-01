// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

import "testing"

func TestRetiredControlsRejectOverrides(t *testing.T) {
	enabled := true
	for _, key := range []string{"paid_tiers", "founder_multi_domain", "alias_forwarding", "inbound_apps", "deliverability", "newsletter_welcome"} {
		for _, flag := range Registry {
			if flag.Key == key {
				t.Errorf("retired control %s is still registered", key)
			}
		}
		if err := ValidateOverride(key, Override{Value: &enabled}); err == nil {
			t.Errorf("retired control %s accepts overrides", key)
		}
	}
}
