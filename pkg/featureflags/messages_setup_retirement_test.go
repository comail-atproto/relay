// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

import "testing"

func TestRegistryDoesNotContainRetiredMessagesSetup(t *testing.T) {
	for _, flag := range Registry {
		if flag.Key == "messages_setup" {
			t.Fatal("Relay must not retain the Messages setup flag; Accounts owns the exact-DID gate")
		}
	}
}
