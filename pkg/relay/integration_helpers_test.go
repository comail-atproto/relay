// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Test helpers shared across the integration_*_test.go suite. The
// helpers live in package relay (not a separate testing package)
// because they need to be visible to every _test.go file in this
// directory and don't need to be reused outside it.
//
// History: each integration test was written self-contained during
// the #228 / #254 series — risk-minimization while the harness was
// being built. Now that the harness is settled, deduplicating the
// store-open boilerplate (#256) saves ~30 lines without making any
// individual test harder to read.

import (
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// setupIntegrationStore opens an in-memory relaystore and registers a
// cleanup hook. Returns the live store. Replaces the previously-inlined
// New + nil-check + defer Close pattern that appeared in every
// integration test in this package.
func setupIntegrationStore(t *testing.T) *relaystore.Store {
	t.Helper()
	store, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}
