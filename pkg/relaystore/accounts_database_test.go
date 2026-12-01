// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"path/filepath"
	"testing"

	"github.com/comail-atproto/comail-relay/internal/relaytestdb"
)

func TestOpenAccountsDatabaseWithoutUnusedTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.db")
	fixture, err := relaytestdb.OpenAccounts(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"oauth_sessions", "oauth_auth_requests", "operator_role_audit", "deletion_audit", "newsletter_subscribers", "domain_inbound_mode_events"} {
		if _, err := fixture.Exec("DROP TABLE " + table); err != nil {
			t.Fatal(err)
		}
	}
	if err := fixture.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := openAccountsDatabase(path, filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}
