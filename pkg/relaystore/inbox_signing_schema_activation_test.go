// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestInboxSigningSchemaActivation(t *testing.T) {
	for _, shared := range []bool{false, true} {
		name := "Inbox only"
		if shared {
			name = "shared Builders keys"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "relay.sqlite")
			s := openSplitTestStore(t, path, nil, StoreOptions{})
			assertVersion := func(want int) {
				t.Helper()
				if got, err := s.SchemaVersion(); err != nil || got != want {
					t.Fatalf("schema version = %d, %v; want %d", got, err, want)
				}
			}
			assertVersion(25)
			const did, domain = "did:plc:owner", "example.test"
			if shared {
				insertTestMemberWithDomain(t, s, did, domain)
			}
			// Reproduce a completed previous-release database without the additive column.
			if _, err := s.db.Exec("ALTER TABLE domain_mail_state DROP COLUMN inbox_claim_id"); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			var err error
			s, err = NewWithOptions(path, nil, StoreOptions{AccountsDatabasePath: path + ".accounts"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			assertVersion(25)
			if !shared {
				_, err := s.ProvisionInboxDomain(t.Context(), did, domain, "claim", func() (DomainSigningKeys, error) {
					return DomainSigningKeys{}, errors.New("key generation failed")
				})
				if err == nil {
					t.Fatal("provisioning succeeded without keys")
				}
				assertVersion(25)
			}
			_, err = s.ProvisionInboxDomain(t.Context(), did, domain, "claim", func() (DomainSigningKeys, error) {
				return DomainSigningKeys{Selector: "kept", RSA: []byte("rsa"), Ed: []byte("ed")}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			assertVersion(26)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = NewWithOptions(path, nil, StoreOptions{AccountsDatabasePath: path + ".accounts"})
			if err != nil {
				t.Fatal(err)
			}
			assertVersion(26)
			if _, err := s.GetInboxDomainSigningKeys(t.Context(), did, domain, "claim"); err != nil {
				t.Fatal(err)
			}
			if err := s.ReleaseInboxDomain(t.Context(), did, domain, "claim"); err != nil {
				t.Fatal(err)
			}
			assertVersion(26)
			if _, err := s.GetInboxDomainSigningKeys(t.Context(), did, domain, "claim"); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("released keys: %v", err)
			}
		})
	}
}
