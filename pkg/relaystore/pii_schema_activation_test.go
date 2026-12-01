// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"context"
	"path/filepath"
	"testing"
)

func assertPIISchemaActivation(t *testing.T, s *Store, want bool) {
	t.Helper()
	var activated bool
	if err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM schema_version WHERE version = ?)`, BoundPIISchemaVersion).Scan(&activated); err != nil || activated != want {
		t.Fatalf("PII activation = %t, %v; want %t", activated, err, want)
	}
}

func TestPIISchemaActivation(t *testing.T) {
	key := testKey(t)
	path := filepath.Join(t.TempDir(), "relay.sqlite")
	ctx := context.Background()
	s, err := openRelayDatabase(path, key, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	assertPIISchemaActivation(t, s, false)
	if _, err := ReencryptPIIBatch(ctx, s.db, key, "bound", 1, false); err != nil {
		t.Fatal(err)
	}
	assertPIISchemaActivation(t, s, false)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []PIIMode{PIIModeBound, PIIModeStrict} {
		other, err := openRelayDatabase(path, key, StoreOptions{PIIMode: mode})
		if err == nil {
			other.Close()
			t.Fatalf("%s startup accepted unactivated database", mode)
		}
	}
	s, err = openRelayDatabase(path, key, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReencryptPIIBatch(ctx, s.db, key, "bound", 1, true); err != nil {
		t.Fatal(err)
	}
	assertPIISchemaActivation(t, s, true)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []PIIMode{PIIModeLegacy, PIIModeBound, PIIModeStrict} {
		other, err := openRelayDatabase(path, key, StoreOptions{PIIMode: mode})
		if err != nil {
			t.Fatalf("%s startup: %v", mode, err)
		}
		assertPIISchemaActivation(t, other, true)
		if err := other.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPIISchemaFailedBatchDoesNotActivate(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	ctx := context.Background()
	if _, err := s.db.Exec(`INSERT INTO inbound_webhook_endpoints (id, owner_did, url, hmac_secret, created_at) VALUES (1,'did:plc:floor','https://example.test','private','')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER fail_pii_floor BEFORE UPDATE OF hmac_secret ON inbound_webhook_endpoints BEGIN SELECT RAISE(ABORT,'synthetic failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, "bound", 500, true); err == nil {
		t.Fatal("expected batch failure")
	}
	assertPIISchemaActivation(t, s, false)
}

func TestPIISchemaRejectsInvalidVersions(t *testing.T) {
	for _, version := range []int{InboxDeliverySchemaVersion, maximumSupportedSchemaVersion + 1} {
		s := preparedTestStore(t, testKey(t))
		// The Inbox version alone is invalid until its sender table is installed.
		if _, err := s.db.Exec(`INSERT INTO schema_version(version,applied_at) VALUES (?,'test')`, version); err != nil {
			t.Fatal(err)
		}
		if _, err := s.EnsureSchemaVersion(); err == nil {
			t.Errorf("accepted invalid schema %d", version)
		}
		if _, err := ReencryptPIIBatch(t.Context(), s.db, s.piiKey, "bound", 1, true); err == nil {
			t.Errorf("private-field migration accepted invalid schema %d", version)
		}
	}
}

func TestPIISchemaAcceptsPreparedInboxStore(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	if err := s.EnableInboxDeliverySenders(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := ReencryptPIIBatch(t.Context(), s.db, s.piiKey, "bound", 1, true); err != nil {
		t.Fatal(err)
	}
	for _, v := range []int{BoundPIISchemaVersion, InboxDeliverySchemaVersion} {
		var present bool
		if err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM schema_version WHERE version=?)", v).Scan(&present); err != nil || !present {
			t.Fatalf("schema %d activation missing: %v", v, err)
		}
	}
}

func TestPIISchemaFirstChangedBatchActivates(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	ctx := context.Background()
	if _, err := s.db.Exec(`INSERT INTO inbound_webhook_endpoints (id, owner_did, url, hmac_secret, created_at) VALUES (1,'did:plc:floor-commit','https://example.test','private','')`); err != nil {
		t.Fatal(err)
	}
	p, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, "bound", 1, true)
	if err != nil || p.Updated != 1 {
		t.Fatalf("first batch: %+v %v", p, err)
	}
	assertPIISchemaActivation(t, s, true)
}
