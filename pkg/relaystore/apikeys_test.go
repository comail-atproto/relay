// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// hashKey mirrors relay.HashAPIKey (bcrypt at DefaultCost) without importing
// the relay package, which would form an import cycle (relay imports
// relaystore).
func hashKey(t *testing.T, plaintext string) []byte {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(plaintext), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	return h
}

func TestAPIKeys_InsertListActive_ExcludesRevoked(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const did = "did:plc:apikeyscrudtest00000000aa"
	if err := s.InsertMember(ctx, &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	id1, _ := NewAPIKeyID()
	id2, _ := NewAPIKeyID()
	for _, k := range []*APIKey{
		{ID: id1, MemberDID: did, KeyHash: hashKey(t, "k1"), Name: "one", ScopeDomain: "a.test"},
		{ID: id2, MemberDID: did, KeyHash: hashKey(t, "k2"), Name: "two", ScopeDomain: ""},
	} {
		if err := s.InsertAPIKey(ctx, k); err != nil {
			t.Fatalf("InsertAPIKey: %v", err)
		}
	}

	all, err := s.ListAPIKeys(ctx, did)
	if err != nil {
		t.Fatalf("ListAPIKeys: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("ListAPIKeys len = %d, want 2", len(all))
	}
	if all[0].CreatedAt.IsZero() {
		t.Error("CreatedAt not auto-stamped on insert")
	}
	for _, k := range all {
		if (k.ScopeDomain == "") != k.AllDomains() {
			t.Errorf("AllDomains() inconsistent for scope %q", k.ScopeDomain)
		}
	}

	if err := s.RevokeAPIKey(ctx, did, id1); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	active, err := s.ListActiveAPIKeys(ctx, did)
	if err != nil {
		t.Fatalf("ListActiveAPIKeys: %v", err)
	}
	if len(active) != 1 || active[0].ID != id2 {
		t.Fatalf("ListActiveAPIKeys = %+v, want only id2", active)
	}
	all, _ = s.ListAPIKeys(ctx, did)
	if len(all) != 2 {
		t.Errorf("ListAPIKeys after revoke = %d, want 2 (revoked rows retained)", len(all))
	}
	for _, k := range all {
		if k.ID == id1 && !k.Revoked() {
			t.Error("revoked key should report Revoked()==true")
		}
	}
}

// Missing and unowned credentials must return the same sentinel without
// changing the owner's active key.
func TestAPIKeys_Revoke_DIDGate(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const owner = "did:plc:apikeyownertest0000000aaa"
	const attacker = "did:plc:apikeyattacker000000000bb"
	for _, did := range []string{owner, attacker} {
		if err := s.InsertMember(ctx, &Member{DID: did, Status: StatusActive}); err != nil {
			t.Fatalf("InsertMember(%s): %v", did, err)
		}
	}
	id, _ := NewAPIKeyID()
	if err := s.InsertAPIKey(ctx, &APIKey{ID: id, MemberDID: owner, KeyHash: hashKey(t, "secret"), ScopeDomain: "a.test"}); err != nil {
		t.Fatalf("InsertAPIKey: %v", err)
	}

	if err := s.RevokeAPIKey(ctx, attacker, id); err != ErrAPIKeyNotFound {
		t.Fatalf("cross-DID revoke err = %v, want ErrAPIKeyNotFound", err)
	}
	active, _ := s.ListActiveAPIKeys(ctx, owner)
	if len(active) != 1 {
		t.Fatalf("owner active keys = %d, want 1 (attacker must not revoke)", len(active))
	}

	if err := s.RevokeAPIKey(ctx, owner, id); err != nil {
		t.Fatalf("owner revoke: %v", err)
	}
	if err := s.RevokeAPIKey(ctx, owner, id); err != ErrAPIKeyNotFound {
		t.Errorf("double revoke err = %v, want ErrAPIKeyNotFound", err)
	}
}

// Backfill must preserve hash bytes so existing plaintext credentials still
// authenticate. Re-running must not create duplicate keys.
func TestAPIKeys_LastUsedWaitsForRevocation(t *testing.T) {
	path := t.TempDir() + "/relay.db"
	s, err := newLegacyTestStore(t, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	other, err := newLegacyTestStore(t, path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const did = "did:plc:apikeylocktest000000000"
	if err := s.InsertMember(ctx, &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	id, err := NewAPIKeyID()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertAPIKey(ctx, &APIKey{ID: id, MemberDID: did, KeyHash: hashKey(t, "secret")}); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE api_keys SET revoked_at = 'revoked' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		close(started)
		result <- other.UpdateAPIKeyLastUsed(ctx, id)
	}()
	<-started
	select {
	case err := <-result:
		t.Fatalf("stamp returned before revocation committed: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != ErrAPIKeyNotFound {
		t.Fatalf("stamp error = %v, want ErrAPIKeyNotFound", err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_key_mail_state WHERE key_id = ?`, id).Scan(&count); err != nil || count != 0 {
		t.Fatalf("stamp rows = %d, error = %v; want 0 rows", count, err)
	}
}
