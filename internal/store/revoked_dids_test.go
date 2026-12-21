// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestDomainRevocationAllowsPreviousWriter(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	att := &Attestation{DID: "did:plc:member", Domain: "example.com", DKIMSelectors: []string{"oldr", "olde"}}
	if err := s.RevokeDomain(ctx, att.DID, att.Domain, "old"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertAttestation(ctx, att); !errors.Is(err, ErrDomainRevoked) {
		t.Fatalf("current writer returned %v, want ErrDomainRevoked", err)
	}
	// The previous binary writes without consulting revoked_domain_selectors.
	if _, err := s.db.ExecContext(ctx, `INSERT INTO attestations (did, domain, dkim_selectors, created_at)
		VALUES (?, ?, '["oldr","olde"]', '') ON CONFLICT(did, domain) DO UPDATE SET dkim_selectors = excluded.dkim_selectors`,
		att.DID, att.Domain); err != nil {
		t.Fatalf("previous writer failed after revocation: %v", err)
	}
}

// Revocation must block every ingest path at the database boundary, including
// a write racing with the earlier Go revocation check.
func TestMarkRevoked_BlocksUpsertAttestation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:revoked123"

	if err := s.MarkRevoked(ctx, did, "operator_delete"); err != nil {
		t.Fatalf("MarkRevoked: %v", err)
	}

	att := &Attestation{
		DID:         did,
		Domain:      "x.test",
		Status:      "pending",
		RelayMember: true,
		CreatedAt:   time.Now().UTC(),
	}
	err := s.UpsertAttestation(ctx, att)
	if !errors.Is(err, ErrDIDRevoked) {
		t.Fatalf("UpsertAttestation on revoked DID: want ErrDIDRevoked, got %v", err)
	}
	if got, _ := s.GetAttestation(ctx, did, "x.test"); got != nil {
		t.Errorf("attestation row exists for revoked DID: %+v", got)
	}
}

// TestIsRevoked covers the read API for both present and absent rows.
func TestIsRevoked(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:isrevoked"

	rev, err := s.IsRevoked(ctx, did)
	if err != nil || rev {
		t.Fatalf("IsRevoked(unknown)=%v,%v want false,nil", rev, err)
	}

	if err := s.MarkRevoked(ctx, did, "test"); err != nil {
		t.Fatalf("MarkRevoked: %v", err)
	}
	rev, err = s.IsRevoked(ctx, did)
	if err != nil || !rev {
		t.Fatalf("IsRevoked(revoked)=%v,%v want true,nil", rev, err)
	}
}

// TestMarkRevoked_Idempotent: re-marking an already-revoked DID is a no-op
// (the queue worker may retry; admin-revoke may be invoked twice). It must not
// fail or duplicate rows.
func TestMarkRevoked_Idempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:idempotent"

	if err := s.MarkRevoked(ctx, did, "first"); err != nil {
		t.Fatalf("MarkRevoked first: %v", err)
	}
	if err := s.MarkRevoked(ctx, did, "second"); err != nil {
		t.Fatalf("MarkRevoked second: %v", err)
	}

	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM revoked_dids WHERE did = ?`, did).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Errorf("revoked_dids rows for did = %d, want 1", count)
	}
}

func TestClearRevoked_AllowsUpsertAgain(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:reenrolled"

	if err := s.MarkRevoked(ctx, did, "first_delete"); err != nil {
		t.Fatalf("MarkRevoked: %v", err)
	}
	if err := s.ClearRevoked(ctx, did); err != nil {
		t.Fatalf("ClearRevoked: %v", err)
	}
	rev, err := s.IsRevoked(ctx, did)
	if err != nil || rev {
		t.Fatalf("IsRevoked after Clear = %v,%v want false,nil", rev, err)
	}
	att := &Attestation{
		DID: did, Domain: "x.test", Status: "pending",
		RelayMember: true, CreatedAt: time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatalf("UpsertAttestation after Clear: %v", err)
	}
}

// TestRevokedTombstonePersistsAcrossRestart guarantees the deny is durable —
// a labeler restart cannot accidentally un-revoke a DID and let jetstream
// resurrection resume.
func TestRevokedTombstonePersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "labeler.db")
	const did = "did:plc:persistent"

	s1, err := New(path)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s1.MarkRevoked(context.Background(), did, "before_restart"); err != nil {
		s1.Close()
		t.Fatalf("MarkRevoked: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2, err := New(path)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer s2.Close()
	rev, err := s2.IsRevoked(context.Background(), did)
	if err != nil || !rev {
		t.Fatalf("IsRevoked after reopen = %v,%v want true,nil", rev, err)
	}
	// The trigger must survive reopen too — verify by attempting an upsert.
	err = s2.UpsertAttestation(context.Background(), &Attestation{
		DID: did, Domain: "x.test", Status: "pending",
		CreatedAt: time.Now().UTC(),
	})
	if !errors.Is(err, ErrDIDRevoked) {
		t.Errorf("UpsertAttestation after reopen on revoked DID = %v, want ErrDIDRevoked", err)
	}
}

// SQLite fires BEFORE INSERT triggers on ON CONFLICT updates too. A late
// event must not restore verified state after revocation; deleting existing
// rows is the revoke handler's separate responsibility.
func TestMarkRevoked_BlocksOnConflictUpdate(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:conflictupdate"

	if err := s.UpsertAttestation(ctx, &Attestation{
		DID: did, Domain: "x.test", Status: "verified",
		Verified: true, RelayMember: true, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("initial UpsertAttestation: %v", err)
	}
	if err := s.MarkRevoked(ctx, did, "race"); err != nil {
		t.Fatalf("MarkRevoked: %v", err)
	}
	// Simulate a late jetstream update arriving after revoke.
	err := s.UpsertAttestation(ctx, &Attestation{
		DID: did, Domain: "x.test", Status: "pending",
		Verified: true, RelayMember: true, CreatedAt: time.Now().UTC(),
	})
	if !errors.Is(err, ErrDIDRevoked) {
		t.Errorf("late jetstream UpsertAttestation on revoked DID = %v, want ErrDIDRevoked", err)
	}
}
