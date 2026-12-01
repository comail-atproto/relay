// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Check stored ciphertext separately from accessor return values so missing
// encryption or decryption cannot hide behind a successful round trip.

import (
	"context"
	"strings"
	"testing"
	"time"
)

// rawMembersEmailColumns reads storage directly, bypassing accessor decryption.
func rawMembersEmailColumns(t *testing.T, s *Store, did string) (contactEmail, pendingEmail, deletionContactEmail string) {
	t.Helper()
	row := s.db.QueryRow(
		`SELECT contact_email, pending_email, deletion_contact_email FROM members WHERE did = ?`,
		did,
	)
	if err := row.Scan(&contactEmail, &pendingEmail, &deletionContactEmail); err != nil {
		t.Fatalf("raw members scan did=%s: %v", did, err)
	}
	return
}

func TestCreateUnverifiedMember_EncryptsContactEmailAtRest(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	const did = "did:plc:enc-test"
	const handle = "enc-test.example"
	const email = "fresh@example.com"

	if _, err := s.CreateUnverifiedMember(ctx, did, handle, email); err != nil {
		t.Fatalf("CreateUnverifiedMember: %v", err)
	}

	rawContact, rawPending, rawDeletion := rawMembersEmailColumns(t, s, did)
	if !strings.HasPrefix(rawContact, piiPrefix) {
		t.Errorf("on-disk contact_email lacks %q prefix: %q", piiPrefix, rawContact)
	}
	// Encryption preserves empty pending and deletion addresses.
	if rawPending != "" {
		t.Errorf("on-disk pending_email = %q, want empty", rawPending)
	}
	if rawDeletion != "" {
		t.Errorf("on-disk deletion_contact_email = %q, want empty", rawDeletion)
	}

	got, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if got == nil {
		t.Fatalf("GetMember returned nil")
	}
	if got.ContactEmail != email {
		t.Errorf("GetMember.ContactEmail = %q, want plaintext %q", got.ContactEmail, email)
	}
}

func TestUpsertEmailUnverifiedMember_EncryptsBothPaths(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	const did = "did:plc:upsert-enc"
	const handle = "upsert.example"
	const firstEmail = "first@example.com"
	const secondEmail = "second@example.com"

	if _, err := s.UpsertEmailUnverifiedMember(ctx, did, handle, firstEmail); err != nil {
		t.Fatalf("upsert (insert): %v", err)
	}
	raw1, _, _ := rawMembersEmailColumns(t, s, did)
	if !strings.HasPrefix(raw1, piiPrefix) {
		t.Errorf("insert path: contact_email = %q, want %q-prefixed", raw1, piiPrefix)
	}

	if _, err := s.UpsertEmailUnverifiedMember(ctx, did, handle, secondEmail); err != nil {
		t.Fatalf("upsert (update): %v", err)
	}
	raw2, _, _ := rawMembersEmailColumns(t, s, did)
	if !strings.HasPrefix(raw2, piiPrefix) {
		t.Errorf("update path: contact_email = %q, want %q-prefixed", raw2, piiPrefix)
	}
	if raw1 == raw2 {
		t.Errorf("update path produced identical ciphertext to insert — nonce reuse smell")
	}

	got, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if got.ContactEmail != secondEmail {
		t.Errorf("GetMember.ContactEmail = %q, want %q", got.ContactEmail, secondEmail)
	}
}

func TestSetPendingEmail_EncryptsPendingAtRest(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	const did = "did:plc:pending-enc"
	const oldEmail = "old@example.com"
	const newEmail = "new@example.com"

	if _, err := s.CreateUnverifiedMember(ctx, did, "pending.example", oldEmail); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Use a verified member to exercise email rotation.
	if _, err := s.db.Exec(`UPDATE members SET email_verified = 1, status = ? WHERE did = ?`, StatusActive, did); err != nil {
		t.Fatalf("seed-status: %v", err)
	}

	if _, err := s.SetPendingEmail(ctx, did, newEmail); err != nil {
		t.Fatalf("SetPendingEmail: %v", err)
	}

	_, rawPending, _ := rawMembersEmailColumns(t, s, did)
	if !strings.HasPrefix(rawPending, piiPrefix) {
		t.Errorf("on-disk pending_email = %q, want %q-prefixed", rawPending, piiPrefix)
	}

	got, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if got.PendingEmail != newEmail {
		t.Errorf("GetMember.PendingEmail = %q, want %q", got.PendingEmail, newEmail)
	}
}

// Promotion must copy and compare the existing ciphertext. Encrypting the same
// plaintext again would use a new nonce and fail the stored-value comparison.
func TestVerifyMemberEmail_PendingPromotionWorksUnderEncryption(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	const did = "did:plc:verify-enc"
	const oldEmail = "old@example.com"
	const newEmail = "new@example.com"

	if _, err := s.CreateUnverifiedMember(ctx, did, "verify.example", oldEmail); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := s.db.Exec(`UPDATE members SET email_verified = 1, status = ? WHERE did = ?`, StatusActive, did); err != nil {
		t.Fatalf("seed-status: %v", err)
	}

	rawToken, err := s.SetPendingEmail(ctx, did, newEmail)
	if err != nil {
		t.Fatalf("SetPendingEmail: %v", err)
	}

	if err := s.VerifyMemberEmail(ctx, did, rawToken); err != nil {
		t.Fatalf("VerifyMemberEmail: %v", err)
	}

	rawContact, rawPending, _ := rawMembersEmailColumns(t, s, did)
	if !strings.HasPrefix(rawContact, piiPrefix) {
		t.Errorf("post-promote contact_email = %q, want %q-prefixed", rawContact, piiPrefix)
	}
	if rawPending != "" {
		t.Errorf("post-promote pending_email = %q, want empty", rawPending)
	}

	got, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember post-promote: %v", err)
	}
	if got.ContactEmail != newEmail {
		t.Errorf("post-promote ContactEmail = %q, want %q", got.ContactEmail, newEmail)
	}
	if got.PendingEmail != "" {
		t.Errorf("post-promote PendingEmail = %q, want empty", got.PendingEmail)
	}
}

func TestCreateDeletionRequest_EncryptsDeletionContactEmail(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	const did = "did:plc:deletion-enc"
	const email = "deletion@example.com"

	if _, err := s.CreateUnverifiedMember(ctx, did, "deletion.example", email); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := s.db.Exec(`UPDATE members SET email_verified = 1, status = ? WHERE did = ?`, StatusActive, did); err != nil {
		t.Fatalf("seed-status: %v", err)
	}

	req, err := s.CreateDeletionRequest(ctx, did, "test", time.Now(), 14*24*time.Hour)
	if err != nil {
		t.Fatalf("CreateDeletionRequest: %v", err)
	}
	if req.ContactEmail != email {
		t.Errorf("returned ContactEmail = %q, want %q", req.ContactEmail, email)
	}

	_, _, rawDeletion := rawMembersEmailColumns(t, s, did)
	if !strings.HasPrefix(rawDeletion, piiPrefix) {
		t.Errorf("on-disk deletion_contact_email = %q, want %q-prefixed", rawDeletion, piiPrefix)
	}

	got, err := s.GetDeletionRequest(ctx, did)
	if err != nil {
		t.Fatalf("GetDeletionRequest: %v", err)
	}
	if got == nil {
		t.Fatalf("GetDeletionRequest returned nil")
	}
	if got.ContactEmail != email {
		t.Errorf("GetDeletionRequest.ContactEmail = %q, want %q", got.ContactEmail, email)
	}
}
