// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestAccountsMailReceiptSchemaRepair(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.sqlite")
	key := testKey(t)
	s := openSplitTestStore(t, path, key, StoreOptions{})
	message := authorizedMessage(t, s, "did:plc:accounts-upgrade", 1)

	if _, err := s.db.Exec(`DROP TABLE accounts_mail_receipts; UPDATE schema_version SET binary_marker = ''`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openSplitTestStore(t, path, key, StoreOptions{})
	if err := s.QueueAccountsMessage(t.Context(), message); err != nil {
		t.Fatalf("Accounts mail after schema repair: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openSplitTestStore(t, path, key, StoreOptions{})
	if err := s.QueueAccountsMessage(t.Context(), message); err != nil {
		t.Fatalf("repeat message after restart: %v", err)
	}
	var receipts int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM accounts_mail_receipts`).Scan(&receipts); err != nil || receipts != 1 {
		t.Fatalf("restart changed mail receipts: %d, %v", receipts, err)
	}
}

func contactFixture() AccountContact {
	return AccountContact{MessageHash: strings.Repeat("a", 64), DID: "did:plc:contact-owner", Handle: "owner.example.test", Email: "new@example.test", Operation: strings.Repeat("1", 64), Signup: true}
}
func TestAccountsContactProjectionDoesNotIssueProof(t *testing.T) {
	s := testStoreWithPIIKey(t)
	c := contactFixture()
	if err := s.StageAccountContact(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	m, err := s.GetMember(t.Context(), c.DID)
	if err != nil || m == nil || m.EmailVerifyToken != "" || !m.EmailVerifyExpires.IsZero() || m.EmailVerified {
		t.Fatal("Relay issued or accepted a verification challenge")
	}
	if err := s.StageAccountContact(t.Context(), c); err != nil {
		t.Fatal("lost staging response was not idempotent")
	}
	if err := s.CompleteAccountContact(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteAccountContact(t.Context(), c); err != nil {
		t.Fatal("lost completion response was not idempotent")
	}
	m, err = s.GetMember(t.Context(), c.DID)
	if err != nil || m.Status != StatusNoDomain || !m.EmailVerified || m.ContactEmail != c.Email {
		t.Fatal("verified projection is incorrect")
	}
}
func TestAccountsContactRejectsStaleAndConflictingOperation(t *testing.T) {
	s := testStoreWithPIIKey(t)
	c := contactFixture()
	if err := s.StageAccountContact(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	wrong := c
	wrong.Email = "other@example.test"
	if err := s.StageAccountContact(t.Context(), wrong); !errors.Is(err, ErrAccountsContactConflict) {
		t.Fatal("operation ID reused for different content")
	}
	next := c
	next.Previous = c.Operation
	next.Operation = strings.Repeat("2", 64)
	next.Email = "second@example.test"
	if err := s.StageAccountContact(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteAccountContact(t.Context(), c); !errors.Is(err, ErrAccountsContactConflict) {
		t.Fatal("stale verification replaced newer contact")
	}
	if err := s.StageAccountContact(t.Context(), c); !errors.Is(err, ErrAccountsContactConflict) {
		t.Fatal("old operation overwrote newer contact")
	}
}
func TestAccountsContactBlocksLegacyWritersAfterHandoff(t *testing.T) {
	s := testStoreWithPIIKey(t)
	c := contactFixture()
	raw, err := s.UpsertEmailUnverifiedMember(t.Context(), c.DID, c.Handle, "old@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.StageAccountContact(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	for _, f := range []func() error{func() error {
		_, e := s.UpsertEmailUnverifiedMember(t.Context(), c.DID, c.Handle, "legacy@example.test")
		return e
	}, func() error { _, e := s.SetPendingEmail(t.Context(), c.DID, "legacy@example.test"); return e }, func() error { return s.VerifyMemberEmail(t.Context(), c.DID, raw) }} {
		if err := f(); !errors.Is(err, ErrAccountsContactConflict) {
			t.Fatal("legacy writer retained authority after handoff")
		}
	}
	m, _ := s.GetMember(t.Context(), c.DID)
	if m.ContactEmail != c.Email || m.EmailVerified {
		t.Fatal("legacy mutation changed handed-off state")
	}
}
func TestAccountsContactPreservesBlockedMembers(t *testing.T) {
	for _, status := range []string{StatusSuspended, StatusPending, "revoked"} {
		t.Run(status, func(t *testing.T) {
			s := testStoreWithPIIKey(t)
			c := contactFixture()
			c.Signup = false
			if err := s.InsertMember(t.Context(), &Member{DID: c.DID, Status: status, ContactEmail: "old@example.test", EmailVerified: true}); err != nil {
				t.Fatal(err)
			}
			if err := s.StageAccountContact(t.Context(), c); !errors.Is(err, ErrAccountsContactConflict) {
				t.Fatal("blocked member gained a new contact operation")
			}
		})
	}
}
func TestAccountsContactRevocationBetweenStageAndApply(t *testing.T) {
	s := testStoreWithPIIKey(t)
	c := contactFixture()
	if err := s.StageAccountContact(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if _, err := s.accountFixture().Exec(`UPDATE members SET status='suspended' WHERE did=?`, c.DID); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteAccountContact(t.Context(), c); !errors.Is(err, ErrAccountsContactConflict) {
		t.Fatal("verification cleared concurrent revocation")
	}
}
func TestAccountsContactKeepsUnclaimedLegacyLinks(t *testing.T) {
	s := testStoreWithPIIKey(t)
	raw, err := s.UpsertEmailUnverifiedMember(t.Context(), "did:plc:legacy", "legacy.test", "legacy@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyMemberEmail(t.Context(), "did:plc:legacy", raw); err != nil {
		t.Fatal("handoff disabled an existing unclaimed link", err)
	}
}

func TestAccountsContactRequiresEncryptionAndKeyedReceipt(t *testing.T) {
	c := contactFixture()
	if testStore(t).StageAccountContact(t.Context(), c) == nil {
		t.Fatal("contact handed off without encryption")
	}
	s := testStoreWithPIIKey(t)
	if err := s.StageAccountContact(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	clear, _ := json.Marshal(c)
	plain := sha256.Sum256(clear)
	var digest string
	if err := s.accountFixture().QueryRow(`SELECT digest FROM accounts_contacts WHERE did=?`, c.DID).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	if digest == hex.EncodeToString(plain[:]) {
		t.Fatal("receipt permits dictionary guesses of the encrypted contact address")
	}
}
