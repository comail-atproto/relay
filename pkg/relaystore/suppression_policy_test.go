// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func TestSuppressionEvidenceUpgrades(t *testing.T) {
	s := testStore(t)
	const did = "did:plc:suppressionevidence"
	const recipient = "user@example.test"
	if err := s.InsertMember(t.Context(), &Member{DID: did, Status: StatusActive, HourlyLimit: 10, DailyLimit: 100}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertSuppression(t.Context(), did, recipient, "list-unsubscribe-post"); err != nil {
		t.Fatal(err)
	}
	added, err := s.InsertBounceSuppression(t.Context(), did, recipient)
	if err != nil || !added {
		t.Fatalf("stronger bounce evidence = %v, %v; want upgrade, nil", added, err)
	}
	source, found, err := s.GetSuppressionSource(t.Context(), did, recipient)
	if err != nil || !found || source != SuppressionSourceBounce {
		t.Fatalf("source = %q, %v; want bounce", source, err)
	}
	if err := s.DeleteSuppression(t.Context(), did, recipient); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertSuppression(t.Context(), did, recipient, "list-unsubscribe-post"); err != nil {
		t.Fatal(err)
	}

}

func TestGetSuppressionSourceDistinguishesLegacyEmptySource(t *testing.T) {
	s := testStore(t)
	const did = "did:plc:legacysource"
	const recipient = "legacy@example.test"
	if _, err := s.db.Exec(`INSERT INTO suppressions(member_did, recipient_addr, source, created_at) VALUES (?, ?, '', ?)`, did, recipient, formatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	source, found, err := s.GetSuppressionSource(t.Context(), did, recipient)
	if err != nil || !found || source != "" {
		t.Fatalf("legacy suppression = %q, %v, %v; want empty source and found=true", source, found, err)
	}
}

func TestResolveFBLRecipientRequiresExactUniqueMatch(t *testing.T) {
	s := testStore(t)
	const did = "did:plc:fblrecipient"
	if err := s.InsertMember(t.Context(), &Member{DID: did, Status: StatusActive, HourlyLimit: 10, DailyLimit: 100}); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{"alice@example.test", "bob@example.test"} {
		if _, err := s.InsertMessage(t.Context(), &Message{
			MemberDID: did, FromAddr: "sender@example.test", ToAddr: to,
			MessageID: "<fanout@example.test>", Status: MsgSent,
		}); err != nil {
			t.Fatal(err)
		}
	}
	got, ok, err := s.resolveFBLRecipient(t.Context(), s.db, did, "<fanout@example.test>", "bob@example.test", "")
	if err != nil || ok || got != "" {
		t.Fatalf("provider-supplied recipient cannot select fan-out target: got %q, %v, %v", got, ok, err)
	}
	h := sha256.Sum256([]byte("bob@example.test"))
	got, ok, err = s.resolveFBLRecipient(t.Context(), s.db, did, "<fanout@example.test>", "", hex.EncodeToString(h[:8]))
	if err != nil || !ok || got != "bob@example.test" {
		t.Fatalf("VERP recipient hash = %q, %v, %v; want bob@example.test", got, ok, err)
	}
	got, ok, err = s.resolveFBLRecipient(t.Context(), s.db, did, "<fanout@example.test>", "alice@example.test", hex.EncodeToString(h[:8]))
	if err != nil || ok || got != "" {
		t.Fatalf("conflicting identifiers = %q, %v, %v; want no match", got, ok, err)
	}
	if _, err := s.InsertMessage(t.Context(), &Message{MemberDID: did, FromAddr: "sender@example.test", ToAddr: "solo@example.test", MessageID: "<solo@example.test>", Status: MsgSent}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertMessage(t.Context(), &Message{MemberDID: did, FromAddr: "sender@example.test", ToAddr: "solo@example.test", MessageID: "<solo@example.test>", Status: MsgSent}); err != nil {
		t.Fatal(err)
	}
	got, ok, err = s.resolveFBLRecipient(t.Context(), s.db, did, "<solo@example.test>", "solo@example.test", "")
	if err != nil || !ok || got != "solo@example.test" {
		t.Fatalf("unique exact recipient = %q, %v, %v; want solo@example.test", got, ok, err)
	}
}

func TestSuppressionUpgradePreservesFirstEvidenceTime(t *testing.T) {
	store := testStore(t)
	const did, recipient = "did:web:sender.example.test", "recipient@example.test"
	if err := store.InsertSuppression(t.Context(), did, recipient, SuppressionSourceUnsubscribePost); err != nil {
		t.Fatal(err)
	}
	first := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, err := store.db.Exec(`UPDATE suppressions SET created_at=?`, formatTime(first)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InsertBounceSuppression(t.Context(), did, recipient); err != nil {
		t.Fatal(err)
	}
	rows, err := store.ListSuppressions(t.Context(), did)
	if err != nil || len(rows) != 1 || !rows[0].CreatedAt.Equal(first) || rows[0].Source != SuppressionSourceBounce {
		t.Fatalf("upgraded suppression lost first evidence: rows=%+v err=%v", rows, err)
	}
}
