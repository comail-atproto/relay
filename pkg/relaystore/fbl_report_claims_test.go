// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"testing"
)

func TestProcessFBLReportIsAtomicAndDurable(t *testing.T) {
	path := t.TempDir() + "/relay.db"
	s, err := newLegacyTestStore(t, "file:"+path+"?_journal=WAL")
	if err != nil {
		t.Fatal(err)
	}
	const did = "did:plc:fblreplay"
	const messageID = "<sent@example.test>"
	const recipient = "user@example.test"
	if err := s.InsertMember(t.Context(), &Member{DID: did, Status: StatusActive, HourlyLimit: 10, DailyLimit: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertMessage(t.Context(), &Message{MemberDID: did, FromAddr: "sender@example.test", ToAddr: recipient, MessageID: messageID, Status: MsgSent}); err != nil {
		t.Fatal(err)
	}
	var first atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			claimed, matched, _, err := s.ProcessFBLReport(t.Context(), did, messageID, recipient, "", "abuse")
			if err != nil {
				t.Errorf("ProcessFBLReport: %v", err)
				return
			}
			if claimed {
				if !matched {
					t.Errorf("claimed complaint did not match exact recipient")
				}
				first.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := first.Load(); got != 1 {
		t.Fatalf("concurrent reports admitted %d times, want 1", got)
	}
	if source, found, err := s.GetSuppressionSource(t.Context(), did, recipient); err != nil || !found || source != SuppressionSourceComplaint {
		t.Fatalf("suppression source = %q, %v, %v; want complaint", source, found, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = newLegacyTestStore(t, "file:"+path+"?_journal=WAL")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	// A later redacted report can include the validated VERP hash. For a unique
	// stored delivery both forms resolve to the same canonical recipient key.
	recipientSum := sha256.Sum256([]byte(recipient))
	claimed, _, _, err := s.ProcessFBLReport(t.Context(), did, messageID, "", hex.EncodeToString(recipientSum[:8]), "abuse")
	if err != nil || claimed {
		t.Fatalf("reopened variant claim = %v, %v; want false, nil", claimed, err)
	}
	var events int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM feedback_events WHERE member_did = ?`, did).Scan(&events); err != nil || events != 1 {
		t.Fatalf("feedback event count = %d, %v; want 1", events, err)
	}
}

func TestProcessFBLReportPersistenceFailureCanRetry(t *testing.T) {
	s := testStore(t)
	const did = "did:plc:fblretry"
	const messageID = "<retry@example.test>"
	const recipient = "user@example.test"
	if err := s.InsertMember(t.Context(), &Member{DID: did, Status: StatusActive, HourlyLimit: 10, DailyLimit: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertMessage(t.Context(), &Message{MemberDID: did, FromAddr: "sender@example.test", ToAddr: recipient, MessageID: messageID, Status: MsgSent}); err != nil {
		t.Fatal(err)
	}
	if claimed, _, _, err := s.ProcessFBLReport(t.Context(), did, messageID, recipient, "", "not-spam"); err != nil || claimed {
		t.Fatalf("non-complaint report = %v, %v; want no claim", claimed, err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER fail_fbl_event BEFORE INSERT ON feedback_events BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	if claimed, _, _, err := s.ProcessFBLReport(t.Context(), did, messageID, recipient, "", "abuse"); err == nil || claimed {
		t.Fatalf("triggered process = %v, %v; want error and no claim", claimed, err)
	}
	if _, err := s.db.Exec(`DROP TRIGGER fail_fbl_event`); err != nil {
		t.Fatal(err)
	}
	claimed, matched, changed, err := s.ProcessFBLReport(t.Context(), did, messageID, recipient, "", "abuse")
	if err != nil || !claimed || !matched || !changed {
		t.Fatalf("retry = %v, %v, %v, %v; want claim, match, changed", claimed, matched, changed, err)
	}
}

func TestAnonymizeFeedbackEventsMergesLateFBLReplayClaims(t *testing.T) {
	s := testStore(t)
	const did = "did:plc:fblprivacy"
	const anonDID = "anon:fblprivacy"
	const messageID = "<privacy@example.test>"
	const recipient = "user@example.test"
	if err := s.InsertMember(t.Context(), &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertMessage(t.Context(), &Message{MemberDID: did, ToAddr: recipient, MessageID: messageID, Status: MsgSent}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		// A report can arrive after anonymization while ownership deletion is
		// still pending. Its claim must merge with the retained anonymous key.
		if claimed, _, _, err := s.ProcessFBLReport(t.Context(), did, messageID, recipient, "", "abuse"); err != nil || !claimed {
			t.Fatalf("late report claim = %v, %v; want true, nil", claimed, err)
		}
		if _, err := s.AnonymizeFeedbackEvents(t.Context(), did, anonDID, func(string) string { return "anon:recipient" }); err != nil {
			t.Fatalf("anonymize feedback: %v", err)
		}
	}
	if _, err := s.AnonymizeFeedbackEvents(t.Context(), anonDID, anonDID, func(string) string {
		t.Fatal("already-anonymous recipient was hashed again")
		return ""
	}); err != nil {
		t.Fatal(err)
	}
	if got := countRows(t, s, "fbl_report_claims", "member_did", did); got != 0 {
		t.Errorf("original-DID claims = %d, want 0", got)
	}
	if got := countRows(t, s, "fbl_report_claims", "member_did", anonDID); got != 1 {
		t.Errorf("retained claims = %d, want 1", got)
	}
	if got := countRows(t, s, "feedback_events", "member_did", anonDID); got != 2 {
		t.Errorf("retained events = %d, want 2", got)
	}
}

func TestAnonymizeFeedbackEventsRollsBackFBLReplayClaims(t *testing.T) {
	s := testStore(t)
	const did = "did:plc:fblrollback"
	const anonDID = "anon:fblrollback"
	if err := s.InsertMember(t.Context(), &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	if claimed, _, _, err := s.ProcessFBLReport(t.Context(), did, "<rollback@example.test>", "", "", "abuse"); err != nil || !claimed {
		t.Fatalf("report claim = %v, %v; want true, nil", claimed, err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER fail_fbl_anonymization BEFORE UPDATE ON feedback_events BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AnonymizeFeedbackEvents(t.Context(), did, anonDID, func(string) string { return "anon:recipient" }); err == nil {
		t.Fatal("anonymization succeeded despite failing event update")
	}
	if got := countRows(t, s, "fbl_report_claims", "member_did", did); got != 1 {
		t.Errorf("original-DID claims after rollback = %d, want 1", got)
	}
	if got := countRows(t, s, "fbl_report_claims", "member_did", anonDID); got != 0 {
		t.Errorf("anonymous claims after rollback = %d, want 0", got)
	}
}

func TestDeleteMemberPurgesFBLReplayClaims(t *testing.T) {
	for _, ownershipOnly := range []bool{false, true} {
		name := "admin"
		if ownershipOnly {
			name = "ownership"
		}
		t.Run(name, func(t *testing.T) {
			s := testStore(t)
			const did = "did:plc:fbldelete"
			if err := s.InsertMember(t.Context(), &Member{DID: did, Status: StatusActive}); err != nil {
				t.Fatal(err)
			}
			for _, owner := range []string{did, "anon:retained"} {
				if _, err := s.db.Exec(`INSERT INTO fbl_report_claims (member_did, message_id_hash, recipient_hash, claimed_at) VALUES (?, 'message-hash', 'recipient-hash', '2026-10-16T00:00:00Z')`, owner); err != nil {
					t.Fatal(err)
				}
			}
			var err error
			if ownershipOnly {
				err = s.DeleteMemberOwnership(t.Context(), did)
			} else {
				err = s.DeleteMember(t.Context(), did)
			}
			if err != nil {
				t.Fatal(err)
			}
			// A processor that passed the member lookup before deletion must
			// roll back its claim when the member is gone.
			if claimed, _, _, err := s.ProcessFBLReport(t.Context(), did, "<after-delete@example.test>", "", "", "abuse"); err == nil || claimed {
				t.Fatalf("report after deletion = %v, %v; want no claim and an error", claimed, err)
			}
			if got := countRows(t, s, "fbl_report_claims", "member_did", did); got != 0 {
				t.Errorf("original-DID claims after delete = %d, want 0", got)
			}
			if got := countRows(t, s, "fbl_report_claims", "member_did", "anon:retained"); got != 1 {
				t.Errorf("other claims after delete = %d, want 1", got)
			}
		})
	}
}
