// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func countRows(t *testing.T, s *Store, table, col, did string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(
		"SELECT COUNT(*) FROM "+table+" WHERE "+col+" = ?", did,
	).Scan(&n); err != nil {
		t.Fatalf("count %s.%s=%s: %v", table, col, did, err)
	}
	return n
}

// seedMemberWithData includes Sentinel rows that must be cleared before
// the member can be deleted with foreign-key enforcement enabled.
func seedMemberWithData(t *testing.T, s *Store, did, domain string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	insertTestMemberWithDomain(t, s, did, domain)

	if err := s.RecordSentinelSubmission(ctx, did, 5, "fp-"+did, now); err != nil {
		t.Fatalf("RecordSentinelSubmission %s: %v", did, err)
	}
	if err := s.RecordSentinelRecipientAttempt(ctx, did, "rcpt-hash-"+did, now); err != nil {
		t.Fatalf("RecordSentinelRecipientAttempt %s: %v", did, err)
	}
	if _, err := s.InsertMessage(ctx, &Message{
		MemberDID: did,
		FromAddr:  "sender@" + domain,
		ToAddr:    "rcpt@example.com",
		MessageID: "mid-" + did,
		Status:    "sent",
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMessage %s: %v", did, err)
	}
	if err := s.InsertSuppression(ctx, did, "bounced@example.com", "bounce"); err != nil {
		t.Fatalf("InsertSuppression %s: %v", did, err)
	}
}

func TestDeleteMember_WithSentinelData_Succeeds(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:alice903"
	seedMemberWithData(t, s, did, "alice.test")
	if _, err := s.db.Exec(`INSERT INTO feedback_events(member_did, event_type, created_at) VALUES (?, 'bounce', '')`, did); err != nil {
		t.Fatal(err)
	}

	if got := countRows(t, s, "sentinel_profiles", "member_did", did); got != 1 {
		t.Fatalf("precondition: sentinel_profiles rows = %d, want 1", got)
	}

	if err := s.DeleteMember(ctx, did); err != nil {
		t.Fatalf("DeleteMember: %v", err)
	}

	m, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember after delete: %v", err)
	}
	if m != nil {
		t.Fatalf("member still present after delete: %+v", m)
	}
	if got := countRows(t, s, "sentinel_profiles", "member_did", did); got != 0 {
		t.Errorf("sentinel_profiles rows after delete = %d, want 0", got)
	}
	if got := countRows(t, s, "messages", "member_did", did); got != 0 {
		t.Errorf("messages rows after delete = %d, want 0", got)
	}
	if got := countRows(t, s, "feedback_events", "member_did", did); got != 0 {
		t.Errorf("feedback rows after hard delete = %d, want 0", got)
	}
	if _, err := s.InsertFeedbackEvent(ctx, &FeedbackEvent{MemberDID: did, EventType: "bounce"}); err == nil {
		t.Fatal("late feedback recreated data for a deleted member")
	}
	if _, err := s.InsertMessage(ctx, &Message{MemberDID: did, Status: MsgQueued}); err == nil {
		t.Error("late message recreated data for a deleted member")
	}
	if err := s.RecordSentinelSubmission(ctx, did, 1, "late-fingerprint", time.Now()); err == nil {
		t.Error("late Sentinel submission recreated data for a deleted member")
	}
}

func TestDeleteMember_Isolation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const victim = "did:plc:victim"
	const bystander = "did:plc:bystander"
	seedMemberWithData(t, s, victim, "victim.test")
	seedMemberWithData(t, s, bystander, "bystander.test")

	if err := s.DeleteMember(ctx, victim); err != nil {
		t.Fatalf("DeleteMember(victim): %v", err)
	}

	m, err := s.GetMember(ctx, bystander)
	if err != nil || m == nil {
		t.Fatalf("bystander missing after deleting victim (err=%v)", err)
	}
	for _, tc := range []struct{ table, col string }{
		{"sentinel_profiles", "member_did"},
		{"sentinel_window_fingerprints", "member_did"},
		{"sentinel_recipient_attempts", "member_did"},
		{"messages", "member_did"},
		{"member_domains", "did"},
		{"suppressions", "member_did"},
	} {
		if got := countRows(t, s, tc.table, tc.col, bystander); got != 1 {
			t.Errorf("bystander %s rows = %d, want 1 (delete leaked across members)", tc.table, got)
		}
	}

	for _, tc := range []struct{ table, col string }{
		{"sentinel_profiles", "member_did"},
		{"messages", "member_did"},
		{"member_domains", "did"},
	} {
		if got := countRows(t, s, tc.table, tc.col, victim); got != 0 {
			t.Errorf("victim %s rows = %d, want 0", tc.table, got)
		}
	}
}

// Suppression history survives account deletion so a sender cannot
// escape earlier bounce or complaint history by re-enrolling.
func TestDeleteMember_PreservesSuppressions(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:suppressed"
	seedMemberWithData(t, s, did, "supp.test")

	if err := s.DeleteMember(ctx, did); err != nil {
		t.Fatalf("DeleteMember: %v", err)
	}
	if got := countRows(t, s, "suppressions", "member_did", did); got != 1 {
		t.Errorf("suppressions rows after delete = %d, want 1 (must be preserved)", got)
	}
}

// Every live foreign key to members must be covered by the deletion
// registry or an explicit retention decision. Check both directions so
// removed tables cannot leave stale registry entries.
func TestMemberFKTablesCoveredByDelete(t *testing.T) {
	s := testStore(t)

	tblRows, err := s.db.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	var tables []string
	for tblRows.Next() {
		var name string
		if err := tblRows.Scan(&name); err != nil {
			tblRows.Close()
			t.Fatalf("scan table name: %v", err)
		}
		tables = append(tables, name)
	}
	tblRows.Close()
	if err := tblRows.Err(); err != nil {
		t.Fatalf("iter tables: %v", err)
	}

	declared := map[string]bool{}
	for _, tbl := range tables {
		fkRows, err := s.db.Query(`PRAGMA foreign_key_list(` + tbl + `)`)
		if err != nil {
			t.Fatalf("foreign_key_list(%s): %v", tbl, err)
		}
		for fkRows.Next() {
			// PRAGMA foreign_key_list columns:
			// id, seq, table, from, to, on_update, on_delete, match
			var id, seq int
			var refTable, from, to, onUpdate, onDelete, match string
			if err := fkRows.Scan(&id, &seq, &refTable, &from, &to, &onUpdate, &onDelete, &match); err != nil {
				fkRows.Close()
				t.Fatalf("scan fk row for %s: %v", tbl, err)
			}
			if refTable == "members" {
				declared[tbl] = true
			}
		}
		fkRows.Close()
		if err := fkRows.Err(); err != nil {
			t.Fatalf("iter fk rows for %s: %v", tbl, err)
		}
	}

	covered := map[string]bool{"member_domains": true} // deleted explicitly in DeleteMember
	for _, c := range memberFKTables {
		covered[c.table] = true
	}
	for tbl := range memberPreserveFKTables {
		covered[tbl] = true
	}

	for tbl := range declared {
		if !covered[tbl] {
			t.Errorf("table %q has a FOREIGN KEY REFERENCES members(did) but is not in "+
				"memberFKTables or memberPreserveFKTables — DeleteMember/DeleteMemberOwnership "+
				"will fail on it under foreign_keys=ON (chainlink #903). Add it to the delete "+
				"registry, or to memberPreserveFKTables with a retention reason.", tbl)
		}
	}
	for tbl := range covered {
		if tbl == "member_domains" {
			continue
		}
		if !declared[tbl] {
			t.Errorf("table %q is in the member delete registry but no longer has a FK to "+
				"members in the schema — remove it to keep the registry honest.", tbl)
		}
	}
}
