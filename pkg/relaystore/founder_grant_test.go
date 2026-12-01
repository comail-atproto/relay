// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRetiredMigrationPreservesFoundingGrantAndAuditsOnReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grants.db")
	s, err := newLegacyTestStore(t, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s != nil {
			_ = s.Close()
		}
	})
	ctx := t.Context()
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaa2"
	insertTestMemberWithDomain(t, s, did, "founder.example.com")
	if _, err := s.GrantFoundingMemberAudited(ctx, did, "did:plc:operator", "atproto", "manual founding seat"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO data_migrations(name, applied_at, affected_rows, notes) VALUES ('retired-member-grant', ?, 1, 'historical audit')`, formatTime(nowUTC())); err != nil {
		t.Fatal(err)
	}
	notes, err := s.ListMemberReviewNotes(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	actions, err := s.ListOperatorActions(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = newLegacyTestStore(t, path)
	if err != nil {
		t.Fatal(err)
	}
	member, err := s.GetMember(ctx, did)
	if err != nil || member == nil || !member.FoundingMember {
		t.Fatalf("reopen lost founding grant: member=%+v err=%v", member, err)
	}
	gotNotes, err := s.ListMemberReviewNotes(ctx, did)
	if err != nil || !reflect.DeepEqual(gotNotes, notes) {
		t.Fatal("reopen changed founding review audit")
	}
	gotActions, err := s.ListOperatorActions(ctx, 10)
	if err != nil || !reflect.DeepEqual(gotActions, actions) {
		t.Fatal("reopen changed operator action audit")
	}
	var rows int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM data_migrations WHERE name = 'retired-member-grant' AND notes = 'historical audit' AND affected_rows = 1`).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("reopen changed retired migration history")
	}
}

func TestGrantFoundingMemberAuditedPersistsAndAudits(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:foundergrant111111111111"
	insertTestMemberWithDomain(t, s, did, "founder-grant.example")

	changed, err := s.GrantFoundingMemberAudited(ctx, did, "did:plc:admin", "atproto", "founding launch partner")
	if err != nil {
		t.Fatalf("GrantFoundingMemberAudited: %v", err)
	}
	if !changed {
		t.Fatal("changed = false, want true")
	}
	m, err := s.GetMember(ctx, did)
	if err != nil || m == nil {
		t.Fatalf("GetMember = %#v, %v", m, err)
	}
	if !m.FoundingMember {
		t.Fatal("FoundingMember = false, want true")
	}
	notes, err := s.ListMemberReviewNotes(ctx, did)
	if err != nil {
		t.Fatalf("ListMemberReviewNotes: %v", err)
	}
	if len(notes) != 1 || notes[0].Action != ReviewActionFoundingMemberGranted || notes[0].Actor != "did:plc:admin" {
		t.Fatalf("review notes = %#v, want one attributed founder grant", notes)
	}
	actions, err := s.ListOperatorActions(ctx, 10)
	if err != nil {
		t.Fatalf("ListOperatorActions: %v", err)
	}
	if len(actions) != 1 || actions[0].Action != "founding_member.grant" || actions[0].Target != did {
		t.Fatalf("operator actions = %#v, want one founding_member.grant", actions)
	}
}

func TestGrantFoundingMemberAuditedIsIdempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:foundergrant222222222222"
	insertTestMemberWithDomain(t, s, did, "founder-grant-idempotent.example")

	for i := 0; i < 2; i++ {
		changed, err := s.GrantFoundingMemberAudited(ctx, did, "did:plc:admin", "atproto", "founding launch partner")
		if err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
		if changed != (i == 0) {
			t.Fatalf("call %d changed = %t, want %t", i+1, changed, i == 0)
		}
	}
	notes, err := s.ListMemberReviewNotes(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 1 {
		t.Fatalf("review notes = %d, want 1", len(notes))
	}
}

func TestGrantFoundingMemberAuditedRejectsInvalidInput(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:foundergrant333333333333"
	insertTestMemberWithDomain(t, s, did, "founder-grant-invalid.example")

	if _, err := s.GrantFoundingMemberAudited(ctx, did, "did:plc:admin", "atproto", "   "); err == nil {
		t.Fatal("blank reason = nil error, want validation error")
	}
	if _, err := s.GrantFoundingMemberAudited(ctx, "", "did:plc:admin", "atproto", "reason"); err == nil {
		t.Fatal("blank DID = nil error, want validation error")
	}
	if _, err := s.GrantFoundingMemberAudited(ctx, "did:plc:missingmember111111111", "did:plc:admin", "atproto", "reason"); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("missing member error = %v, want ErrMemberNotFound", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE members SET status = 'deleted' WHERE did = ?`, did); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GrantFoundingMemberAudited(ctx, did, "did:plc:admin", "atproto", "reason"); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("deleted member error = %v, want ErrMemberNotFound", err)
	}
	m, err := s.GetMember(ctx, did)
	if err != nil || m == nil {
		t.Fatalf("GetMember = %#v, %v", m, err)
	}
	if m.FoundingMember {
		t.Fatal("invalid calls changed FoundingMember")
	}
}

func TestGrantFoundingMemberAuditedRollsBackWhenAuditFails(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:foundergrant444444444444"
	insertTestMemberWithDomain(t, s, did, "founder-grant-rollback.example")
	if _, err := s.db.Exec(`CREATE TRIGGER fail_founder_grant_audit
		BEFORE INSERT ON member_review_notes
		WHEN NEW.action = 'founding_member_granted'
		BEGIN SELECT RAISE(FAIL, 'forced audit failure'); END`); err != nil {
		t.Fatalf("create audit failure trigger: %v", err)
	}

	if _, err := s.GrantFoundingMemberAudited(ctx, did, "did:plc:admin", "atproto", "founding launch partner"); err == nil {
		t.Fatal("GrantFoundingMemberAudited = nil error, want audit failure")
	}
	m, err := s.GetMember(ctx, did)
	if err != nil || m == nil {
		t.Fatalf("GetMember = %#v, %v", m, err)
	}
	if m.FoundingMember {
		t.Fatal("FoundingMember = true after audit failure, want rollback")
	}
}
