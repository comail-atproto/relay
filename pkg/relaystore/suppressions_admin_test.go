// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestListAllSuppressions_Filters(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	didA, didB := "did:plc:supa", "did:plc:supb"
	insertTestMemberWithDomain(t, s, didA, "a.example.com")
	insertTestMemberWithDomain(t, s, didB, "b.example.com")

	if err := s.InsertSuppression(ctx, didA, "x@gmail.com", "bounce"); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}
	if err := s.InsertSuppression(ctx, didA, "y@yahoo.com", "list-unsubscribe-post"); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}
	if err := s.InsertSuppression(ctx, didB, "z@gmail.com", "admin"); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}

	all, err := s.ListAllSuppressions(ctx, SuppressionListFilter{Limit: 50})
	if err != nil {
		t.Fatalf("ListAllSuppressions: %v", err)
	}
	if len(all) != 3 {
		t.Errorf("unfiltered got %d, want 3", len(all))
	}

	byMember, _ := s.ListAllSuppressions(ctx, SuppressionListFilter{MemberDID: didA, Limit: 50})
	if len(byMember) != 2 {
		t.Errorf("member filter got %d, want 2", len(byMember))
	}
	byRcpt, _ := s.ListAllSuppressions(ctx, SuppressionListFilter{RecipientAddr: "gmail.com", Limit: 50})
	if len(byRcpt) != 2 {
		t.Errorf("recipient filter got %d, want 2", len(byRcpt))
	}
	bySrc, _ := s.ListAllSuppressions(ctx, SuppressionListFilter{Source: "admin", Limit: 50})
	if len(bySrc) != 1 || bySrc[0].Source != "admin" {
		t.Errorf("source filter got %d, want 1 admin", len(bySrc))
	}
}

func TestListAllSuppressions_UntilFilter(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:supuntil"
	insertTestMemberWithDomain(t, s, did, "u.example.com")

	before := time.Now().UTC()
	if err := s.InsertSuppression(ctx, did, "a@gmail.com", "bounce"); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}

	// Until at/just before the insert excludes everything (created_at < Until).
	if past, _ := s.ListAllSuppressions(ctx, SuppressionListFilter{Until: before, Limit: 50}); len(past) != 0 {
		t.Errorf("until=before-insert got %d, want 0", len(past))
	}
	// Until in the future includes it.
	if future, _ := s.ListAllSuppressions(ctx, SuppressionListFilter{Until: before.Add(time.Hour), Limit: 50}); len(future) != 1 {
		t.Errorf("until=future got %d, want 1", len(future))
	}
}

func TestAdminAddSuppression_AddsAndAudits(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:supadd"
	insertTestMemberWithDomain(t, s, did, "add.example.com")

	added, err := s.AdminAddSuppression(ctx, did, "Abuse@Example.COM", "scott", "abuse@ ticket #42")
	if err != nil {
		t.Fatalf("AdminAddSuppression: %v", err)
	}
	if !added {
		t.Fatal("first add returned added=false")
	}

	recs, _ := s.ListAllSuppressions(ctx, SuppressionListFilter{MemberDID: did, Limit: 50})
	if len(recs) != 1 || recs[0].Source != SuppressionSourceAdmin {
		t.Fatalf("expected 1 admin suppression, got %+v", recs)
	}
	// Lower-cased on insert.
	if recs[0].RecipientAddr != "abuse@example.com" {
		t.Errorf("recipient = %q, want lower-cased", recs[0].RecipientAddr)
	}

	notes, _ := s.ListMemberReviewNotes(ctx, did)
	if len(notes) != 1 || notes[0].Action != ReviewActionSuppressionAdded || notes[0].Actor != "scott" {
		t.Errorf("audit note wrong: %+v", notes)
	}

	// Duplicate add → no-op, no second audit row.
	again, err := s.AdminAddSuppression(ctx, did, "abuse@example.com", "scott", "dup")
	if err != nil {
		t.Fatalf("dup AdminAddSuppression: %v", err)
	}
	if again {
		t.Error("duplicate add returned added=true, want false")
	}
	notes, _ = s.ListMemberReviewNotes(ctx, did)
	if len(notes) != 1 {
		t.Errorf("duplicate add wrote a second audit row: %d notes", len(notes))
	}
}

func TestAdminAddSuppressionStrengthensUnsubscribeEvidence(t *testing.T) {
	s := testStore(t)
	const did = "did:plc:supupgrade"
	insertTestMemberWithDomain(t, s, did, "upgrade.example.com")
	if err := s.InsertSuppression(t.Context(), did, "user@example.test", SuppressionSourceUnsubscribePost); err != nil {
		t.Fatal(err)
	}
	added, err := s.AdminAddSuppression(t.Context(), did, "user@example.test", "operator", "reviewed report")
	if err != nil || !added {
		t.Fatalf("admin upgrade = %v, %v; want true, nil", added, err)
	}
	source, found, err := s.GetSuppressionSource(t.Context(), did, "user@example.test")
	if err != nil || !found || source != SuppressionSourceAdmin {
		t.Fatalf("source after admin upgrade = %q, %v, %v; want admin", source, found, err)
	}
	notes, err := s.ListMemberReviewNotes(t.Context(), did)
	if err != nil || len(notes) != 1 || notes[0].Action != ReviewActionSuppressionAdded {
		t.Fatalf("admin upgrade audit = %+v, %v; want one suppression note", notes, err)
	}
}

func TestAdminRemoveSuppression_RemovesAndAudits(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:suprm"
	insertTestMemberWithDomain(t, s, did, "rm.example.com")
	if err := s.InsertSuppression(ctx, did, "gone@gmail.com", "bounce"); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}

	removed, err := s.AdminRemoveSuppression(ctx, did, "gone@gmail.com", "scott", "false positive")
	if err != nil {
		t.Fatalf("AdminRemoveSuppression: %v", err)
	}
	if !removed {
		t.Fatal("remove returned removed=false on existing row")
	}
	if sup, _ := s.IsSuppressed(ctx, did, "gone@gmail.com"); sup {
		t.Error("recipient still suppressed after remove")
	}
	notes, _ := s.ListMemberReviewNotes(ctx, did)
	if len(notes) != 1 || notes[0].Action != ReviewActionSuppressionRemoved {
		t.Errorf("audit note wrong: %+v", notes)
	}

	// Idempotent: removing again is a no-op, no new audit.
	again, _ := s.AdminRemoveSuppression(ctx, did, "gone@gmail.com", "scott", "again")
	if again {
		t.Error("second remove returned removed=true, want false")
	}
	notes, _ = s.ListMemberReviewNotes(ctx, did)
	if len(notes) != 1 {
		t.Errorf("second remove wrote a second audit row: %d notes", len(notes))
	}
}

func TestAdminSuppression_RequiresFields(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:supreq"
	insertTestMemberWithDomain(t, s, did, "req.example.com")
	if _, err := s.AdminAddSuppression(ctx, did, "x@gmail.com", "", "reason"); err == nil {
		t.Error("add: expected error for empty actor")
	}
	if _, err := s.AdminRemoveSuppression(ctx, did, "x@gmail.com", "scott", ""); err == nil {
		t.Error("remove: expected error for empty reason")
	}
}

func TestListSuppressionsPage(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:suppage"
	insertTestMemberWithDomain(t, s, did, "sp.example.com")
	for _, r := range []string{"a@x.com", "b@x.com", "c@x.com"} {
		if err := s.InsertSuppression(ctx, did, r, "bounce"); err != nil {
			t.Fatalf("InsertSuppression %s: %v", r, err)
		}
	}
	p1, err := s.ListSuppressionsPage(ctx, did, 2, 0)
	if err != nil || len(p1) != 2 {
		t.Fatalf("page1 → %d err %v, want 2", len(p1), err)
	}
	p2, err := s.ListSuppressionsPage(ctx, did, 2, 2)
	if err != nil || len(p2) != 1 {
		t.Fatalf("page2 → %d err %v, want 1", len(p2), err)
	}
	if p1[0].RecipientAddr == p2[0].RecipientAddr {
		t.Error("offset pages overlap")
	}
}
