// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMemberDomainCapDefaultsToNoOverride(t *testing.T) {
	s := testStore(t)
	did := "did:plc:domaincap"
	insertTestMemberWithDomain(t, s, did, "domain-cap.example")
	var override sql.NullInt64
	if err := s.db.QueryRow(`SELECT domain_cap_override FROM members WHERE did = ?`, did).Scan(&override); err != nil {
		t.Fatal(err)
	}
	if override.Valid {
		t.Fatalf("new member has an override: %+v", override)
	}
}

func TestMemberDomainCapSetResetCountsAndAudits(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const did = "did:plc:capacity"
	insertTestMemberWithDomain(t, s, did, "capacity.example")
	if _, err := s.db.Exec(`UPDATE members SET founding_member = 1 WHERE did = ?`, did); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*PendingEnrollment{
		{Token: "active-proof", DID: did, Domain: "saved.example", CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour)},
		{Token: "expired-proof", DID: did, Domain: "expired.example", CreatedAt: time.Now().UTC().Add(-2 * time.Hour), ExpiresAt: time.Now().UTC().Add(-time.Hour)},
		{Token: "other-proof", DID: "did:plc:other", Domain: "other.example", CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour)},
	} {
		if err := s.CreatePendingEnrollment(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	limit := 5
	if changed, err := s.SetMemberDomainCapAudited(ctx, did, &limit, "did:plc:admin", "atproto", "additional project domains"); err != nil || !changed {
		t.Fatalf("set=%v %v", changed, err)
	}
	capacity, err := s.GetMemberDomainCapacity(ctx, did)
	if err != nil || capacity.Limit != 5 || capacity.DefaultLimit != 3 || capacity.Override == nil || *capacity.Override != 5 || capacity.VerifiedDomains != 1 || capacity.PendingDomains != 1 {
		t.Fatalf("capacity=%+v %v", capacity, err)
	}
	if changed, err := s.SetMemberDomainCapAudited(ctx, did, &limit, "did:plc:admin", "atproto", "same value"); err != nil || changed {
		t.Fatalf("no-op=%v %v", changed, err)
	}
	limit = 1
	if _, err := s.SetMemberDomainCapAudited(ctx, did, &limit, "did:plc:admin", "atproto", "reduce future additions"); err != nil {
		t.Fatal(err)
	}
	capacity, err = s.GetMemberDomainCapacity(ctx, did)
	if err != nil || capacity.Limit != 1 || capacity.VerifiedDomains != 1 || capacity.PendingDomains != 1 {
		t.Fatalf("lowered capacity=%+v %v", capacity, err)
	}
	if _, err := s.SetMemberDomainCapAudited(ctx, did, nil, "did:plc:admin", "atproto", "restore founder default"); err != nil {
		t.Fatal(err)
	}
	capacity, err = s.GetMemberDomainCapacity(ctx, did)
	if err != nil || capacity.Limit != 3 || capacity.Override != nil {
		t.Fatalf("reset=%+v %v", capacity, err)
	}
	notes, err := s.ListMemberReviewNotes(ctx, did)
	if err != nil || len(notes) != 3 {
		t.Fatalf("notes=%+v %v", notes, err)
	}
	actions, _, err := s.ListOperatorActionsPage(ctx, OperatorActionFilter{Limit: 10})
	if err != nil || len(actions) != 3 {
		t.Fatalf("audits=%+v %v", actions, err)
	}
	for _, a := range actions {
		if a.Actor != "did:plc:admin" || a.ActorSource != "atproto" || a.Target != did || !strings.Contains(a.Detail, "domain limit changed from") {
			t.Fatalf("audit=%+v", a)
		}
	}
	listed, err := s.ListMembersWithDomains(ctx)
	if err != nil || len(listed) != 1 || listed[0].DomainCapOverride != nil {
		t.Fatalf("listed=%+v %v", listed, err)
	}
}

func TestMemberDomainCapValidationAndAuditRollback(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const did = "did:plc:capacity-rollback"
	insertTestMemberWithDomain(t, s, did, "rollback.example")
	for _, limit := range []int{-1, 0, MaxMemberDomainCap + 1} {
		if _, err := s.SetMemberDomainCapAudited(ctx, did, &limit, "admin", "atproto", "invalid"); !errors.Is(err, ErrInvalidMemberDomainCap) {
			t.Fatalf("limit %d: %v", limit, err)
		}
	}
	limit := 5
	if _, err := s.SetMemberDomainCapAudited(ctx, did, &limit, "admin", "atproto", "  "); !errors.Is(err, ErrInvalidMemberDomainCap) {
		t.Fatalf("missing reason: %v", err)
	}
	if _, err := s.SetMemberDomainCapAudited(ctx, "missing", &limit, "admin", "atproto", "missing member"); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("missing member: %v", err)
	}
	for _, table := range []string{"member_review_notes", "operator_action_audit"} {
		trigger := "CREATE TRIGGER reject_domain_cap_audit BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"
		if _, err := s.db.Exec(trigger); err != nil {
			t.Fatal(err)
		}
		if changed, err := s.SetMemberDomainCapAudited(ctx, did, &limit, "admin", "atproto", "must roll back"); err == nil || changed {
			t.Fatalf("audit failure: changed=%v err=%v", changed, err)
		}
		m, err := s.GetMember(ctx, did)
		if err != nil || m.DomainCapOverride != nil {
			t.Fatalf("audit failure persisted override: %+v %v", m, err)
		}
		if _, err := s.db.Exec(`DROP TRIGGER reject_domain_cap_audit`); err != nil {
			t.Fatal(err)
		}
	}
	notes, _ := s.ListMemberReviewNotes(ctx, did)
	if len(notes) != 0 {
		t.Fatalf("rolled-back notes=%+v", notes)
	}
}
