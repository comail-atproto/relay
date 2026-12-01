// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

// TestDeleteMember_ClearsAppGrants verifies that deleting a member who holds
// an app_grants row succeeds (no FK violation under foreign_keys=ON) and that
// the grant is cleared — app_grants must be in the member-delete FK registry
// (chainlink #827, #903). Without the registry entry, DeleteMember would fail
// and a GDPR erasure could not complete.
func TestDeleteMember_ClearsAppGrants(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	const did = "did:plc:grantdelete11111111111"
	insertTestMemberWithDomain(t, s, did, "grantdelete.com")
	g := &AppGrant{MemberDID: did, AppDID: "did:plc:apppppppppppppppppppppp", Domain: "grantdelete.com"}
	if err := s.CreateAppGrant(ctx, g); err != nil {
		t.Fatalf("CreateAppGrant: %v", err)
	}

	if err := s.DeleteMember(ctx, did); err != nil {
		t.Fatalf("DeleteMember with an app_grant must not FK-violate: %v", err)
	}

	grants, err := s.ListAppGrantsByMember(ctx, did)
	if err != nil {
		t.Fatalf("ListAppGrantsByMember: %v", err)
	}
	if len(grants) != 0 {
		t.Errorf("app_grants for deleted member must be cleared, got %d rows", len(grants))
	}
}

func TestCreateAppGrant_HappyPath(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	insertTestMemberWithDomain(t, s, "did:plc:member1111111111111111", "example.com")

	g := &AppGrant{
		MemberDID: "did:plc:member1111111111111111",
		AppDID:    "did:plc:apppppppppppppppppppppp",
		Domain:    "example.com",
	}
	if err := s.CreateAppGrant(ctx, g); err != nil {
		t.Fatalf("CreateAppGrant: %v", err)
	}
	if g.ID == 0 {
		t.Error("ID must be populated after insert")
	}
	if g.CreatedAt.IsZero() {
		t.Error("CreatedAt must be populated after insert")
	}
}

func TestCreateAppGrant_PreservesHistory(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	insertTestMemberWithDomain(t, s, "did:plc:member2222222222222222", "history.com")

	g1 := &AppGrant{
		MemberDID: "did:plc:member2222222222222222",
		AppDID:    "did:plc:apppppppppppppppppppppp",
		Domain:    "history.com",
	}
	if err := s.CreateAppGrant(ctx, g1); err != nil {
		t.Fatalf("first grant: %v", err)
	}

	if err := s.RevokeAppGrant(ctx, g1.ID, "did:plc:member2222222222222222"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	g2 := &AppGrant{
		MemberDID: "did:plc:member2222222222222222",
		AppDID:    "did:plc:apppppppppppppppppppppp",
		Domain:    "history.com",
	}
	if err := s.CreateAppGrant(ctx, g2); err != nil {
		t.Fatalf("re-grant: %v", err)
	}
	if g2.ID == g1.ID {
		t.Error("re-grant must insert a new row (history preserved)")
	}

	rows, err := s.ListAppGrantsByMember(ctx, "did:plc:member2222222222222222")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 2 {
		t.Errorf("want 2 rows (including revoked); got %d", len(rows))
	}
}

func TestRevokeAppGrant_Idempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	insertTestMemberWithDomain(t, s, "did:plc:member3333333333333333", "revoke.com")

	g := &AppGrant{
		MemberDID: "did:plc:member3333333333333333",
		AppDID:    "did:plc:apppppppppppppppppppppp",
		Domain:    "revoke.com",
	}
	if err := s.CreateAppGrant(ctx, g); err != nil {
		t.Fatalf("create: %v", err)
	}

	if err := s.RevokeAppGrant(ctx, g.ID, "did:plc:member3333333333333333"); err != nil {
		t.Fatalf("first revoke: %v", err)
	}
	if err := s.RevokeAppGrant(ctx, g.ID, "did:plc:member3333333333333333"); err != nil {
		t.Fatalf("second revoke must be idempotent: %v", err)
	}

	rows, err := s.ListAppGrantsByMember(ctx, "did:plc:member3333333333333333")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 || rows[0].RevokedAt.IsZero() {
		t.Errorf("revoked_at must be set; got %+v", rows)
	}
}

func TestRevokeAppGrant_CrossDIDIgnored(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	insertTestMemberWithDomain(t, s, "did:plc:owner4444444444444444", "cross.com")
	now := time.Now().UTC()
	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:atker4444444444444444", Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	g := &AppGrant{
		MemberDID: "did:plc:owner4444444444444444",
		AppDID:    "did:plc:apppppppppppppppppppppp",
		Domain:    "cross.com",
	}
	if err := s.CreateAppGrant(ctx, g); err != nil {
		t.Fatalf("create: %v", err)
	}

	if err := s.RevokeAppGrant(ctx, g.ID, "did:plc:atker4444444444444444"); err != nil {
		t.Fatalf("cross-DID revoke should be no-op (nil), got: %v", err)
	}

	rows, err := s.ListAppGrantsByMember(ctx, "did:plc:owner4444444444444444")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 || !rows[0].RevokedAt.IsZero() {
		t.Error("grant must still be active after cross-DID revoke attempt")
	}
}

func TestActiveGrant_HitMissRevoked(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	insertTestMemberWithDomain(t, s, "did:plc:member5555555555555555", "active.com")

	appDID := "did:plc:apppppppppppppppppppppp"
	domain := "active.com"

	_, found, err := s.ActiveGrant(ctx, appDID, domain)
	if err != nil || found {
		t.Fatalf("miss: want (_, false, nil); got found=%v err=%v", found, err)
	}

	g := &AppGrant{
		MemberDID: "did:plc:member5555555555555555",
		AppDID:    appDID,
		Domain:    domain,
	}
	if err := s.CreateAppGrant(ctx, g); err != nil {
		t.Fatalf("create: %v", err)
	}

	got, found, err := s.ActiveGrant(ctx, appDID, domain)
	if err != nil || !found {
		t.Fatalf("hit: want found=true; got found=%v err=%v", found, err)
	}
	if got.MemberDID != "did:plc:member5555555555555555" {
		t.Errorf("MemberDID = %q, want did:plc:member5555555555555555", got.MemberDID)
	}

	if err := s.RevokeAppGrant(ctx, g.ID, "did:plc:member5555555555555555"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	_, found, err = s.ActiveGrant(ctx, appDID, domain)
	if err != nil || found {
		t.Fatalf("revoked: want found=false; got found=%v err=%v", found, err)
	}
}

func TestListAppGrantsByMember_IncludesRevoked(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	insertTestMemberWithDomain(t, s, "did:plc:member6666666666666666", "list.com")

	g := &AppGrant{
		MemberDID: "did:plc:member6666666666666666",
		AppDID:    "did:plc:app66666666666666666666",
		Domain:    "list.com",
	}
	if err := s.CreateAppGrant(ctx, g); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.RevokeAppGrant(ctx, g.ID, "did:plc:member6666666666666666"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	rows, err := s.ListAppGrantsByMember(ctx, "did:plc:member6666666666666666")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("want 1 row; got %d", len(rows))
	}
	if rows[0].RevokedAt.IsZero() {
		t.Error("revoked_at must be non-zero for revoked grant")
	}
}
