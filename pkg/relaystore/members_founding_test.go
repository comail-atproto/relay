// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

// Set the flag directly so read-path tests are independent of migrations.
func flagFounder(t *testing.T, s *Store, did string) {
	t.Helper()
	if _, err := s.db.Exec(`UPDATE members SET founding_member = 1 WHERE did = ?`, did); err != nil {
		t.Fatalf("flag founder %s: %v", did, err)
	}
}

func seedMemberLimits(t *testing.T, s *Store, did string, hourly, daily int) {
	t.Helper()
	now := time.Now().UTC()
	if err := s.InsertMember(context.Background(), &Member{
		DID:         did,
		Status:      StatusActive,
		HourlyLimit: hourly,
		DailyLimit:  daily,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("seed member %s: %v", did, err)
	}
}

func TestListFoundingMembers_FiltersAndShapes(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:founder", Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000, Plan: PlanSelfHost,
		CreatedAt: now.Add(-48 * time.Hour), UpdatedAt: now,
	}); err != nil {
		t.Fatalf("insert founder: %v", err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "founder.example", DID: "did:plc:founder",
		APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"),
		DKIMEdPriv: []byte("ed"), DKIMSelector: "sel1", CreatedAt: now,
	}); err != nil {
		t.Fatalf("insert founder domain: %v", err)
	}
	flagFounder(t, s, "did:plc:founder")

	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:founder2", Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now.Add(-1 * time.Hour), UpdatedAt: now,
	}); err != nil {
		t.Fatalf("insert founder2: %v", err)
	}
	flagFounder(t, s, "did:plc:founder2")

	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:standard", Status: StatusActive,
		HourlyLimit: DefaultHourlyLimit, DailyLimit: DefaultDailyLimit,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("insert standard: %v", err)
	}

	got, err := s.ListFoundingMembers(ctx)
	if err != nil {
		t.Fatalf("ListFoundingMembers: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d founders, want 2 (standard member must be excluded)", len(got))
	}
	if got[0].DID != "did:plc:founder" {
		t.Errorf("row[0].DID = %q, want did:plc:founder (oldest first)", got[0].DID)
	}
	if got[0].HourlyLimit != 100 || got[0].DailyLimit != 1000 {
		t.Errorf("row[0] limits = %d/%d, want 100/1000", got[0].HourlyLimit, got[0].DailyLimit)
	}
	if len(got[0].Domains) != 1 || got[0].Domains[0] != "founder.example" {
		t.Errorf("row[0].Domains = %v, want [founder.example]", got[0].Domains)
	}
	if len(got[1].Domains) != 0 {
		t.Errorf("row[1].Domains = %v, want empty (no domain attached)", got[1].Domains)
	}
}

func TestListFoundingMembers_Empty(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedMemberLimits(t, s, "did:plc:standard", DefaultHourlyLimit, DefaultDailyLimit)

	got, err := s.ListFoundingMembers(ctx)
	if err != nil {
		t.Fatalf("ListFoundingMembers: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("got %d founders, want 0", len(got))
	}
}

func TestFoundingMember_ReadPathsPopulateFlag(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedMemberLimits(t, s, "did:plc:founder", 100, 1000)
	seedMemberLimits(t, s, "did:plc:standard", DefaultHourlyLimit, DefaultDailyLimit)
	flagFounder(t, s, "did:plc:founder")

	m, err := s.GetMember(ctx, "did:plc:founder")
	if err != nil || m == nil {
		t.Fatalf("GetMember founder: %v", err)
	}
	if !m.FoundingMember {
		t.Error("GetMember(founder).FoundingMember = false, want true")
	}
	std, err := s.GetMember(ctx, "did:plc:standard")
	if err != nil || std == nil {
		t.Fatalf("GetMember standard: %v", err)
	}
	if std.FoundingMember {
		t.Error("GetMember(standard).FoundingMember = true, want false")
	}

	members, err := s.ListMembers(ctx)
	if err != nil {
		t.Fatalf("ListMembers: %v", err)
	}
	for _, mm := range members {
		want := mm.DID == "did:plc:founder"
		if mm.FoundingMember != want {
			t.Errorf("ListMembers: %s FoundingMember = %v, want %v", mm.DID, mm.FoundingMember, want)
		}
	}

	withDomains, err := s.ListMembersWithDomains(ctx)
	if err != nil {
		t.Fatalf("ListMembersWithDomains: %v", err)
	}
	for _, mm := range withDomains {
		want := mm.DID == "did:plc:founder"
		if mm.FoundingMember != want {
			t.Errorf("ListMembersWithDomains: %s FoundingMember = %v, want %v", mm.DID, mm.FoundingMember, want)
		}
	}
}
