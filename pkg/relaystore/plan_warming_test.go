// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestMigration_AddPlanColumn(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	var n int
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM pragma_table_info('members') WHERE name = 'plan'`,
	).Scan(&n); err != nil {
		t.Fatalf("pragma_table_info: %v", err)
	}
	if n != 1 {
		t.Fatalf("members.plan column not present after migrate: count=%d", n)
	}

	now := time.Now().UTC()
	did := "did:plc:test-plan-default"
	if err := s.InsertMember(ctx, &Member{
		DID: did, Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	m, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if m == nil {
		t.Fatalf("GetMember returned nil")
	}
	if m.Plan != "self-host" {
		t.Errorf("Plan = %q after default insert, want 'self-host'", m.Plan)
	}
}

func TestUpdateMemberPlan_ValidValues(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	did := "did:plc:test-plan-rt"
	if err := s.InsertMember(ctx, &Member{
		DID: did, Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	for _, p := range []string{"self-host", "personal", "business", "agency"} {
		if err := s.UpdateMemberPlan(ctx, did, p); err != nil {
			t.Errorf("UpdateMemberPlan(%q): unexpected error: %v", p, err)
			continue
		}
		got, err := s.GetMember(ctx, did)
		if err != nil {
			t.Fatalf("GetMember after %q: %v", p, err)
		}
		if got.Plan != p {
			t.Errorf("after UpdateMemberPlan(%q): Plan = %q", p, got.Plan)
		}
	}
}

func TestUpdateMemberPlan_RejectsInvalid(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	did := "did:plc:test-plan-reject"
	if err := s.InsertMember(ctx, &Member{
		DID: did, Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	for _, bad := range []string{"", "enterprise", "self_host", "Personal", "free"} {
		if err := s.UpdateMemberPlan(ctx, did, bad); err == nil {
			t.Errorf("UpdateMemberPlan(%q): expected error, got nil", bad)
		}
	}

	got, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if got.Plan != "self-host" {
		t.Errorf("Plan = %q after rejected updates, want 'self-host'", got.Plan)
	}
}

func TestUpdateMemberPlan_UnknownMember(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.UpdateMemberPlan(ctx, "did:plc:nonexistent", "personal"); err != nil {
		t.Errorf("UpdateMemberPlan(unknown DID, valid plan): unexpected error: %v", err)
	}
}

func TestGetDomainWarmingState_RoundTrip(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:warm-rt"
	insertTestMemberWithDomain(t, s, did, "warm.example")

	phase, _, err := s.GetDomainWarmingState(ctx, did, "warm.example")
	if err != nil {
		t.Fatalf("GetDomainWarmingState initial: %v", err)
	}
	if phase != "" {
		t.Errorf("initial phase = %q, want '' (derive-on-read)", phase)
	}

	if err := s.AdvanceDomainWarming(ctx, did, "warm.example", "soft-launch"); err != nil {
		t.Fatalf("AdvanceDomainWarming: %v", err)
	}

	phase, startAt, err := s.GetDomainWarmingState(ctx, did, "warm.example")
	if err != nil {
		t.Fatalf("GetDomainWarmingState after advance: %v", err)
	}
	if phase != "soft-launch" {
		t.Errorf("phase = %q, want 'soft-launch'", phase)
	}
	if startAt.IsZero() {
		t.Errorf("warm_start_at is zero after AdvanceDomainWarming; want a real timestamp")
	}
}

func TestAdvanceDomainWarming_UnknownDomain(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.AdvanceDomainWarming(ctx, "did:plc:anything", "ghost.example", "soft-launch"); err == nil {
		t.Errorf("AdvanceDomainWarming(unknown domain): expected error, got nil")
	}
}

func TestGetDomainWarmingState_UnknownDomain(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if _, _, err := s.GetDomainWarmingState(ctx, "did:plc:anything", "ghost.example"); err == nil {
		t.Errorf("GetDomainWarmingState(unknown domain): expected error, got nil")
	}
}
