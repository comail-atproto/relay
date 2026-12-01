// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
)

func TestSetAndResetMemberLimits(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:memlimits111111111111111"
	insertTestMemberWithDomain(t, s, did, "limits-roundtrip.example.com")

	if err := s.SetMemberLimits(ctx, did, 200, 2000); err != nil {
		t.Fatalf("SetMemberLimits: %v", err)
	}

	m, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if m.HourlyLimit != 200 {
		t.Errorf("after set: HourlyLimit = %d, want 200", m.HourlyLimit)
	}
	if m.DailyLimit != 2000 {
		t.Errorf("after set: DailyLimit = %d, want 2000", m.DailyLimit)
	}

	if err := s.ResetMemberLimits(ctx, did); err != nil {
		t.Fatalf("ResetMemberLimits: %v", err)
	}
	m, err = s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember after reset: %v", err)
	}
	if m.HourlyLimit != DefaultHourlyLimit {
		t.Errorf("after reset: HourlyLimit = %d, want %d (DefaultHourlyLimit)", m.HourlyLimit, DefaultHourlyLimit)
	}
	if m.DailyLimit != DefaultDailyLimit {
		t.Errorf("after reset: DailyLimit = %d, want %d (DefaultDailyLimit)", m.DailyLimit, DefaultDailyLimit)
	}
}

func TestSetMemberLimitsRejectsEmptyDID(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	if err := s.SetMemberLimits(ctx, "", 200, 2000); err == nil {
		t.Errorf("SetMemberLimits(\"\") = nil error, want fail-closed error")
	}
	if err := s.ResetMemberLimits(ctx, ""); err == nil {
		t.Errorf("ResetMemberLimits(\"\") = nil error, want fail-closed error")
	}
}

// Changing one member's limits must leave another member untouched.
func TestSetMemberLimitsScopedByDID(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	didA := "did:plc:memlimits222222222222222"
	didB := "did:plc:memlimits333333333333333"
	insertTestMemberWithDomain(t, s, didA, "limits-a.example.com")
	insertTestMemberWithDomain(t, s, didB, "limits-b.example.com")

	if err := s.SetMemberLimits(ctx, didA, 1500, 15000); err != nil {
		t.Fatalf("SetMemberLimits A: %v", err)
	}

	b, err := s.GetMember(ctx, didB)
	if err != nil {
		t.Fatalf("GetMember B: %v", err)
	}
	if b.HourlyLimit != 100 {
		t.Errorf("member B HourlyLimit = %d, want 100 (untouched)", b.HourlyLimit)
	}
	if b.DailyLimit != 1000 {
		t.Errorf("member B DailyLimit = %d, want 1000 (untouched)", b.DailyLimit)
	}

	a, err := s.GetMember(ctx, didA)
	if err != nil {
		t.Fatalf("GetMember A: %v", err)
	}
	if a.HourlyLimit != 1500 || a.DailyLimit != 15000 {
		t.Errorf("member A limits = %d/%d, want 1500/15000", a.HourlyLimit, a.DailyLimit)
	}
}
