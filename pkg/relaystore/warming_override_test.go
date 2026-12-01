// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
)

func TestMemberWarmingOverrideDefaultsEmpty(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:warmoverride1111111111111"
	insertTestMemberWithDomain(t, s, did, "override-default.example.com")

	m, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if m == nil {
		t.Fatal("GetMember returned nil member")
	}
	if m.WarmingOverride != "" {
		t.Errorf("WarmingOverride = %q, want \"\" on fresh member", m.WarmingOverride)
	}
}

func TestSetAndClearMemberWarmingOverride(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:warmoverride2222222222222"
	domain := "override-roundtrip.example.com"
	insertTestMemberWithDomain(t, s, did, domain)

	if err := s.SetMemberWarmingOverride(ctx, did, "warmed"); err != nil {
		t.Fatalf("SetMemberWarmingOverride: %v", err)
	}

	m, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if m.WarmingOverride != "warmed" {
		t.Errorf("after set: WarmingOverride = %q, want \"warmed\"", m.WarmingOverride)
	}

	bm, _, err := s.GetMemberByDomain(ctx, domain)
	if err != nil {
		t.Fatalf("GetMemberByDomain: %v", err)
	}
	if bm == nil {
		t.Fatal("GetMemberByDomain returned nil member")
	}
	if bm.WarmingOverride != "warmed" {
		t.Errorf("GetMemberByDomain: WarmingOverride = %q, want \"warmed\"", bm.WarmingOverride)
	}

	list, err := s.ListMembersWithDomains(ctx)
	if err != nil {
		t.Fatalf("ListMembersWithDomains: %v", err)
	}
	found := false
	for _, mwd := range list {
		if mwd.DID == did {
			found = true
			if mwd.WarmingOverride != "warmed" {
				t.Errorf("ListMembersWithDomains: WarmingOverride = %q, want \"warmed\"", mwd.WarmingOverride)
			}
		}
	}
	if !found {
		t.Fatalf("member %s missing from ListMembersWithDomains", did)
	}

	if err := s.ClearMemberWarmingOverride(ctx, did); err != nil {
		t.Fatalf("ClearMemberWarmingOverride: %v", err)
	}
	m, err = s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember after clear: %v", err)
	}
	if m.WarmingOverride != "" {
		t.Errorf("after clear: WarmingOverride = %q, want \"\"", m.WarmingOverride)
	}
}

func TestSetMemberWarmingOverrideRejectsInvalidTier(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:warmoverride3333333333333"
	insertTestMemberWithDomain(t, s, did, "override-invalid.example.com")

	for _, tier := range []string{"", "bogus", "WARMED", "trusted"} {
		if err := s.SetMemberWarmingOverride(ctx, did, tier); err == nil {
			t.Errorf("SetMemberWarmingOverride(%q) = nil error, want validation error", tier)
		}
	}

	m, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if m.WarmingOverride != "" {
		t.Errorf("WarmingOverride = %q after rejected writes, want \"\"", m.WarmingOverride)
	}
}
