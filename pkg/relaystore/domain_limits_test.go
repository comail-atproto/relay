// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
)

func TestSetAndResetDomainLimits(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:domainlimits111111111111"
	const domain = "domain-limits.example"
	insertTestMemberWithDomain(t, s, did, domain)

	if err := s.SetDomainLimits(ctx, did, domain, 120, 800); err != nil {
		t.Fatalf("SetDomainLimits: %v", err)
	}
	domains, err := s.ListMemberDomains(ctx, did)
	if err != nil {
		t.Fatalf("ListMemberDomains: %v", err)
	}
	if len(domains) != 1 || domains[0].HourlyLimitOverride != 120 || domains[0].DailyLimitOverride != 800 {
		t.Fatalf("domain overrides = %+v, want 120/800", domains)
	}
	byDomain, err := s.GetMemberDomain(ctx, domain)
	if err != nil {
		t.Fatalf("GetMemberDomain: %v", err)
	}
	if byDomain.HourlyLimitOverride != 120 || byDomain.DailyLimitOverride != 800 {
		t.Fatalf("GetMemberDomain overrides = %d/%d, want 120/800", byDomain.HourlyLimitOverride, byDomain.DailyLimitOverride)
	}

	if err := s.ResetDomainLimits(ctx, did, domain); err != nil {
		t.Fatalf("ResetDomainLimits: %v", err)
	}
	domains, err = s.ListMemberDomains(ctx, did)
	if err != nil {
		t.Fatalf("ListMemberDomains after reset: %v", err)
	}
	if domains[0].HourlyLimitOverride != 0 || domains[0].DailyLimitOverride != 0 {
		t.Fatalf("domain overrides after reset = %d/%d, want inherit (0/0)", domains[0].HourlyLimitOverride, domains[0].DailyLimitOverride)
	}
}

func TestDomainLimitsAreDIDScopedAndFailClosed(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const didA = "did:plc:domainlimits222222222222"
	const didB = "did:plc:domainlimits333333333333"
	const domainA = "domain-limits-a.example"
	insertTestMemberWithDomain(t, s, didA, domainA)
	insertTestMemberWithDomain(t, s, didB, "domain-limits-b.example")

	for _, err := range []error{
		s.SetDomainLimits(ctx, "", domainA, 10, 100),
		s.SetDomainLimits(ctx, didA, "", 10, 100),
		s.ResetDomainLimits(ctx, "", domainA),
		s.ResetDomainLimits(ctx, didA, ""),
		s.SetDomainLimits(ctx, didB, domainA, 10, 100),
	} {
		if err == nil {
			t.Fatal("unscoped or mismatched domain limit mutation unexpectedly succeeded")
		}
	}
}
