// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Test the shared constructor directly: the happy-path rig's warming bypass
// can otherwise mask a missing operator override.

import (
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func TestBuildSendAuthMember_CarriesFullContract(t *testing.T) {
	dkim, err := relay.GenerateDKIMKeys("atmos20260623")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}
	created := time.Date(2026, 5, 16, 0, 0, 0, 0, time.UTC)
	domCreated := time.Date(2026, 6, 23, 0, 0, 0, 0, time.UTC)
	warmStart := time.Date(2026, 6, 9, 0, 0, 0, 0, time.UTC)

	mwd := &relay.MemberWithDomains{
		DID:             "did:plc:sendapioverride2345abcd",
		Status:          "active",
		SendCount:       7,
		HourlyLimit:     100,
		DailyLimit:      1000,
		Plan:            "business",
		CreatedAt:       created,
		FoundingMember:  true,
		WarmingOverride: relay.TierWarmed,
	}
	matched := &relay.DomainInfo{
		Domain:       "locale.at",
		DKIMKeys:     dkim,
		DKIMSelector: "atmos20260623",
		CreatedAt:    domCreated,
		WarmStartAt:  warmStart,
	}

	got := buildSendAuthMember(mwd, matched)

	if got.WarmingOverride != relay.TierWarmed {
		t.Errorf("WarmingOverride dropped: got %q, want %q (#1215 — operator override would be ignored on the HTTP send paths)", got.WarmingOverride, relay.TierWarmed)
	}

	if got.DID != mwd.DID {
		t.Errorf("DID: got %q, want %q", got.DID, mwd.DID)
	}
	if got.Domain != matched.Domain {
		t.Errorf("Domain: got %q, want %q", got.Domain, matched.Domain)
	}
	if got.Status != mwd.Status {
		t.Errorf("Status: got %q, want %q", got.Status, mwd.Status)
	}
	if got.SendCount != mwd.SendCount {
		t.Errorf("SendCount: got %d, want %d", got.SendCount, mwd.SendCount)
	}
	if got.HourlyLimit != mwd.HourlyLimit || got.DailyLimit != mwd.DailyLimit {
		t.Errorf("limits: got %d/%d, want %d/%d", got.HourlyLimit, got.DailyLimit, mwd.HourlyLimit, mwd.DailyLimit)
	}
	if got.Plan != mwd.Plan {
		t.Errorf("Plan: got %q, want %q", got.Plan, mwd.Plan)
	}
	if got.FoundingMember != mwd.FoundingMember {
		t.Errorf("FoundingMember: got %v, want %v", got.FoundingMember, mwd.FoundingMember)
	}
	if got.DKIMSelector != matched.DKIMSelector {
		t.Errorf("DKIMSelector: got %q, want %q", got.DKIMSelector, matched.DKIMSelector)
	}
	if got.DKIMKeys != matched.DKIMKeys {
		t.Errorf("DKIMKeys not carried from matched domain")
	}
	if !got.CreatedAt.Equal(mwd.CreatedAt) {
		t.Errorf("CreatedAt: got %v, want %v", got.CreatedAt, mwd.CreatedAt)
	}
	if !got.DomainCreatedAt.Equal(matched.CreatedAt) {
		t.Errorf("DomainCreatedAt: got %v, want %v", got.DomainCreatedAt, matched.CreatedAt)
	}
	if !got.DomainWarmStartAt.Equal(matched.WarmStartAt) {
		t.Errorf("DomainWarmStartAt: got %v, want %v", got.DomainWarmStartAt, matched.WarmStartAt)
	}
}
