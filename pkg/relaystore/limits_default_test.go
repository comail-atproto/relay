// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestDefaultLimits_StandardTier(t *testing.T) {
	if DefaultHourlyLimit != 50 {
		t.Errorf("DefaultHourlyLimit = %d, want 50 (standard free tier, #868)", DefaultHourlyLimit)
	}
	if DefaultDailyLimit != 500 {
		t.Errorf("DefaultDailyLimit = %d, want 500 (standard free tier, #868)", DefaultDailyLimit)
	}
}

// An explicitly stored 100/1000 ceiling must survive the lower 50/500 defaults.
func TestFounderGrandfathered_NotClamped(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	const founderDID = "did:plc:founderalpha"
	if err := s.InsertMember(ctx, &Member{
		DID:         founderDID,
		Status:      StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	got, err := s.GetMember(ctx, founderDID)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if got.HourlyLimit != 100 || got.DailyLimit != 1000 {
		t.Errorf("founder limits = %d/%d, want 100/1000 (must not be clamped to the new 50/500 default)",
			got.HourlyLimit, got.DailyLimit)
	}
}
