// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// TestGetMemberMonthlyMessageCount_BoundsAreUTC pins the SQL window's bounds:
// the helper counts rows in [first-of-month UTC, first-of-next-month UTC) so
// a row created at the last second of one month is NOT counted against the
// next month, and vice versa. Critical because the per-tier quota check
// reads this number; an off-by-one at the boundary would let a free user
// burn through their cap twice on the last day.
func TestGetMemberMonthlyMessageCount_BoundsAreUTC(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:monthly-bounds"

	if err := s.InsertMember(ctx, &Member{
		DID: did, Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	// Use February 2026 — distant from "now" so neither bound floats.
	feb := time.Date(2026, time.February, 28, 23, 59, 59, 0, time.UTC)
	mar := time.Date(2026, time.March, 1, 0, 0, 0, 0, time.UTC)

	if _, err := s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "a@x.test", ToAddr: "b@y.test",
		MessageID: "<feb@x>", Status: MsgSent, CreatedAt: feb,
	}); err != nil {
		t.Fatalf("InsertMessage feb: %v", err)
	}
	if _, err := s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "a@x.test", ToAddr: "b@y.test",
		MessageID: "<mar@x>", Status: MsgSent, CreatedAt: mar,
	}); err != nil {
		t.Fatalf("InsertMessage mar: %v", err)
	}

	gotFeb, err := s.GetMemberMonthlyMessageCount(ctx, did, 2026, time.February)
	if err != nil {
		t.Fatalf("GetMemberMonthlyMessageCount feb: %v", err)
	}
	if gotFeb != 1 {
		t.Errorf("Feb count = %d, want 1 (boundary row from Mar 1 00:00 UTC must not bleed in)", gotFeb)
	}

	gotMar, err := s.GetMemberMonthlyMessageCount(ctx, did, 2026, time.March)
	if err != nil {
		t.Fatalf("GetMemberMonthlyMessageCount mar: %v", err)
	}
	if gotMar != 1 {
		t.Errorf("Mar count = %d, want 1 (boundary row from Feb 28 23:59:59 UTC must not bleed in)", gotMar)
	}
}

// TestGetMemberMonthlyMessageCount_ExcludesWarmupAndTestSends pins the
// chainlink #847 rule: comail-originated warmup emails (Message-ID
// `<nanos.warmup@relay>`) and manual test sends (`<nanos.test-send@relay>`)
// are NOT mail the member sent to their own audience — they're relay
// reputation/diagnostic traffic on the member's behalf. They must not
// inflate the member's "emails sent this month" count (nor consume the
// monthly quota that reads the same helper).
func TestGetMemberMonthlyMessageCount_ExcludesWarmupAndTestSends(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:warmup-exclude"
	if err := s.InsertMember(ctx, &Member{
		DID: did, Status: StatusActive, HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	when := time.Date(2026, time.April, 10, 12, 0, 0, 0, time.UTC)
	ids := []string{
		"<real-1@user.test>",                 // counted
		"<real-2@user.test>",                 // counted
		"<1700000000.warmup@atmos.email>",    // excluded
		"<1700000001.warmup@atmos.email>",    // excluded
		"<1700000002.test-send@atmos.email>", // excluded
	}
	for _, id := range ids {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "a@user.test", ToAddr: "b@y.test",
			MessageID: id, Status: MsgSent, CreatedAt: when,
		}); err != nil {
			t.Fatalf("InsertMessage %s: %v", id, err)
		}
	}
	got, err := s.GetMemberMonthlyMessageCount(ctx, did, 2026, time.April)
	if err != nil {
		t.Fatalf("GetMemberMonthlyMessageCount: %v", err)
	}
	if got != 2 {
		t.Errorf("count = %d, want 2 (only the two real user sends; warmup + test-send excluded)", got)
	}
}

// TestGetMemberMonthlyMessageCount_IgnoresOtherMembers verifies the count is
// scoped to a single member_did so a quota check on member A never sees
// member B's volume.
func TestGetMemberMonthlyMessageCount_IgnoresOtherMembers(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	for _, did := range []string{"did:plc:a", "did:plc:b"} {
		if err := s.InsertMember(ctx, &Member{
			DID: did, Status: StatusActive,
			HourlyLimit: 100, DailyLimit: 1000,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("InsertMember %s: %v", did, err)
		}
	}

	// 5 messages for A, 2 for B, all in the current UTC month.
	monthStart := time.Date(now.Year(), now.Month(), 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: "did:plc:a", FromAddr: "a@x.test", ToAddr: "b@y.test",
			MessageID: fmt.Sprintf("<a-%d@x>", i), Status: MsgSent, CreatedAt: monthStart,
		}); err != nil {
			t.Fatalf("InsertMessage a-%d: %v", i, err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: "did:plc:b", FromAddr: "a@x.test", ToAddr: "b@y.test",
			MessageID: fmt.Sprintf("<b-%d@x>", i), Status: MsgSent, CreatedAt: monthStart,
		}); err != nil {
			t.Fatalf("InsertMessage b-%d: %v", i, err)
		}
	}

	got, err := s.GetMemberMonthlyMessageCount(ctx, "did:plc:a", now.Year(), now.Month())
	if err != nil {
		t.Fatalf("GetMemberMonthlyMessageCount: %v", err)
	}
	if got != 5 {
		t.Errorf("count for A = %d, want 5", got)
	}
}
