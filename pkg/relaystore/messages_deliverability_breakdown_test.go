// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

// seedBreakdownMessages inserts a fixed scenario for did/domain used across
// the breakdown tests: sends + bounces (with assorted SMTP codes) + a
// complaint, spread across "today" and "yesterday".
func seedBreakdownMessages(t *testing.T, s *Store, did, domain string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	yesterday := now.AddDate(0, 0, -1)

	mk := func(status string, code int, when time.Time, msgID string) {
		t.Helper()
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did,
			FromAddr:  "noreply@" + domain,
			ToAddr:    "rcpt@example.net",
			MessageID: msgID,
			Status:    status,
			SMTPCode:  code,
			CreatedAt: when,
		}); err != nil {
			t.Fatalf("InsertMessage(%s,%d): %v", status, code, err)
		}
	}

	// Today: 2 sent, 2 bounced (550 permanent, 421 transient).
	mk(MsgSent, 0, now, "s-today-1")
	mk(MsgSent, 0, now, "s-today-2")
	mk(MsgBounced, 550, now, "b-today-550")
	mk(MsgBounced, 421, now, "b-today-421")
	// Yesterday: 1 sent, 2 bounced (another 550, one with no code → unknown).
	mk(MsgSent, 0, yesterday, "s-yest-1")
	mk(MsgBounced, 550, yesterday, "b-yest-550")
	mk(MsgBounced, 0, yesterday, "b-yest-unknown")

	// One complaint today, linked to a sent message by message_id.
	if _, err := s.InsertFeedbackEvent(ctx, &FeedbackEvent{
		MemberDID: did,
		EventType: "complaint",
		MessageID: "s-today-1",
		Recipient: "rcpt@example.net",
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertFeedbackEvent: %v", err)
	}
}

func TestGetDailyBounceCountsForDomain(t *testing.T) {
	s := testStore(t)
	did, domain := "did:plc:bdtest", "bd.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	seedBreakdownMessages(t, s, did, domain)

	got, err := s.GetDailyBounceCountsForDomain(context.Background(), did, domain, 14)
	if err != nil {
		t.Fatalf("GetDailyBounceCountsForDomain: %v", err)
	}
	if len(got) != 14 {
		t.Fatalf("want 14 buckets, got %d", len(got))
	}
	// Reputation trend counts only permanent hard bounces. The 421 and
	// unknown-code terminal failures remain available in BounceBreakdown.
	if got[13] != 1 {
		t.Errorf("today hard bounces: want 1, got %d", got[13])
	}
	if got[12] != 1 {
		t.Errorf("yesterday hard bounces: want 1, got %d", got[12])
	}
	// All older buckets zero.
	for i := 0; i < 12; i++ {
		if got[i] != 0 {
			t.Errorf("bucket %d: want 0, got %d", i, got[i])
		}
	}
}

func TestGetDailyComplaintCountsForDomain(t *testing.T) {
	s := testStore(t)
	did, domain := "did:plc:bdtest", "bd.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	seedBreakdownMessages(t, s, did, domain)

	got, err := s.GetDailyComplaintCountsForDomain(context.Background(), did, domain, 14)
	if err != nil {
		t.Fatalf("GetDailyComplaintCountsForDomain: %v", err)
	}
	if len(got) != 14 {
		t.Fatalf("want 14 buckets, got %d", len(got))
	}
	if got[13] != 1 {
		t.Errorf("today complaints: want 1, got %d", got[13])
	}
	for i := 0; i < 13; i++ {
		if got[i] != 0 {
			t.Errorf("bucket %d: want 0, got %d", i, got[i])
		}
	}
}

func TestGetBounceBreakdownForDomain(t *testing.T) {
	s := testStore(t)
	did, domain := "did:plc:bdtest", "bd.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	seedBreakdownMessages(t, s, did, domain)

	since := time.Now().UTC().AddDate(0, 0, -14)
	bd, err := s.GetBounceBreakdownForDomain(context.Background(), did, domain, since)
	if err != nil {
		t.Fatalf("GetBounceBreakdownForDomain: %v", err)
	}
	if bd == nil {
		t.Fatal("breakdown is nil")
	}
	// 2× 550 → permanent, 1× 421 → transient, 1× 0 → unknown.
	if bd.Permanent != 2 {
		t.Errorf("permanent: want 2, got %d", bd.Permanent)
	}
	if bd.Transient != 1 {
		t.Errorf("transient: want 1, got %d", bd.Transient)
	}
	if bd.Unknown != 1 {
		t.Errorf("unknown: want 1, got %d", bd.Unknown)
	}
	// Codes: most-frequent first → 550 (count 2) leads.
	if len(bd.Codes) != 3 {
		t.Fatalf("want 3 code buckets, got %d (%+v)", len(bd.Codes), bd.Codes)
	}
	if bd.Codes[0].Code != 550 || bd.Codes[0].Count != 2 || bd.Codes[0].Class != "permanent" {
		t.Errorf("top code bucket = %+v, want {550, 2, permanent}", bd.Codes[0])
	}
}

func TestGetBounceBreakdownForDomain_NoBounces(t *testing.T) {
	s := testStore(t)
	did, domain := "did:plc:clean", "clean.example.com"
	insertTestMemberWithDomain(t, s, did, domain)

	bd, err := s.GetBounceBreakdownForDomain(context.Background(), did, domain, time.Now().UTC().AddDate(0, 0, -14))
	if err != nil {
		t.Fatalf("GetBounceBreakdownForDomain: %v", err)
	}
	if bd == nil {
		t.Fatal("breakdown is nil")
	}
	if bd.Permanent+bd.Transient+bd.Unknown != 0 {
		t.Errorf("want all-zero totals, got %+v", bd)
	}
	if bd.Codes == nil {
		t.Error("Codes must be non-nil empty slice, got nil")
	}
	if len(bd.Codes) != 0 {
		t.Errorf("want 0 code buckets, got %d", len(bd.Codes))
	}
}

func TestGetDeliverability_IncludesBreakdown(t *testing.T) {
	s := testStore(t)
	did, domain := "did:plc:bdtest", "bd.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	seedBreakdownMessages(t, s, did, domain)

	d, err := s.GetDeliverability(context.Background(), did, domain)
	if err != nil {
		t.Fatalf("GetDeliverability: %v", err)
	}
	if d.DailyBounces == nil || len(d.DailyBounces) != 14 {
		t.Fatalf("DailyBounces: want 14-bucket non-nil, got %v", d.DailyBounces)
	}
	if d.DailyComplaints == nil || len(d.DailyComplaints) != 14 {
		t.Fatalf("DailyComplaints: want 14-bucket non-nil, got %v", d.DailyComplaints)
	}
	if d.BounceBreakdown == nil {
		t.Fatal("BounceBreakdown is nil")
	}
	if d.BounceBreakdown.Permanent != 2 || d.BounceBreakdown.Transient != 1 || d.BounceBreakdown.Unknown != 1 {
		t.Errorf("breakdown totals = %+v, want perm=2 trans=1 unk=1", d.BounceBreakdown)
	}
	// The headline reputation count is hard-only. The diagnostic breakdown
	// still preserves all four terminal failures by class.
	if d.Bounced14d != 2 {
		t.Errorf("Bounced14d: want 2 permanent hard bounces, got %d", d.Bounced14d)
	}
}
