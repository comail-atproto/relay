// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

// Operator warming and test sends must not count toward member deliverability.
func TestGetDeliverability_ExcludesWarmupAndTestSends(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did, domain := "did:plc:warmexcl", "warm.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	now := time.Now().UTC()

	mk := func(status string, code int, msgID string) {
		t.Helper()
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "noreply@" + domain, ToAddr: "rcpt@example.net",
			MessageID: msgID, Status: status, SMTPCode: code, CreatedAt: now,
		}); err != nil {
			t.Fatalf("InsertMessage %s: %v", msgID, err)
		}
	}
	mk(MsgSent, 0, "<real-s1@warm.example.com>")
	mk(MsgSent, 0, "<real-s2@warm.example.com>")
	mk(MsgBounced, 550, "<real-b1@warm.example.com>")
	mk(MsgSent, 0, "<1700000000.warmup@atmos.email>")
	mk(MsgBounced, 550, "<1700000001.warmup@atmos.email>")
	mk(MsgSent, 0, "<1700000002.test-send@atmos.email>")

	for _, c := range []struct{ msgID string }{{"<real-s1@warm.example.com>"}, {"<1700000000.warmup@atmos.email>"}} {
		if _, err := s.InsertFeedbackEvent(ctx, &FeedbackEvent{
			MemberDID: did, EventType: "complaint", MessageID: c.msgID,
			Recipient: "rcpt@example.net", CreatedAt: now,
		}); err != nil {
			t.Fatalf("InsertFeedbackEvent %s: %v", c.msgID, err)
		}
	}

	d, err := s.GetDeliverability(ctx, did, domain)
	if err != nil {
		t.Fatalf("GetDeliverability: %v", err)
	}
	// Sent14d counts both sent and bounced terminal messages.
	if d.Sent14d != 3 {
		t.Errorf("Sent14d = %d, want 3 (warmup send+bounce and test-send excluded)", d.Sent14d)
	}
	if d.Bounced14d != 1 {
		t.Errorf("Bounced14d = %d, want 1 (warmup bounce excluded)", d.Bounced14d)
	}
	if d.Complaints14d != 1 {
		t.Errorf("Complaints14d = %d, want 1 (complaint on warmup message excluded)", d.Complaints14d)
	}

	daily, err := s.GetDailySendCountsForDomain(ctx, did, domain, 14)
	if err != nil {
		t.Fatalf("GetDailySendCountsForDomain: %v", err)
	}
	if got := daily[len(daily)-1]; got != 3 {
		t.Errorf("today's send bucket = %d, want 3", got)
	}
	bounces, err := s.GetDailyBounceCountsForDomain(ctx, did, domain, 14)
	if err != nil {
		t.Fatalf("GetDailyBounceCountsForDomain: %v", err)
	}
	if got := bounces[len(bounces)-1]; got != 1 {
		t.Errorf("today's bounce bucket = %d, want 1", got)
	}
	complaints, err := s.GetDailyComplaintCountsForDomain(ctx, did, domain, 14)
	if err != nil {
		t.Fatalf("GetDailyComplaintCountsForDomain: %v", err)
	}
	if got := complaints[len(complaints)-1]; got != 1 {
		t.Errorf("today's complaint bucket = %d, want 1", got)
	}

	bd, err := s.GetBounceBreakdownForDomain(ctx, did, domain, now.AddDate(0, 0, -14))
	if err != nil {
		t.Fatalf("GetBounceBreakdownForDomain: %v", err)
	}
	if bd.Permanent != 1 {
		t.Errorf("breakdown permanent = %d, want 1 (warmup 550 excluded)", bd.Permanent)
	}
}
