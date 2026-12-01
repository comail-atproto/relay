// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

// TestIsTest_ExcludedFromMemberReputation pins chainlink #910: a message
// inserted with IsTest=true must round-trip through the column and be
// excluded from every per-member reputation read site. The repro is the
// 2026-05-27 onboarding test-send that pushed a brand-new member to a
// 100% bounce rate (send_count=1, bounced=1) because the only send on
// record was a relay-originated diagnostic.
func TestIsTest_ExcludedFromMemberReputation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did, domain := "did:plc:istest910", "istest.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	now := time.Now().UTC()

	mk := func(status string, code int, msgID string, isTest bool) {
		t.Helper()
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "noreply@" + domain, ToAddr: "rcpt@example.net",
			MessageID: msgID, Status: status, SMTPCode: code, CreatedAt: now,
			IsTest: isTest,
		}); err != nil {
			t.Fatalf("InsertMessage %s: %v", msgID, err)
		}
	}

	// One real send that bounced, one test-send that bounced.
	mk(MsgBounced, 550, "<real-bounce@istest.example.com>", false)
	mk(MsgBounced, 554, "<diag.test-send@atmos.email>", true)

	since := now.Add(-time.Hour)
	total, bounced, err := s.GetMessageCounts(ctx, did, since)
	if err != nil {
		t.Fatalf("GetMessageCounts: %v", err)
	}
	if total != 1 {
		t.Errorf("total = %d, want 1 (test-send excluded)", total)
	}
	if bounced != 1 {
		t.Errorf("bounced = %d, want 1 (test-send bounce excluded)", bounced)
	}

	// Daily send histogram: today's bucket is the single real send.
	daily, err := s.GetDailySendCounts(ctx, did, 14)
	if err != nil {
		t.Fatalf("GetDailySendCounts: %v", err)
	}
	if got := daily[len(daily)-1]; got != 1 {
		t.Errorf("today's send bucket = %d, want 1 (test-send excluded)", got)
	}

	// Osprey velocity / domain-spray reads also drop the test-send.
	sendCount, err := s.GetSendCountSince(ctx, did, since)
	if err != nil {
		t.Fatalf("GetSendCountSince: %v", err)
	}
	if sendCount != 1 {
		t.Errorf("GetSendCountSince = %d, want 1 (test-send excluded)", sendCount)
	}
	domains, err := s.GetUniqueRecipientDomainsSince(ctx, did, since)
	if err != nil {
		t.Fatalf("GetUniqueRecipientDomainsSince: %v", err)
	}
	if domains != 1 {
		t.Errorf("GetUniqueRecipientDomainsSince = %d, want 1", domains)
	}
}

// TestIsTest_RoundTrips confirms the column persists and reads back.
func TestIsTest_RoundTrips(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did, domain := "did:plc:istestrt910", "rt.example.com"
	insertTestMemberWithDomain(t, s, did, domain)

	id, err := s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "test@" + domain, ToAddr: "seed@example.net",
		MessageID: "<rt.test-send@atmos.email>", Status: MsgQueued,
		CreatedAt: time.Now().UTC(), IsTest: true,
	})
	if err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}
	got, err := s.GetMessage(ctx, id)
	if err != nil {
		t.Fatalf("GetMessage: %v", err)
	}
	if got == nil || !got.IsTest {
		t.Fatalf("GetMessage IsTest = %v, want true", got)
	}

	// A real send defaults to IsTest=false.
	id2, err := s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "noreply@" + domain, ToAddr: "rcpt@example.net",
		MessageID: "<real@rt.example.com>", Status: MsgSent, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("InsertMessage real: %v", err)
	}
	got2, err := s.GetMessage(ctx, id2)
	if err != nil {
		t.Fatalf("GetMessage real: %v", err)
	}
	if got2.IsTest {
		t.Errorf("real send IsTest = true, want false")
	}
}

// TestIsTest_ComplaintExcluded pins that complaints on test-send traffic
// don't inflate the per-member or all-members complaint count.
func TestIsTest_ComplaintExcluded(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did, domain := "did:plc:istestcomplaint", "complaint.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	now := time.Now().UTC()

	mk := func(msgID string, isTest bool) {
		t.Helper()
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "noreply@" + domain, ToAddr: "rcpt@example.net",
			MessageID: msgID, Status: MsgSent, CreatedAt: now, IsTest: isTest,
		}); err != nil {
			t.Fatalf("InsertMessage %s: %v", msgID, err)
		}
		if _, err := s.InsertFeedbackEvent(ctx, &FeedbackEvent{
			MemberDID: did, EventType: "complaint", MessageID: msgID,
			Recipient: "rcpt@example.net", CreatedAt: now,
		}); err != nil {
			t.Fatalf("InsertFeedbackEvent %s: %v", msgID, err)
		}
	}
	mk("<real-complaint@complaint.example.com>", false)
	mk("<diag.test-send@atmos.email>", true)

	since := now.Add(-time.Hour)
	n, err := s.GetComplaintCount(ctx, did, since)
	if err != nil {
		t.Fatalf("GetComplaintCount: %v", err)
	}
	if n != 1 {
		t.Errorf("GetComplaintCount = %d, want 1 (test-send complaint excluded)", n)
	}

	all, err := s.AllMembersComplaintCount(ctx, since)
	if err != nil {
		t.Fatalf("AllMembersComplaintCount: %v", err)
	}
	if all != 1 {
		t.Errorf("AllMembersComplaintCount = %d, want 1", all)
	}
}
