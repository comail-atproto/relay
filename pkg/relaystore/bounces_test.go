// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestListBounces_JoinsFeedbackAndExcludesTest(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did, domain := "did:plc:listbounce", "lb.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	now := time.Now().UTC()

	mk := func(to, msgID string, code int, isTest bool, at time.Time) {
		t.Helper()
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "noreply@" + domain, ToAddr: to,
			MessageID: msgID, Status: MsgBounced, SMTPCode: code, CreatedAt: at, IsTest: isTest,
		}); err != nil {
			t.Fatalf("InsertMessage %s: %v", msgID, err)
		}
	}
	mk("old@gmail.com", "<old@lb.example.com>", 550, false, now.Add(-2*time.Hour))
	mk("new@gmail.com", "<new@lb.example.com>", 421, false, now)
	mk("seed@gmail.com", "<x.test-send@atmos.email>", 554, true, now)

	// Classification for the newest real bounce.
	if _, err := s.InsertFeedbackEvent(ctx, &FeedbackEvent{
		MemberDID: did, EventType: "bounce_soft", MessageID: "<new@lb.example.com>",
		Recipient: "new@gmail.com", Details: "451 4.7.1 greylisted, try again", CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertFeedbackEvent: %v", err)
	}

	got, err := s.ListBounces(ctx, BounceListFilter{Limit: 50})
	if err != nil {
		t.Fatalf("ListBounces: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d bounces, want 2 (test-send excluded)", len(got))
	}
	// Newest first.
	if got[0].ToAddr != "new@gmail.com" {
		t.Errorf("first row = %s, want new@gmail.com (newest first)", got[0].ToAddr)
	}
	if got[0].BounceEventType != "bounce_soft" {
		t.Errorf("event type = %q, want bounce_soft", got[0].BounceEventType)
	}
	if got[0].BounceDetails != "451 4.7.1 greylisted, try again" {
		t.Errorf("details = %q, want greylist detail", got[0].BounceDetails)
	}
	if got[0].RowID == 0 {
		t.Errorf("RowID not populated — clear action (#912) needs it")
	}
	// The older bounce has no feedback row → empty classification.
	if got[1].BounceEventType != "" {
		t.Errorf("older bounce event type = %q, want empty", got[1].BounceEventType)
	}

	// IncludeTest surfaces the test-send too.
	all, err := s.ListBounces(ctx, BounceListFilter{Limit: 50, IncludeTest: true})
	if err != nil {
		t.Fatalf("ListBounces IncludeTest: %v", err)
	}
	if len(all) != 3 {
		t.Errorf("IncludeTest got %d, want 3", len(all))
	}
}

func TestListBounces_Filters(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	didA, didB := "did:plc:lbfa", "did:plc:lbfb"
	insertTestMemberWithDomain(t, s, didA, "a.example.com")
	insertTestMemberWithDomain(t, s, didB, "b.example.com")
	now := time.Now().UTC()

	ins := func(did, to, msgID string, code int, at time.Time) {
		t.Helper()
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "noreply@x.example.com", ToAddr: to,
			MessageID: msgID, Status: MsgBounced, SMTPCode: code, CreatedAt: at,
		}); err != nil {
			t.Fatalf("InsertMessage %s: %v", msgID, err)
		}
	}
	ins(didA, "x@gmail.com", "<1@x>", 550, now)
	ins(didA, "y@yahoo.com", "<2@x>", 421, now)
	ins(didB, "z@gmail.com", "<3@x>", 550, now.Add(-48*time.Hour))

	// Domain suffix.
	r, _ := s.ListBounces(ctx, BounceListFilter{RecipientDomain: "gmail.com", Limit: 50})
	if len(r) != 2 {
		t.Errorf("domain filter got %d, want 2", len(r))
	}
	// SMTP range 500-599.
	r, _ = s.ListBounces(ctx, BounceListFilter{SMTPCodeMin: 500, SMTPCodeMax: 599, Limit: 50})
	if len(r) != 2 {
		t.Errorf("code-range filter got %d, want 2", len(r))
	}
	// Member.
	r, _ = s.ListBounces(ctx, BounceListFilter{MemberDID: didB, Limit: 50})
	if len(r) != 1 || r[0].MemberDID != didB {
		t.Errorf("member filter got %d, want 1 for didB", len(r))
	}
	// Since window excludes the 48h-old didB bounce.
	r, _ = s.ListBounces(ctx, BounceListFilter{Since: now.Add(-time.Hour), Limit: 50})
	if len(r) != 2 {
		t.Errorf("since filter got %d, want 2", len(r))
	}
}

func TestClearBounce_SoftClearsAndAudits(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did, domain := "did:plc:clearbounce", "cb.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	now := time.Now().UTC()

	rowID, err := s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "noreply@" + domain, ToAddr: "victim@gmail.com",
		MessageID: "<bogus@cb.example.com>", Status: MsgBounced, SMTPCode: 554, CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}

	cleared, err := s.ClearBounce(ctx, rowID, "scott", "passmail rspamd false positive")
	if err != nil {
		t.Fatalf("ClearBounce: %v", err)
	}
	if !cleared {
		t.Fatal("ClearBounce returned cleared=false on first clear")
	}

	// Default list hides it; ShowCleared reveals it with metadata.
	def, _ := s.ListBounces(ctx, BounceListFilter{Limit: 50})
	if len(def) != 0 {
		t.Errorf("default list shows %d cleared bounces, want 0", len(def))
	}
	shown, _ := s.ListBounces(ctx, BounceListFilter{Limit: 50, ShowCleared: true})
	if len(shown) != 1 {
		t.Fatalf("ShowCleared list got %d, want 1", len(shown))
	}
	if !shown[0].Cleared || shown[0].ClearedActor != "scott" || shown[0].ClearedReason != "passmail rspamd false positive" {
		t.Errorf("cleared metadata wrong: %+v", shown[0])
	}
	if shown[0].ClearedAt.IsZero() {
		t.Errorf("ClearedAt not populated")
	}

	// Audit row written with the bounce_cleared action.
	notes, err := s.ListMemberReviewNotes(ctx, did)
	if err != nil {
		t.Fatalf("ListMemberReviewNotes: %v", err)
	}
	if len(notes) != 1 || notes[0].Action != ReviewActionBounceCleared || notes[0].Actor != "scott" {
		t.Errorf("audit note wrong: %+v", notes)
	}

	// Idempotent: re-clear is a no-op (no new audit row).
	again, err := s.ClearBounce(ctx, rowID, "scott", "second try")
	if err != nil {
		t.Fatalf("re-ClearBounce: %v", err)
	}
	if again {
		t.Error("re-clear returned cleared=true, want false (idempotent)")
	}
	notes, _ = s.ListMemberReviewNotes(ctx, did)
	if len(notes) != 1 {
		t.Errorf("re-clear wrote a second audit row: %d notes", len(notes))
	}
}

func TestClearBounce_RequiresActorReason(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did, domain := "did:plc:clearreq", "cr.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	rowID, _ := s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "noreply@" + domain, ToAddr: "v@gmail.com",
		MessageID: "<r@cr.example.com>", Status: MsgBounced, SMTPCode: 550, CreatedAt: time.Now().UTC(),
	})
	if _, err := s.ClearBounce(ctx, rowID, "", "reason"); err == nil {
		t.Error("expected error for empty actor")
	}
	if _, err := s.ClearBounce(ctx, rowID, "scott", ""); err == nil {
		t.Error("expected error for empty reason")
	}
}

func TestClearBounce_DropsFromReputation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did, domain := "did:plc:clearrep", "crep.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	now := time.Now().UTC()
	since := now.Add(-time.Hour)

	// 1 good send + 1 bounce → 1/2 terminal, 1 bounced.
	if _, err := s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "noreply@" + domain, ToAddr: "ok@gmail.com",
		MessageID: "<ok@crep.example.com>", Status: MsgSent, CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMessage sent: %v", err)
	}
	bounceID, _ := s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "noreply@" + domain, ToAddr: "bad@gmail.com",
		MessageID: "<bad@crep.example.com>", Status: MsgBounced, SMTPCode: 554, CreatedAt: now,
	})

	total, bounced, _ := s.GetMessageCounts(ctx, did, since)
	if total != 2 || bounced != 1 {
		t.Fatalf("pre-clear counts total=%d bounced=%d, want 2/1", total, bounced)
	}

	if _, err := s.ClearBounce(ctx, bounceID, "scott", "bogus"); err != nil {
		t.Fatalf("ClearBounce: %v", err)
	}

	total, bounced, _ = s.GetMessageCounts(ctx, did, since)
	if total != 1 || bounced != 0 {
		t.Errorf("post-clear counts total=%d bounced=%d, want 1/0 (cleared bounce excluded)", total, bounced)
	}
}

func TestListBounces_BounceKindFilter(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did, domain := "did:plc:bouncekind", "bk.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	now := time.Now().UTC()

	seed := func(to, msgID, kind string, at time.Time) {
		t.Helper()
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "noreply@" + domain, ToAddr: to,
			MessageID: msgID, Status: MsgBounced, SMTPCode: 550, CreatedAt: at,
		}); err != nil {
			t.Fatalf("InsertMessage %s: %v", msgID, err)
		}
		if _, err := s.InsertFeedbackEvent(ctx, &FeedbackEvent{
			MemberDID: did, EventType: kind, MessageID: msgID, Recipient: to, CreatedAt: at,
		}); err != nil {
			t.Fatalf("InsertFeedbackEvent %s: %v", msgID, err)
		}
	}
	seed("hard@gmail.com", "<hard@bk.example.com>", "bounce_hard", now.Add(-time.Hour))
	seed("soft@gmail.com", "<soft@bk.example.com>", "bounce_soft", now)

	if hard, err := s.ListBounces(ctx, BounceListFilter{BounceKind: "bounce_hard", Limit: 50}); err != nil || len(hard) != 1 || hard[0].ToAddr != "hard@gmail.com" {
		t.Errorf("kind=bounce_hard → %d rows err %v, want 1 (hard@gmail.com)", len(hard), err)
	}
	if soft, err := s.ListBounces(ctx, BounceListFilter{BounceKind: "bounce_soft", Limit: 50}); err != nil || len(soft) != 1 || soft[0].ToAddr != "soft@gmail.com" {
		t.Errorf("kind=bounce_soft → %d rows err %v, want 1 (soft@gmail.com)", len(soft), err)
	}
	if all, _ := s.ListBounces(ctx, BounceListFilter{Limit: 50}); len(all) != 2 {
		t.Errorf("unfiltered → %d, want 2", len(all))
	}
}

func TestListBouncesForMember_DIDScoped(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const memberA = "did:plc:memberA"
	const memberB = "did:plc:memberB"
	insertTestMemberWithDomain(t, s, memberA, "a.example.com")
	insertTestMemberWithDomain(t, s, memberB, "b.example.com")
	now := time.Now().UTC()

	mk := func(did, to, msgID string, code int, at time.Time) {
		t.Helper()
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "noreply@x", ToAddr: to,
			MessageID: msgID, Status: MsgBounced, SMTPCode: code, CreatedAt: at,
		}); err != nil {
			t.Fatalf("InsertMessage %s: %v", msgID, err)
		}
	}
	// Member A: two bounces, newest first.
	mk(memberA, "a1@dst.test", "<a1@mine>", 550, now)
	mk(memberA, "a2@dst.test", "<a2@mine>", 450, now.Add(-time.Hour))
	// Member B: two bounces, including a NEWER one than A's. If the query
	// were ever unscoped it would surface here.
	mk(memberB, "b1@dst.test", "<b1@mine>", 551, now.Add(time.Hour))
	mk(memberB, "b2@dst.test", "<b2@mine>", 552, now.Add(-2*time.Hour))
	// A relay warmup test bounce for A — must be EXCLUDED (is_test=1).
	if _, err := s.InsertMessage(ctx, &Message{
		MemberDID: memberA, FromAddr: "noreply@x", ToAddr: "seed@dst.test",
		MessageID: "<x.test-send@atmos.email>", Status: MsgBounced, SMTPCode: 554,
		CreatedAt: now, IsTest: true,
	}); err != nil {
		t.Fatalf("InsertMessage test: %v", err)
	}
	// A non-bounced message for A (MsgSent) — must NOT appear in a bounces list.
	if _, err := s.InsertMessage(ctx, &Message{
		MemberDID: memberA, FromAddr: "noreply@x", ToAddr: "sent@dst.test",
		MessageID: "<sent@mine>", Status: MsgSent, SMTPCode: 250, CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMessage sent: %v", err)
	}
	// Classification for A's newest bounce.
	if _, err := s.InsertFeedbackEvent(ctx, &FeedbackEvent{
		MemberDID: memberA, EventType: "bounce_hard", MessageID: "<a1@mine>",
		Recipient: "a1@dst.test", Details: "550 5.1.1 user unknown", CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertFeedbackEvent: %v", err)
	}

	// Member A's query — must return ONLY A's two real bounces.
	got, err := s.ListBouncesForMember(ctx, memberA, 50, 0)
	if err != nil {
		t.Fatalf("ListBouncesForMember A: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d bounces for A, want 2 (test + sent excluded): %+v", len(got), got)
	}
	// Newest first: a1 (now) before a2 (1h ago).
	if got[0].ToAddr != "a1@dst.test" {
		t.Errorf("first row = %s, want a1@dst.test (newest first)", got[0].ToAddr)
	}
	if got[0].BounceEventType != "bounce_hard" {
		t.Errorf("event type = %q, want bounce_hard", got[0].BounceEventType)
	}
	if got[0].BounceDetails != "550 5.1.1 user unknown" {
		t.Errorf("details = %q, want user-unknown detail", got[0].BounceDetails)
	}
	// Older bounce has no feedback row → empty classification.
	if got[1].BounceEventType != "" {
		t.Errorf("older bounce event type = %q, want empty", got[1].BounceEventType)
	}
	// CRITICAL: NONE of B's rows may leak into A's result.
	for _, b := range got {
		if b.MemberDID != memberA {
			t.Errorf("CROSS-MEMBER LEAK: row for member %q appeared in %s's bounce list", b.MemberDID, memberA)
		}
		if b.MessageID == "<b1@mine>" || b.MessageID == "<b2@mine>" {
			t.Errorf("CROSS-MEMBER LEAK: member B's Message-ID %q in A's result", b.MessageID)
		}
	}

	// Member B's query — must return ONLY B's two bounces.
	gotB, err := s.ListBouncesForMember(ctx, memberB, 50, 0)
	if err != nil {
		t.Fatalf("ListBouncesForMember B: %v", err)
	}
	if len(gotB) != 2 {
		t.Fatalf("got %d bounces for B, want 2: %+v", len(gotB), gotB)
	}
	// B's newest (b1, +1h) before b2 (-2h).
	if gotB[0].ToAddr != "b1@dst.test" {
		t.Errorf("B first row = %s, want b1@dst.test (newest first)", gotB[0].ToAddr)
	}

	// A non-existent DID returns an empty (non-nil) slice, never an error
	// or another member's bounces.
	none, err := s.ListBouncesForMember(ctx, "did:plc:ghost", 50, 0)
	if err != nil {
		t.Fatalf("ListBouncesForMember ghost: %v", err)
	}
	if len(none) != 0 {
		t.Errorf("ghost DID got %d bounces, want 0 (must not leak)", len(none))
	}

	// Pagination: limit=1 returns the newest only; HasMore-style callers
	// page via offset. offset=1 returns the second row.
	page0, err := s.ListBouncesForMember(ctx, memberA, 1, 0)
	if err != nil || len(page0) != 1 || page0[0].ToAddr != "a1@dst.test" {
		t.Errorf("limit=1 offset=0 → %d rows err %v, want 1 (a1@dst.test)", len(page0), err)
	}
	page1, err := s.ListBouncesForMember(ctx, memberA, 1, 1)
	if err != nil || len(page1) != 1 || page1[0].ToAddr != "a2@dst.test" {
		t.Errorf("limit=1 offset=1 → %d rows err %v, want 1 (a2@dst.test)", len(page1), err)
	}
	// Offset past the end → empty (non-nil) slice.
	past, err := s.ListBouncesForMember(ctx, memberA, 50, 10)
	if err != nil || len(past) != 0 {
		t.Errorf("offset past end → %d rows err %v, want 0", len(past), err)
	}
}
