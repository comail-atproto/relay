// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCreateDeletionRequest_HappyPath(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:alice"
	insertTestMemberWithDomain(t, s, did, "alice.test")
	if _, err := s.db.ExecContext(ctx,
		`UPDATE members SET contact_email = ?, email_verified = 1 WHERE did = ?`,
		"alice@example.com", did); err != nil {
		t.Fatalf("set contact_email: %v", err)
	}

	now := time.Date(2026, 5, 13, 10, 0, 0, 0, time.UTC)
	req, err := s.CreateDeletionRequest(ctx, did, "moving to a different provider", now, 14*24*time.Hour)
	if err != nil {
		t.Fatalf("CreateDeletionRequest: %v", err)
	}
	if req.DID != did {
		t.Errorf("DID = %q, want %q", req.DID, did)
	}
	if !req.IsActive() {
		t.Error("IsActive = false, want true")
	}
	if got := req.CooldownEndsAt.Sub(req.RequestedAt); got != 14*24*time.Hour {
		t.Errorf("cooldown = %v, want 14d", got)
	}
	if req.ContactEmail != "alice@example.com" {
		t.Errorf("ContactEmail = %q, want alice@example.com", req.ContactEmail)
	}

	got, err := s.GetDeletionRequest(ctx, did)
	if err != nil {
		t.Fatalf("GetDeletionRequest: %v", err)
	}
	if got == nil {
		t.Fatal("GetDeletionRequest returned nil after Create")
	}
	if got.Reason != "moving to a different provider" {
		t.Errorf("Reason = %q", got.Reason)
	}
}

func TestCreateDeletionRequest_DoubleRequestRejected(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:bob"
	insertTestMemberWithDomain(t, s, did, "bob.test")
	now := time.Now().UTC()
	if _, err := s.CreateDeletionRequest(ctx, did, "", now, 14*24*time.Hour); err != nil {
		t.Fatalf("first request: %v", err)
	}
	if _, err := s.CreateDeletionRequest(ctx, did, "", now.Add(time.Minute), 14*24*time.Hour); !errors.Is(err, ErrDeletionAlreadyRequested) {
		t.Fatalf("second request err = %v, want ErrDeletionAlreadyRequested", err)
	}
}

func TestCreateDeletionRequest_MissingMember(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if _, err := s.CreateDeletionRequest(ctx, "did:plc:ghost", "", time.Now(), 14*24*time.Hour); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("err = %v, want ErrMemberNotFound", err)
	}
}

func TestGetDeletionRequest_NeverRequested(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:carol"
	insertTestMemberWithDomain(t, s, did, "carol.test")
	got, err := s.GetDeletionRequest(ctx, did)
	if err != nil {
		t.Fatalf("GetDeletionRequest: %v", err)
	}
	if got != nil {
		t.Fatalf("GetDeletionRequest = %+v, want nil for never-requested member", got)
	}
}

func TestCancelDeletionRequest_HappyPath(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:dan"
	insertTestMemberWithDomain(t, s, did, "dan.test")
	now := time.Date(2026, 5, 13, 10, 0, 0, 0, time.UTC)
	if _, err := s.CreateDeletionRequest(ctx, did, "", now, 14*24*time.Hour); err != nil {
		t.Fatalf("CreateDeletionRequest: %v", err)
	}
	if err := s.CancelDeletionRequest(ctx, did, now.Add(time.Hour)); err != nil {
		t.Fatalf("CancelDeletionRequest: %v", err)
	}
	got, err := s.GetDeletionRequest(ctx, did)
	if err != nil {
		t.Fatalf("GetDeletionRequest after cancel: %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil after cancel, got %+v", got)
	}
}

func TestCancelDeletionRequest_PastCooldown(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:eve"
	insertTestMemberWithDomain(t, s, did, "eve.test")
	now := time.Date(2026, 5, 13, 10, 0, 0, 0, time.UTC)
	if _, err := s.CreateDeletionRequest(ctx, did, "", now, 24*time.Hour); err != nil {
		t.Fatalf("CreateDeletionRequest: %v", err)
	}
	if err := s.CancelDeletionRequest(ctx, did, now.Add(25*time.Hour)); !errors.Is(err, ErrDeletionCooldownPassed) {
		t.Fatalf("err = %v, want ErrDeletionCooldownPassed", err)
	}
}

func TestCancelDeletionRequest_NoActiveRequest(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:frank"
	insertTestMemberWithDomain(t, s, did, "frank.test")
	if err := s.CancelDeletionRequest(ctx, did, time.Now()); !errors.Is(err, ErrNoDeletionRequest) {
		t.Fatalf("err = %v, want ErrNoDeletionRequest", err)
	}
}

func TestListExpiredDeletionRequests(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Date(2026, 5, 13, 10, 0, 0, 0, time.UTC)
	for _, m := range []struct {
		did    string
		cooled time.Duration // negative => already past cooldown
	}{
		{"did:plc:elapsed1", -1 * time.Hour},
		{"did:plc:elapsed2", -24 * time.Hour},
		{"did:plc:pending", 24 * time.Hour},
		{"did:plc:nodeletion", 0},
	} {
		insertTestMemberWithDomain(t, s, m.did, strings.TrimPrefix(m.did, "did:plc:")+".test")
		if m.cooled != 0 {
			cooldown := 14*24*time.Hour + m.cooled
			if _, err := s.CreateDeletionRequest(ctx, m.did, "", now.Add(-14*24*time.Hour), cooldown); err != nil {
				t.Fatalf("CreateDeletionRequest %s: %v", m.did, err)
			}
		}
	}
	got, err := s.ListExpiredDeletionRequests(ctx, now, 50)
	if err != nil {
		t.Fatalf("ListExpiredDeletionRequests: %v", err)
	}
	want := map[string]bool{"did:plc:elapsed1": true, "did:plc:elapsed2": true}
	if len(got) != len(want) {
		t.Fatalf("got %d expired DIDs (%v), want %d (%v)", len(got), got, len(want), want)
	}
	for _, d := range got {
		if !want[d] {
			t.Errorf("unexpected expired DID %q", d)
		}
	}
}

func TestListReminderDueDeletionRequests(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Date(2026, 5, 13, 10, 0, 0, 0, time.UTC)
	// Member with cooldown 6 days from now — within the 7-day window.
	insertTestMemberWithDomain(t, s, "did:plc:soonexpire", "soon.test")
	if _, err := s.CreateDeletionRequest(ctx, "did:plc:soonexpire", "", now.Add(-8*24*time.Hour), 14*24*time.Hour); err != nil {
		t.Fatalf("create soonexpire: %v", err)
	}
	// Member with cooldown 12 days away — outside window.
	insertTestMemberWithDomain(t, s, "did:plc:farexpire", "far.test")
	if _, err := s.CreateDeletionRequest(ctx, "did:plc:farexpire", "", now.Add(-2*24*time.Hour), 14*24*time.Hour); err != nil {
		t.Fatalf("create farexpire: %v", err)
	}

	got, err := s.ListReminderDueDeletionRequests(ctx, now, 7*24*time.Hour, 50)
	if err != nil {
		t.Fatalf("ListReminderDueDeletionRequests: %v", err)
	}
	if len(got) != 1 || got[0] != "did:plc:soonexpire" {
		t.Fatalf("got %v, want [did:plc:soonexpire]", got)
	}

	if err := s.RecordReminderSent(ctx, "did:plc:soonexpire", now); err != nil {
		t.Fatalf("RecordReminderSent: %v", err)
	}
	got2, err := s.ListReminderDueDeletionRequests(ctx, now, 7*24*time.Hour, 50)
	if err != nil {
		t.Fatalf("ListReminderDueDeletionRequests after stamp: %v", err)
	}
	if len(got2) != 0 {
		t.Fatalf("got %v, want empty after RecordReminderSent", got2)
	}
}

func TestIsDeletionPending(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:grace"
	insertTestMemberWithDomain(t, s, did, "grace.test")
	pending, err := s.IsDeletionPending(ctx, did)
	if err != nil {
		t.Fatalf("IsDeletionPending: %v", err)
	}
	if pending {
		t.Fatal("IsDeletionPending = true for member with no request")
	}
	if _, err := s.CreateDeletionRequest(ctx, did, "", time.Now(), 14*24*time.Hour); err != nil {
		t.Fatalf("CreateDeletionRequest: %v", err)
	}
	pending, err = s.IsDeletionPending(ctx, did)
	if err != nil {
		t.Fatalf("IsDeletionPending after request: %v", err)
	}
	if !pending {
		t.Fatal("IsDeletionPending = false after CreateDeletionRequest")
	}
	pending, err = s.IsDeletionPending(ctx, "did:plc:ghost")
	if err != nil {
		t.Fatalf("IsDeletionPending unknown DID: %v", err)
	}
	if pending {
		t.Fatal("IsDeletionPending = true for unknown DID")
	}
}

func TestRecordDeletionCompleted(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:henry"
	insertTestMemberWithDomain(t, s, did, "henry.test")
	now := time.Date(2026, 5, 13, 10, 0, 0, 0, time.UTC)
	if _, err := s.CreateDeletionRequest(ctx, did, "user reason", now, 14*24*time.Hour); err != nil {
		t.Fatalf("CreateDeletionRequest: %v", err)
	}
	if err := s.RecordDeletionCompleted(ctx, did, "anon:abcd1234", "user reason", true, now.Add(14*24*time.Hour)); err != nil {
		t.Fatalf("RecordDeletionCompleted: %v", err)
	}

	var auditAnon, auditReason string
	var revoked int
	if err := s.db.QueryRow(`SELECT anon_did, reason, labeler_revoked FROM deletion_audit ORDER BY id DESC LIMIT 1`).Scan(&auditAnon, &auditReason, &revoked); err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if auditAnon != "anon:abcd1234" {
		t.Errorf("anon_did = %q", auditAnon)
	}
	if auditReason != "user reason" {
		t.Errorf("reason = %q", auditReason)
	}
	if revoked != 1 {
		t.Errorf("labeler_revoked = %d, want 1", revoked)
	}
}

func TestAnonymizeFeedbackEvents(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:irene"
	insertTestMemberWithDomain(t, s, did, "irene.test")
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO feedback_events (member_did, event_type, message_id, recipient, details, created_at)
		 VALUES (?, 'bounce', 'mid-1', 'bounce@example.com', '', ?)`,
		did, formatTime(time.Now().UTC())); err != nil {
		t.Fatalf("insert feedback: %v", err)
	}
	recipFn := func(r string) string { return "anon:rcp" + r[:1] }
	n, err := s.AnonymizeFeedbackEvents(ctx, did, "anon:did", recipFn)
	if err != nil {
		t.Fatalf("AnonymizeFeedbackEvents: %v", err)
	}
	if n != 1 {
		t.Errorf("updated = %d, want 1", n)
	}
	var gotDID, gotRecip string
	if err := s.db.QueryRow(`SELECT member_did, recipient FROM feedback_events WHERE message_id = 'mid-1'`).Scan(&gotDID, &gotRecip); err != nil {
		t.Fatalf("read after: %v", err)
	}
	if gotDID != "anon:did" {
		t.Errorf("member_did = %q", gotDID)
	}
	if gotRecip != "anon:rcpb" {
		t.Errorf("recipient = %q", gotRecip)
	}
	if got := countRows(t, s, "members", "did", "anon:did"); got != 0 {
		t.Errorf("anonymization created %d synthetic accounts", got)
	}

	// A retry may process a row again, but must preserve its anonymized values.
	n2, err := s.AnonymizeFeedbackEvents(ctx, "anon:did", "anon:did", recipFn)
	if err != nil {
		t.Fatalf("second pass: %v", err)
	}
	if n2 != 0 {
		var afterDID, afterRecip string
		if err := s.db.QueryRow(`SELECT member_did, recipient FROM feedback_events WHERE message_id = 'mid-1'`).Scan(&afterDID, &afterRecip); err != nil {
			t.Fatalf("read after second: %v", err)
		}
		if afterDID != "anon:did" || afterRecip != "anon:rcpb" {
			t.Errorf("second pass changed values: did=%q recip=%q", afterDID, afterRecip)
		}
	}
}

func TestAnonymizeSuppressions(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:jess"
	insertTestMemberWithDomain(t, s, did, "jess.test")
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO suppressions (member_did, recipient_addr, source, created_at)
		 VALUES (?, ?, 'bounce', ?)`,
		did, "bounce@example.com", formatTime(time.Now().UTC())); err != nil {
		t.Fatalf("insert suppression: %v", err)
	}
	recipFn := func(r string) string { return "anon:rcp_" + r[:3] }
	n, err := s.AnonymizeSuppressions(ctx, did, "anon:didJ", recipFn)
	if err != nil {
		t.Fatalf("AnonymizeSuppressions: %v", err)
	}
	if n != 1 {
		t.Errorf("updated = %d, want 1", n)
	}
	var gotDID, gotRecip string
	if err := s.db.QueryRow(`SELECT member_did, recipient_addr FROM suppressions LIMIT 1`).Scan(&gotDID, &gotRecip); err != nil {
		t.Fatalf("read after: %v", err)
	}
	if gotDID != "anon:didJ" {
		t.Errorf("member_did = %q, want anon:didJ", gotDID)
	}
	if gotRecip != "anon:rcp_bou" {
		t.Errorf("recipient_addr = %q", gotRecip)
	}
}

func TestAnonymizeOAuthSignins(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:kev"
	insertTestMemberWithDomain(t, s, did, "kev.test")
	now := time.Now().UTC()
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO oauth_signins (did, handle, pds, domain, flow, created_at) VALUES (?, ?, '', '', 'recovery', ?)`,
		did, "former-member.example.test", formatTime(now)); err != nil {
		t.Fatalf("insert oauth_signins: %v", err)
	}
	n, err := s.AnonymizeOAuthSignins(ctx, did, "anon:didK", 12*30*24*time.Hour)
	if err != nil {
		t.Fatalf("AnonymizeOAuthSignins: %v", err)
	}
	if n != 1 {
		t.Errorf("rows updated = %d, want 1", n)
	}
	var gotDID, gotHandle string
	if err := s.db.QueryRow(`SELECT did, handle FROM oauth_signins LIMIT 1`).Scan(&gotDID, &gotHandle); err != nil {
		t.Fatalf("read after: %v", err)
	}
	if gotDID != "anon:didK" {
		t.Errorf("did = %q", gotDID)
	}
	if gotHandle != "" {
		t.Errorf("handle = %q, want empty (scrubbed)", gotHandle)
	}
}

func TestDeleteMemberOwnership_PreservesAnonymizedRows(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:liz"
	insertTestMemberWithDomain(t, s, did, "liz.test")
	if err := s.CreateAppGrant(ctx, &AppGrant{MemberDID: did, AppDID: "did:plc:app", Domain: "liz.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO feedback_events (member_did, event_type, message_id, recipient, details, created_at)
		 VALUES (?, 'bounce', 'mid-keep', ?, '', ?)`,
		did, "recipient@example.test", formatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AnonymizeFeedbackEvents(ctx, did, "anon:liz", func(string) string { return "anon:recip" }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordSendTest(ctx, "liz.test", "recipient@example.test", "test-liz", time.Now()); err != nil {
		t.Fatal(err)
	}
	if n, err := s.AnonymizeSendTestResults(ctx, did, func(string) string { return "anon:receiver" }); err != nil || n != 1 {
		t.Fatalf("anonymized %d send tests, err=%v", n, err)
	}
	if err := s.DeleteMemberOwnership(ctx, did); err != nil {
		t.Fatalf("DeleteMemberOwnership: %v", err)
	}
	m, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember after delete: %v", err)
	}
	if m != nil {
		t.Errorf("GetMember = %+v, want nil after DeleteMemberOwnership", m)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM feedback_events WHERE message_id = 'mid-keep' AND member_did = 'anon:liz' AND recipient = 'anon:recip'`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Errorf("anonymized feedback_events row count = %d, want 1", n)
	}
	if n := countRows(t, s, "app_grants", "member_did", did); n != 0 {
		t.Errorf("app grants left after erasure: %d", n)
	}
	if n := countRows(t, s, "send_test_results", "receiver", "anon:receiver"); n != 1 {
		t.Errorf("anonymized send tests retained = %d, want 1", n)
	}
}
