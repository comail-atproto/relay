// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func testBounceStore(t *testing.T) *relaystore.Store {
	t.Helper()
	s, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	// Insert a test member for foreign key constraints
	if err := relaystoretest.InsertMember(context.Background(), s, &relaystore.Member{
		DID:         "did:plc:bounce-test",
		Status:      relaystore.StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	return s
}

func insertTestMessages(t *testing.T, s *relaystore.Store, did string, total, bounced int) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()

	for i := 0; i < total; i++ {
		status := relaystore.MsgSent
		smtpCode := 250
		if i < bounced {
			status = relaystore.MsgBounced
			smtpCode = 550
		}
		if _, err := s.InsertMessage(ctx, &relaystore.Message{
			MemberDID: did,
			FromAddr:  "test@example.com",
			ToAddr:    "user@gmail.com",
			MessageID: fmt.Sprintf("<test-%d@example.com>", i),
			Status:    status,
			SMTPCode:  smtpCode,
			CreatedAt: now.Add(-time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatalf("InsertMessage %d: %v", i, err)
		}
	}
}

// --- ParseVERPBounce ---

func TestParseVERPBounce(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantMem   string
		wantRecip string
		wantOK    bool
	}{
		{
			name:      "valid VERP address",
			input:     "bounces+abc123+def456@atmos.email",
			wantMem:   "abc123",
			wantRecip: "def456",
			wantOK:    true,
		},
		{
			name:      "valid with angle brackets",
			input:     "<bounces+abc123+def456@atmos.email>",
			wantMem:   "abc123",
			wantRecip: "def456",
			wantOK:    true,
		},
		{
			name:   "no bounces prefix",
			input:  "noreply+abc@atmos.email",
			wantOK: false,
		},
		{
			name:   "missing recipient hash",
			input:  "bounces+abc123@atmos.email",
			wantOK: false,
		},
		{
			name:   "empty member hash",
			input:  "bounces++def456@atmos.email",
			wantOK: false,
		},
		{
			name:   "empty recipient hash",
			input:  "bounces+abc123+@atmos.email",
			wantOK: false,
		},
		{
			name:   "no @ sign",
			input:  "bounces+abc123+def456",
			wantOK: false,
		},
		{
			name:   "empty string",
			input:  "",
			wantOK: false,
		},
		{
			name:      "hashes with plus in recipient",
			input:     "bounces+abc+def+extra@atmos.email",
			wantMem:   "abc",
			wantRecip: "def+extra",
			wantOK:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mem, recip, ok := ParseVERPBounce(tt.input)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if ok {
				if mem != tt.wantMem {
					t.Errorf("memberHash = %q, want %q", mem, tt.wantMem)
				}
				if recip != tt.wantRecip {
					t.Errorf("recipientHash = %q, want %q", recip, tt.wantRecip)
				}
			}
		})
	}
}

// --- GetBounceStats ---

func TestGetBounceStatsNoMessages(t *testing.T) {
	s := testBounceStore(t)
	bp := NewBounceProcessor(s, DefaultBounceConfig())

	stats, err := bp.GetBounceStats(context.Background(), "did:plc:bounce-test")
	if err != nil {
		t.Fatalf("GetBounceStats: %v", err)
	}
	if stats.TotalSent != 0 || stats.TotalBounced != 0 || stats.BounceRate != 0 {
		t.Errorf("expected zeros, got sent=%d bounced=%d rate=%.4f",
			stats.TotalSent, stats.TotalBounced, stats.BounceRate)
	}
}

func TestGetBounceStatsWithMessages(t *testing.T) {
	s := testBounceStore(t)
	bp := NewBounceProcessor(s, DefaultBounceConfig())

	// 20 sent, 3 bounced = 15% bounce rate
	insertTestMessages(t, s, "did:plc:bounce-test", 20, 3)

	stats, err := bp.GetBounceStats(context.Background(), "did:plc:bounce-test")
	if err != nil {
		t.Fatalf("GetBounceStats: %v", err)
	}
	if stats.TotalSent != 20 {
		t.Errorf("TotalSent = %d, want 20", stats.TotalSent)
	}
	if stats.TotalBounced != 3 {
		t.Errorf("TotalBounced = %d, want 3", stats.TotalBounced)
	}
	expectedRate := 3.0 / 20.0
	if stats.BounceRate != expectedRate {
		t.Errorf("BounceRate = %.4f, want %.4f", stats.BounceRate, expectedRate)
	}
}

// TestGetBounceStats_ExcludesTerminalSoftFailures pins #2194: exhausting
// retries makes a 4xx/transport failure terminal in the messages table, but
// it is still a soft failure and must not poison hard-bounce reputation.
func TestGetBounceStats_ExcludesTerminalSoftFailures(t *testing.T) {
	s := testBounceStore(t)
	bp := NewBounceProcessor(s, DefaultBounceConfig())
	ctx := context.Background()
	now := time.Now().UTC()

	for i, tc := range []struct {
		status string
		code   int
	}{
		{relaystore.MsgSent, 250},
		{relaystore.MsgBounced, 0},   // exhausted transport/DNS failure
		{relaystore.MsgBounced, 450}, // exhausted transient SMTP failure
		{relaystore.MsgBounced, 550}, // permanent SMTP failure
	} {
		if _, err := s.InsertMessage(ctx, &relaystore.Message{
			MemberDID: "did:plc:bounce-test",
			FromAddr:  "test@example.com",
			ToAddr:    "user@gmail.com",
			MessageID: fmt.Sprintf("<severity-%d@example.com>", i),
			Status:    tc.status,
			SMTPCode:  tc.code,
			CreatedAt: now,
		}); err != nil {
			t.Fatalf("InsertMessage %d: %v", i, err)
		}
	}

	stats, err := bp.GetBounceStats(ctx, "did:plc:bounce-test")
	if err != nil {
		t.Fatalf("GetBounceStats: %v", err)
	}
	if stats.TotalSent != 4 {
		t.Errorf("TotalSent = %d, want 4 terminal outcomes", stats.TotalSent)
	}
	if stats.TotalBounced != 1 {
		t.Errorf("TotalBounced = %d, want only the permanent 550", stats.TotalBounced)
	}
	if want := 1.0 / 4.0; stats.BounceRate != want {
		t.Errorf("BounceRate = %.4f, want %.4f", stats.BounceRate, want)
	}
}

// TestGetBounceStats_ExcludesTestSends pins chainlink #910: relay-originated
// test-sends that bounce must not count toward a member's bounce rate. A
// brand-new member whose only "send" is an onboarding diagnostic that hard-
// bounced previously showed a 100% bounce rate (1/1); only the minimum-sample
// guard kept them from auto-suspending on signup. With is_test isolation the
// bounce stats see zero traffic, so there is nothing to act on.
func TestGetBounceStats_ExcludesTestSends(t *testing.T) {
	s := testBounceStore(t)
	bp := NewBounceProcessor(s, DefaultBounceConfig())
	ctx := context.Background()
	did := "did:plc:bounce-test"
	now := time.Now().UTC()

	// 100 test-sends, every one bounced.
	for i := 0; i < 100; i++ {
		if _, err := s.InsertMessage(ctx, &relaystore.Message{
			MemberDID: did,
			FromAddr:  "test@example.com",
			ToAddr:    "seed@gmail.com",
			MessageID: fmt.Sprintf("<%d.test-send@atmos.email>", i),
			Status:    relaystore.MsgBounced,
			SMTPCode:  554,
			CreatedAt: now.Add(-time.Duration(i) * time.Minute),
			IsTest:    true,
		}); err != nil {
			t.Fatalf("InsertMessage %d: %v", i, err)
		}
	}

	stats, err := bp.GetBounceStats(ctx, did)
	if err != nil {
		t.Fatalf("GetBounceStats: %v", err)
	}
	if stats.TotalSent != 0 || stats.TotalBounced != 0 || stats.BounceRate != 0 {
		t.Errorf("test-send bounces leaked into reputation: sent=%d bounced=%d rate=%.4f, want all zero",
			stats.TotalSent, stats.TotalBounced, stats.BounceRate)
	}
}

// --- RecordBounce ---

func TestRecordBounceBelowMinimum(t *testing.T) {
	s := testBounceStore(t)
	cfg := DefaultBounceConfig()
	cfg.MinSendsForBounce = 20
	bp := NewBounceProcessor(s, cfg)

	// Only 5 messages — below minimum threshold
	insertTestMessages(t, s, "did:plc:bounce-test", 5, 3)

	action, err := bp.RecordBounce(context.Background(), "did:plc:bounce-test", "user@gmail.com", "550 bounce")
	if err != nil {
		t.Fatalf("RecordBounce: %v", err)
	}
	if action != "none" {
		t.Errorf("action = %q, want 'none' (below minimum)", action)
	}

	// Verify member is still active
	m, _ := s.GetMember(context.Background(), "did:plc:bounce-test")
	if m.Status != relaystore.StatusActive {
		t.Errorf("member status = %q, want 'active'", m.Status)
	}
}

func TestRecordBounceWarning(t *testing.T) {
	s := testBounceStore(t)
	cfg := BounceConfig{
		WarningBounceRate: 0.05,
		SuspendBounceRate: 0.10,
		MinSendsForBounce: 20,
		BounceWindowHours: 24,
	}
	bp := NewBounceProcessor(s, cfg)

	// 25 sent, 2 bounced = 8% bounce rate (above 5% warning, below 10% suspend)
	insertTestMessages(t, s, "did:plc:bounce-test", 25, 2)

	action, err := bp.RecordBounce(context.Background(), "did:plc:bounce-test", "user@gmail.com", "550 bounce")
	if err != nil {
		t.Fatalf("RecordBounce: %v", err)
	}
	if action != "warning" {
		t.Errorf("action = %q, want 'warning'", action)
	}

	// Member should still be active (warning, not suspended)
	m, _ := s.GetMember(context.Background(), "did:plc:bounce-test")
	if m.Status != relaystore.StatusActive {
		t.Errorf("member status = %q, want 'active' (warning only)", m.Status)
	}
}

func TestRecordBounceAutoSuspend(t *testing.T) {
	s := testBounceStore(t)
	cfg := BounceConfig{
		WarningBounceRate: 0.05,
		SuspendBounceRate: 0.10,
		MinSendsForBounce: 20,
		BounceWindowHours: 24,
	}
	bp := NewBounceProcessor(s, cfg)

	// 20 sent, 3 bounced = 15% bounce rate (above 10% suspend threshold)
	insertTestMessages(t, s, "did:plc:bounce-test", 20, 3)

	action, err := bp.RecordBounce(context.Background(), "did:plc:bounce-test", "user@gmail.com", "550 bounce")
	if err != nil {
		t.Fatalf("RecordBounce: %v", err)
	}
	if action != "suspended" {
		t.Errorf("action = %q, want 'suspended'", action)
	}

	// Member should be suspended in the store
	m, _ := s.GetMember(context.Background(), "did:plc:bounce-test")
	if m.Status != relaystore.StatusSuspended {
		t.Errorf("member status = %q, want 'suspended'", m.Status)
	}
	if m.SuspendReason == "" {
		t.Error("SuspendReason should be set")
	}
}

func TestRecordBounceNoAction(t *testing.T) {
	s := testBounceStore(t)
	cfg := BounceConfig{
		WarningBounceRate: 0.05,
		SuspendBounceRate: 0.10,
		MinSendsForBounce: 20,
		BounceWindowHours: 24,
	}
	bp := NewBounceProcessor(s, cfg)

	// 30 sent, 1 bounced = 3.3% bounce rate (below 5% warning)
	insertTestMessages(t, s, "did:plc:bounce-test", 30, 1)

	action, err := bp.RecordBounce(context.Background(), "did:plc:bounce-test", "user@gmail.com", "550 bounce")
	if err != nil {
		t.Fatalf("RecordBounce: %v", err)
	}
	if action != "none" {
		t.Errorf("action = %q, want 'none'", action)
	}
}

func TestRecordBounceExactThreshold(t *testing.T) {
	s := testBounceStore(t)
	cfg := BounceConfig{
		WarningBounceRate: 0.05,
		SuspendBounceRate: 0.10,
		MinSendsForBounce: 20,
		BounceWindowHours: 24,
	}
	bp := NewBounceProcessor(s, cfg)

	// 20 sent, 2 bounced = exactly 10% — should trigger suspend (>= threshold)
	insertTestMessages(t, s, "did:plc:bounce-test", 20, 2)

	action, err := bp.RecordBounce(context.Background(), "did:plc:bounce-test", "user@gmail.com", "550 bounce")
	if err != nil {
		t.Fatalf("RecordBounce: %v", err)
	}
	if action != "suspended" {
		t.Errorf("action = %q, want 'suspended' (exact 10%% threshold)", action)
	}
}

// --- Store: GetMessageCounts ---

func TestGetMessageCountsEmpty(t *testing.T) {
	s := testBounceStore(t)
	ctx := context.Background()

	sent, bounced, err := s.GetMessageCounts(ctx, "did:plc:bounce-test", time.Now().UTC().Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("GetMessageCounts: %v", err)
	}
	if sent != 0 || bounced != 0 {
		t.Errorf("expected zeros, got sent=%d bounced=%d", sent, bounced)
	}
}

func TestGetMessageCountsWithData(t *testing.T) {
	s := testBounceStore(t)
	ctx := context.Background()

	insertTestMessages(t, s, "did:plc:bounce-test", 10, 3)

	sent, bounced, err := s.GetMessageCounts(ctx, "did:plc:bounce-test", time.Now().UTC().Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("GetMessageCounts: %v", err)
	}
	if sent != 10 {
		t.Errorf("sent = %d, want 10", sent)
	}
	if bounced != 3 {
		t.Errorf("bounced = %d, want 3", bounced)
	}
}

func TestGetMessageCountsExcludesQueuedAndDeferred(t *testing.T) {
	s := testBounceStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Insert terminal messages: 5 sent, 2 bounced
	insertTestMessages(t, s, "did:plc:bounce-test", 7, 2)

	// Insert non-terminal messages (queued, deferred) — should be excluded
	for i, status := range []string{relaystore.MsgQueued, relaystore.MsgDeferred, relaystore.MsgQueued} {
		if _, err := s.InsertMessage(ctx, &relaystore.Message{
			MemberDID: "did:plc:bounce-test",
			FromAddr:  "test@example.com",
			ToAddr:    "user@gmail.com",
			MessageID: fmt.Sprintf("<queued-%d@example.com>", i),
			Status:    status,
			CreatedAt: now,
		}); err != nil {
			t.Fatalf("InsertMessage queued %d: %v", i, err)
		}
	}

	total, bounced, err := s.GetMessageCounts(ctx, "did:plc:bounce-test", now.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("GetMessageCounts: %v", err)
	}
	// Should only count the 7 terminal messages (5 sent + 2 bounced), not the 3 queued/deferred
	if total != 7 {
		t.Errorf("total = %d, want 7 (queued/deferred should be excluded)", total)
	}
	if bounced != 2 {
		t.Errorf("bounced = %d, want 2", bounced)
	}
}

// --- Store: InsertFeedbackEvent ---

func TestInsertFeedbackEvent(t *testing.T) {
	s := testBounceStore(t)
	ctx := context.Background()

	id, err := s.InsertFeedbackEvent(ctx, &relaystore.FeedbackEvent{
		MemberDID: "did:plc:bounce-test",
		EventType: "bounce_hard",
		MessageID: "<test@example.com>",
		Recipient: "user@gmail.com",
		Details:   "550 User not found",
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("InsertFeedbackEvent: %v", err)
	}
	if id < 1 {
		t.Errorf("id = %d, want >= 1", id)
	}
}

// --- DefaultBounceConfig ---

func TestDefaultBounceConfig(t *testing.T) {
	cfg := DefaultBounceConfig()
	if cfg.WarningBounceRate != 0.05 {
		t.Errorf("WarningBounceRate = %f, want 0.05", cfg.WarningBounceRate)
	}
	if cfg.SuspendBounceRate != 0.10 {
		t.Errorf("SuspendBounceRate = %f, want 0.10", cfg.SuspendBounceRate)
	}
	if cfg.MinSendsForBounce != 20 {
		t.Errorf("MinSendsForBounce = %d, want 20", cfg.MinSendsForBounce)
	}
	if cfg.BounceWindowHours != 24 {
		t.Errorf("BounceWindowHours = %d, want 24", cfg.BounceWindowHours)
	}
}

// TestRecordAddressFailure pins the boundary between "hard bounce" and
// "write a suppression row" (#542). Every 5xx feeds the member's bounce
// rate; only a failure that says the address is gone may touch the
// pool-wide suppression list, because that row holds for every category
// and an operator removal is the only way back.
func TestRecordAddressFailure(t *testing.T) {
	s := testBounceStore(t)
	bp := NewBounceProcessor(s, DefaultBounceConfig())
	ctx := context.Background()
	const did = "did:plc:bounce-test"

	// A policy block is a hard bounce and says nothing about the address.
	added, err := bp.RecordAddressFailure(ctx, did, "live@example.net", "5.7.1", "smtp; 550 5.7.1 Blocked by policy")
	if err != nil {
		t.Fatalf("RecordAddressFailure(5.7.1): %v", err)
	}
	if added {
		t.Fatal("5.7.1 wrote a suppression row; a policy block must not suppress a live address")
	}
	if sup, _ := s.IsSuppressed(ctx, did, "live@example.net"); sup {
		t.Fatal("live@example.net is suppressed after a policy block")
	}

	// An unknown user is gone. The address is normalized like every
	// other suppression write.
	added, err = bp.RecordAddressFailure(ctx, did, "Gone@Example.net", "5.1.1", "smtp; 550 5.1.1 User unknown")
	if err != nil {
		t.Fatalf("RecordAddressFailure(5.1.1): %v", err)
	}
	if !added {
		t.Fatal("5.1.1 did not report a new suppression row")
	}
	sups, err := s.ListSuppressions(ctx, did)
	if err != nil {
		t.Fatalf("ListSuppressions: %v", err)
	}
	if len(sups) != 1 {
		t.Fatalf("suppressions = %d, want 1", len(sups))
	}
	if sups[0].RecipientAddr != "gone@example.net" || sups[0].Source != relaystore.SuppressionSourceBounce {
		t.Errorf("suppression = %+v, want gone@example.net with source %q", sups[0], relaystore.SuppressionSourceBounce)
	}

	// A repeat bounce for the same address is not a new row.
	added, err = bp.RecordAddressFailure(ctx, did, "gone@example.net", "5.1.1", "")
	if err != nil {
		t.Fatalf("RecordAddressFailure(repeat): %v", err)
	}
	if added {
		t.Error("repeat bounce reported a new row")
	}

	// An address failure strengthens unsubscribe evidence so transactional
	// categories cannot bypass a known dead address.
	if err := s.InsertSuppression(ctx, did, "unsub@example.net", "list-unsubscribe-post"); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}
	if added, err = bp.RecordAddressFailure(ctx, did, "unsub@example.net", "5.1.1", ""); err != nil || !added {
		t.Errorf("bounce over an unsubscribe row: added=%v err=%v, want true/nil", added, err)
	}
	sups, _ = s.ListSuppressions(ctx, did)
	for _, sup := range sups {
		if sup.RecipientAddr == "unsub@example.net" && sup.Source != relaystore.SuppressionSourceBounce {
			t.Errorf("suppression source = %q, want bounce", sup.Source)
		}
	}

	// A DSN without a recipient has nothing to key a row on.
	if added, err = bp.RecordAddressFailure(ctx, did, "", "5.1.1", "smtp; 550 5.1.1 User unknown"); err != nil || added {
		t.Errorf("empty recipient: added=%v err=%v, want false/nil", added, err)
	}
}
