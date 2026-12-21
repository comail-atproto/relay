// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	return legacyPreparedTestStore(t, nil)
}

// insertTestMemberWithDomain is a test helper that creates both the DID-level
// member and a domain record. Most tests need both.
func insertTestMemberWithDomain(t *testing.T, s *Store, did, domain string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()

	if err := s.InsertMember(ctx, &Member{
		DID:         did,
		Status:      StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("InsertMember %s: %v", did, err)
	}

	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain:       domain,
		DID:          did,
		APIKeyHash:   []byte("hash"),
		DKIMRSAPriv:  []byte("rsa"),
		DKIMEdPriv:   []byte("ed"),
		DKIMSelector: "sel1",
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain %s: %v", domain, err)
	}
}

func TestNewCreatesSchema(t *testing.T) {
	s, err := newLegacyTestStore(t, ":memory:")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()

	// Verify tables exist by running queries against them.
	members, err := s.ListMembers(ctx)
	if err != nil {
		t.Fatalf("ListMembers on fresh DB: %v", err)
	}
	if len(members) != 0 {
		t.Errorf("expected 0 members, got %d", len(members))
	}
}

// --- Member CRUD ---

func TestMemberInsertAndGet(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	m := &Member{
		DID:         "did:plc:test123456789012345678",
		Status:      StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   time.Now().UTC().Truncate(time.Second),
		UpdatedAt:   time.Now().UTC().Truncate(time.Second),
	}

	if err := s.InsertMember(ctx, m); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	got, err := s.GetMember(ctx, m.DID)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if got == nil {
		t.Fatal("GetMember returned nil")
	}
	if got.DID != m.DID {
		t.Errorf("DID = %q, want %q", got.DID, m.DID)
	}
	if got.Status != StatusActive {
		t.Errorf("Status = %q, want %q", got.Status, StatusActive)
	}
	if got.HourlyLimit != 100 {
		t.Errorf("HourlyLimit = %d, want 100", got.HourlyLimit)
	}
	if got.DailyLimit != 1000 {
		t.Errorf("DailyLimit = %d, want 1000", got.DailyLimit)
	}
	if got.SendCount != 0 {
		t.Errorf("SendCount = %d, want 0", got.SendCount)
	}
}

func TestMemberGetNotFound(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	got, err := s.GetMember(ctx, "did:plc:nonexistent")
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for nonexistent member, got %+v", got)
	}
}

func TestMemberDuplicateInsert(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	m := &Member{
		DID:         "did:plc:duplicate",
		Status:      StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}

	if err := s.InsertMember(ctx, m); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	// Second insert with same DID should fail (PRIMARY KEY constraint)
	if err := s.InsertMember(ctx, m); err == nil {
		t.Fatal("expected error on duplicate insert, got nil")
	}
}

func TestMemberUpdateStatus(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	m := &Member{
		DID:         "did:plc:statustest",
		Status:      StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}
	if err := s.InsertMember(ctx, m); err != nil {
		t.Fatal(err)
	}

	// Suspend
	if err := s.UpdateMemberStatus(ctx, m.DID, StatusSuspended, "bounce rate too high"); err != nil {
		t.Fatalf("UpdateMemberStatus (suspend): %v", err)
	}
	got, _ := s.GetMember(ctx, m.DID)
	if got.Status != StatusSuspended {
		t.Errorf("Status = %q, want %q", got.Status, StatusSuspended)
	}
	if got.SuspendReason != "bounce rate too high" {
		t.Errorf("SuspendReason = %q, want %q", got.SuspendReason, "bounce rate too high")
	}

	// Reactivate
	if err := s.UpdateMemberStatus(ctx, m.DID, StatusActive, ""); err != nil {
		t.Fatalf("UpdateMemberStatus (reactivate): %v", err)
	}
	got, _ = s.GetMember(ctx, m.DID)
	if got.Status != StatusActive {
		t.Errorf("Status = %q, want %q", got.Status, StatusActive)
	}
	if got.SuspendReason != "" {
		t.Errorf("SuspendReason should be cleared, got %q", got.SuspendReason)
	}
}

func TestTransitionNoDomainToPending(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	t.Run("flips no_domain to pending", func(t *testing.T) {
		did := "did:plc:trans-nodomain"
		now := time.Now().UTC()
		if err := s.InsertMember(ctx, &Member{
			DID: did, Status: StatusNoDomain, HourlyLimit: 100, DailyLimit: 1000,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("InsertMember: %v", err)
		}
		ok, err := s.TransitionNoDomainToPending(ctx, did)
		if err != nil {
			t.Fatalf("TransitionNoDomainToPending: %v", err)
		}
		if !ok {
			t.Fatal("expected transitioned=true, got false")
		}
		got, _ := s.GetMember(ctx, did)
		if got.Status != StatusPending {
			t.Errorf("Status = %q, want %q", got.Status, StatusPending)
		}
	})

	t.Run("leaves active untouched (no admin gate for additional domains)", func(t *testing.T) {
		did := "did:plc:trans-active"
		now := time.Now().UTC()
		if err := s.InsertMember(ctx, &Member{
			DID: did, Status: StatusActive, HourlyLimit: 100, DailyLimit: 1000,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("InsertMember: %v", err)
		}
		ok, err := s.TransitionNoDomainToPending(ctx, did)
		if err != nil {
			t.Fatalf("TransitionNoDomainToPending: %v", err)
		}
		if ok {
			t.Fatal("expected transitioned=false on active member")
		}
		got, _ := s.GetMember(ctx, did)
		if got.Status != StatusActive {
			t.Errorf("Status = %q, want %q (must not stomp active members)", got.Status, StatusActive)
		}
	})

	t.Run("does not stomp pending (idempotent)", func(t *testing.T) {
		did := "did:plc:trans-pending"
		now := time.Now().UTC()
		if err := s.InsertMember(ctx, &Member{
			DID: did, Status: StatusPending, HourlyLimit: 100, DailyLimit: 1000,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("InsertMember: %v", err)
		}
		ok, err := s.TransitionNoDomainToPending(ctx, did)
		if err != nil {
			t.Fatalf("TransitionNoDomainToPending: %v", err)
		}
		if ok {
			t.Fatal("expected transitioned=false on already-pending member")
		}
	})

	t.Run("noop when DID not found", func(t *testing.T) {
		ok, err := s.TransitionNoDomainToPending(ctx, "did:plc:trans-missing")
		if err != nil {
			t.Fatalf("TransitionNoDomainToPending: %v", err)
		}
		if ok {
			t.Fatal("expected transitioned=false when DID has no row")
		}
	})
}

func TestMemberIncrementSendCount(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	m := &Member{
		DID:         "did:plc:sendcount",
		Status:      StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}
	if err := s.InsertMember(ctx, m); err != nil {
		t.Fatal(err)
	}

	if err := s.IncrementSendCount(ctx, m.DID); err != nil {
		t.Fatal(err)
	}
	if err := s.IncrementSendCount(ctx, m.DID); err != nil {
		t.Fatal(err)
	}

	got, _ := s.GetMember(ctx, m.DID)
	if got.SendCount != 2 {
		t.Errorf("SendCount = %d, want 2", got.SendCount)
	}
}

func TestListMembers(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	now := time.Now().UTC()
	for _, did := range []string{"did:plc:aaa", "did:plc:bbb"} {
		if err := s.InsertMember(ctx, &Member{
			DID:         did,
			Status:      StatusActive,
			HourlyLimit: 100,
			DailyLimit:  1000,
			CreatedAt:   now,
			UpdatedAt:   now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	members, err := s.ListMembers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 2 {
		t.Errorf("ListMembers returned %d, want 2", len(members))
	}
}

// --- Member Domains ---

func TestMemberDomainInsertAndGet(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// Insert member first (FK)
	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:domtest", Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	d := &MemberDomain{
		Domain:       "example.com",
		DID:          "did:plc:domtest",
		APIKeyHash:   []byte("bcrypt-hash"),
		DKIMRSAPriv:  []byte("rsa-key"),
		DKIMEdPriv:   []byte("ed-key"),
		DKIMSelector: "atmos20260406",
		CreatedAt:    now,
	}
	if err := s.InsertMemberDomain(ctx, d); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}

	got, err := s.GetMemberDomain(ctx, "example.com")
	if err != nil {
		t.Fatalf("GetMemberDomain: %v", err)
	}
	if got == nil {
		t.Fatal("GetMemberDomain returned nil")
	}
	if got.Domain != "example.com" {
		t.Errorf("Domain = %q, want %q", got.Domain, "example.com")
	}
	if got.DID != "did:plc:domtest" {
		t.Errorf("DID = %q, want %q", got.DID, "did:plc:domtest")
	}
	if got.DKIMSelector != "atmos20260406" {
		t.Errorf("DKIMSelector = %q, want %q", got.DKIMSelector, "atmos20260406")
	}
}

func TestMemberDomainNotFound(t *testing.T) {
	s := testStore(t)
	got, err := s.GetMemberDomain(context.Background(), "nope.com")
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Errorf("expected nil, got %+v", got)
	}
}

func TestMemberDomainDuplicateDomain(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:dupdom", "dup.example.com")

	// Second domain insert with same domain should fail (PRIMARY KEY)
	err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "dup.example.com", DID: "did:plc:dupdom",
		APIKeyHash: []byte("h"), DKIMRSAPriv: []byte("r"), DKIMEdPriv: []byte("e"),
		DKIMSelector: "s", CreatedAt: time.Now().UTC(),
	})
	if err == nil {
		t.Fatal("expected error on duplicate domain insert")
	}
}

func TestListMemberDomains(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Create member
	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:multi", Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	// Add two domains
	for _, domain := range []string{"alpha.com", "beta.com"} {
		if err := s.InsertMemberDomain(ctx, &MemberDomain{
			Domain: domain, DID: "did:plc:multi",
			APIKeyHash: []byte("h"), DKIMRSAPriv: []byte("r"), DKIMEdPriv: []byte("e"),
			DKIMSelector: "s", CreatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	domains, err := s.ListMemberDomains(ctx, "did:plc:multi")
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 2 {
		t.Errorf("ListMemberDomains returned %d, want 2", len(domains))
	}

	// Empty for unknown DID
	domains, err = s.ListMemberDomains(ctx, "did:plc:nonexistent")
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 0 {
		t.Errorf("expected 0 domains for unknown DID, got %d", len(domains))
	}
}

func TestGetMemberByDomain(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:domaintest", "mysite.com")

	member, domain, err := s.GetMemberByDomain(ctx, "mysite.com")
	if err != nil {
		t.Fatal(err)
	}
	if member == nil || domain == nil {
		t.Fatal("GetMemberByDomain returned nil")
	}
	if member.DID != "did:plc:domaintest" {
		t.Errorf("member DID = %q, want did:plc:domaintest", member.DID)
	}
	if domain.Domain != "mysite.com" {
		t.Errorf("domain = %q, want mysite.com", domain.Domain)
	}

	// Not found
	m, d, err := s.GetMemberByDomain(ctx, "nope.com")
	if err != nil {
		t.Fatal(err)
	}
	if m != nil || d != nil {
		t.Errorf("expected nils for unknown domain, got %+v, %+v", m, d)
	}
}

func TestGetMemberWithDomains(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Create member with two domains
	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:withdoms", Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"one.com", "two.com"} {
		if err := s.InsertMemberDomain(ctx, &MemberDomain{
			Domain: domain, DID: "did:plc:withdoms",
			APIKeyHash: []byte("h-" + domain), DKIMRSAPriv: []byte("r"), DKIMEdPriv: []byte("e"),
			DKIMSelector: "s", CreatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	member, domains, err := s.GetMemberWithDomains(ctx, "did:plc:withdoms")
	if err != nil {
		t.Fatal(err)
	}
	if member == nil {
		t.Fatal("GetMemberWithDomains returned nil member")
	}
	if len(domains) != 2 {
		t.Errorf("got %d domains, want 2", len(domains))
	}

	// Not found
	m, d, err := s.GetMemberWithDomains(ctx, "did:plc:nonexistent")
	if err != nil {
		t.Fatal(err)
	}
	if m != nil || d != nil {
		t.Errorf("expected nils for nonexistent DID")
	}
}

// --- Message Log ---

func TestMessageInsertAndQuery(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	// Need a member first (foreign key)
	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:msgtest", Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	msg := &Message{
		MemberDID: "did:plc:msgtest",
		FromAddr:  "noreply@example.com",
		ToAddr:    "user@gmail.com",
		MessageID: "<abc123@example.com>",
		Status:    MsgQueued,
		CreatedAt: time.Now().UTC().Truncate(time.Second),
	}

	id, err := s.InsertMessage(ctx, msg)
	if err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}
	if id < 1 {
		t.Errorf("id = %d, want >= 1", id)
	}

	// Update status
	if err := s.UpdateMessageStatus(ctx, id, MsgSent, 250); err != nil {
		t.Fatalf("UpdateMessageStatus: %v", err)
	}

	got, err := s.GetMessage(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != MsgSent {
		t.Errorf("Status = %q, want %q", got.Status, MsgSent)
	}
	if got.SMTPCode != 250 {
		t.Errorf("SMTPCode = %d, want 250", got.SMTPCode)
	}
	if got.DeliveredAt.IsZero() {
		t.Error("DeliveredAt should be set after marking as sent")
	}
}

func TestMessageByMessageID(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:midtest", Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	msgID := "<unique123@example.com>"
	if _, err := s.InsertMessage(ctx, &Message{
		MemberDID: "did:plc:midtest",
		FromAddr:  "a@example.com",
		ToAddr:    "b@gmail.com",
		MessageID: msgID,
		Status:    MsgQueued,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	got, err := s.GetMessageByMessageID(ctx, msgID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.MessageID != msgID {
		t.Errorf("GetMessageByMessageID = %v, want message with ID %q", got, msgID)
	}

	got, err = s.GetMessageByMessageID(ctx, "<notfound@x.com>")
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Errorf("expected nil for unknown message ID, got %+v", got)
	}
}

// --- Rate Counters ---

func TestRateCounterIncrementAndGet(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:ratetest"
	now := time.Now().UTC().Truncate(time.Hour)

	// First increment creates the counter
	if err := s.IncrementRateCounter(ctx, did, WindowHourly, now); err != nil {
		t.Fatalf("IncrementRateCounter: %v", err)
	}

	count, err := s.GetRateCount(ctx, did, WindowHourly, now)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Errorf("count = %d, want 1", count)
	}

	// Increment again
	if err := s.IncrementRateCounter(ctx, did, WindowHourly, now); err != nil {
		t.Fatal(err)
	}
	count, _ = s.GetRateCount(ctx, did, WindowHourly, now)
	if count != 2 {
		t.Errorf("count = %d, want 2", count)
	}

	// Different window type
	if err := s.IncrementRateCounter(ctx, did, WindowDaily, now); err != nil {
		t.Fatal(err)
	}
	dailyCount, _ := s.GetRateCount(ctx, did, WindowDaily, now)
	if dailyCount != 1 {
		t.Errorf("daily count = %d, want 1", dailyCount)
	}

	// Different time window
	nextHour := now.Add(time.Hour)
	count, _ = s.GetRateCount(ctx, did, WindowHourly, nextHour)
	if count != 0 {
		t.Errorf("next hour count = %d, want 0", count)
	}
}

func TestCleanupOldRateCounters(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:cleanup"
	old := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Hour)
	recent := time.Now().UTC().Truncate(time.Hour)

	if err := s.IncrementRateCounter(ctx, did, WindowHourly, old); err != nil {
		t.Fatal(err)
	}
	if err := s.IncrementRateCounter(ctx, did, WindowHourly, recent); err != nil {
		t.Fatal(err)
	}

	cutoff := time.Now().UTC().Add(-24 * time.Hour)
	deleted, err := s.CleanupOldRateCounters(ctx, cutoff)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Errorf("deleted = %d, want 1", deleted)
	}

	// Old counter gone
	count, _ := s.GetRateCount(ctx, did, WindowHourly, old)
	if count != 0 {
		t.Errorf("old counter still exists: %d", count)
	}

	// Recent counter preserved
	count, _ = s.GetRateCount(ctx, did, WindowHourly, recent)
	if count != 1 {
		t.Errorf("recent counter missing: %d", count)
	}
}

// --- Stats ---

func TestStats(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	stats, err := s.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Members != 0 || stats.Domains != 0 || stats.Messages != 0 {
		t.Errorf("empty stats = %+v, want zeros", stats)
	}

	insertTestMemberWithDomain(t, s, "did:plc:stats", "example.com")

	stats, _ = s.Stats(ctx)
	if stats.Members != 1 {
		t.Errorf("Members = %d, want 1", stats.Members)
	}
	if stats.Domains != 1 {
		t.Errorf("Domains = %d, want 1", stats.Domains)
	}
}

func TestPing(t *testing.T) {
	s := testStore(t)
	if err := s.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}

// --- Message Purge ---

func TestPurgeOldMessages(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	// Create a member for foreign key
	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:purgetest123456789012", Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	did := "did:plc:purgetest123456789012"
	now := time.Now().UTC()

	// Insert old messages (>30 days)
	for i := 0; i < 3; i++ {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did,
			FromAddr:  "a@purge.example.com",
			ToAddr:    "b@gmail.com",
			MessageID: "<old" + string(rune('0'+i)) + "@purge.example.com>",
			Status:    MsgSent,
			CreatedAt: now.Add(-45 * 24 * time.Hour), // 45 days ago
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Insert recent messages (<30 days)
	for i := 0; i < 2; i++ {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did,
			FromAddr:  "a@purge.example.com",
			ToAddr:    "b@gmail.com",
			MessageID: "<new" + string(rune('0'+i)) + "@purge.example.com>",
			Status:    MsgSent,
			CreatedAt: now.Add(-5 * 24 * time.Hour), // 5 days ago
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Insert a queued message that's old (should NOT be purged — still in flight)
	if _, err := s.InsertMessage(ctx, &Message{
		MemberDID: did,
		FromAddr:  "a@purge.example.com",
		ToAddr:    "c@gmail.com",
		MessageID: "<queued@purge.example.com>",
		Status:    MsgQueued,
		CreatedAt: now.Add(-45 * 24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// An old failed message is kept: it has no failure timestamp, so a
	// created_at cutoff could purge a delayed message that just failed.
	if _, err := s.InsertMessage(ctx, &Message{
		MemberDID: did,
		FromAddr:  "a@purge.example.com",
		ToAddr:    "d@gmail.com",
		MessageID: "<failed@purge.example.com>",
		Status:    MsgFailed,
		CreatedAt: now.Add(-45 * 24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Purge messages older than 30 days (only sent/bounced, as on main).
	cutoff := now.Add(-30 * 24 * time.Hour)
	deleted, err := s.PurgeOldMessages(ctx, cutoff)
	if err != nil {
		t.Fatalf("PurgeOldMessages: %v", err)
	}
	if deleted != 3 {
		t.Errorf("deleted = %d, want 3 (only old sent messages)", deleted)
	}

	// Verify: 2 recent + 1 queued + 1 failed remain
	stats, _ := s.Stats(ctx)
	if stats.Messages != 4 {
		t.Errorf("remaining messages = %d, want 4", stats.Messages)
	}
}

func TestPurgeOldMessagesKeepsNewlyFailedDelayedMessage(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:purgefailed12345678901"
	if err := s.InsertMember(ctx, &Member{
		DID: did, Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	// A delayed message created 45 days ago fails just now. The purge
	// cutoff is based on created_at, so purging failed rows would delete
	// it before delivery handling reads it for its member webhook.
	id, err := s.InsertMessage(ctx, &Message{
		MemberDID: did,
		FromAddr:  "a@purge.example.com",
		ToAddr:    "b@gmail.com",
		MessageID: "<delayed-failed@purge.example.com>",
		Status:    MsgQueued,
		CreatedAt: now.Add(-45 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateMessageStatus(ctx, id, MsgFailed, 550); err != nil {
		t.Fatal(err)
	}
	deleted, err := s.PurgeOldMessages(ctx, now.Add(-30*24*time.Hour))
	if err != nil {
		t.Fatalf("PurgeOldMessages: %v", err)
	}
	if deleted != 0 {
		t.Fatalf("deleted = %d, want 0: newly failed message must survive the purge", deleted)
	}
	msg, err := s.GetMessage(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if msg == nil || msg.Status != MsgFailed || msg.MessageID != "<delayed-failed@purge.example.com>" {
		t.Fatalf("message after purge = %+v, want the failed row intact", msg)
	}
}

func TestPurgeOldMessagesEmpty(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	deleted, err := s.PurgeOldMessages(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("PurgeOldMessages on empty DB: %v", err)
	}
	if deleted != 0 {
		t.Errorf("deleted = %d, want 0", deleted)
	}
}

// --- Suppressions ---

func TestSuppressions_InsertAndCheck(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:member1"
	// Not suppressed initially.
	ok, err := s.IsSuppressed(ctx, did, "user@example.com")
	if err != nil {
		t.Fatalf("IsSuppressed empty: %v", err)
	}
	if ok {
		t.Error("expected IsSuppressed=false on empty store")
	}

	if err := s.InsertSuppression(ctx, did, "user@example.com", "list-unsubscribe-post"); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}

	ok, err = s.IsSuppressed(ctx, did, "user@example.com")
	if err != nil {
		t.Fatalf("IsSuppressed after insert: %v", err)
	}
	if !ok {
		t.Error("expected IsSuppressed=true after insert")
	}
}

func TestSuppressions_CaseInsensitiveRecipient(t *testing.T) {
	// RFC 5321 §2.4: the local-part is technically case-sensitive but
	// conventionally treated case-insensitively. Unsubscribe links must
	// work regardless of recipient-address case used on the other side.
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:member1"
	if err := s.InsertSuppression(ctx, did, "User@Example.COM", "web"); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}

	// Look up with different casings — all should match.
	for _, r := range []string{"user@example.com", "USER@EXAMPLE.COM", "user@Example.com"} {
		ok, err := s.IsSuppressed(ctx, did, r)
		if err != nil {
			t.Fatalf("IsSuppressed %q: %v", r, err)
		}
		if !ok {
			t.Errorf("expected IsSuppressed=true for %q", r)
		}
	}
}

func TestSuppressions_IdempotentInsert(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:member1"
	// Re-clicking the unsubscribe link must not error.
	for i := 0; i < 3; i++ {
		if err := s.InsertSuppression(ctx, did, "user@example.com", "post"); err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
	}
	entries, err := s.ListSuppressions(ctx, did)
	if err != nil {
		t.Fatalf("ListSuppressions: %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("expected 1 suppression after idempotent re-insert, got %d", len(entries))
	}
}

func TestSuppressions_IsolatedPerMember(t *testing.T) {
	// User unsubscribing from member A must NOT block mail from member B.
	s := testStore(t)
	ctx := context.Background()

	if err := s.InsertSuppression(ctx, "did:plc:memberA", "user@example.com", "post"); err != nil {
		t.Fatalf("InsertSuppression A: %v", err)
	}

	supA, _ := s.IsSuppressed(ctx, "did:plc:memberA", "user@example.com")
	supB, _ := s.IsSuppressed(ctx, "did:plc:memberB", "user@example.com")
	if !supA {
		t.Error("member A should be suppressed")
	}
	if supB {
		t.Error("member B should NOT be suppressed by an unsubscribe from member A")
	}
}

func TestSuppressions_ListReturnsMostRecentFirst(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:member1"
	// Insert multiple with small delays so created_at differs.
	recipients := []string{"c@example.com", "a@example.com", "b@example.com"}
	for _, r := range recipients {
		if err := s.InsertSuppression(ctx, did, r, "post"); err != nil {
			t.Fatalf("insert %s: %v", r, err)
		}
		time.Sleep(1100 * time.Millisecond) // RFC3339 granularity is 1s
	}

	entries, err := s.ListSuppressions(ctx, did)
	if err != nil {
		t.Fatalf("ListSuppressions: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(entries))
	}
	if entries[0].RecipientAddr != "b@example.com" {
		t.Errorf("newest first: expected b@example.com at index 0, got %q", entries[0].RecipientAddr)
	}
	if entries[2].RecipientAddr != "c@example.com" {
		t.Errorf("oldest last: expected c@example.com at index 2, got %q", entries[2].RecipientAddr)
	}
}

// --- forward_to ---

func TestForwardTo_SetAndRead(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	insertTestMemberWithDomain(t, s, "did:plc:member1", "comail.org")

	// Default empty after enrollment.
	d, err := s.GetMemberDomain(ctx, "comail.org")
	if err != nil {
		t.Fatalf("GetMemberDomain: %v", err)
	}
	if d == nil || d.ForwardTo != "" {
		t.Errorf("default forward_to should be empty, got %q", d.ForwardTo)
	}

	// Set + read back.
	if err := s.SetForwardTo(ctx, "comail.org", "real@gmail.com"); err != nil {
		t.Fatalf("SetForwardTo: %v", err)
	}
	d, err = s.GetMemberDomain(ctx, "comail.org")
	if err != nil {
		t.Fatalf("GetMemberDomain after set: %v", err)
	}
	if d.ForwardTo != "real@gmail.com" {
		t.Errorf("expected forward_to=real@gmail.com, got %q", d.ForwardTo)
	}

	// Clear by setting empty.
	if err := s.SetForwardTo(ctx, "comail.org", ""); err != nil {
		t.Fatalf("SetForwardTo empty: %v", err)
	}
	d, _ = s.GetMemberDomain(ctx, "comail.org")
	if d.ForwardTo != "" {
		t.Errorf("expected empty forward_to after clear, got %q", d.ForwardTo)
	}
}

func TestForwardTo_ErrorsOnUnknownDomain(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.SetForwardTo(ctx, "not-a-real-domain.example", "someone@gmail.com"); err == nil {
		t.Error("expected error when setting forward_to on unregistered domain")
	}
}

func TestForwardTo_GetMemberByDomainIncludesForwardTo(t *testing.T) {
	// The SMTP auth path uses GetMemberByDomain and needs forward_to in
	// the returned record so /admin/self/status can show it. This test
	// pins that the SELECT stays in sync after schema additions.
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:member1", "comail.org")
	_ = s.SetForwardTo(ctx, "comail.org", "real@gmail.com")

	_, d, err := s.GetMemberByDomain(ctx, "comail.org")
	if err != nil || d == nil {
		t.Fatalf("GetMemberByDomain: %v", err)
	}
	if d.ForwardTo != "real@gmail.com" {
		t.Errorf("GetMemberByDomain should return forward_to, got %q", d.ForwardTo)
	}
}

func TestSuppressions_Delete(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:member1"
	if err := s.InsertSuppression(ctx, did, "user@example.com", "post"); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}

	if err := s.DeleteSuppression(ctx, did, "user@example.com"); err != nil {
		t.Fatalf("DeleteSuppression: %v", err)
	}

	ok, _ := s.IsSuppressed(ctx, did, "user@example.com")
	if ok {
		t.Error("expected IsSuppressed=false after delete")
	}

	// Delete on missing row is not an error.
	if err := s.DeleteSuppression(ctx, did, "nobody@example.com"); err != nil {
		t.Errorf("DeleteSuppression on missing row should be no-op, got: %v", err)
	}
}

// --- GetSendCountSince (sub-hour velocity) ---

func TestGetSendCountSince_CountsOnlyRecent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:velocity"
	insertTestMemberWithDomain(t, s, did, "v.example.com")

	// Insert 5 messages: 3 recent (within last minute), 2 old (30 min ago).
	now := time.Now().UTC()
	for _, age := range []time.Duration{10 * time.Second, 20 * time.Second, 30 * time.Second, 30 * time.Minute, 45 * time.Minute} {
		_, err := s.InsertMessage(ctx, &Message{
			MemberDID: did,
			FromAddr:  "from@v.example.com",
			ToAddr:    "to@other.com",
			MessageID: "<m>",
			Status:    MsgQueued,
			CreatedAt: now.Add(-age),
		})
		if err != nil {
			t.Fatalf("insert: %v", err)
		}
	}

	// Window = last minute → 3
	n, err := s.GetSendCountSince(ctx, did, now.Add(-time.Minute))
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 3 {
		t.Errorf("expected 3 sends in last minute, got %d", n)
	}

	// Window = last hour → 5
	n, err = s.GetSendCountSince(ctx, did, now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 5 {
		t.Errorf("expected 5 sends in last hour, got %d", n)
	}

	// Window = last second → 0 (all inserts are older)
	n, err = s.GetSendCountSince(ctx, did, now.Add(-time.Millisecond))
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Errorf("expected 0 sends in last ms, got %d", n)
	}
}

func TestGetSendCountSince_CountsAllStatusesNotJustSent(t *testing.T) {
	// Sub-hour velocity is about submission rate, not delivery rate — a
	// compromised account firing queued messages should trip burst rules
	// even before the first delivery completes.
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:velocity2"
	insertTestMemberWithDomain(t, s, did, "v2.example.com")

	now := time.Now().UTC()
	for _, status := range []string{MsgQueued, MsgSent, MsgBounced, MsgDeferred} {
		_, err := s.InsertMessage(ctx, &Message{
			MemberDID: did,
			FromAddr:  "from@v2.example.com",
			ToAddr:    "to@other.com",
			MessageID: "<m>",
			Status:    status,
			CreatedAt: now.Add(-5 * time.Second),
		})
		if err != nil {
			t.Fatalf("insert %s: %v", status, err)
		}
	}

	n, err := s.GetSendCountSince(ctx, did, now.Add(-time.Minute))
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 4 {
		t.Errorf("expected all 4 statuses counted, got %d", n)
	}
}

// --- GetUniqueRecipientDomainsSince (spray detection) ---

func TestGetUniqueRecipientDomains_CountsDistinctDomains(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:spray"
	insertTestMemberWithDomain(t, s, did, "spray.example.com")

	now := time.Now().UTC()
	// 5 messages to gmail.com, 3 to yahoo.com, 2 to proton.me → 3 unique
	recipients := []string{
		"a@gmail.com", "b@gmail.com", "c@gmail.com", "d@gmail.com", "e@gmail.com",
		"a@yahoo.com", "b@yahoo.com", "c@yahoo.com",
		"a@proton.me", "b@proton.me",
	}
	for _, r := range recipients {
		_, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "x@spray.example.com", ToAddr: r,
			MessageID: "<m>", Status: MsgQueued, CreatedAt: now.Add(-30 * time.Second),
		})
		if err != nil {
			t.Fatalf("insert %s: %v", r, err)
		}
	}

	n, err := s.GetUniqueRecipientDomainsSince(ctx, did, now.Add(-time.Minute))
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 3 {
		t.Errorf("expected 3 unique domains, got %d", n)
	}
}

func TestGetUniqueRecipientDomains_CaseInsensitive(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:caseinsens"
	insertTestMemberWithDomain(t, s, did, "case.example.com")

	now := time.Now().UTC()
	// Gmail.COM and gmail.com should count as the same domain.
	for _, r := range []string{"a@Gmail.COM", "b@gmail.com", "c@GMAIL.COM"} {
		_, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "x@case.example.com", ToAddr: r,
			MessageID: "<m>", Status: MsgQueued, CreatedAt: now,
		})
		if err != nil {
			t.Fatalf("insert: %v", err)
		}
	}

	n, _ := s.GetUniqueRecipientDomainsSince(ctx, did, now.Add(-time.Minute))
	if n != 1 {
		t.Errorf("case-insensitive domain match: got %d, want 1", n)
	}
}

func TestGetUniqueRecipientDomains_WindowRespected(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:windowtest"
	insertTestMemberWithDomain(t, s, did, "w.example.com")

	now := time.Now().UTC()
	// 2 recent (distinct), 3 old (distinct). Window should filter out the old.
	recent := []string{"a@recent1.com", "b@recent2.com"}
	old := []string{"a@old1.com", "b@old2.com", "c@old3.com"}
	for _, r := range recent {
		_, _ = s.InsertMessage(ctx, &Message{MemberDID: did, FromAddr: "x@w.example.com", ToAddr: r, MessageID: "<m>", Status: MsgQueued, CreatedAt: now.Add(-5 * time.Second)})
	}
	for _, r := range old {
		_, _ = s.InsertMessage(ctx, &Message{MemberDID: did, FromAddr: "x@w.example.com", ToAddr: r, MessageID: "<m>", Status: MsgQueued, CreatedAt: now.Add(-2 * time.Hour)})
	}

	// Last minute — only recent ones
	n, _ := s.GetUniqueRecipientDomainsSince(ctx, did, now.Add(-time.Minute))
	if n != 2 {
		t.Errorf("window=1min: got %d, want 2", n)
	}
	// Last 3 hours — all 5 unique
	n, _ = s.GetUniqueRecipientDomainsSince(ctx, did, now.Add(-3*time.Hour))
	if n != 5 {
		t.Errorf("window=3h: got %d, want 5", n)
	}
}

func TestGetSendCountSince_MemberIsolation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:a", "a.example.com")
	insertTestMemberWithDomain(t, s, "did:plc:b", "b.example.com")

	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		_, _ = s.InsertMessage(ctx, &Message{MemberDID: "did:plc:a", FromAddr: "x@a.example.com", ToAddr: "y@z.com", MessageID: "<m>", Status: MsgQueued, CreatedAt: now})
	}
	for i := 0; i < 7; i++ {
		_, _ = s.InsertMessage(ctx, &Message{MemberDID: "did:plc:b", FromAddr: "x@b.example.com", ToAddr: "y@z.com", MessageID: "<m>", Status: MsgQueued, CreatedAt: now})
	}

	a, _ := s.GetSendCountSince(ctx, "did:plc:a", now.Add(-time.Minute))
	b, _ := s.GetSendCountSince(ctx, "did:plc:b", now.Add(-time.Minute))
	if a != 3 {
		t.Errorf("a got %d, want 3", a)
	}
	if b != 7 {
		t.Errorf("b got %d, want 7", b)
	}
}

// --- Content spray detection ---

func TestGetSameContentRecipients_CountsDistinct(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:contentspray"
	insertTestMemberWithDomain(t, s, did, "spray.example.com")

	now := time.Now().UTC()
	fp := "deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678"
	recipients := []string{"a@gmail.com", "b@gmail.com", "c@yahoo.com", "d@proton.me"}
	for _, r := range recipients {
		_, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "x@spray.example.com", ToAddr: r,
			MessageID: "<m>", Status: MsgQueued, CreatedAt: now,
			ContentFingerprint: fp,
		})
		if err != nil {
			t.Fatalf("insert: %v", err)
		}
	}

	n, err := s.GetSameContentRecipientsSince(ctx, did, fp, now.Add(-time.Minute))
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 4 {
		t.Errorf("expected 4 unique recipients, got %d", n)
	}
}

func TestGetSameContentRecipients_DifferentFingerprintIsolated(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:fpiso"
	insertTestMemberWithDomain(t, s, did, "iso.example.com")

	now := time.Now().UTC()
	fp1 := "aaaa" + "0000000000000000000000000000000000000000000000000000000000000000"[:60]
	fp2 := "bbbb" + "0000000000000000000000000000000000000000000000000000000000000000"[:60]
	for _, r := range []string{"a@x.com", "b@x.com", "c@x.com"} {
		_, _ = s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "x@iso.example.com", ToAddr: r,
			MessageID: "<m>", Status: MsgQueued, CreatedAt: now,
			ContentFingerprint: fp1,
		})
	}
	_, _ = s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "x@iso.example.com", ToAddr: "d@x.com",
		MessageID: "<m>", Status: MsgQueued, CreatedAt: now,
		ContentFingerprint: fp2,
	})

	n, _ := s.GetSameContentRecipientsSince(ctx, did, fp1, now.Add(-time.Minute))
	if n != 3 {
		t.Errorf("fp1: expected 3, got %d", n)
	}
	n, _ = s.GetSameContentRecipientsSince(ctx, did, fp2, now.Add(-time.Minute))
	if n != 1 {
		t.Errorf("fp2: expected 1, got %d", n)
	}
}

func TestGetSameContentRecipients_WindowRespected(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:fpwin"
	insertTestMemberWithDomain(t, s, did, "win.example.com")

	now := time.Now().UTC()
	fp := "cccc" + "0000000000000000000000000000000000000000000000000000000000000000"[:60]
	// Old message (2 hours ago) — outside window
	_, _ = s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "x@win.example.com", ToAddr: "old@x.com",
		MessageID: "<m>", Status: MsgQueued, CreatedAt: now.Add(-2 * time.Hour),
		ContentFingerprint: fp,
	})
	// Recent message — inside window
	_, _ = s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "x@win.example.com", ToAddr: "new@x.com",
		MessageID: "<m>", Status: MsgQueued, CreatedAt: now,
		ContentFingerprint: fp,
	})

	n, _ := s.GetSameContentRecipientsSince(ctx, did, fp, now.Add(-time.Hour))
	if n != 1 {
		t.Errorf("expected 1 (only recent), got %d", n)
	}
}

func TestGetSameContentRecipients_EmptyFingerprintReturnsZero(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	n, err := s.GetSameContentRecipientsSince(ctx, "did:plc:any", "", time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != 0 {
		t.Errorf("empty fingerprint should return 0, got %d", n)
	}
}

func TestGetSameContentRecipients_CaseInsensitiveRecipients(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:fpcase"
	insertTestMemberWithDomain(t, s, did, "case.example.com")

	now := time.Now().UTC()
	fp := "dddd" + "0000000000000000000000000000000000000000000000000000000000000000"[:60]
	for _, r := range []string{"Alice@Gmail.COM", "alice@gmail.com", "ALICE@GMAIL.COM"} {
		_, _ = s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "x@case.example.com", ToAddr: r,
			MessageID: "<m>", Status: MsgQueued, CreatedAt: now,
			ContentFingerprint: fp,
		})
	}

	n, _ := s.GetSameContentRecipientsSince(ctx, did, fp, now.Add(-time.Minute))
	if n != 1 {
		t.Errorf("case-insensitive: expected 1 distinct recipient, got %d", n)
	}
}

// --- Pending enrollments (DNS TXT verification) ---
//
// The self-service wizard issues a random token, stores it alongside the
// prospective DID+domain, and waits for the user to publish a matching TXT
// record. The store owns persistence + expiry; the DNS-side verification is
// in internal/enroll. These tests pin the CRUD contract.

func TestPendingEnrollments_CreateAndGet(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	p := &PendingEnrollment{
		Token:     "tok-aaaa-bbbb-cccc",
		DID:       "did:plc:pend123456789012345678",
		Domain:    "pending.example.com",
		CreatedAt: now,
		ExpiresAt: now.Add(24 * time.Hour),
	}
	if err := s.CreatePendingEnrollment(ctx, p); err != nil {
		t.Fatalf("CreatePendingEnrollment: %v", err)
	}

	got, err := s.GetPendingEnrollment(ctx, p.Token)
	if err != nil {
		t.Fatalf("GetPendingEnrollment: %v", err)
	}
	if got == nil {
		t.Fatal("expected pending enrollment, got nil")
	}
	if got.DID != p.DID {
		t.Errorf("DID = %q, want %q", got.DID, p.DID)
	}
	if got.Domain != p.Domain {
		t.Errorf("Domain = %q, want %q", got.Domain, p.Domain)
	}
	if !got.ExpiresAt.Equal(p.ExpiresAt) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, p.ExpiresAt)
	}
}

func TestPendingEnrollments_GetMissingReturnsNil(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	got, err := s.GetPendingEnrollment(ctx, "no-such-token")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("got %+v, want nil for missing token", got)
	}
}

func TestPendingEnrollments_Delete(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	p := &PendingEnrollment{
		Token:     "tok-delete",
		DID:       "did:plc:delete1234567890123456",
		Domain:    "delete.example.com",
		CreatedAt: now,
		ExpiresAt: now.Add(24 * time.Hour),
	}
	if err := s.CreatePendingEnrollment(ctx, p); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.DeletePendingEnrollment(ctx, p.Token); err != nil {
		t.Fatalf("delete: %v", err)
	}
	got, err := s.GetPendingEnrollment(ctx, p.Token)
	if err != nil {
		t.Fatalf("get after delete: %v", err)
	}
	if got != nil {
		t.Errorf("pending enrollment not deleted: %+v", got)
	}
}

func TestPendingEnrollments_UniquePerDomain(t *testing.T) {
	// Only one pending enrollment per domain at a time. Second create on
	// the same domain must replace the first — otherwise a stale token
	// could block a user who's re-running the wizard with a fresh one.
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	first := &PendingEnrollment{
		Token:     "tok-first",
		DID:       "did:plc:firstaaaaaaaaaaaaaaaa",
		Domain:    "dupe.example.com",
		CreatedAt: now,
		ExpiresAt: now.Add(24 * time.Hour),
	}
	if err := s.CreatePendingEnrollment(ctx, first); err != nil {
		t.Fatalf("first create: %v", err)
	}

	second := &PendingEnrollment{
		Token:     "tok-second",
		DID:       "did:plc:secondaaaaaaaaaaaaaaa",
		Domain:    "dupe.example.com",
		CreatedAt: now.Add(time.Minute),
		ExpiresAt: now.Add(24*time.Hour + time.Minute),
	}
	if err := s.CreatePendingEnrollment(ctx, second); err != nil {
		t.Fatalf("second create (should replace first): %v", err)
	}

	// First token should no longer resolve.
	got1, _ := s.GetPendingEnrollment(ctx, first.Token)
	if got1 != nil {
		t.Errorf("first token still resolves after second create: %+v", got1)
	}
	// Second token should resolve and own the domain.
	got2, err := s.GetPendingEnrollment(ctx, second.Token)
	if err != nil || got2 == nil {
		t.Fatalf("second token should resolve: got=%+v err=%v", got2, err)
	}
	if got2.Domain != "dupe.example.com" {
		t.Errorf("Domain = %q, want dupe.example.com", got2.Domain)
	}
}

func TestPendingEnrollments_ListActiveByDID(t *testing.T) {
	// /account shows in-flight enrollments so a user
	// who abandoned the wizard can resume or cancel. The list must be
	// scoped to the caller's DID and exclude expired rows.
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	alice := "did:plc:alicaaaaaaaaaaaaaaaaaaa"
	bob := "did:plc:bobbbbbbbbbbbbbbbbbbbbb"

	rows := []*PendingEnrollment{
		{Token: "a1", DID: alice, Domain: "one.example.com", CreatedAt: now.Add(-30 * time.Minute), ExpiresAt: now.Add(1 * time.Hour)},
		{Token: "a2", DID: alice, Domain: "two.example.com", CreatedAt: now.Add(-10 * time.Minute), ExpiresAt: now.Add(1 * time.Hour)},
		{Token: "a-stale", DID: alice, Domain: "stale.example.com", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Minute)},
		{Token: "b1", DID: bob, Domain: "bob.example.com", CreatedAt: now, ExpiresAt: now.Add(1 * time.Hour)},
	}
	for _, p := range rows {
		if err := s.CreatePendingEnrollment(ctx, p); err != nil {
			t.Fatalf("create %q: %v", p.Token, err)
		}
	}

	got, err := s.ListActivePendingEnrollmentsByDID(ctx, alice)
	if err != nil {
		t.Fatalf("ListActivePendingEnrollmentsByDID: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("len=%d want 2 (alice has two non-expired); got=%+v", len(got), got)
	}
	// Most-recent-first (created_at DESC).
	if got[0].Domain != "two.example.com" || got[1].Domain != "one.example.com" {
		t.Errorf("order wrong: [0]=%s [1]=%s — want two then one", got[0].Domain, got[1].Domain)
	}
	for _, p := range got {
		if p.DID != alice {
			t.Errorf("leaked DID: %s", p.DID)
		}
		if p.Domain == "stale.example.com" {
			t.Errorf("expired row surfaced")
		}
	}
}

func TestPendingEnrollments_DeleteByDIDDomain(t *testing.T) {
	// The cancel endpoint deletes a pending enrollment by
	// (did, domain). The DID gate is the auth: a session for one DID
	// must not be able to cancel another DID's enrollment.
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	alice := "did:plc:alicaaaaaaaaaaaaaaaaaaa"
	bob := "did:plc:bobbbbbbbbbbbbbbbbbbbbb"

	aliceRow := &PendingEnrollment{Token: "ax", DID: alice, Domain: "shared.example.com", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := s.CreatePendingEnrollment(ctx, aliceRow); err != nil {
		t.Fatalf("create alice: %v", err)
	}

	// Bob tries to cancel alice's domain — no rows match (different DID),
	// so the operation is a no-op rather than a cross-tenant delete.
	n, err := s.DeletePendingEnrollmentByDIDDomain(ctx, bob, "shared.example.com")
	if err != nil {
		t.Fatalf("bob delete: %v", err)
	}
	if n != 0 {
		t.Errorf("bob deleted %d rows for alice's domain; want 0", n)
	}
	// Alice's row still resolves by token.
	got, _ := s.GetPendingEnrollment(ctx, aliceRow.Token)
	if got == nil {
		t.Fatal("alice's row vanished after bob's attempted delete")
	}

	// Alice's own cancel works.
	n, err = s.DeletePendingEnrollmentByDIDDomain(ctx, alice, "shared.example.com")
	if err != nil {
		t.Fatalf("alice delete: %v", err)
	}
	if n != 1 {
		t.Errorf("alice delete affected %d rows; want 1", n)
	}
	got, _ = s.GetPendingEnrollment(ctx, aliceRow.Token)
	if got != nil {
		t.Errorf("row still resolves after delete: %+v", got)
	}

	// Idempotent — second cancel returns 0 without error.
	n, err = s.DeletePendingEnrollmentByDIDDomain(ctx, alice, "shared.example.com")
	if err != nil {
		t.Fatalf("second cancel error: %v", err)
	}
	if n != 0 {
		t.Errorf("second cancel n=%d want 0", n)
	}
}

func TestPendingEnrollments_CleanExpired(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	fresh := &PendingEnrollment{
		Token:     "fresh",
		DID:       "did:plc:freshaaaaaaaaaaaaaaaa",
		Domain:    "fresh.example.com",
		CreatedAt: now,
		ExpiresAt: now.Add(1 * time.Hour),
	}
	stale := &PendingEnrollment{
		Token:     "stale",
		DID:       "did:plc:stalebbbbbbbbbbbbbbbb",
		Domain:    "stale.example.com",
		CreatedAt: now.Add(-48 * time.Hour),
		ExpiresAt: now.Add(-24 * time.Hour),
	}
	if err := s.CreatePendingEnrollment(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePendingEnrollment(ctx, stale); err != nil {
		t.Fatal(err)
	}

	n, err := s.CleanExpiredPendingEnrollments(ctx, now)
	if err != nil {
		t.Fatalf("CleanExpired: %v", err)
	}
	if n != 1 {
		t.Errorf("cleaned = %d, want 1", n)
	}

	// Fresh still present.
	if got, _ := s.GetPendingEnrollment(ctx, "fresh"); got == nil {
		t.Error("fresh token should still exist")
	}
	// Stale removed.
	if got, _ := s.GetPendingEnrollment(ctx, "stale"); got != nil {
		t.Error("stale token should have been removed")
	}
}

// --- members.did_verified column ---
//
// The new column marks whether the DID's ownership has been cryptographically
// proven (vs only the domain being proven via DNS TXT). All enrollments
// start at false; the atproto OAuth ownership flow flips this to true.

func TestEnrollMember_PersistsDIDVerifiedDefault(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	m := &Member{
		DID:         "did:plc:unverifiedaaaaaaaaaa",
		Status:      StatusPending,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   now,
		UpdatedAt:   now,
		// DIDVerified left false — the self-service default.
	}
	d := &MemberDomain{
		Domain:       "unverified.example.com",
		DID:          m.DID,
		APIKeyHash:   []byte("h"),
		DKIMRSAPriv:  []byte("r"),
		DKIMEdPriv:   []byte("e"),
		DKIMSelector: "sel",
		CreatedAt:    now,
	}
	if err := s.EnrollMember(ctx, m, d); err != nil {
		t.Fatalf("EnrollMember: %v", err)
	}

	got, err := s.GetMember(ctx, m.DID)
	if err != nil || got == nil {
		t.Fatalf("GetMember: %v", err)
	}
	if got.DIDVerified {
		t.Error("DIDVerified should default to false for self-service enrollment")
	}
}

func TestEnrollMember_PersistsDIDVerifiedTrue(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	m := &Member{
		DID:         "did:plc:verifiedaaaaaaaaaaaaa",
		Status:      StatusActive,
		DIDVerified: true,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	d := &MemberDomain{
		Domain:       "verified.example.com",
		DID:          m.DID,
		APIKeyHash:   []byte("h"),
		DKIMRSAPriv:  []byte("r"),
		DKIMEdPriv:   []byte("e"),
		DKIMSelector: "sel",
		CreatedAt:    now,
	}
	if err := s.EnrollMember(ctx, m, d); err != nil {
		t.Fatalf("EnrollMember: %v", err)
	}

	got, err := s.GetMember(ctx, m.DID)
	if err != nil || got == nil {
		t.Fatalf("GetMember: %v", err)
	}
	if !got.DIDVerified {
		t.Error("DIDVerified should be true after admin-force enrollment")
	}
}

func TestMemberReviewNotes(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:reviewnote111111111111111"
	insertTestMemberWithDomain(t, s, did, "review.example.com")

	t1 := time.Now().UTC().Add(-2 * time.Hour)
	if _, err := s.InsertMemberReviewNote(ctx, &MemberReviewNote{
		MemberDID:  did,
		Action:     ReviewActionKeepSuspended,
		Actor:      "ops@example.com",
		Note:       "confirmed bounce rate trajectory",
		ReviewedAt: t1,
	}); err != nil {
		t.Fatalf("InsertMemberReviewNote keep: %v", err)
	}

	t2 := time.Now().UTC()
	if _, err := s.InsertMemberReviewNote(ctx, &MemberReviewNote{
		MemberDID:  did,
		Action:     ReviewActionReactivated,
		Actor:      "ops@example.com",
		Note:       "false positive, list rebuild in progress",
		ReviewedAt: t2,
	}); err != nil {
		t.Fatalf("InsertMemberReviewNote reactivate: %v", err)
	}

	notes, err := s.ListMemberReviewNotes(ctx, did)
	if err != nil {
		t.Fatalf("ListMemberReviewNotes: %v", err)
	}
	if len(notes) != 2 {
		t.Fatalf("expected 2 notes, got %d", len(notes))
	}
	// Newest first
	if notes[0].Action != ReviewActionReactivated {
		t.Errorf("newest note action = %q, want %q", notes[0].Action, ReviewActionReactivated)
	}
	if notes[1].Action != ReviewActionKeepSuspended {
		t.Errorf("older note action = %q, want %q", notes[1].Action, ReviewActionKeepSuspended)
	}

	// Reactivated lookup includes this DID when cutoff is before t2.
	dids, err := s.ListDIDsReactivatedSince(ctx, t2.Add(-1*time.Minute))
	if err != nil {
		t.Fatalf("ListDIDsReactivatedSince: %v", err)
	}
	if len(dids) != 1 || dids[0] != did {
		t.Errorf("ListDIDsReactivatedSince = %v, want [%s]", dids, did)
	}

	// Cutoff after t2 excludes this DID.
	dids, err = s.ListDIDsReactivatedSince(ctx, t2.Add(1*time.Minute))
	if err != nil {
		t.Fatalf("ListDIDsReactivatedSince future: %v", err)
	}
	if len(dids) != 0 {
		t.Errorf("expected no dids reactivated in the future, got %v", dids)
	}
}

func TestCountRelayRejectedSince(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:rejectcnt1111111111111111"
	cutoff := time.Now().UTC().Add(-1 * time.Hour)

	// One relay_rejected event before cutoff (should not count).
	if err := s.InsertRelayEvent(ctx, &RelayEvent{
		ActionID: 1, KafkaOffset: 10,
		IngestedAt:     cutoff.Add(-2 * time.Hour),
		EventTimestamp: cutoff.Add(-2 * time.Hour),
		ActionName:     "relay_rejected",
		EventType:      "relay_rejected",
		SenderDID:      did,
		Raw:            "{}",
	}); err != nil {
		t.Fatalf("insert old event: %v", err)
	}
	// Two relay_rejected after cutoff (should count).
	for i := 0; i < 2; i++ {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID: 1, KafkaOffset: int64(20 + i),
			IngestedAt:     time.Now().UTC(),
			EventTimestamp: time.Now().UTC(),
			ActionName:     "relay_rejected",
			EventType:      "relay_rejected",
			SenderDID:      did,
			Raw:            "{}",
		}); err != nil {
			t.Fatalf("insert new event: %v", err)
		}
	}
	// A different action type after cutoff — should not count.
	if err := s.InsertRelayEvent(ctx, &RelayEvent{
		ActionID: 1, KafkaOffset: 30,
		IngestedAt:     time.Now().UTC(),
		EventTimestamp: time.Now().UTC(),
		ActionName:     "relay_attempt",
		EventType:      "relay_attempt",
		SenderDID:      did,
		Raw:            "{}",
	}); err != nil {
		t.Fatalf("insert attempt: %v", err)
	}

	n, err := s.CountRelayRejectedSince(ctx, did, cutoff)
	if err != nil {
		t.Fatalf("CountRelayRejectedSince: %v", err)
	}
	if n != 2 {
		t.Errorf("CountRelayRejectedSince = %d, want 2", n)
	}
}

// --- Daily send counts ---

func TestGetDailySendCounts_ReturnsFixedLengthSlice(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:daily1111111111111111111"
	insertTestMemberWithDomain(t, s, did, "daily.example.com")

	now := time.Now().UTC()
	// Insert 3 messages on different days
	for i := 0; i < 3; i++ {
		_, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "x@daily.example.com", ToAddr: "y@z.com",
			MessageID: fmt.Sprintf("<m%d>", i), Status: MsgSent,
			CreatedAt: now.AddDate(0, 0, -(2 - i)),
		})
		if err != nil {
			t.Fatalf("insert: %v", err)
		}
	}

	daily, err := s.GetDailySendCounts(ctx, did, 14)
	if err != nil {
		t.Fatalf("GetDailySendCounts: %v", err)
	}
	if len(daily) != 14 {
		t.Fatalf("expected 14 days, got %d", len(daily))
	}
	// Last 3 days should have 1 each, earlier days 0
	if daily[11] != 1 || daily[12] != 1 || daily[13] != 1 {
		t.Errorf("unexpected distribution: %v", daily)
	}
}

func TestGetDailySendCounts_MemberIsolation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:a", "a.example.com")
	insertTestMemberWithDomain(t, s, "did:plc:b", "b.example.com")

	now := time.Now().UTC()
	_, _ = s.InsertMessage(ctx, &Message{MemberDID: "did:plc:a", FromAddr: "x@a.com", ToAddr: "y@z.com", MessageID: "<m>", Status: MsgSent, CreatedAt: now})

	aDaily, _ := s.GetDailySendCounts(ctx, "did:plc:a", 14)
	bDaily, _ := s.GetDailySendCounts(ctx, "did:plc:b", 14)

	if aDaily[13] != 1 {
		t.Errorf("a expected 1 send today, got %d", aDaily[13])
	}
	if bDaily[13] != 0 {
		t.Errorf("b expected 0 sends today, got %d", bDaily[13])
	}
}

// --- Complaint counts ---

func TestGetComplaintCount(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:complaint1111111111111"
	insertTestMemberWithDomain(t, s, did, "complaint.example.com")

	now := time.Now().UTC()
	// Insert 2 complaints recently, 1 old
	for i := 0; i < 2; i++ {
		_, err := s.InsertFeedbackEvent(ctx, &FeedbackEvent{
			MemberDID: did, EventType: "complaint",
			CreatedAt: now.Add(-time.Hour),
		})
		if err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	_, _ = s.InsertFeedbackEvent(ctx, &FeedbackEvent{
		MemberDID: did, EventType: "complaint",
		CreatedAt: now.Add(-48 * time.Hour),
	})
	// A bounce should not count
	_, _ = s.InsertFeedbackEvent(ctx, &FeedbackEvent{
		MemberDID: did, EventType: "bounce_hard",
		CreatedAt: now.Add(-time.Hour),
	})

	n, err := s.GetComplaintCount(ctx, did, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("GetComplaintCount: %v", err)
	}
	if n != 2 {
		t.Errorf("expected 2 complaints, got %d", n)
	}
}

func TestGetComplaintCount_MemberIsolation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:a", "a.example.com")
	insertTestMemberWithDomain(t, s, "did:plc:b", "b.example.com")

	now := time.Now().UTC()
	_, _ = s.InsertFeedbackEvent(ctx, &FeedbackEvent{MemberDID: "did:plc:a", EventType: "complaint", CreatedAt: now})

	aCount, _ := s.GetComplaintCount(ctx, "did:plc:a", now.Add(-time.Hour))
	bCount, _ := s.GetComplaintCount(ctx, "did:plc:b", now.Add(-time.Hour))
	if aCount != 1 {
		t.Errorf("a expected 1, got %d", aCount)
	}
	if bCount != 0 {
		t.Errorf("b expected 0, got %d", bCount)
	}
}

// --- Per-domain deliverability methods (#399) ---

func TestGetMessageCountsForDomain_IsolatesByDomain(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:multidomain11111111111"
	insertTestMemberWithDomain(t, s, did, "alpha.example.com")
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "beta.example.com", DID: did,
		APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"),
		DKIMEdPriv: []byte("ed"), DKIMSelector: "sel2",
	}); err != nil {
		t.Fatalf("insert second domain: %v", err)
	}

	now := time.Now().UTC()
	// 2 sent from alpha; beta has one permanent 550 plus one exhausted
	// transient 450. Both are terminal, but only the 550 is hard-bounce
	// reputation.
	for i := 0; i < 2; i++ {
		_, _ = s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "user@alpha.example.com",
			ToAddr: "rcpt@z.com", MessageID: fmt.Sprintf("<a%d>", i),
			Status: MsgSent, CreatedAt: now,
		})
	}
	_, _ = s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "user@beta.example.com",
		ToAddr: "rcpt@z.com", MessageID: "<b0>",
		Status: MsgBounced, SMTPCode: 550, CreatedAt: now,
	})
	_, _ = s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "user@beta.example.com",
		ToAddr: "rcpt@z.com", MessageID: "<b1>",
		Status: MsgBounced, SMTPCode: 450, CreatedAt: now,
	})

	since := now.Add(-time.Hour)
	alphaTotal, alphaBounced, err := s.GetMessageCountsForDomain(ctx, did, "alpha.example.com", since)
	if err != nil {
		t.Fatalf("GetMessageCountsForDomain(alpha): %v", err)
	}
	if alphaTotal != 2 || alphaBounced != 0 {
		t.Errorf("alpha: total=%d bounced=%d, want 2/0", alphaTotal, alphaBounced)
	}

	betaTotal, betaBounced, err := s.GetMessageCountsForDomain(ctx, did, "beta.example.com", since)
	if err != nil {
		t.Fatalf("GetMessageCountsForDomain(beta): %v", err)
	}
	if betaTotal != 2 || betaBounced != 1 {
		t.Errorf("beta: total=%d bounced=%d, want 2 terminal / 1 hard", betaTotal, betaBounced)
	}
}

func TestGetDailySendCountsForDomain_IsolatesByDomain(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:dailydomain1111111111111"
	insertTestMemberWithDomain(t, s, did, "alpha.example.com")
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "beta.example.com", DID: did,
		APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"),
		DKIMEdPriv: []byte("ed"), DKIMSelector: "sel2",
	}); err != nil {
		t.Fatalf("insert second domain: %v", err)
	}

	now := time.Now().UTC()
	_, _ = s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "x@alpha.example.com", ToAddr: "y@z.com",
		MessageID: "<a>", Status: MsgSent, CreatedAt: now,
	})
	_, _ = s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "x@beta.example.com", ToAddr: "y@z.com",
		MessageID: "<b>", Status: MsgSent, CreatedAt: now,
	})

	alpha, err := s.GetDailySendCountsForDomain(ctx, did, "alpha.example.com", 14)
	if err != nil {
		t.Fatalf("GetDailySendCountsForDomain(alpha): %v", err)
	}
	beta, err := s.GetDailySendCountsForDomain(ctx, did, "beta.example.com", 14)
	if err != nil {
		t.Fatalf("GetDailySendCountsForDomain(beta): %v", err)
	}
	if len(alpha) != 14 || len(beta) != 14 {
		t.Fatalf("expected 14-day slices, got %d/%d", len(alpha), len(beta))
	}
	if alpha[13] != 1 {
		t.Errorf("alpha today=%d, want 1", alpha[13])
	}
	if beta[13] != 1 {
		t.Errorf("beta today=%d, want 1", beta[13])
	}
}

func TestGetComplaintCountForDomain_IsolatesByDomain(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:complaintdom111111111111"
	insertTestMemberWithDomain(t, s, did, "alpha.example.com")
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "beta.example.com", DID: did,
		APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"),
		DKIMEdPriv: []byte("ed"), DKIMSelector: "sel2",
	}); err != nil {
		t.Fatalf("insert second domain: %v", err)
	}

	now := time.Now().UTC()
	// Insert a message from alpha (needed for the join)
	_, _ = s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "user@alpha.example.com", ToAddr: "rcpt@z.com",
		MessageID: "<alpha-msg>", Status: MsgSent, CreatedAt: now,
	})
	// Insert a complaint tied to that message
	_, _ = s.InsertFeedbackEvent(ctx, &FeedbackEvent{
		MemberDID: did, EventType: "complaint",
		MessageID: "<alpha-msg>", CreatedAt: now,
	})
	// Insert a message from beta with no complaint
	_, _ = s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "user@beta.example.com", ToAddr: "rcpt@z.com",
		MessageID: "<beta-msg>", Status: MsgSent, CreatedAt: now,
	})

	since := now.Add(-time.Hour)
	alphaComplaints, err := s.GetComplaintCountForDomain(ctx, did, "alpha.example.com", since)
	if err != nil {
		t.Fatalf("GetComplaintCountForDomain(alpha): %v", err)
	}
	if alphaComplaints != 1 {
		t.Errorf("alpha complaints=%d, want 1", alphaComplaints)
	}

	betaComplaints, err := s.GetComplaintCountForDomain(ctx, did, "beta.example.com", since)
	if err != nil {
		t.Fatalf("GetComplaintCountForDomain(beta): %v", err)
	}
	if betaComplaints != 0 {
		t.Errorf("beta complaints=%d, want 0", betaComplaints)
	}
}

func TestLatestSuspendEvent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:latestsusp111111111111111"

	// No events yet.
	got, err := s.LatestSuspendEvent(ctx, did)
	if err != nil {
		t.Fatalf("LatestSuspendEvent (empty): %v", err)
	}
	if got != nil {
		t.Errorf("expected nil latest event, got %+v", got)
	}

	earlier := time.Now().UTC().Add(-2 * time.Hour)
	later := time.Now().UTC().Add(-1 * time.Hour)

	if err := s.InsertRelayEvent(ctx, &RelayEvent{
		ActionID: 1, KafkaOffset: 100,
		IngestedAt: earlier, EventTimestamp: earlier,
		ActionName: "member_suspended", EventType: "member_suspended",
		SenderDID: did, RejectReason: "early", Raw: "{}",
	}); err != nil {
		t.Fatalf("insert earlier suspension: %v", err)
	}
	if err := s.InsertRelayEvent(ctx, &RelayEvent{
		ActionID: 1, KafkaOffset: 101,
		IngestedAt: later, EventTimestamp: later,
		ActionName: "member_suspended", EventType: "member_suspended",
		SenderDID: did, RejectReason: "latest", Raw: "{}",
		Verdicts: []string{"suspend_high_bounce"},
	}); err != nil {
		t.Fatalf("insert later suspension: %v", err)
	}

	got, err = s.LatestSuspendEvent(ctx, did)
	if err != nil || got == nil {
		t.Fatalf("LatestSuspendEvent: got=%v err=%v", got, err)
	}
	if got.RejectReason != "latest" {
		t.Errorf("expected latest suspension, got RejectReason=%q", got.RejectReason)
	}
	if len(got.Verdicts) != 1 || got.Verdicts[0] != "suspend_high_bounce" {
		t.Errorf("verdicts = %v, want [suspend_high_bounce]", got.Verdicts)
	}
}

// TestVerifyEmailByToken_WritesMembersEmailVerified checks that
// VerifyEmailByToken (the /verify-email?token= path)
// flips members.email_verified=1 — the canonical signal post-step-3b-1.
// Without it, a token redemption would clear the per-domain token but
// leave the account flag false and the user would still appear
// unverified everywhere because reads go through members.email_verified.
func TestVerifyEmailByToken_WritesMembersEmailVerified(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	const did = "did:plc:verifymemberev1234"
	const domain = "verify-member-ev.example.com"
	const token = "tok_verify_member_ev"
	now := time.Now().UTC()

	if err := s.InsertMember(ctx, &Member{
		DID: did, Status: StatusEmailUnverified, HourlyLimit: 100, DailyLimit: 1000,
		ContactEmail: "owner@example.com",
		CreatedAt:    now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain:       domain,
		DID:          did,
		APIKeyHash:   []byte("h"),
		DKIMRSAPriv:  []byte("r"),
		DKIMEdPriv:   []byte("e"),
		DKIMSelector: "s",
		ContactEmail: "owner@example.com",
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	expiresAt := now.Add(24 * time.Hour)
	if err := s.SetEmailVerifyToken(ctx, domain, token, expiresAt); err != nil {
		t.Fatalf("SetEmailVerifyToken: %v", err)
	}

	// Pre-redemption: account-level flag is 0.
	var mEV int
	if err := s.db.QueryRow(`SELECT email_verified FROM members WHERE did = ?`, did).Scan(&mEV); err != nil {
		t.Fatalf("read m.ev pre: %v", err)
	}
	if mEV != 0 {
		t.Fatalf("pre-redemption: m.ev=%d, want 0", mEV)
	}

	got, err := s.VerifyEmailByToken(ctx, token)
	if err != nil {
		t.Fatalf("VerifyEmailByToken: %v", err)
	}
	if got != domain {
		t.Errorf("returned domain = %q, want %q", got, domain)
	}

	if err := s.db.QueryRow(`SELECT email_verified FROM members WHERE did = ?`, did).Scan(&mEV); err != nil {
		t.Fatalf("read m.ev post: %v", err)
	}
	if mEV != 1 {
		t.Errorf("post-redemption m.ev=%d, want 1 (chainlink #374 — must write account-level)", mEV)
	}

	// Sanity: token cleared, IsMemberEmailVerified now returns true.
	verified, err := s.IsMemberEmailVerified(ctx, did)
	if err != nil {
		t.Fatalf("IsMemberEmailVerified: %v", err)
	}
	if !verified {
		t.Error("IsMemberEmailVerified = false post-redemption; want true")
	}
	// Token cleared on the per-domain row.
	var leftover string
	if err := s.db.QueryRow(`SELECT email_verify_token FROM member_domains WHERE domain = ?`, domain).Scan(&leftover); err != nil {
		t.Fatalf("read leftover token: %v", err)
	}
	if leftover != "" {
		t.Errorf("post-redemption email_verify_token = %q, want empty", leftover)
	}
}

// --- DKIM private keys encrypted at rest ---

// testStoreWithPIIKey opens an in-memory store with a random PII key set
// so EncryptBytes is exercised end-to-end.
func testStoreWithPIIKey(t *testing.T) *Store {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1) // deterministic, distinct from zero
	}
	return legacyPreparedTestStore(t, PIIKey(key))
}

// rawDKIMColumns returns the on-disk bytes of the DKIM key columns,
// bypassing the Store accessors so the test can assert encryption-at-
// rest rather than encryption-on-the-wire-between-Go-and-Go.
func rawDKIMColumns(t *testing.T, s *Store, domain string) (rsa, ed []byte) {
	t.Helper()
	row := s.db.QueryRow(`SELECT dkim_rsa_privkey, dkim_ed_privkey FROM domain_mail_state WHERE domain = ?`, domain)
	if err := row.Scan(&rsa, &ed); err != nil {
		t.Fatalf("raw scan: %v", err)
	}
	return rsa, ed
}

// With a PII key configured, InsertMemberDomain stores ciphertext on
// disk, and GetMemberDomain returns the original plaintext.
func TestInsertMemberDomain_EncryptsDKIMAtRest(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	// Realistic PKCS8 prefix so we can spot it if encryption is skipped.
	rsaPlain := append([]byte{0x30, 0x82, 0x04, 0xa4}, []byte("fake-rsa-pkcs8-body")...)
	edPlain := append([]byte{0x30, 0x2e, 0x02, 0x01}, []byte("fake-ed-pkcs8-body")...)

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:enctest", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "ops.example", DID: "did:plc:enctest",
		APIKeyHash:   []byte("hash"),
		DKIMRSAPriv:  rsaPlain,
		DKIMEdPriv:   edPlain,
		DKIMSelector: "sel1",
		CreatedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// On-disk bytes must NOT be the plaintext PKCS8 — first byte must
	// be the encryption magic, not 0x30.
	rawRSA, rawEd := rawDKIMColumns(t, s, "ops.example")
	if rawRSA[0] != encBytesMagic {
		t.Errorf("rsa column not encrypted: first byte %x, want magic %x", rawRSA[0], encBytesMagic)
	}
	if rawEd[0] != encBytesMagic {
		t.Errorf("ed column not encrypted: first byte %x, want magic %x", rawEd[0], encBytesMagic)
	}
	if string(rawRSA) == string(rsaPlain) || string(rawEd) == string(edPlain) {
		t.Fatal("DKIM bytes stored as plaintext")
	}

	// Round-trip via store API returns plaintext.
	got, err := s.GetMemberDomain(ctx, "ops.example")
	if err != nil {
		t.Fatal(err)
	}
	if string(got.DKIMRSAPriv) != string(rsaPlain) {
		t.Errorf("rsa round-trip mismatch: got %q, want %q", got.DKIMRSAPriv, rsaPlain)
	}
	if string(got.DKIMEdPriv) != string(edPlain) {
		t.Errorf("ed round-trip mismatch: got %q, want %q", got.DKIMEdPriv, edPlain)
	}
}

// Pre-#386 row stored as raw PKCS8 (no magic byte). With a PII key
// configured at read time, the Store must decrypt-passthrough — return
// the bytes unchanged so the existing member's keys still load.
func TestGetMemberDomain_LegacyPlaintextDKIMRowReadsBack(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	rsaPlain := append([]byte{0x30, 0x82, 0x04, 0xa4}, []byte("legacy-rsa")...)
	edPlain := append([]byte{0x30, 0x2e, 0x02, 0x01}, []byte("legacy-ed")...)

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:legacy", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	// Bypass InsertMemberDomain (which would encrypt) — write the raw
	// PKCS8 directly to simulate a pre-#386 row.
	seedPlaintextMemberDomain(t, s, "legacy.example", "did:plc:legacy", "", "", rsaPlain, edPlain)

	got, err := s.GetMemberDomain(ctx, "legacy.example")
	if err != nil {
		t.Fatalf("GetMemberDomain on legacy row: %v", err)
	}
	if string(got.DKIMRSAPriv) != string(rsaPlain) {
		t.Errorf("legacy rsa passthrough failed: got %q, want %q", got.DKIMRSAPriv, rsaPlain)
	}
	if string(got.DKIMEdPriv) != string(edPlain) {
		t.Errorf("legacy ed passthrough failed: got %q, want %q", got.DKIMEdPriv, edPlain)
	}
}

// No PII key configured (dev/test): inserts and reads work unchanged —
// the column holds plaintext PKCS8 just like before #386.
func TestInsertMemberDomain_NoPIIKey_BehavesAsBefore(t *testing.T) {
	s := testStore(t) // no PII key
	ctx := context.Background()
	rsaPlain := append([]byte{0x30, 0x82, 0x04, 0xa4}, []byte("noop-rsa")...)

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:nokey", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "nokey.example", DID: "did:plc:nokey",
		APIKeyHash:  []byte("hash"),
		DKIMRSAPriv: rsaPlain, DKIMEdPriv: []byte{0x30, 'e', 'd'},
		DKIMSelector: "sel", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	rawRSA, _ := rawDKIMColumns(t, s, "nokey.example")
	if string(rawRSA) != string(rsaPlain) {
		t.Errorf("no-key store should hold plaintext PKCS8; got %x", rawRSA[:8])
	}
	got, err := s.GetMemberDomain(ctx, "nokey.example")
	if err != nil {
		t.Fatal(err)
	}
	if string(got.DKIMRSAPriv) != string(rsaPlain) {
		t.Errorf("round-trip without key failed: got %q, want %q", got.DKIMRSAPriv, rsaPlain)
	}
}

// GetMemberByDomain takes a different code path (JOIN query); pin it too.
func TestGetMemberByDomain_DecryptsDKIM(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	rsaPlain := append([]byte{0x30, 0x82, 0x04, 0xa4}, []byte("join-rsa")...)
	edPlain := append([]byte{0x30, 0x2e}, []byte("join-ed")...)

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:join", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "join.example", DID: "did:plc:join",
		APIKeyHash:   []byte("hash"),
		DKIMRSAPriv:  rsaPlain,
		DKIMEdPriv:   edPlain,
		DKIMSelector: "sel",
		CreatedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	_, d, err := s.GetMemberByDomain(ctx, "join.example")
	if err != nil {
		t.Fatal(err)
	}
	if d == nil {
		t.Fatal("GetMemberByDomain returned nil domain")
	}
	if string(d.DKIMRSAPriv) != string(rsaPlain) || string(d.DKIMEdPriv) != string(edPlain) {
		t.Errorf("GetMemberByDomain didn't decrypt: rsa=%q ed=%q", d.DKIMRSAPriv, d.DKIMEdPriv)
	}
}

// EnrollMember also writes the domain — pin its encryption path too.
func TestEnrollMember_EncryptsDKIMAtRest(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	rsaPlain := append([]byte{0x30, 0x82, 0x04, 0xa4}, []byte("enroll-rsa")...)
	edPlain := append([]byte{0x30, 0x2e}, []byte("enroll-ed")...)

	m := &Member{DID: "did:plc:enroll", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	d := &MemberDomain{
		Domain: "enroll.example", DID: "did:plc:enroll",
		APIKeyHash:   []byte("hash"),
		DKIMRSAPriv:  rsaPlain,
		DKIMEdPriv:   edPlain,
		DKIMSelector: "sel",
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.EnrollMember(ctx, m, d); err != nil {
		t.Fatal(err)
	}
	rawRSA, rawEd := rawDKIMColumns(t, s, "enroll.example")
	if rawRSA[0] != encBytesMagic || rawEd[0] != encBytesMagic {
		t.Errorf("EnrollMember did not encrypt DKIM: rsa[0]=%x ed[0]=%x", rawRSA[0], rawEd[0])
	}
	got, err := s.GetMemberDomain(ctx, "enroll.example")
	if err != nil {
		t.Fatal(err)
	}
	if string(got.DKIMRSAPriv) != string(rsaPlain) || string(got.DKIMEdPriv) != string(edPlain) {
		t.Error("EnrollMember round-trip mismatch")
	}
}

// --- in-place rotation of legacy plaintext DKIM rows ---

func TestRotateLegacyDKIMRows_EncryptsLegacyRowsAndSkipsAlreadyEncrypted(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Row 1: legacy plaintext written via direct INSERT (bypasses InsertMemberDomain).
	rsaLegacy := append([]byte{0x30, 0x82, 0x04, 0xa4}, []byte("legacy-rsa")...)
	edLegacy := append([]byte{0x30, 0x2e, 0x02, 0x01}, []byte("legacy-ed")...)
	if err := s.InsertMember(ctx, &Member{DID: "did:plc:legacy", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	seedPlaintextMemberDomain(t, s, "legacy.example", "did:plc:legacy", "", "", rsaLegacy, edLegacy)

	// Row 2: already encrypted via the normal InsertMemberDomain path.
	rsaFresh := append([]byte{0x30, 0x82, 0x04, 0xa4}, []byte("fresh-rsa")...)
	edFresh := append([]byte{0x30, 0x2e, 0x02, 0x01}, []byte("fresh-ed")...)
	if err := s.InsertMember(ctx, &Member{DID: "did:plc:fresh", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "fresh.example", DID: "did:plc:fresh",
		APIKeyHash:   []byte("hash"),
		DKIMRSAPriv:  rsaFresh,
		DKIMEdPriv:   edFresh,
		DKIMSelector: "sel2",
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}

	// Sanity: confirm pre-rotation on-disk state.
	rawRSA, _ := rawDKIMColumns(t, s, "legacy.example")
	if rawRSA[0] == encBytesMagic {
		t.Fatal("test setup: legacy row should NOT start with magic byte before rotation")
	}
	rawRSAFresh, _ := rawDKIMColumns(t, s, "fresh.example")
	if rawRSAFresh[0] != encBytesMagic {
		t.Fatal("test setup: fresh row should start with magic byte before rotation")
	}

	// Rotate.
	res, err := s.RotateLegacyDKIMRows(ctx)
	if err != nil {
		t.Fatalf("RotateLegacyDKIMRows: %v", err)
	}
	if res.Rotated != 1 || res.Skipped != 1 {
		t.Errorf("result mismatch: got %+v, want {Rotated:1 Skipped:1}", res)
	}

	// Both rows are now encrypted on disk.
	rawRSA2, rawEd2 := rawDKIMColumns(t, s, "legacy.example")
	if rawRSA2[0] != encBytesMagic || rawEd2[0] != encBytesMagic {
		t.Errorf("post-rotation legacy row not encrypted: rsa[0]=%x ed[0]=%x", rawRSA2[0], rawEd2[0])
	}
	// Both rows still round-trip via the store API.
	gotLegacy, err := s.GetMemberDomain(ctx, "legacy.example")
	if err != nil {
		t.Fatal(err)
	}
	if string(gotLegacy.DKIMRSAPriv) != string(rsaLegacy) || string(gotLegacy.DKIMEdPriv) != string(edLegacy) {
		t.Error("legacy row content corrupted by rotation")
	}
	gotFresh, err := s.GetMemberDomain(ctx, "fresh.example")
	if err != nil {
		t.Fatal(err)
	}
	if string(gotFresh.DKIMRSAPriv) != string(rsaFresh) || string(gotFresh.DKIMEdPriv) != string(edFresh) {
		t.Error("fresh row content corrupted by rotation")
	}
}

// Re-running RotateLegacyDKIMRows after a successful pass is a no-op
// — every row is already encrypted; the magic-byte check sends them
// down the skipped branch.
func TestRotateLegacyDKIMRows_IsIdempotent(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := s.InsertMember(ctx, &Member{DID: "did:plc:idemp", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	seedPlaintextMemberDomain(t, s, "idemp.example", "did:plc:idemp", "", "", []byte{0x30, 0x82}, []byte{0x30, 0x2e})

	first, err := s.RotateLegacyDKIMRows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if first.Rotated != 1 {
		t.Fatalf("first pass: want Rotated=1, got %+v", first)
	}
	second, err := s.RotateLegacyDKIMRows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second.Rotated != 0 || second.Skipped != 1 {
		t.Errorf("second pass should be no-op: got %+v, want {Rotated:0 Skipped:1}", second)
	}
}

// Calling without a PIIKey configured is loud — silently no-op'ing
// would be the worst-of-both: operator thinks they migrated, on-disk
// rows are still plaintext.
func TestRotateLegacyDKIMRows_RejectsMissingPIIKey(t *testing.T) {
	s := testStore(t) // no PII key
	ctx := context.Background()
	_, err := s.RotateLegacyDKIMRows(ctx)
	if err == nil {
		t.Fatal("expected error when calling RotateLegacyDKIMRows with no PIIKey, got nil")
	}
}

// --- forward_to encryption at rest ---

func TestInsertMemberDomain_EncryptsForwardToAtRest(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:ftenc", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "ft.example", DID: "did:plc:ftenc",
		APIKeyHash:   []byte("hash"),
		DKIMRSAPriv:  []byte{0x30, 'r', 's', 'a'},
		DKIMEdPriv:   []byte{0x30, 'e', 'd'},
		DKIMSelector: "sel",
		ForwardTo:    "member@real.example",
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}

	// On-disk: forward_to should have the ENC: prefix, not the plaintext.
	var raw string
	if err := s.db.QueryRow(`SELECT forward_to FROM member_domains WHERE domain = ?`, "ft.example").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw == "member@real.example" {
		t.Fatal("forward_to stored as plaintext on disk")
	}
	if !strings.HasPrefix(raw, "ENC:") {
		t.Errorf("forward_to should have ENC: prefix, got %q", raw)
	}

	// Round-trip via the store API returns the plaintext.
	got, err := s.GetMemberDomain(ctx, "ft.example")
	if err != nil {
		t.Fatal(err)
	}
	if got.ForwardTo != "member@real.example" {
		t.Errorf("forward_to round-trip: got %q, want %q", got.ForwardTo, "member@real.example")
	}
}

func TestGetMemberDomain_LegacyPlaintextForwardToPasses(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:legacyft", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	// Direct INSERT bypassing the encryption helpers — simulates pre-#390 row.
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO member_domains (domain, did, api_key_hash, dkim_rsa_privkey, dkim_ed_privkey, dkim_selector, forward_to, contact_email, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"legacyft.example", "did:plc:legacyft", []byte("h"), []byte{0x30, 'r'}, []byte{0x30, 'e'}, "sel",
		"legacy@real.example", "", now.Format(time.RFC3339),
	); err != nil {
		t.Fatal(err)
	}

	got, err := s.GetMemberDomain(ctx, "legacyft.example")
	if err != nil {
		t.Fatal(err)
	}
	if got.ForwardTo != "legacy@real.example" {
		t.Errorf("legacy forward_to passthrough failed: got %q, want %q", got.ForwardTo, "legacy@real.example")
	}
}

func TestSetForwardTo_EncryptsAtRest(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:setft", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "set.example", DID: "did:plc:setft",
		APIKeyHash:  []byte("h"),
		DKIMRSAPriv: []byte{0x30, 'r'}, DKIMEdPriv: []byte{0x30, 'e'},
		DKIMSelector: "s", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.SetForwardTo(ctx, "set.example", "updated@real.example"); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := s.db.QueryRow(`SELECT forward_to FROM member_domains WHERE domain = ?`, "set.example").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, "ENC:") {
		t.Errorf("SetForwardTo should encrypt on disk; got %q", raw)
	}
	got, err := s.GetMemberDomain(ctx, "set.example")
	if err != nil {
		t.Fatal(err)
	}
	if got.ForwardTo != "updated@real.example" {
		t.Errorf("round-trip after SetForwardTo: got %q, want %q", got.ForwardTo, "updated@real.example")
	}
}

func TestRotateLegacyForwardToRows_RotatesPlaintextOnly(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Row 1: legacy plaintext.
	if err := s.InsertMember(ctx, &Member{DID: "did:plc:rot1", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO member_domains (domain, did, api_key_hash, dkim_rsa_privkey, dkim_ed_privkey, dkim_selector, forward_to, contact_email, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"rot1.example", "did:plc:rot1", []byte("h"), []byte{0x30}, []byte{0x30}, "s",
		"legacy@x.com", "", now.Format(time.RFC3339),
	); err != nil {
		t.Fatal(err)
	}
	// Row 2: already encrypted via InsertMemberDomain.
	if err := s.InsertMember(ctx, &Member{DID: "did:plc:rot2", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "rot2.example", DID: "did:plc:rot2",
		APIKeyHash:  []byte("h"),
		DKIMRSAPriv: []byte{0x30}, DKIMEdPriv: []byte{0x30},
		DKIMSelector: "s",
		ForwardTo:    "encrypted@x.com",
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	// Row 3: empty forward_to — should be skipped.
	if err := s.InsertMember(ctx, &Member{DID: "did:plc:rot3", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "rot3.example", DID: "did:plc:rot3",
		APIKeyHash:  []byte("h"),
		DKIMRSAPriv: []byte{0x30}, DKIMEdPriv: []byte{0x30},
		DKIMSelector: "s",
		ForwardTo:    "",
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}

	res, err := s.RotateLegacyForwardToRows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rotated != 1 || res.Skipped != 2 {
		t.Errorf("got %+v, want {Rotated:1 Skipped:2}", res)
	}

	// Plaintext content recovered after rotation.
	got1, err := s.GetMemberDomain(ctx, "rot1.example")
	if err != nil {
		t.Fatal(err)
	}
	if got1.ForwardTo != "legacy@x.com" {
		t.Errorf("rot1 forward_to round-trip after rotation: %q", got1.ForwardTo)
	}
	var raw1 string
	s.db.QueryRow(`SELECT forward_to FROM member_domains WHERE domain = ?`, "rot1.example").Scan(&raw1)
	if !strings.HasPrefix(raw1, "ENC:") {
		t.Errorf("rot1 on-disk should have ENC: prefix after rotation, got %q", raw1)
	}

	// Re-running is a no-op.
	second, err := s.RotateLegacyForwardToRows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second.Rotated != 0 || second.Skipped != 3 {
		t.Errorf("second pass: got %+v, want {Rotated:0 Skipped:3}", second)
	}
}

func TestRotateLegacyForwardToRows_RejectsMissingPIIKey(t *testing.T) {
	s := testStore(t)
	if _, err := s.RotateLegacyForwardToRows(context.Background()); err == nil {
		t.Fatal("expected error with no PIIKey, got nil")
	}
}

// --- email_verify_token stored as sha256 hash ---

func TestSetEmailVerifyToken_StoresHashNotRaw(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:tok391", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "tok.example", DID: "did:plc:tok391",
		APIKeyHash: []byte("h"), DKIMRSAPriv: []byte{0x30}, DKIMEdPriv: []byte{0x30},
		DKIMSelector: "s", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	rawToken := "deadbeef-raw-token-not-a-hash"
	if err := s.SetEmailVerifyToken(ctx, "tok.example", rawToken, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	var stored string
	if err := s.db.QueryRow(`SELECT email_verify_token FROM member_domains WHERE domain = ?`, "tok.example").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == rawToken {
		t.Fatal("SetEmailVerifyToken stored the raw token on disk")
	}
	if len(stored) != 64 {
		t.Errorf("stored token length = %d, want 64 (sha256-hex)", len(stored))
	}
	if stored != hashEmailVerifyToken(rawToken) {
		t.Errorf("stored token != sha256(raw)")
	}
}

func TestVerifyEmailByToken_RoundTripWithHash(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:rttok", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "rt.example", DID: "did:plc:rttok",
		APIKeyHash: []byte("h"), DKIMRSAPriv: []byte{0x30}, DKIMEdPriv: []byte{0x30},
		DKIMSelector: "s", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	raw := "round-trip-token-391"
	if err := s.SetEmailVerifyToken(ctx, "rt.example", raw, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	domain, err := s.VerifyEmailByToken(ctx, raw)
	if err != nil {
		t.Fatalf("VerifyEmailByToken with raw token: %v", err)
	}
	if domain != "rt.example" {
		t.Errorf("got domain %q, want rt.example", domain)
	}
}

// A pre-#391 plaintext-stored row will no longer match after the
// fix — confirming the auto-invalidation behavior described in the
// PR. The pending verification URL fails closed; the member
// re-requests, which writes the hashed form on the next mint.
func TestVerifyEmailByToken_LegacyPlaintextRowInvalidates(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:legtok", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain: "leg.example", DID: "did:plc:legtok",
		APIKeyHash: []byte("h"), DKIMRSAPriv: []byte{0x30}, DKIMEdPriv: []byte{0x30},
		DKIMSelector: "s", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	rawToken := "legacy-plaintext-token"
	if _, err := s.db.ExecContext(ctx,
		`UPDATE member_domains SET email_verify_token = ?, email_verify_expires = ? WHERE domain = ?`,
		rawToken, formatTime(now.Add(time.Hour)), "leg.example",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyEmailByToken(ctx, rawToken); err == nil {
		t.Fatal("legacy plaintext token should NOT verify after #391 fix")
	}
}

// --- per-domain pause -----------------------------

func TestPauseDomain_SetsAndExposesPauseInfo(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:pausetest", "pause.example")

	// Fresh domain is not paused.
	_, _, paused, err := s.GetDomainPauseInfo(ctx, "pause.example")
	if err != nil {
		t.Fatalf("GetDomainPauseInfo fresh: %v", err)
	}
	if paused {
		t.Fatalf("fresh domain reported paused")
	}

	// Pause with a reason.
	if err := s.PauseDomain(ctx, "pause.example", "bounce rate 12% exceeds 10% threshold"); err != nil {
		t.Fatalf("PauseDomain: %v", err)
	}

	pausedAt, reason, paused, err := s.GetDomainPauseInfo(ctx, "pause.example")
	if err != nil {
		t.Fatalf("GetDomainPauseInfo paused: %v", err)
	}
	if !paused {
		t.Fatalf("paused=false after PauseDomain")
	}
	if reason == "" {
		t.Fatalf("reason empty after PauseDomain")
	}
	if pausedAt.IsZero() {
		t.Fatalf("pausedAt zero after PauseDomain")
	}
	if time.Since(pausedAt) > time.Minute {
		t.Fatalf("pausedAt %v too far in past", pausedAt)
	}
}

func TestUnpauseDomain_ClearsBothFields(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:unpausetest", "unpause.example")

	if err := s.PauseDomain(ctx, "unpause.example", "test pause"); err != nil {
		t.Fatalf("PauseDomain: %v", err)
	}
	if err := s.UnpauseDomain(ctx, "unpause.example"); err != nil {
		t.Fatalf("UnpauseDomain: %v", err)
	}

	pausedAt, reason, paused, err := s.GetDomainPauseInfo(ctx, "unpause.example")
	if err != nil {
		t.Fatalf("GetDomainPauseInfo after unpause: %v", err)
	}
	if paused {
		t.Fatalf("paused=true after UnpauseDomain")
	}
	if !pausedAt.IsZero() {
		t.Fatalf("pausedAt %v not cleared after UnpauseDomain", pausedAt)
	}
	if reason != "" {
		t.Fatalf("reason %q not cleared after UnpauseDomain", reason)
	}
}

func TestPauseDomain_RefreshesTimestamp(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:refreshtest", "refresh.example")

	if err := s.PauseDomain(ctx, "refresh.example", "first reason"); err != nil {
		t.Fatalf("first pause: %v", err)
	}
	first, _, _, _ := s.GetDomainPauseInfo(ctx, "refresh.example")

	// Sleep just enough for a different RFC3339 second-resolution timestamp.
	time.Sleep(1100 * time.Millisecond)

	if err := s.PauseDomain(ctx, "refresh.example", "second reason"); err != nil {
		t.Fatalf("second pause: %v", err)
	}
	second, reason, _, _ := s.GetDomainPauseInfo(ctx, "refresh.example")

	if !second.After(first) {
		t.Fatalf("second pause timestamp %v not after first %v", second, first)
	}
	if reason != "second reason" {
		t.Fatalf("reason = %q, want %q", reason, "second reason")
	}
}

func TestPauseDomain_UnknownDomainErrors(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	if err := s.PauseDomain(ctx, "nope.example", "reason"); err == nil {
		t.Fatalf("PauseDomain on unknown domain: want error, got nil")
	}
	if err := s.UnpauseDomain(ctx, "nope.example"); err == nil {
		t.Fatalf("UnpauseDomain on unknown domain: want error, got nil")
	}
	if _, _, _, err := s.GetDomainPauseInfo(ctx, "nope.example"); err == nil {
		t.Fatalf("GetDomainPauseInfo on unknown domain: want error, got nil")
	}
}

func TestUnpauseDomain_AlreadyUnpausedNoOp(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:noop", "noop.example")

	// Domain has never been paused; unpausing should succeed (idempotent).
	if err := s.UnpauseDomain(ctx, "noop.example"); err != nil {
		t.Fatalf("UnpauseDomain on never-paused domain: %v", err)
	}
}

// --- warmup_eligible gate ---------------------

// TestSetWarmupEligible_FlipsBothWays pins SetWarmupEligible toggles
// the column in both directions and IsWarmupEligible reads it back.
func TestSetWarmupEligible_FlipsBothWays(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:elig", "elig.example")

	// EnrollMember/InsertMemberDomain shape: in this test helper we
	// use InsertMember + InsertMemberDomain. InsertMemberDomain sets
	// warmup_eligible=0 per #433 phase 1, so the test domain starts
	// ineligible. Confirm.
	eligible, err := s.IsWarmupEligible(ctx, "elig.example")
	if err != nil {
		t.Fatalf("IsWarmupEligible initial: %v", err)
	}
	if eligible {
		t.Errorf("new InsertMemberDomain enrollment should be ineligible by default, got eligible=true")
	}

	// Flip to eligible.
	if err := s.SetWarmupEligible(ctx, "elig.example", true); err != nil {
		t.Fatalf("SetWarmupEligible(true): %v", err)
	}
	eligible, err = s.IsWarmupEligible(ctx, "elig.example")
	if err != nil {
		t.Fatalf("IsWarmupEligible after true: %v", err)
	}
	if !eligible {
		t.Errorf("eligible=false after SetWarmupEligible(true)")
	}

	// Flip back.
	if err := s.SetWarmupEligible(ctx, "elig.example", false); err != nil {
		t.Fatalf("SetWarmupEligible(false): %v", err)
	}
	eligible, err = s.IsWarmupEligible(ctx, "elig.example")
	if err != nil {
		t.Fatalf("IsWarmupEligible after false: %v", err)
	}
	if eligible {
		t.Errorf("eligible=true after SetWarmupEligible(false)")
	}
}

func TestSetWarmupEligible_UnknownDomainErrors(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	if err := s.SetWarmupEligible(ctx, "nope.example", true); err == nil {
		t.Errorf("SetWarmupEligible on unknown domain: want error, got nil")
	}
	if _, err := s.IsWarmupEligible(ctx, "nope.example"); err == nil {
		t.Errorf("IsWarmupEligible on unknown domain: want error, got nil")
	}
}

// TestRecordAndListSendTestResults pins the phase 2 schema + store
// methods: a freshly-recorded row appears in ListSendTestResults with
// empty result fields, and UpdateSendTestResult fills them in.
func TestRecordAndListSendTestResults(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	sentAt := time.Unix(1700000000, 0)
	id, err := s.RecordSendTest(ctx, "test.example", "member+gmail@gmail.com", "<msg-1@atmos.email>", sentAt)
	if err != nil {
		t.Fatalf("RecordSendTest: %v", err)
	}
	if id == 0 {
		t.Errorf("RecordSendTest returned id=0")
	}

	rows, err := s.ListSendTestResults(ctx, "test.example", 0)
	if err != nil {
		t.Fatalf("ListSendTestResults: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, want 1", len(rows))
	}
	if rows[0].MessageID != "<msg-1@atmos.email>" {
		t.Errorf("MessageID = %q", rows[0].MessageID)
	}
	if rows[0].FetchedAt != 0 || rows[0].DKIMResult != "" {
		t.Errorf("freshly-recorded row should be unobserved; got fetched_at=%d dkim=%q",
			rows[0].FetchedAt, rows[0].DKIMResult)
	}

	// Now fill it in via UpdateSendTestResult.
	fetchedAt := time.Unix(1700000300, 0)
	if err := s.UpdateSendTestResult(ctx, "<msg-1@atmos.email>", "pass", "pass", "pass", "raw-header-here", fetchedAt); err != nil {
		t.Fatalf("UpdateSendTestResult: %v", err)
	}

	rows, err = s.ListSendTestResults(ctx, "test.example", 0)
	if err != nil {
		t.Fatalf("ListSendTestResults after update: %v", err)
	}
	if rows[0].DKIMResult != "pass" || rows[0].SPFResult != "pass" || rows[0].DMARCResult != "pass" {
		t.Errorf("update did not persist; got %+v", rows[0])
	}
	if rows[0].FetchedAt != fetchedAt.Unix() {
		t.Errorf("FetchedAt = %d, want %d", rows[0].FetchedAt, fetchedAt.Unix())
	}
}

// TestSendTestResults_LimitAndRetention pins the #1321 bounding: the list
// honors an explicit limit, and RecordSendTest caps each domain to the
// retention window so storage can't grow unbounded.
func TestSendTestResults_LimitAndRetention(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	// Explicit limit returns the newest-N (sent_at DESC, id DESC).
	base := time.Unix(1700000000, 0)
	for i := 0; i < 3; i++ {
		if _, err := s.RecordSendTest(ctx, "lim.example", "r@x.com",
			"<lim-"+strconv.Itoa(i)+"@atmos.email>", base.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	got, err := s.ListSendTestResults(ctx, "lim.example", 2)
	if err != nil {
		t.Fatalf("list limit=2: %v", err)
	}
	if len(got) != 2 || got[0].MessageID != "<lim-2@atmos.email>" {
		t.Fatalf("limit=2 → %d rows, first=%q; want 2 newest-first", len(got), got[0].MessageID)
	}

	// Retention: inserting beyond the cap evicts the oldest, leaving exactly
	// sendTestResultsRetention rows for the domain.
	over := sendTestResultsRetention + 5
	for i := 0; i < over; i++ {
		if _, err := s.RecordSendTest(ctx, "ret.example", "r@x.com",
			"<ret-"+strconv.Itoa(i)+"@atmos.email>", base.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("record ret %d: %v", i, err)
		}
	}
	all, err := s.ListSendTestResults(ctx, "ret.example", 1000)
	if err != nil {
		t.Fatalf("list ret: %v", err)
	}
	if len(all) != sendTestResultsRetention {
		t.Fatalf("after %d inserts, kept %d rows; want cap %d", over, len(all), sendTestResultsRetention)
	}
	// The newest survives; the oldest (ret-0) was evicted.
	if all[0].MessageID != "<ret-"+strconv.Itoa(over-1)+"@atmos.email>" {
		t.Errorf("newest = %q, want ret-%d", all[0].MessageID, over-1)
	}
	for _, r := range all {
		if r.MessageID == "<ret-0@atmos.email>" {
			t.Errorf("oldest row should have been evicted by retention")
		}
	}
}

func TestUpdateSendTestResult_UnknownMessageIDErrors(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	err := s.UpdateSendTestResult(ctx, "<nope@example>", "pass", "pass", "pass", "", time.Now())
	if err == nil {
		t.Errorf("expected error for unknown message_id")
	}
}

// TestCountDistinctReceiversWithDKIMPass verifies the phase 3
// auto-flip threshold query: only counts DISTINCT receivers (multiple
// passes from the same receiver count as one) and only counts rows
// with dkim_result = 'pass'.
func TestCountDistinctReceiversWithDKIMPass(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:dkim", "dkim.example")

	now := time.Now()
	// 3 rows: 2 distinct receivers pass, 1 receiver fails, 1 dup of
	// a passing receiver. Expected count: 2.
	id1, _ := s.RecordSendTest(ctx, "dkim.example", "member+gmail@gmail.com", "<m1@a>", now)
	id2, _ := s.RecordSendTest(ctx, "dkim.example", "member+proton@proton.me", "<m2@a>", now)
	id3, _ := s.RecordSendTest(ctx, "dkim.example", "member+yahoo@yahoo.com", "<m3@a>", now)
	id4, _ := s.RecordSendTest(ctx, "dkim.example", "member+gmail@gmail.com", "<m4@a>", now) // dup receiver
	if id1 == 0 || id2 == 0 || id3 == 0 || id4 == 0 {
		t.Fatalf("RecordSendTest returned id=0")
	}

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("UpdateSendTestResult: %v", err)
		}
	}
	must(s.UpdateSendTestResult(ctx, "<m1@a>", "pass", "pass", "pass", "", now))
	must(s.UpdateSendTestResult(ctx, "<m2@a>", "pass", "pass", "pass", "", now))
	must(s.UpdateSendTestResult(ctx, "<m3@a>", "fail", "pass", "pass", "", now))
	must(s.UpdateSendTestResult(ctx, "<m4@a>", "pass", "pass", "pass", "", now)) // dup receiver pass

	count, err := s.CountDistinctReceiversWithDKIMPass(ctx, "dkim.example")
	if err != nil {
		t.Fatalf("Count: %v", err)
	}
	if count != 2 {
		t.Errorf("count = %d, want 2 (distinct passing receivers; dup gmail counts once, yahoo failed)", count)
	}
}

func TestCountDistinctReceiversWithDKIMPass_NoneYet(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	count, err := s.CountDistinctReceiversWithDKIMPass(ctx, "fresh.example")
	if err != nil {
		t.Fatalf("Count: %v", err)
	}
	if count != 0 {
		t.Errorf("count = %d, want 0", count)
	}
}

func TestDeleteMemberCleansSendTestResults(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:del1", "del1.example")

	if _, err := s.RecordSendTest(ctx, "del1.example", "a@gmail.com", "<del1@a>", time.Now()); err != nil {
		t.Fatalf("RecordSendTest: %v", err)
	}

	rows, err := s.ListSendTestResults(ctx, "del1.example", 0)
	if err != nil {
		t.Fatalf("ListSendTestResults before delete: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("want 1 row before delete, got %d", len(rows))
	}

	if err := s.DeleteMember(ctx, "did:plc:del1"); err != nil {
		t.Fatalf("DeleteMember: %v", err)
	}

	rows, err = s.ListSendTestResults(ctx, "del1.example", 0)
	if err != nil {
		t.Fatalf("ListSendTestResults after delete: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("want 0 rows after delete, got %d", len(rows))
	}
}
