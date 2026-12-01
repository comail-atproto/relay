// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestLifetimeCounters_SignupsIncrementOnGenuineInsert(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Fresh :memory: DB seeds signups_total at COUNT(members)=0.
	if got := mustLifetime(t, s).Signups; got != 0 {
		t.Fatalf("seed signups_total = %d, want 0", got)
	}

	// Two direct inserts via different paths.
	if err := s.InsertMember(ctx, &Member{DID: "did:plc:a", Status: StatusActive, HourlyLimit: 100, DailyLimit: 1000, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("InsertMember a: %v", err)
	}
	if err := s.EnrollMember(ctx,
		&Member{DID: "did:plc:b", Status: StatusPending, HourlyLimit: 100, DailyLimit: 1000, CreatedAt: now, UpdatedAt: now},
		&MemberDomain{Domain: "b.example.com", DID: "did:plc:b", APIKeyHash: []byte("h"), DKIMSelector: "s", DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), CreatedAt: now},
	); err != nil {
		t.Fatalf("EnrollMember b: %v", err)
	}
	if got := mustLifetime(t, s).Signups; got != 2 {
		t.Fatalf("after 2 inserts signups_total = %d, want 2", got)
	}

	// Upsert the same DID twice: first call inserts (counts), second resolves
	// to UPDATE (must NOT count).
	if _, err := s.UpsertEmailUnverifiedMember(ctx, "did:plc:c", "c.test", "c@example.com"); err != nil {
		t.Fatalf("UpsertEmailUnverifiedMember c #1: %v", err)
	}
	if _, err := s.UpsertEmailUnverifiedMember(ctx, "did:plc:c", "c.test", "c@example.com"); err != nil {
		t.Fatalf("UpsertEmailUnverifiedMember c #2: %v", err)
	}
	if got := mustLifetime(t, s).Signups; got != 3 {
		t.Fatalf("after upsert dup signups_total = %d, want 3 (no double-count)", got)
	}

	// EnrollMember with member==nil (existing DID adds a domain) must NOT count.
	if err := s.EnrollMember(ctx, nil,
		&MemberDomain{Domain: "a2.example.com", DID: "did:plc:a", APIKeyHash: []byte("h"), DKIMSelector: "s", DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), CreatedAt: now},
	); err != nil {
		t.Fatalf("EnrollMember nil-member: %v", err)
	}
	if got := mustLifetime(t, s).Signups; got != 3 {
		t.Fatalf("after domain-only enroll signups_total = %d, want 3", got)
	}
}

// At-least-once delivery replays must not increment messages_sent_total twice.
func TestLifetimeCounters_MessagesSentOnTransition(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:m", Status: StatusActive, HourlyLimit: 100, DailyLimit: 1000, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if got := mustLifetime(t, s).MessagesSent; got != 0 {
		t.Fatalf("seed messages_sent_total = %d, want 0", got)
	}

	id1, err := s.InsertMessage(ctx, &Message{MemberDID: "did:plc:m", FromAddr: "a@x", ToAddr: "b@y", MessageID: "<1@x>", Status: MsgQueued, CreatedAt: now})
	if err != nil {
		t.Fatalf("InsertMessage 1: %v", err)
	}
	// queued -> sent : counts.
	if err := s.UpdateMessageStatus(ctx, id1, MsgSent, 250); err != nil {
		t.Fatalf("UpdateMessageStatus sent: %v", err)
	}
	if got := mustLifetime(t, s).MessagesSent; got != 1 {
		t.Fatalf("after first sent messages_sent_total = %d, want 1", got)
	}
	// Replay: sent -> sent must NOT count again.
	if err := s.UpdateMessageStatus(ctx, id1, MsgSent, 250); err != nil {
		t.Fatalf("UpdateMessageStatus replay sent: %v", err)
	}
	if got := mustLifetime(t, s).MessagesSent; got != 1 {
		t.Fatalf("after replay messages_sent_total = %d, want 1 (idempotent)", got)
	}

	// A message that defers then sends counts exactly once.
	id2, err := s.InsertMessage(ctx, &Message{MemberDID: "did:plc:m", FromAddr: "a@x", ToAddr: "c@y", MessageID: "<2@x>", Status: MsgQueued, CreatedAt: now})
	if err != nil {
		t.Fatalf("InsertMessage 2: %v", err)
	}
	if err := s.UpdateMessageStatus(ctx, id2, MsgDeferred, 451); err != nil {
		t.Fatalf("UpdateMessageStatus deferred: %v", err)
	}
	if err := s.UpdateMessageStatus(ctx, id2, MsgSent, 250); err != nil {
		t.Fatalf("UpdateMessageStatus deferred->sent: %v", err)
	}
	if got := mustLifetime(t, s).MessagesSent; got != 2 {
		t.Fatalf("after deferred->sent messages_sent_total = %d, want 2", got)
	}

	// A bounce never counts as a send.
	id3, err := s.InsertMessage(ctx, &Message{MemberDID: "did:plc:m", FromAddr: "a@x", ToAddr: "d@y", MessageID: "<3@x>", Status: MsgQueued, CreatedAt: now})
	if err != nil {
		t.Fatalf("InsertMessage 3: %v", err)
	}
	if err := s.UpdateMessageStatus(ctx, id3, MsgBounced, 550); err != nil {
		t.Fatalf("UpdateMessageStatus bounced: %v", err)
	}
	if got := mustLifetime(t, s).MessagesSent; got != 2 {
		t.Fatalf("after bounce messages_sent_total = %d, want 2", got)
	}
}

func TestLifetimeCounters_MonotonicAcrossPurgeAndDelete(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.Add(-60 * 24 * time.Hour) // older than the 30d purge cutoff

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:victim", Status: StatusActive, HourlyLimit: 100, DailyLimit: 1000, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	// One old sent message that the purge will delete.
	idOld, err := s.InsertMessage(ctx, &Message{MemberDID: "did:plc:victim", FromAddr: "a@x", ToAddr: "b@y", MessageID: "<old@x>", Status: MsgQueued, CreatedAt: old})
	if err != nil {
		t.Fatalf("InsertMessage old: %v", err)
	}
	if err := s.UpdateMessageStatus(ctx, idOld, MsgSent, 250); err != nil {
		t.Fatalf("UpdateMessageStatus old sent: %v", err)
	}

	before := mustLifetime(t, s)
	if before.Signups != 1 || before.MessagesSent != 1 {
		t.Fatalf("before counters = %+v, want {1,1}", before)
	}

	// Purge old terminal messages (matches workers.go behaviour).
	if _, err := s.PurgeOldMessages(ctx, now.Add(-30*24*time.Hour)); err != nil {
		t.Fatalf("PurgeOldMessages: %v", err)
	}
	// Hard-delete the account (GDPR DeleteMember wipes members + messages).
	if err := s.DeleteMember(ctx, "did:plc:victim"); err != nil {
		t.Fatalf("DeleteMember: %v", err)
	}

	after := mustLifetime(t, s)
	if after.Signups != before.Signups || after.MessagesSent != before.MessagesSent {
		t.Fatalf("counters changed after purge+delete: before=%+v after=%+v (must be monotonic)", before, after)
	}

	// And the live COUNT(*) really did shrink, proving the counters decoupled.
	st, err := s.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if st.Members != 0 {
		t.Fatalf("live member count = %d, want 0 after delete", st.Members)
	}
}

func mustLifetime(t *testing.T, s *Store) LifetimeStats {
	t.Helper()
	ls, err := s.LifetimeStats(context.Background())
	if err != nil {
		t.Fatalf("LifetimeStats: %v", err)
	}
	return ls
}
