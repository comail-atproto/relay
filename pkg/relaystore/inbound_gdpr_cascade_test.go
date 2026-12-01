// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Retention purges preserve recent rows. Member deletion must remove
// only that member's attributed or identifiable unattributed metadata.

import (
	"context"
	"testing"
	"time"
)

func seedInboundRow(t *testing.T, s *Store, memberDID, from, to string, received time.Time) int64 {
	t.Helper()
	id, err := s.InsertInboundMessage(context.Background(), &InboundMessage{
		ReceivedAt:     received,
		EnvelopeFrom:   from,
		EnvelopeTo:     to,
		LocalPart:      "bounces",
		Domain:         "atmos.email",
		Classification: "bounce-dsn",
		MemberDID:      memberDID,
		Subject:        "delivery status",
		SizeBytes:      512,
		RawHeaders:     "From: " + from + "\r\nTo: " + to,
		PayloadSummary: "hard bounce",
		Disposition:    "processed",
	})
	if err != nil {
		t.Fatalf("InsertInboundMessage: %v", err)
	}
	return id
}

func countInbound(t *testing.T, s *Store, memberDID string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM inbound_messages WHERE member_did = ?`, memberDID).Scan(&n); err != nil {
		t.Fatalf("count inbound for %s: %v", memberDID, err)
	}
	return n
}

func TestPurgeOldInboundMessages(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	seedInboundRow(t, s, "did:plc:a", "old@far.test", "x@atmos.email", now.Add(-40*24*time.Hour))  // old → purge
	seedInboundRow(t, s, "did:plc:a", "edge@far.test", "x@atmos.email", now.Add(-31*24*time.Hour)) // old → purge
	recentID := seedInboundRow(t, s, "did:plc:a", "new@far.test", "x@atmos.email", now.Add(-1*time.Hour))
	futureKeep := seedInboundRow(t, s, "did:plc:b", "now@far.test", "y@atmos.email", now.Add(-25*24*time.Hour)) // within 30d → keep

	cutoff := now.Add(-30 * 24 * time.Hour)
	deleted, err := s.PurgeOldInboundMessages(ctx, cutoff)
	if err != nil {
		t.Fatalf("PurgeOldInboundMessages: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("deleted = %d, want exactly 2 (only rows older than 30d)", deleted)
	}
	for _, id := range []int64{recentID, futureKeep} {
		var got int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM inbound_messages WHERE id = ?`, id).Scan(&got); err != nil {
			t.Fatalf("check survivor id=%d: %v", id, err)
		}
		if got != 1 {
			t.Errorf("row id=%d was purged but is within retention — purge over-deleted", id)
		}
	}
}

func TestPurgeOldInboundMessages_EmptyDB(t *testing.T) {
	s := testStore(t)
	deleted, err := s.PurgeOldInboundMessages(context.Background(), time.Now().UTC())
	if err != nil {
		t.Fatalf("PurgeOldInboundMessages empty: %v", err)
	}
	if deleted != 0 {
		t.Errorf("deleted = %d on empty DB, want 0", deleted)
	}
}

func TestDeleteMemberOwnership_DeletesInboundMessages_IsolatesOthers(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const didA, didB = "did:plc:erasea", "did:plc:keepb"
	insertTestMemberWithDomain(t, s, didA, "erasea.test")
	insertTestMemberWithDomain(t, s, didB, "keepb.test")

	now := time.Now().UTC()
	seedInboundRow(t, s, didA, "s1@far.test", "a@atmos.email", now)
	seedInboundRow(t, s, didA, "s2@far.test", "a@atmos.email", now)
	seedInboundRow(t, s, didB, "s3@far.test", "b@atmos.email", now)

	if got := countInbound(t, s, didA); got != 2 {
		t.Fatalf("precondition: member A inbound = %d, want 2", got)
	}

	if err := s.DeleteMemberOwnership(ctx, didA); err != nil {
		t.Fatalf("DeleteMemberOwnership(A): %v", err)
	}

	if got := countInbound(t, s, didA); got != 0 {
		t.Errorf("after erasure, member A inbound_messages = %d, want 0 (erasure did not delete them)", got)
	}
	if got := countInbound(t, s, didB); got != 1 {
		t.Errorf("after erasing A, member B inbound_messages = %d, want 1 — ERASURE LEAKED ACROSS MEMBERS", got)
	}
}

func TestAnonymizeFeedbackEvents_ScrubsDetails(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:details"
	insertTestMemberWithDomain(t, s, did, "details.test")
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO feedback_events (member_did, event_type, message_id, recipient, details, created_at)
		 VALUES (?, 'bounce', 'mid-d', 'r@example.com', 'non-DSN bounce message from victim@third-party.test', ?)`,
		did, formatTime(time.Now().UTC())); err != nil {
		t.Fatalf("insert feedback: %v", err)
	}

	if _, err := s.AnonymizeFeedbackEvents(ctx, did, "anon:didD", func(r string) string { return "anon:r" }); err != nil {
		t.Fatalf("AnonymizeFeedbackEvents: %v", err)
	}

	var details, eventType string
	if err := s.db.QueryRow(`SELECT details, event_type FROM feedback_events WHERE message_id = 'mid-d'`).Scan(&details, &eventType); err != nil {
		t.Fatalf("read after: %v", err)
	}
	if details != "" {
		t.Errorf("details = %q after anonymization — raw third-party sender PII survived the erasure cascade", details)
	}
	if eventType != "bounce" {
		t.Errorf("event_type = %q, want 'bounce' — the reputation signal must be preserved", eventType)
	}
}

// Unattributed bounces match the member's VERP hash or domains; attributed
// rows belonging to another member must survive even with the same hash.
// The fixture hash is independently computed to catch formula drift.
func TestDeleteMemberOwnership_DeletesUnattributedResidue(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const didA = "did:plc:residuetest567890abcdef"
	const wantHash = "0004f7a8bde01109" // independent sha256(didA)[:8] hex

	if got := memberVERPHash(didA); got != wantHash {
		t.Fatalf("memberVERPHash(%q) = %q, want %q (independent) — VERP hash formula drifted from relay.shortHash; unattributed-bounce erasure would silently miss real bounces", didA, got, wantHash)
	}

	insertTestMemberWithDomain(t, s, didA, "a.test")

	seed := func(memberDID, envelopeTo, domain string) int64 {
		id, err := s.InsertInboundMessage(ctx, &InboundMessage{
			ReceivedAt: time.Now().UTC(), EnvelopeFrom: "sender@far.test", EnvelopeTo: envelopeTo,
			LocalPart: "x", Domain: domain, Classification: "bounce-dsn", MemberDID: memberDID,
			SizeBytes: 1, RawHeaders: "h", PayloadSummary: "p", Disposition: "dropped",
		})
		if err != nil {
			t.Fatalf("seed inbound: %v", err)
		}
		return id
	}

	idBounce := seed("", "bounces+"+wantHash+"+deadbeef@atmos.email", "atmos.email")
	idDirect := seed("", "reply@a.test", "a.test")
	idOther := seed("", "bounces+ffffffffffffffff+aa@atmos.email", "atmos.email")                  // different member's hash
	idGeneric := seed("", "postmaster@atmos.email", "atmos.email")                                 // no hash, not A's domain
	idAttribB := seed("did:plc:someoneelse", "bounces+"+wantHash+"+zz@atmos.email", "atmos.email") // attributed elsewhere: member_did!='' protects it even though it carries A's hash

	if err := s.DeleteMemberOwnership(ctx, didA); err != nil {
		t.Fatalf("DeleteMemberOwnership: %v", err)
	}

	for name, id := range map[string]int64{"verp-bounce": idBounce, "direct-to-A-domain": idDirect} {
		if got, _ := s.GetInboundMessage(ctx, id); got != nil {
			t.Errorf("%s row (id=%d) survived erasure — unattributed residue not deleted", name, id)
		}
	}
	for name, id := range map[string]int64{"other-member-bounce": idOther, "generic-postmaster": idGeneric, "attributed-other-member": idAttribB} {
		if got, _ := s.GetInboundMessage(ctx, id); got == nil {
			t.Errorf("%s row (id=%d) was deleted by A's erasure — OVER-DELETION across members", name, id)
		}
	}
}
