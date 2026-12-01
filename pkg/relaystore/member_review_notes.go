// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"time"
)

const (
	ReviewActionKeepSuspended = "keep_suspended"
	ReviewActionReactivated   = "reactivated"
	// ReviewActionBounceCleared records an operator bounce clear for the
	// message's member DID.
	ReviewActionBounceCleared = "bounce_cleared"
	// Suppression actions retain actor and reason in the member audit history.
	ReviewActionSuppressionRemoved = "suppression_removed"
	ReviewActionSuppressionAdded   = "suppression_added"
	// Warming actions retain operator tier-pin decisions in the same history.
	ReviewActionWarmingOverrideSet     = "warming_override_set"
	ReviewActionWarmingOverrideCleared = "warming_override_cleared"
	// ReviewActionAccountClassSet records an operator's explicit sender
	// profile transition (standard <-> enterprise).
	ReviewActionAccountClassSet       = "account_class_set"
	ReviewActionFoundingMemberGranted = "founding_member_granted"
	ReviewActionDomainRemoved         = "domain_removed"
)

// MemberReviewNote records an operator action for a member DID. Actor is
// stored as supplied; authentication and attribution belong to the caller.
type MemberReviewNote struct {
	ID         int64
	MemberDID  string
	Action     string
	Actor      string
	Note       string
	ReviewedAt time.Time
}

// InsertMemberReviewNote appends a review note for a member. Returns the
// inserted row ID.
func (s *Store) InsertMemberReviewNote(ctx context.Context, n *MemberReviewNote) (int64, error) {
	reviewedAt := n.ReviewedAt
	if reviewedAt.IsZero() {
		reviewedAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO member_review_notes (member_did, action, actor, note, reviewed_at)
		 VALUES (?, ?, ?, ?, ?)`,
		n.MemberDID, n.Action, n.Actor, n.Note, formatTime(reviewedAt),
	)
	if err != nil {
		return 0, fmt.Errorf("insert member review note: %w", err)
	}
	return res.LastInsertId()
}

// ListMemberReviewNotes returns notes for a DID, newest first.
func (s *Store) ListMemberReviewNotes(ctx context.Context, did string) ([]MemberReviewNote, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, member_did, action, actor, note, reviewed_at
		 FROM member_review_notes WHERE member_did = ?
		 ORDER BY reviewed_at DESC, id DESC`,
		did,
	)
	if err != nil {
		return nil, fmt.Errorf("list member review notes: %w", err)
	}
	defer rows.Close()

	var out []MemberReviewNote
	for rows.Next() {
		var n MemberReviewNote
		var reviewedAt string
		if err := rows.Scan(&n.ID, &n.MemberDID, &n.Action, &n.Actor, &n.Note, &reviewedAt); err != nil {
			return nil, fmt.Errorf("scan review note: %w", err)
		}
		n.ReviewedAt = parseTime(reviewedAt)
		out = append(out, n)
	}
	return out, rows.Err()
}

// ListMemberReviewNotesPage orders notes by reviewed_at and ID descending.
// Limits outside 1..500 use 50; negative offsets use zero.
func (s *Store) ListMemberReviewNotesPage(ctx context.Context, did string, limit, offset int) ([]MemberReviewNote, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, member_did, action, actor, note, reviewed_at
		 FROM member_review_notes WHERE member_did = ?
		 ORDER BY reviewed_at DESC, id DESC LIMIT ? OFFSET ?`,
		did, limit, offset,
	)
	if err != nil {
		return nil, fmt.Errorf("list member review notes page: %w", err)
	}
	defer rows.Close()

	var out []MemberReviewNote
	for rows.Next() {
		var n MemberReviewNote
		var reviewedAt string
		if err := rows.Scan(&n.ID, &n.MemberDID, &n.Action, &n.Actor, &n.Note, &reviewedAt); err != nil {
			return nil, fmt.Errorf("scan review note: %w", err)
		}
		n.ReviewedAt = parseTime(reviewedAt)
		out = append(out, n)
	}
	return out, rows.Err()
}

// ListDIDsReactivatedSince returns DIDs with reactivation notes at or
// after the cutoff, most recently reactivated first.
func (s *Store) ListDIDsReactivatedSince(ctx context.Context, since time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT member_did FROM member_review_notes
		 WHERE action = ? AND reviewed_at >= ?
		 GROUP BY member_did
		 ORDER BY MAX(reviewed_at) DESC`,
		ReviewActionReactivated, formatTime(since),
	)
	if err != nil {
		return nil, fmt.Errorf("list reactivated dids: %w", err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var did string
		if err := rows.Scan(&did); err != nil {
			return nil, err
		}
		out = append(out, did)
	}
	return out, rows.Err()
}

// CountRelayRejectedSince counts relay_rejected events for the sender DID
// at or after the cutoff, using relay_events rather than message rows.
func (s *Store) CountRelayRejectedSince(ctx context.Context, senderDID string, since time.Time) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM relay_events
		 WHERE action_name = 'relay_rejected' AND sender_did = ? AND event_timestamp >= ?`,
		senderDID, formatTime(since),
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count relay_rejected since: %w", err)
	}
	return n, nil
}

// LatestSuspendEvent returns the latest member_suspended event for a DID
// or nil if absent. Its event timestamp is distinct from updated_at, which
// changes on other member writes.
func (s *Store) LatestSuspendEvent(ctx context.Context, senderDID string) (*RelayEvent, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, action_id, kafka_offset, ingested_at, event_timestamp,
		        action_name, event_type, sender_did, sender_domain, recipient_domain,
		        smtp_code, delivery_status, reject_reason, content_fingerprint,
		        verdicts, labels_applied, raw
		 FROM relay_events
		 WHERE action_name = 'member_suspended' AND sender_did = ?
		 ORDER BY event_timestamp DESC, id DESC LIMIT 1`,
		senderDID,
	)
	return scanRelayEvent(row)
}
