// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// DeliveryHealth holds delivery-backlog gauges for the operator dashboard.
// The gauges are read separately from the messages and members tables.
type DeliveryHealth struct {
	// Deferred is the number of messages currently in deferred state
	// (awaiting a retry). A growing deferred count is the earliest sign of
	// a downstream delivery problem (greylisting, throttling, an MX outage).
	Deferred int64
	// OldestUndeliveredAt is the created_at of the oldest message still
	// queued or deferred — i.e. how far behind the queue is. Zero when the
	// queue is empty.
	OldestUndeliveredAt time.Time
	// OldestPendingMemberAt is the created_at of the oldest member still
	// awaiting operator approval. Surfaced so a signup can't sit unattended;
	// zero when no member is pending.
	OldestPendingMemberAt time.Time
}

// DeliveryHealth reads the delivery-backlog gauges. created_at is stored as
// RFC3339 UTC text, so MIN() is a correct lexicographic minimum and parseTime
// recovers the time.Time (zero value for the empty-result NULL).
func (s *Store) DeliveryHealth(ctx context.Context) (DeliveryHealth, error) {
	var dh DeliveryHealth
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM messages WHERE status = ?`, MsgDeferred).Scan(&dh.Deferred); err != nil {
		return dh, fmt.Errorf("count deferred: %w", err)
	}

	var oldestMsg, oldestPending string
	if err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(MIN(created_at), '') FROM messages WHERE status IN (?, ?)`,
		MsgQueued, MsgDeferred).Scan(&oldestMsg); err != nil {
		return dh, fmt.Errorf("oldest undelivered: %w", err)
	}
	if err := s.accountsDB.QueryRowContext(ctx,
		`SELECT COALESCE(MIN(created_at), '') FROM members WHERE status = ?`,
		StatusPending).Scan(&oldestPending); err != nil {
		return dh, fmt.Errorf("oldest pending member: %w", err)
	}
	dh.OldestUndeliveredAt = parseTime(oldestMsg)
	dh.OldestPendingMemberAt = parseTime(oldestPending)
	return dh, nil
}

// LifetimeStats holds trigger-maintained counters that survive message
// retention and account deletion. These differ from the current-row counts
// in Stats.
type LifetimeStats struct {
	// Signups is every member row ever created (not just fully onboarded).
	Signups int64
	// MessagesSent is every message ever delivered (queued->sent), exact
	// from the migration that introduced the counter forward.
	MessagesSent int64
}

// LifetimeStats reads the monotonic all-time counters. Missing rows count as zero.
func (s *Store) LifetimeStats(ctx context.Context) (LifetimeStats, error) {
	var ls LifetimeStats
	if err := s.accountsDB.QueryRowContext(ctx, `SELECT COALESCE((SELECT value FROM account_lifetime_counters WHERE name = 'signups_total'), 0)`).Scan(&ls.Signups); err != nil {
		return ls, fmt.Errorf("read lifetime signups: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT value FROM lifetime_counters WHERE name = 'messages_sent_total'), 0)`).Scan(&ls.MessagesSent); err != nil {
		return ls, fmt.Errorf("read lifetime messages sent: %w", err)
	}
	return ls, nil
}

func (s *Store) Stats(ctx context.Context) (Stats, error) {
	var st Stats
	err := s.accountsDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM members`).Scan(&st.Members)
	if err != nil {
		return st, fmt.Errorf("count members: %w", err)
	}
	err = s.accountsDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM member_domains`).Scan(&st.Domains)
	if err != nil {
		return st, fmt.Errorf("count domains: %w", err)
	}
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages`).Scan(&st.Messages)
	if err != nil {
		return st, fmt.Errorf("count messages: %w", err)
	}
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE status = ?`, MsgBounced).Scan(&st.Bounces)
	if err != nil {
		return st, fmt.Errorf("count bounces: %w", err)
	}
	return st, nil
}

// AllMembersMessageCounts returns aggregate terminal and permanent hard-bounce
// message counts across every member since the given cutoff. Mirrors
// GetMessageCounts but without the member_did filter — used by the reputation
// dashboard's global bounce-rate stat card. Exhausted transient failures stay
// in the denominator but not the hard-bounce numerator.
func (s *Store) AllMembersMessageCounts(ctx context.Context, since time.Time) (total int64, bounced int64, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM messages WHERE status IN (?, ?) AND created_at >= ?`+excludeAutomatedSends,
		MsgSent, MsgBounced, formatTime(since),
	).Scan(&total)
	if err != nil {
		return 0, 0, fmt.Errorf("count all-members terminal: %w", err)
	}
	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM messages WHERE status = ? AND created_at >= ?`+hardBounceSMTPPredicate+excludeAutomatedSends,
		MsgBounced, formatTime(since),
	).Scan(&bounced)
	if err != nil {
		return 0, 0, fmt.Errorf("count all-members bounced: %w", err)
	}
	return total, bounced, nil
}

// AllMembersComplaintCount counts complaints across members since the cutoff.
// The message join applies the same relay-test and soft-clear exclusions used
// by the member complaint queries.
func (s *Store) AllMembersComplaintCount(ctx context.Context, since time.Time) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM feedback_events fe
		 LEFT JOIN messages m ON fe.message_id = m.message_id AND fe.member_did = m.member_did
		 WHERE fe.event_type = ? AND fe.created_at >= ?`+excludeAutomatedComplaints,
		"complaint", formatTime(since),
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count all-members complaints: %w", err)
	}
	return n, nil
}

// MemberCountsByStatus returns (active, suspended, pending, err) counts.
// Pending is surfaced separately so the admin dashboard can flag enrollments
// awaiting operator review — invisible pendings are the single-biggest
// "Dave submitted an hour ago and I never noticed" failure mode.
func (s *Store) MemberCountsByStatus(ctx context.Context) (int64, int64, int64, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, 0, 0, err
	}
	defer tx.Rollback()
	var held string
	if err := tx.QueryRowContext(ctx, `SELECT json_group_array(DISTINCT member_did) FROM member_mail_holds`).Scan(&held); err != nil {
		return 0, 0, 0, fmt.Errorf("read held members: %w", err)
	}
	var active, suspended, pending int64
	err = s.accountsDB.QueryRowContext(ctx, `WITH held_members AS (
		SELECT m.status FROM json_each(?) h CROSS JOIN members m ON m.did = h.value
	) SELECT
		COUNT(*) FILTER (WHERE status = 'active') - (SELECT COUNT(*) FROM held_members WHERE status = 'active'),
		COUNT(*) FILTER (WHERE status = 'suspended') + (SELECT COUNT(*) FROM held_members WHERE status != 'suspended'),
		COUNT(*) FILTER (WHERE status = 'pending') - (SELECT COUNT(*) FROM held_members WHERE status = 'pending')
		FROM members`, held).Scan(&active, &suspended, &pending)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("count members by status: %w", err)
	}
	return active, suspended, pending, nil
}
