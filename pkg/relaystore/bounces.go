// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// BounceListFilter narrows a ListBounces query. All fields are optional;
// the zero value lists the most recent bounces across every member.
// Limit/Offset drive pagination (the caller is expected to set Limit).
type BounceListFilter struct {
	Since, Until    time.Time
	RecipientDomain string // suffix match on the to_addr domain (after @)
	SMTPCodeMin     int    // 0 = no lower bound; common: 400, 500
	SMTPCodeMax     int    // 0 = no upper bound; common: 499, 599
	MemberDID       string
	BounceKind      string // "bounce_hard" / "bounce_soft" — matches the latest feedback classification ("" = any)
	Limit, Offset   int
	// IncludeTest includes relay test/warmup bounces. They are hidden by default.
	IncludeTest bool
	// ShowCleared includes bounces an operator soft-cleared. Clear metadata
	// is returned with each row so the UI can identify them.
	ShowCleared bool
}

// BounceRecord is one row of the bounce list: the message that bounced
// plus the paired feedback_events bounce classification (event_type +
// details) when one exists.
type BounceRecord struct {
	RowID           int64  // messages.id, used by ClearBounce
	MessageID       string // the email Message-ID header value
	MemberDID       string
	FromAddr        string
	ToAddr          string
	SMTPCode        int
	BounceEventType string // bounce_hard | bounce_soft | "" if no fe row
	BounceDetails   string
	CreatedAt       time.Time
	// Cleared identifies an operator-cleared bounce; the remaining fields
	// record the actor, reason and timestamp. Uncleared rows have zero values.
	Cleared       bool
	ClearedActor  string
	ClearedReason string
	ClearedAt     time.Time
}

// ListBounces returns bounced messages newest-first, filtered by f and
// paginated by f.Limit/f.Offset. Excludes is_test=1 traffic unless
// f.IncludeTest is set. The bounce classification (event_type, details)
// is pulled from the most recent matching feedback_events row via a
// correlated subquery — a LEFT JOIN would multiply rows when a message
// has more than one feedback event, which would corrupt pagination.
func (s *Store) ListBounces(ctx context.Context, f BounceListFilter) ([]BounceRecord, error) {
	var where []string
	var args []any

	where = append(where, "m.status = ?")
	args = append(args, MsgBounced)

	if !f.IncludeTest {
		where = append(where, "m.is_test = 0")
	}
	if !f.Since.IsZero() {
		where = append(where, "m.created_at >= ?")
		args = append(args, formatTime(f.Since))
	}
	if !f.Until.IsZero() {
		where = append(where, "m.created_at < ?")
		args = append(args, formatTime(f.Until))
	}
	if d := strings.TrimSpace(f.RecipientDomain); d != "" {
		where = append(where, "LOWER(m.to_addr) LIKE ?")
		args = append(args, "%@"+strings.ToLower(d))
	}
	if f.SMTPCodeMin > 0 {
		where = append(where, "m.smtp_code >= ?")
		args = append(args, f.SMTPCodeMin)
	}
	if f.SMTPCodeMax > 0 {
		where = append(where, "m.smtp_code <= ?")
		args = append(args, f.SMTPCodeMax)
	}
	if did := strings.TrimSpace(f.MemberDID); did != "" {
		where = append(where, "m.member_did = ?")
		args = append(args, did)
	}
	if k := strings.TrimSpace(f.BounceKind); k != "" {
		// Filter on the latest classification, matching the displayed type.
		where = append(where, `(SELECT fe.event_type FROM feedback_events fe
			 WHERE fe.message_id = m.message_id AND fe.member_did = m.member_did
			   AND fe.event_type LIKE 'bounce%'
			 ORDER BY fe.created_at DESC, fe.id DESC LIMIT 1) = ?`)
		args = append(args, k)
	}
	if !f.ShowCleared {
		where = append(where, "m.cleared_at = ''")
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	args = append(args, limit, offset)

	query := `
		SELECT m.id, m.member_did, m.from_addr, m.to_addr, m.message_id,
		       m.smtp_code, m.created_at,
		       m.cleared_at, m.cleared_actor, m.cleared_reason,
		       COALESCE((SELECT fe.event_type FROM feedback_events fe
		                 WHERE fe.message_id = m.message_id AND fe.member_did = m.member_did
		                   AND fe.event_type LIKE 'bounce%'
		                 ORDER BY fe.created_at DESC, fe.id DESC LIMIT 1), '') AS event_type,
		       COALESCE((SELECT fe.details FROM feedback_events fe
		                 WHERE fe.message_id = m.message_id AND fe.member_did = m.member_did
		                   AND fe.event_type LIKE 'bounce%'
		                 ORDER BY fe.created_at DESC, fe.id DESC LIMIT 1), '') AS details
		FROM messages m
		WHERE ` + strings.Join(where, " AND ") + `
		ORDER BY m.created_at DESC, m.id DESC
		LIMIT ? OFFSET ?`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list bounces: %w", err)
	}
	defer rows.Close()

	var out []BounceRecord
	for rows.Next() {
		var b BounceRecord
		var createdAt, clearedAt string
		if err := rows.Scan(
			&b.RowID, &b.MemberDID, &b.FromAddr, &b.ToAddr, &b.MessageID,
			&b.SMTPCode, &createdAt, &clearedAt, &b.ClearedActor, &b.ClearedReason,
			&b.BounceEventType, &b.BounceDetails,
		); err != nil {
			return nil, fmt.Errorf("scan bounce: %w", err)
		}
		b.CreatedAt = parseTime(createdAt)
		if clearedAt != "" {
			b.Cleared = true
			b.ClearedAt = parseTime(clearedAt)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter bounces: %w", err)
	}
	return out, nil
}

// ClearBounce stamps clear metadata and writes a member review note in one
// transaction. Actor and reason are required. Missing, non-bounced or already
// cleared rows return false. Reputation queries exclude cleared messages.
func (s *Store) ClearBounce(ctx context.Context, rowID int64, actor, reason string) (cleared bool, err error) {
	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)
	if actor == "" || reason == "" {
		return false, fmt.Errorf("clear bounce: actor and reason are required")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("clear bounce begin tx: %w", err)
	}
	defer tx.Rollback()

	now := formatTime(time.Now().UTC())
	res, err := tx.ExecContext(ctx,
		`UPDATE messages SET cleared_at = ?, cleared_actor = ?, cleared_reason = ?
		 WHERE id = ? AND status = ? AND cleared_at = ''`,
		now, actor, reason, rowID, MsgBounced,
	)
	if err != nil {
		return false, fmt.Errorf("clear bounce update: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("clear bounce rows affected: %w", err)
	}
	if n == 0 {
		// Already cleared, not a bounce, or no such row — idempotent no-op.
		return false, tx.Commit()
	}

	var memberDID string
	if err := tx.QueryRowContext(ctx, `SELECT member_did FROM messages WHERE id = ?`, rowID).Scan(&memberDID); err != nil {
		return false, fmt.Errorf("clear bounce lookup member: %w", err)
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO member_review_notes (member_did, action, actor, note, reviewed_at)
		 VALUES (?, ?, ?, ?, ?)`,
		memberDID, ReviewActionBounceCleared, actor, reason, now,
	); err != nil {
		return false, fmt.Errorf("clear bounce audit: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("clear bounce commit: %w", err)
	}
	return true, nil
}

// ListBouncesForMember binds memberDID in a dedicated query, keeping member
// reads scoped independently of the optional operator filters in ListBounces.
// Callers must supply the authenticated session DID. Test messages are excluded;
// soft-cleared bounces remain visible with their clear metadata.
//
// Correlated subqueries select the latest feedback classification without
// multiplying message rows. Ordering is created_at DESC, id DESC. Nonpositive
// limits default to 50, limits above 200 are capped, and negative offsets
// become zero. Empty results are non-nil slices.
func (s *Store) ListBouncesForMember(ctx context.Context, memberDID string, limit, offset int) ([]BounceRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}

	query := `
		SELECT m.id, m.member_did, m.from_addr, m.to_addr, m.message_id,
		       m.smtp_code, m.created_at,
		       m.cleared_at, m.cleared_actor, m.cleared_reason,
		       COALESCE((SELECT fe.event_type FROM feedback_events fe
		                 WHERE fe.message_id = m.message_id AND fe.member_did = m.member_did
		                   AND fe.event_type LIKE 'bounce%'
		                 ORDER BY fe.created_at DESC, fe.id DESC LIMIT 1), '') AS event_type,
		       COALESCE((SELECT fe.details FROM feedback_events fe
		                 WHERE fe.message_id = m.message_id AND fe.member_did = m.member_did
		                   AND fe.event_type LIKE 'bounce%'
		                 ORDER BY fe.created_at DESC, fe.id DESC LIMIT 1), '') AS details
		FROM messages m
		WHERE m.member_did = ? AND m.status = ? AND m.is_test = 0
		ORDER BY m.created_at DESC, m.id DESC
		LIMIT ? OFFSET ?`

	rows, err := s.db.QueryContext(ctx, query, memberDID, MsgBounced, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list bounces for member: %w", err)
	}
	defer rows.Close()

	out := make([]BounceRecord, 0, limit)
	for rows.Next() {
		var b BounceRecord
		var createdAt, clearedAt string
		if err := rows.Scan(
			&b.RowID, &b.MemberDID, &b.FromAddr, &b.ToAddr, &b.MessageID,
			&b.SMTPCode, &createdAt, &clearedAt, &b.ClearedActor, &b.ClearedReason,
			&b.BounceEventType, &b.BounceDetails,
		); err != nil {
			return nil, fmt.Errorf("scan bounce for member: %w", err)
		}
		b.CreatedAt = parseTime(createdAt)
		if clearedAt != "" {
			b.Cleared = true
			b.ClearedAt = parseTime(clearedAt)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter bounces for member: %w", err)
	}
	return out, nil
}
