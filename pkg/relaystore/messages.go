// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// SentEmailsFilter narrows ListSentEmailsForMember. Zero-value fields
// (empty string) mean "no constraint on that dimension".
type SentEmailsFilter struct {
	Domain string // exact sender-domain match (the part after '@' in from_addr)
	Status string // exact delivery-status match (sent|bounced|failed|queued)
}

func (s *Store) InsertMessage(ctx context.Context, m *Message) (id int64, err error) {
	defer func() { err = s.recordIfBusy("insert_message", err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	id, err = s.insertMessage(ctx, tx, m)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

func (s *Store) insertMessage(ctx context.Context, tx *sql.Tx, m *Message) (int64, error) {
	if err := s.checkDeliverySender(ctx, tx, m.MemberDID); err != nil {
		return 0, fmt.Errorf("check message sender: %w", err)
	}
	hosted, err := s.hostedSender(ctx, tx, m.MemberDID)
	if err != nil {
		return 0, err
	}
	var domainKey, verpKey string
	if hosted {
		private, domain, verp := s.privateMessage(m)
		m, domainKey, verpKey = &private, domain, verp
	}
	isTest := 0
	if m.IsTest {
		isTest = 1
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO messages (member_did, from_addr, to_addr, message_id, status, smtp_code, created_at, delivered_at, content_fingerprint, is_test, category, recipient_domain_key, recipient_verp_key)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.MemberDID, m.FromAddr, m.ToAddr, m.MessageID, m.Status, m.SMTPCode,
		formatTime(m.CreatedAt), formatTime(m.DeliveredAt), m.ContentFingerprint, isTest, m.Category, domainKey, verpKey,
	)
	if err != nil {
		return 0, fmt.Errorf("insert message: %w", err)
	}
	return res.LastInsertId()
}

func (s *Store) GetMessage(ctx context.Context, id int64) (*Message, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, member_did, from_addr, to_addr, message_id, status, smtp_code, created_at, delivered_at, content_fingerprint, is_test, category
		 FROM messages WHERE id = ?`, id,
	)
	return scanMessage(row)
}

// MessageDelivery is the delivery state needed for a member API lookup.
type MessageDelivery struct {
	Domain      string
	Status      string
	SMTPCode    int
	CreatedAt   time.Time
	DeliveredAt time.Time
}

// GetMemberMessageDelivery filters by member before loading delivery metadata.
// The caller must also authorize the sender domain.
func (s *Store) GetMemberMessageDelivery(ctx context.Context, did string, id int64) (*MessageDelivery, error) {
	var result MessageDelivery
	var from, createdAt, deliveredAt string
	err := s.db.QueryRowContext(ctx, `SELECT from_addr, status, smtp_code, created_at, delivered_at
		FROM messages WHERE id = ? AND member_did = ?`, id, did).
		Scan(&from, &result.Status, &result.SMTPCode, &createdAt, &deliveredAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read message delivery: %w", err)
	}
	if i := strings.LastIndexByte(from, '@'); i > 0 {
		result.Domain = from[i+1:]
	}
	result.CreatedAt = parseTime(createdAt)
	result.DeliveredAt = parseTime(deliveredAt)
	return &result, nil
}

func (s *Store) GetMessageByMessageID(ctx context.Context, messageID string) (*Message, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, member_did, from_addr, to_addr, message_id, status, smtp_code, created_at, delivered_at, content_fingerprint, is_test, category
		 FROM messages WHERE message_id IN (?, ?)`, messageID, s.messageKey(messageID),
	)
	return scanMessage(row)
}

func (s *Store) UpdateMessageStatus(ctx context.Context, id int64, status string, smtpCode int) error {
	deliveredAt := ""
	if status == MsgSent {
		deliveredAt = formatTime(time.Now().UTC())
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE messages SET status = ?, smtp_code = ?, delivered_at = ? WHERE id = ?`,
		status, smtpCode, deliveredAt, id,
	)
	if err != nil {
		return s.recordIfBusy("update_message_status", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if rows == 0 {
		return ErrMessageNotFound
	}
	return nil
}

// ListQueuedMessageIDsOlderThan returns message row IDs whose status
// is still "queued" and whose created_at is at least minAge old.
// Used by the orphan-reconciliation janitor to find rows whose spool
// file vanished (Enqueue failure mid-batch, manual spool wipe, FS
// corruption). minAge prevents racing with rows that were just
// inserted but haven't had their spool file landed yet.
func (s *Store) ListQueuedMessageIDsOlderThan(ctx context.Context, minAge time.Duration, limit int) ([]int64, error) {
	if limit <= 0 {
		limit = 100
	}
	cutoff := formatTime(time.Now().UTC().Add(-minAge))
	rows, err := s.db.QueryContext(ctx,
		`SELECT id FROM messages WHERE status = ? AND created_at < ? AND NOT EXISTS (SELECT 1 FROM pds_submission_accounting p WHERE p.message_id = messages.id) ORDER BY id ASC LIMIT ?`,
		MsgQueued, cutoff, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("query queued: %w", err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan queued id: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter queued ids: %w", err)
	}
	return ids, nil
}

// ListSentEmailsForMember returns only memberDID's envelope metadata,
// including every delivery status. The table stores no subject or body.
// Domain and status filters use exact matches with bound parameters.
//
// Ordering is created_at DESC, id DESC. Nonpositive limits default to 50,
// limits above 200 are capped, and negative offsets become zero. An empty
// result is a non-nil slice so JSON callers receive [].
func (s *Store) ListSentEmailsForMember(ctx context.Context, memberDID string, f SentEmailsFilter, limit, offset int) ([]Message, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}

	var sb strings.Builder
	sb.WriteString(`SELECT id, member_did, from_addr, to_addr, message_id, status, smtp_code, created_at, delivered_at, content_fingerprint, is_test, category
		 FROM messages WHERE member_did = ?`)
	args := []any{memberDID}
	if f.Domain != "" {
		sb.WriteString(` AND substr(from_addr, instr(from_addr, '@') + 1) = ?`)
		args = append(args, f.Domain)
	}
	if f.Status != "" {
		sb.WriteString(` AND status = ?`)
		args = append(args, f.Status)
	}
	sb.WriteString(` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`)
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("query sent emails: %w", err)
	}
	defer rows.Close()
	out := make([]Message, 0, limit)
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, fmt.Errorf("scan sent email: %w", err)
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter sent emails: %w", err)
	}
	return out, nil
}

// DistinctSentEmailDomainsForMember returns the DISTINCT sender domains
// the member has sent from, sorted ascending, deduped, capped at 500.
// Used by the /account/sent-emails page to populate the domain filter
// dropdown with the complete set (not just the domains on the current
// page). Returns an empty (non-nil) slice when the member has sent
// nothing or has no from_addr with an '@'.
func (s *Store) DistinctSentEmailDomainsForMember(ctx context.Context, memberDID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT DISTINCT substr(from_addr, instr(from_addr,'@')+1) AS domain
		 FROM messages WHERE member_did = ? AND instr(from_addr,'@') > 0
		 ORDER BY domain LIMIT 500`,
		memberDID,
	)
	if err != nil {
		return nil, fmt.Errorf("query distinct sent-email domains: %w", err)
	}
	defer rows.Close()
	out := make([]string, 0, 16)
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, fmt.Errorf("scan distinct sent-email domain: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter distinct sent-email domains: %w", err)
	}
	return out, nil
}

func scanMessage(sc scanner) (*Message, error) {
	var m Message
	var createdAt, deliveredAt string
	var isTest int

	err := sc.Scan(
		&m.ID, &m.MemberDID, &m.FromAddr, &m.ToAddr, &m.MessageID,
		&m.Status, &m.SMTPCode, &createdAt, &deliveredAt, &m.ContentFingerprint,
		&isTest, &m.Category,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan message: %w", err)
	}

	m.CreatedAt = parseTime(createdAt)
	m.DeliveredAt = parseTime(deliveredAt)
	m.IsTest = isTest != 0
	return &m, nil
}

// DeleteRejectedMessage removes a message row that never entered the
// delivery queue and releases its PDS accounting binding. A credit rejection
// is a synchronous submission failure, not send history: keeping one failed
// row per recipient would let unfunded retries grow the messages table
// without consuming the refunded sending quota. Only queued rows are removed,
// so a concurrent delivery update is never lost.
func (s *Store) DeleteRejectedMessage(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The batch membership only guards startup cleanup for a row that
	// never entered the delivery queue, so drop it with any rejection.
	if _, err := tx.ExecContext(ctx, `DELETE FROM credit_batch_messages WHERE message_row_id = ?`, id); err != nil {
		return s.recordIfBusy("delete_rejected_message", err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM messages WHERE id = ? AND status = ?`, id, MsgQueued)
	if err != nil {
		return s.recordIfBusy("delete_rejected_message", err)
	}
	deleted, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if deleted == 0 {
		// The row was already delivered or marked failed; still keep
		// the batch-membership cleanup above.
		return tx.Commit()
	}
	// A charged PDS recipient keeps its idempotency record, but it must not
	// point at the removed row or a retry would treat the message as already
	// persisted and fail closed.
	if _, err := tx.ExecContext(ctx, `UPDATE pds_submission_accounting SET message_id = 0 WHERE message_id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// PurgeOldMessages deletes terminal (sent/bounced) messages created before
// the given cutoff time. Failed rows are kept: messages has no failure
// timestamp (delivered_at is cleared on failure), so a created_at cutoff
// could delete a delayed message that failed just now, before delivery
// handling reads the row for its member webhook. Pre-queue credit
// rejections do not rely on this purge; DeleteRejectedMessage removes them
// at submission time. Messages still in flight (queued/deferred) are also
// preserved regardless of age. A purged-status row is kept while a fresh
// application bounce report is pending (failed_at at or after the cutoff)
// or its webhook delivery is queued: the report cascades with the
// message, and the delivery worker cannot authorize a POST without it.
// An unhandled report older than the cutoff does not pin the row: the
// worker discards reports it can never queue, and an abandoned report
// must not keep its message forever.
func (s *Store) PurgeOldMessages(ctx context.Context, before time.Time) (int64, error) {
	cutoff := formatTime(before)
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM messages WHERE status IN (?, ?) AND created_at < ?
		  AND NOT EXISTS (
			SELECT 1 FROM application_bounce_reports b
			LEFT JOIN inbound_webhook_deliveries d ON d.id = b.delivery_id
			WHERE b.message_row_id = messages.id
			  AND ((b.failed_at != '' AND b.handled_at = '' AND b.failed_at >= ?) OR d.status = 'queued')
		  )`,
		MsgSent, MsgBounced, cutoff, cutoff,
	)
	if err != nil {
		return 0, fmt.Errorf("purge old messages: %w", err)
	}
	// Settled credit_usage rows are financial history, not customer
	// content. Keep them until the cached snapshot revision has
	// incorporated them (a lower settled_seq may still be unaccounted for
	// in the stored balance) and until no queued/deferred message of the
	// batch still depends on an unpromoted .credit file. With no snapshot,
	// nothing can still debit them, so the retention window alone applies.
	if _, err := s.db.ExecContext(ctx, `
		DELETE FROM credit_usage
		WHERE settled_seq > 0 AND accepted_at < ?
		  AND (NOT EXISTS (SELECT 1 FROM credit_budget_snapshot WHERE id = 1)
		       OR settled_seq <= (SELECT revision FROM credit_budget_snapshot WHERE id = 1))
		  AND NOT EXISTS (
			SELECT 1 FROM credit_batch_messages cbm
			JOIN messages m ON m.id = cbm.message_row_id
			WHERE cbm.credit_message_id = credit_usage.message_id
			  AND m.status IN (?, ?)
		  )`, before.UnixNano(), MsgQueued, MsgDeferred); err != nil {
		return 0, fmt.Errorf("purge settled credit usage: %w", err)
	}
	// Uncharged accepted batches have no credit_usage row, so the
	// settlement purge never reaches their acceptance markers. Bound them
	// with the same retention window, but keep a marker while one of its
	// queued/deferred message rows survives: its .credit file may still be
	// the only copy of that message.
	if _, err := s.db.ExecContext(ctx, `
		DELETE FROM credit_accepted_batches
		WHERE accepted_at < ?
		  AND NOT EXISTS (
			SELECT 1 FROM credit_batch_messages cbm
			JOIN messages m ON m.id = cbm.message_row_id
			WHERE cbm.credit_message_id = credit_accepted_batches.message_id
			  AND m.status IN (?, ?)
		  )`, before.UnixNano(), MsgQueued, MsgDeferred); err != nil {
		return 0, fmt.Errorf("purge accepted credit batches: %w", err)
	}
	// Drop memberships whose acceptance bookkeeping is gone: a charged batch
	// is tracked by its credit_usage row, an uncharged one by its
	// credit_accepted_batches marker. A batch that was promoted and
	// delivered loses the marker only after the message ages out, so this
	// follows both deletes above. A membership with no queued/deferred
	// message left is also stale.
	if _, err := s.db.ExecContext(ctx, `
		DELETE FROM credit_batch_messages
		WHERE accepted = 1
		  AND (
			(NOT EXISTS (
				SELECT 1 FROM credit_accepted_batches cab
				WHERE cab.message_id = credit_batch_messages.credit_message_id
			  )
			 AND NOT EXISTS (
				SELECT 1 FROM credit_usage cu
				WHERE cu.message_id = credit_batch_messages.credit_message_id
			  ))
			OR NOT EXISTS (
				SELECT 1 FROM messages m
				WHERE m.id = credit_batch_messages.message_row_id
				  AND m.status IN (?, ?)
			)
		  )`, MsgQueued, MsgDeferred); err != nil {
		return 0, fmt.Errorf("purge accepted credit batch messages: %w", err)
	}
	return res.RowsAffected()
}

// GetMessageCounts returns the total terminal (sent+bounced) and permanent
// hard-bounce counts for a member since the given time. Exhausted transient
// failures remain in the terminal denominator and bounce diagnostics, but do
// not count as permanent hard bounces.
func (s *Store) GetMessageCounts(ctx context.Context, memberDID string, since time.Time) (total int64, bounced int64, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM messages WHERE member_did = ? AND status IN (?, ?) AND created_at >= ?`+excludeAutomatedSends,
		memberDID, MsgSent, MsgBounced, formatTime(since),
	).Scan(&total)
	if err != nil {
		return 0, 0, fmt.Errorf("count terminal: %w", err)
	}

	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM messages WHERE member_did = ? AND status = ? AND created_at >= ?`+hardBounceSMTPPredicate+excludeAutomatedSends,
		memberDID, MsgBounced, formatTime(since),
	).Scan(&bounced)
	if err != nil {
		return 0, 0, fmt.Errorf("count bounced: %w", err)
	}

	return total, bounced, nil
}

// GetDailySendCounts returns per-day terminal (sent+bounced) message counts
// for the last n days, oldest-to-newest. Days with zero sends are included
// so callers get a fixed-length slice suitable for sparklines.
func (s *Store) GetDailySendCounts(ctx context.Context, memberDID string, days int) ([]int64, error) {
	if days <= 0 {
		days = 14
	}
	// Compute the inclusive cutoff in Go so SQLite parameter binding
	// works cleanly. date('now', 'localtime', 'start of day', '-13 days')
	// gives the first instant of the oldest day we care about.
	cutoff := time.Now().UTC().AddDate(0, 0, -(days - 1)).Format("2006-01-02")

	rows, err := s.db.QueryContext(ctx,
		`SELECT date(created_at) as day, COUNT(*)
		 FROM messages
		 WHERE member_did = ? AND status IN (?, ?) AND date(created_at) >= ?`+excludeAutomatedSends+`
		 GROUP BY day
		 ORDER BY day ASC`,
		memberDID, MsgSent, MsgBounced, cutoff,
	)
	if err != nil {
		return nil, fmt.Errorf("daily send counts: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]int64)
	for rows.Next() {
		var day string
		var c int64
		if err := rows.Scan(&day, &c); err != nil {
			return nil, fmt.Errorf("scan daily count: %w", err)
		}
		counts[day] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("daily send counts rows: %w", err)
	}

	// Fill in zero days so the slice is exactly `days` long.
	out := make([]int64, days)
	now := time.Now().UTC()
	for i := 0; i < days; i++ {
		day := now.AddDate(0, 0, -(days - 1 - i)).Format("2006-01-02")
		out[i] = counts[day]
	}
	return out, nil
}

// excludeAutomatedComplaints filters relay test traffic and soft-cleared
// messages from complaint counts. Queries LEFT JOIN messages as m to
// feedback_events as fe: COALESCE keeps complaints with a missing message
// row, including retained feedback whose message has been purged. Message-ID
// patterns also exclude warmup and test sends predating the is_test column.
const excludeAutomatedComplaints = ` AND COALESCE(m.is_test, 0) = 0 AND COALESCE(m.cleared_at, '') = ''` +
	` AND fe.message_id NOT LIKE '%.warmup@%' AND fe.message_id NOT LIKE '%.test-send@%'`

// GetComplaintCount returns the number of feedback_events with event_type
// 'complaint' for the member since the given time. Excludes complaints on
// relay-originated test/warmup traffic.
func (s *Store) GetComplaintCount(ctx context.Context, memberDID string, since time.Time) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM feedback_events fe
		 LEFT JOIN messages m ON fe.message_id = m.message_id AND fe.member_did = m.member_did
		 WHERE fe.member_did = ? AND fe.event_type = ? AND fe.created_at >= ?`+excludeAutomatedComplaints,
		memberDID, "complaint", formatTime(since),
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count complaints: %w", err)
	}
	return n, nil
}

// excludeAutomatedSends and excludeAutomatedSendsM filter relay test traffic
// and soft-cleared messages from send and reputation counts. Message-ID
// patterns cover rows predating is_test. Removing cleared bounces from both
// the numerator and denominator keeps the rate consistent. The M variant
// uses table alias m; keep both predicates in sync.
const (
	excludeAutomatedSends  = ` AND is_test = 0 AND cleared_at = '' AND message_id NOT LIKE '%.warmup@%' AND message_id NOT LIKE '%.test-send@%'`
	excludeAutomatedSendsM = ` AND m.is_test = 0 AND m.cleared_at = '' AND m.message_id NOT LIKE '%.warmup@%' AND m.message_id NOT LIKE '%.test-send@%'`
	// A terminal messages.status='bounced' row can still represent an
	// exhausted transient failure. Reputation treats only SMTP 5xx as a
	// permanent hard bounce; raw bounce views retain every status row.
	hardBounceSMTPPredicate = ` AND smtp_code >= 500 AND smtp_code < 600`
)

// GetMessageCountsForDomain is like GetMessageCounts but scoped to a single
// sending domain (extracted from from_addr). Used by the per-domain
// deliverability page for multi-domain accounts. Excludes warmup/test-send
// traffic so the page reflects only the member's own mail.
func (s *Store) GetMessageCountsForDomain(ctx context.Context, memberDID, domain string, since time.Time) (total int64, bounced int64, err error) {
	domainFilter := `AND LOWER(substr(from_addr, instr(from_addr, '@') + 1)) = LOWER(?)`
	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM messages WHERE member_did = ? AND status IN (?, ?) AND created_at >= ? `+domainFilter+excludeAutomatedSends,
		memberDID, MsgSent, MsgBounced, formatTime(since), domain,
	).Scan(&total)
	if err != nil {
		return 0, 0, fmt.Errorf("count terminal for domain: %w", err)
	}

	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM messages WHERE member_did = ? AND status = ? AND created_at >= ? `+domainFilter+hardBounceSMTPPredicate+excludeAutomatedSends,
		memberDID, MsgBounced, formatTime(since), domain,
	).Scan(&bounced)
	if err != nil {
		return 0, 0, fmt.Errorf("count bounced for domain: %w", err)
	}

	return total, bounced, nil
}

// GetDailySendCountsForDomain is like GetDailySendCounts but scoped to a
// single sending domain.
func (s *Store) GetDailySendCountsForDomain(ctx context.Context, memberDID, domain string, days int) ([]int64, error) {
	if days <= 0 {
		days = 14
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -(days - 1)).Format("2006-01-02")

	rows, err := s.db.QueryContext(ctx,
		`SELECT date(created_at) as day, COUNT(*)
		 FROM messages
		 WHERE member_did = ? AND status IN (?, ?) AND date(created_at) >= ?
		   AND LOWER(substr(from_addr, instr(from_addr, '@') + 1)) = LOWER(?)`+excludeAutomatedSends+`
		 GROUP BY day
		 ORDER BY day ASC`,
		memberDID, MsgSent, MsgBounced, cutoff, domain,
	)
	if err != nil {
		return nil, fmt.Errorf("daily send counts for domain: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]int64)
	for rows.Next() {
		var day string
		var c int64
		if err := rows.Scan(&day, &c); err != nil {
			return nil, fmt.Errorf("scan daily count for domain: %w", err)
		}
		counts[day] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("daily send counts for domain rows: %w", err)
	}

	out := make([]int64, days)
	now := time.Now().UTC()
	for i := 0; i < days; i++ {
		day := now.AddDate(0, 0, -(days - 1 - i)).Format("2006-01-02")
		out[i] = counts[day]
	}
	return out, nil
}

// GetComplaintCountForDomain is like GetComplaintCount but scoped to a single
// sending domain. Joins with messages via message_id since feedback_events
// doesn't carry from_addr directly.
func (s *Store) GetComplaintCountForDomain(ctx context.Context, memberDID, domain string, since time.Time) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM feedback_events fe
		 JOIN messages m ON fe.message_id = m.message_id AND m.member_did = fe.member_did
		 WHERE fe.member_did = ? AND fe.event_type = ? AND fe.created_at >= ?
		   AND LOWER(substr(m.from_addr, instr(m.from_addr, '@') + 1)) = LOWER(?)`+excludeAutomatedSendsM,
		memberDID, "complaint", formatTime(since), domain,
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count complaints for domain: %w", err)
	}
	return n, nil
}

// GetDailyBounceCountsForDomain counts terminal SMTP 5xx results for
// one sending domain and excludes automated sends. It uses the same
// oldest-first, zero-filled buckets as GetDailySendCountsForDomain.
// A nonpositive window uses 14 days. The message rows identify the
// sending domain. Some feedback event rows lack that association.
func (s *Store) GetDailyBounceCountsForDomain(ctx context.Context, memberDID, domain string, days int) ([]int64, error) {
	if days <= 0 {
		days = 14
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -(days - 1)).Format("2006-01-02")

	rows, err := s.db.QueryContext(ctx,
		`SELECT date(created_at) as day, COUNT(*)
		 FROM messages
		 WHERE member_did = ? AND status = ? AND date(created_at) >= ?
		   AND LOWER(substr(from_addr, instr(from_addr, '@') + 1)) = LOWER(?)`+hardBounceSMTPPredicate+excludeAutomatedSends+`
		 GROUP BY day
		 ORDER BY day ASC`,
		memberDID, MsgBounced, cutoff, domain,
	)
	if err != nil {
		return nil, fmt.Errorf("daily bounce counts for domain: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]int64)
	for rows.Next() {
		var day string
		var c int64
		if err := rows.Scan(&day, &c); err != nil {
			return nil, fmt.Errorf("scan daily bounce for domain: %w", err)
		}
		counts[day] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("daily bounce counts for domain rows: %w", err)
	}

	out := make([]int64, days)
	now := time.Now().UTC()
	for i := 0; i < days; i++ {
		day := now.AddDate(0, 0, -(days - 1 - i)).Format("2006-01-02")
		out[i] = counts[day]
	}
	return out, nil
}

// GetDailyComplaintCountsForDomain returns a per-day complaint histogram
// scoped to a single sending domain, in the same shape as the send/bounce
// series. Complaints live in feedback_events and carry no from_addr, so we
// join through messages on message_id (same join GetComplaintCountForDomain
// uses) to attribute each complaint to the sending domain.
func (s *Store) GetDailyComplaintCountsForDomain(ctx context.Context, memberDID, domain string, days int) ([]int64, error) {
	if days <= 0 {
		days = 14
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -(days - 1)).Format("2006-01-02")

	rows, err := s.db.QueryContext(ctx,
		`SELECT date(fe.created_at) as day, COUNT(*)
		 FROM feedback_events fe
		 JOIN messages m ON fe.message_id = m.message_id AND m.member_did = fe.member_did
		 WHERE fe.member_did = ? AND fe.event_type = ? AND date(fe.created_at) >= ?
		   AND LOWER(substr(m.from_addr, instr(m.from_addr, '@') + 1)) = LOWER(?)`+excludeAutomatedSendsM+`
		 GROUP BY day
		 ORDER BY day ASC`,
		memberDID, "complaint", cutoff, domain,
	)
	if err != nil {
		return nil, fmt.Errorf("daily complaint counts for domain: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]int64)
	for rows.Next() {
		var day string
		var c int64
		if err := rows.Scan(&day, &c); err != nil {
			return nil, fmt.Errorf("scan daily complaint for domain: %w", err)
		}
		counts[day] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("daily complaint counts for domain rows: %w", err)
	}

	out := make([]int64, days)
	now := time.Now().UTC()
	for i := 0; i < days; i++ {
		day := now.AddDate(0, 0, -(days - 1 - i)).Format("2006-01-02")
		out[i] = counts[day]
	}
	return out, nil
}

// BounceCodeBucket is one row of the SMTP-code bounce breakdown: how many
// bounced messages carried a given smtp_code, and which class that code
// falls into ("permanent" for 5xx, "transient" for 4xx, "unknown" for 0
// or anything outside those ranges).
type BounceCodeBucket struct {
	Code  int    `json:"code"`
	Count int64  `json:"count"`
	Class string `json:"class"`
}

// BounceBreakdown summarises the 14-day bounce signal for a domain by SMTP
// response class. Permanent/Transient/Unknown are the rolled-up totals
// (permanent = 5xx, transient = 4xx, unknown = 0/other); Codes is the
// per-code detail, ordered most-frequent first.
type BounceBreakdown struct {
	Permanent int64              `json:"permanent"`
	Transient int64              `json:"transient"`
	Unknown   int64              `json:"unknown"`
	Codes     []BounceCodeBucket `json:"codes"`
}

// classifySMTPCode maps an SMTP reply code to a bounce class. 5xx is a
// permanent failure (the canonical "hard" bounce), 4xx is transient
// ("soft"), and everything else — including the 0 default for rows that
// never recorded a code — is unknown.
func classifySMTPCode(code int) string {
	switch {
	case code >= 500 && code < 600:
		return "permanent"
	case code >= 400 && code < 500:
		return "transient"
	default:
		return "unknown"
	}
}

// GetBounceBreakdownForDomain groups the domain's bounced messages since
// `since` by smtp_code and rolls them up by class. Derived entirely from
// messages.smtp_code (the domain-scoped, per-message signal) — no schema
// change, no feedback_events dependency. Returns a non-nil struct with an
// empty Codes slice when there are no bounces.
func (s *Store) GetBounceBreakdownForDomain(ctx context.Context, memberDID, domain string, since time.Time) (*BounceBreakdown, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT smtp_code, COUNT(*)
		 FROM messages
		 WHERE member_did = ? AND status = ? AND created_at >= ?
		   AND LOWER(substr(from_addr, instr(from_addr, '@') + 1)) = LOWER(?)`+excludeAutomatedSends+`
		 GROUP BY smtp_code
		 ORDER BY COUNT(*) DESC, smtp_code ASC`,
		memberDID, MsgBounced, formatTime(since), domain,
	)
	if err != nil {
		return nil, fmt.Errorf("bounce breakdown for domain: %w", err)
	}
	defer rows.Close()

	out := &BounceBreakdown{Codes: []BounceCodeBucket{}}
	for rows.Next() {
		var code int
		var count int64
		if err := rows.Scan(&code, &count); err != nil {
			return nil, fmt.Errorf("scan bounce breakdown for domain: %w", err)
		}
		class := classifySMTPCode(code)
		out.Codes = append(out.Codes, BounceCodeBucket{Code: code, Count: count, Class: class})
		switch class {
		case "permanent":
			out.Permanent += count
		case "transient":
			out.Transient += count
		default:
			out.Unknown += count
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("bounce breakdown for domain rows: %w", err)
	}
	return out, nil
}

// DeliverabilityStoreData bundles 14-day metrics for a member and domain.
// Keeping this response type in relaystore gives the HTTP API and account
// clients the same metrics contract.
type DeliverabilityStoreData struct {
	Sent14d       int64   `json:"sent14d"`
	Bounced14d    int64   `json:"bounced14d"`
	Complaints14d int64   `json:"complaints14d"`
	DailySends    []int64 `json:"dailySends"`

	// Per-day bounce + complaint histograms, same oldest-to-newest,
	// zero-filled 14-bucket shape as DailySends so the SPA can overlay
	// all three on one x-axis.
	DailyBounces    []int64 `json:"dailyBounces"`
	DailyComplaints []int64 `json:"dailyComplaints"`

	// BounceBreakdown is the 14-day SMTP-code rollup; nil-safe — always
	// populated (with an empty Codes slice when there are no bounces).
	BounceBreakdown *BounceBreakdown `json:"bounceBreakdown"`
}

// GetDeliverability computes a UTC cutoff 14 days before the current time.
// On success it returns a non-nil response with non-nil histogram slices
// and bounce breakdown. Underlying query errors are returned unchanged.
func (s *Store) GetDeliverability(ctx context.Context, memberDID, domain string) (*DeliverabilityStoreData, error) {
	since14d := time.Now().UTC().AddDate(0, 0, -14)
	total, bounced, err := s.GetMessageCountsForDomain(ctx, memberDID, domain, since14d)
	if err != nil {
		return nil, err
	}
	complaints, err := s.GetComplaintCountForDomain(ctx, memberDID, domain, since14d)
	if err != nil {
		return nil, err
	}
	daily, err := s.GetDailySendCountsForDomain(ctx, memberDID, domain, 14)
	if err != nil {
		return nil, err
	}
	if daily == nil {
		// Keep histogram JSON as an array; the frontend iterates over it.
		daily = []int64{}
	}
	dailyBounces, err := s.GetDailyBounceCountsForDomain(ctx, memberDID, domain, 14)
	if err != nil {
		return nil, err
	}
	if dailyBounces == nil {
		dailyBounces = []int64{}
	}
	dailyComplaints, err := s.GetDailyComplaintCountsForDomain(ctx, memberDID, domain, 14)
	if err != nil {
		return nil, err
	}
	if dailyComplaints == nil {
		dailyComplaints = []int64{}
	}
	breakdown, err := s.GetBounceBreakdownForDomain(ctx, memberDID, domain, since14d)
	if err != nil {
		return nil, err
	}
	if breakdown == nil {
		breakdown = &BounceBreakdown{Codes: []BounceCodeBucket{}}
	}
	return &DeliverabilityStoreData{
		Sent14d:         total,
		Bounced14d:      bounced,
		Complaints14d:   complaints,
		DailySends:      daily,
		DailyBounces:    dailyBounces,
		DailyComplaints: dailyComplaints,
		BounceBreakdown: breakdown,
	}, nil
}

// GetUniqueRecipientDomainsSince counts DISTINCT recipient domains a member
// has sent to since the given time. Used by the DomainSpray detection rule —
// legitimate transactional mail usually goes to a small handful of domains;
// a spammer's list is characterized by touching many unique domains quickly.
//
// Uses substr+instr for SQLite's string-handling (no split_part), operating
// on readable addresses or keyed domains for hosted Inbox sends.
// Scans via idx_messages_member_created.
func (s *Store) GetUniqueRecipientDomainsSince(ctx context.Context, memberDID string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT COALESCE(NULLIF(recipient_domain_key, ''), LOWER(substr(to_addr, instr(to_addr, '@') + 1))))
		 FROM messages
		 WHERE member_did = ? AND created_at >= ? AND (recipient_domain_key <> '' OR instr(to_addr, '@') > 0)`+excludeAutomatedSends,
		memberDID, formatTime(since),
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count unique recipient domains: %w", err)
	}
	return n, nil
}

// GetSendCountSince counts messages (any status, excluding automated sends)
// inserted for a member since the given time. Used by Osprey event enrichment
// for sub-hour velocity detection — rate_counters only track hourly/daily
// windows, so this is the only path to minute-granularity burst data.
//
// Uses the idx_messages_member_created index so the scan is O(log n + k) where
// k is the number of rows in the window.
func (s *Store) GetSendCountSince(ctx context.Context, memberDID string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM messages WHERE member_did = ? AND created_at >= ?`+excludeAutomatedSends,
		memberDID, formatTime(since),
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count sends since: %w", err)
	}
	return n, nil
}

// GetMemberMonthlyMessageCount counts all delivery statuses in the UTC
// month, including queued and deferred sends, for monthly quota enforcement.
// The interval includes its start and excludes the next month's start.
// Relay test traffic and soft-cleared messages are excluded by
// excludeAutomatedSends. The query uses idx_messages_member_created.
func (s *Store) GetMemberMonthlyMessageCount(ctx context.Context, memberDID string, year int, month time.Month) (int64, error) {
	start := time.Date(year, month, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(year, month+1, 1, 0, 0, 0, 0, time.UTC)
	var n int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM messages
		 WHERE member_did = ? AND created_at >= ? AND created_at < ?`+excludeAutomatedSends,
		memberDID, formatTime(start), formatTime(end),
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count monthly messages: %w", err)
	}
	return n, nil
}

// BulkSeedMessagesForTest inserts fixture rows in one transaction so quota
// tests can seed large counts without per-row InsertMessage overhead. It is
// exported for tests outside relaystore.
func (s *Store) BulkSeedMessagesForTest(ctx context.Context, memberDID string, n int, createdAt time.Time) error {
	if n <= 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("bulk seed begin tx: %w", err)
	}
	defer tx.Rollback()
	if err := s.checkDeliverySender(ctx, tx, memberDID); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO messages (member_did, from_addr, to_addr, message_id, status, smtp_code, created_at, delivered_at, content_fingerprint)
		 VALUES (?, ?, ?, ?, ?, 0, ?, '', '')`,
	)
	if err != nil {
		return fmt.Errorf("bulk seed prepare: %w", err)
	}
	defer stmt.Close()
	ts := formatTime(createdAt)
	for i := 0; i < n; i++ {
		if _, err := stmt.ExecContext(ctx, memberDID,
			"a@x.test", "b@y.test",
			fmt.Sprintf("<bulk-%s-%d-%d@x>", memberDID, createdAt.UnixNano(), i),
			MsgSent, ts,
		); err != nil {
			return fmt.Errorf("bulk seed insert %d: %w", i, err)
		}
	}
	return tx.Commit()
}

// GetSameContentRecipientsSince counts DISTINCT recipients that received
// a message with the given content fingerprint from a sender since the
// given time. Used by the content-spray detection rule — legitimate
// transactional mail has unique bodies (tokens, links) so fingerprints
// differ per recipient; bulk/newsletter mail sends the same body to many.
func (s *Store) GetSameContentRecipientsSince(ctx context.Context, memberDID, fingerprint string, since time.Time) (int, error) {
	if fingerprint == "" {
		return 0, nil
	}
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT LOWER(to_addr))
		 FROM messages
		 WHERE member_did = ? AND content_fingerprint = ? AND created_at >= ?`,
		memberDID, fingerprint, formatTime(since),
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count same-content recipients: %w", err)
	}
	return n, nil
}

// MessageCategoryVolume is one (member, category) count from
// ListMessageCategoryVolume.
type MessageCategoryVolume struct {
	MemberDID string
	Category  string // relay.MessageCategory value; "" is untagged
	Count     int64
}

// ListMessageCategoryVolume counts accepted recipient rows per member and
// X-Atmos-Category claim since the given instant, largest first.
// This is the query behind "which members send transactional-tagged mail,
// and how much". Every category is returned, untagged included as the empty string, so a
// member's transactional share can be read against their total; callers
// filter. Relay-originated test sends are excluded. limit defaults to 100
// (cap 1000).
func (s *Store) ListMessageCategoryVolume(ctx context.Context, since time.Time, limit int) ([]MessageCategoryVolume, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT member_did, category, COUNT(*) AS n
		 FROM messages
		 WHERE created_at >= ? AND is_test = 0
		 GROUP BY member_did, category
		 ORDER BY n DESC, member_did ASC, category ASC
		 LIMIT ?`,
		formatTime(since), limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list message category volume: %w", err)
	}
	defer rows.Close()

	var out []MessageCategoryVolume
	for rows.Next() {
		var v MessageCategoryVolume
		if err := rows.Scan(&v.MemberDID, &v.Category, &v.Count); err != nil {
			return nil, fmt.Errorf("scan message category volume: %w", err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// MarkMessageDeliveryUnknown preserves any known terminal receiver result and
// binds the update to the spool owner. It never creates a bounce report.
func (s *Store) MarkMessageDeliveryUnknown(ctx context.Context, id int64, did, recipient string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE messages SET status = ?, smtp_code = 0, delivered_at = ''
 WHERE id = ? AND member_did = ? AND to_addr IN (?, ?) AND status IN (?, ?, ?)`, MsgDeliveryUnknown, id, did, recipient, s.recipientKey(did, recipient), MsgQueued, MsgDeferred, MsgDeliveryUnknown)
	if err != nil {
		return false, s.recordIfBusy("update_message_status", err)
	}
	count, err := result.RowsAffected()
	return count > 0, err
}
