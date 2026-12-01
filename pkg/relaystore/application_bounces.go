// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// Only new submissions acquire a target. Existing delivery history is never
// replayed when this additive table appears, and deleting a message removes its
// target. Payloads use the existing inbound webhook custody/retry policy.
func (s *Store) migrateApplicationBounces() error {
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`CREATE TABLE IF NOT EXISTS application_bounce_reports (
		message_row_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
		route_id INTEGER NOT NULL,
		endpoint_id INTEGER NOT NULL,
		failed_status TEXT NOT NULL DEFAULT '',
		diagnostic TEXT NOT NULL DEFAULT '',
		failed_at TEXT NOT NULL DEFAULT '',
		handled_at TEXT NOT NULL DEFAULT '',
		delivery_id INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_application_bounces_pending ON application_bounce_reports(failed_at)
		WHERE failed_at != '' AND handled_at = '';
	CREATE UNIQUE INDEX IF NOT EXISTS idx_application_bounce_delivery ON application_bounce_reports(delivery_id) WHERE delivery_id != 0;`)
	if err != nil {
		return err
	}
	var columns, marked int
	if err := tx.QueryRow(`SELECT COUNT(*), COALESCE(MAX(name = 'application_bounce'), 0)
		FROM pragma_table_info('inbound_webhook_deliveries')`).Scan(&columns, &marked); err != nil {
		return err
	}
	// Fresh stores create the inbound table later through its data migration.
	if columns != 0 && marked == 0 {
		if _, err := tx.Exec(`ALTER TABLE inbound_webhook_deliveries ADD COLUMN application_bounce INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE inbound_webhook_deliveries SET application_bounce = 1
			WHERE id IN (SELECT delivery_id FROM application_bounce_reports WHERE delivery_id != 0)`); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// InsertMessageWithBounceRoute saves the message and its bounce-report route
// together. Callers use the inbound resolver to find the original return
// address's route, checking feature flags and giving email aliases priority.
func (s *Store) InsertMessageWithBounceRoute(ctx context.Context, m *Message, routeID int64) (id int64, err error) {
	if routeID == 0 || m.IsTest {
		return s.InsertMessage(ctx, m)
	}
	defer func() { err = s.recordIfBusy("insert_message", err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	id, err = s.insertMessage(ctx, tx, m)
	if err != nil {
		return 0, err
	}
	owner, endpointID, active, err := inboundRouteBounceTarget(ctx, s.accountsDB, routeID)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	if err == nil && owner != m.MemberDID {
		return 0, ErrRouteNotFound
	}
	// A missing or disabled route does not prevent submission.
	if active {
		if _, err := tx.ExecContext(ctx, `INSERT INTO application_bounce_reports(message_row_id, route_id, endpoint_id)
			SELECT ?, ?, id FROM inbound_webhook_endpoints WHERE id = ? AND owner_did = ? AND disabled_at = ''`,
			id, routeID, endpointID, owner); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// UpdateMessageStatusWithBounce saves the final delivery failure and marks its
// application report ready in the same transaction. Repeated failures keep the
// first report. UpdateMessageStatus alone does not create a bounce report.
func (s *Store) UpdateMessageStatusWithBounce(ctx context.Context, id int64, status string, smtpCode int, enhanced, diagnostic string) (err error) {
	defer func() { err = s.recordIfBusy("update_message_status", err) }()
	diagnostic = loghash.ScrubAddresses(strings.Join(strings.Fields(diagnostic), " "))
	if len(diagnostic) > 4096 {
		diagnostic = diagnostic[:4096]
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE messages SET status = ?, smtp_code = ?, delivered_at = '' WHERE id = ?`, status, smtpCode, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrMessageNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE application_bounce_reports SET failed_status = ?, diagnostic = ?, failed_at = ?
		WHERE message_row_id = ? AND failed_at = ''`, enhanced, diagnostic, formatTime(time.Now().UTC()), id); err != nil {
		return err
	}
	return tx.Commit()
}

type ApplicationBounceReport struct {
	MessageRowID int64
	RouteID      int64
	EndpointID   int64
	MemberDID    string
	ReturnPath   string
	Recipient    string
	MessageID    string
	Status       string
	Diagnostic   string
	FailedAt     time.Time
	Suppressed   bool
}

func (s *Store) PendingApplicationBounces(ctx context.Context, limit int) ([]ApplicationBounceReport, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT b.message_row_id, b.route_id, b.endpoint_id, m.member_did, m.from_addr, m.to_addr, m.message_id,
		b.failed_status, b.diagnostic, b.failed_at, (m.is_test != 0 OR m.cleared_at != '')
		FROM application_bounce_reports b JOIN messages m ON m.id = b.message_row_id
		WHERE b.failed_at != '' AND b.handled_at = '' ORDER BY b.failed_at LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []ApplicationBounceReport
	for rows.Next() {
		var b ApplicationBounceReport
		var failedAt string
		if err := rows.Scan(&b.MessageRowID, &b.RouteID, &b.EndpointID, &b.MemberDID, &b.ReturnPath, &b.Recipient, &b.MessageID, &b.Status, &b.Diagnostic, &failedAt, &b.Suppressed); err != nil {
			return nil, err
		}
		b.FailedAt = parseTime(failedAt)
		result = append(result, b)
	}
	return result, rows.Err()
}

// EnqueueApplicationBounce saves the queued report and marks it as handled in
// the same transaction, so retrying cannot queue it twice. The handled marker
// remains until message cleanup, even after the queued payload is deleted.
func (s *Store) EnqueueApplicationBounce(ctx context.Context, b ApplicationBounceReport, payload []byte) (err error) {
	defer func() { err = s.recordIfBusy("enqueue_application_bounce", err) }()
	if len(payload) > MaxInboundWebhookPayloadBytes {
		return ErrInboundWebhookPayloadTooLarge
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockDeliverySenderWrite(ctx, tx); err != nil {
		return err
	}
	owner, endpointID, active, err := inboundRouteBounceTarget(ctx, s.accountsDB, b.RouteID)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil || !active {
		return err
	}
	now := formatTime(time.Now().UTC())
	res, err := tx.ExecContext(ctx, `INSERT INTO inbound_webhook_deliveries
		(endpoint_id, alias_id, payload, envelope_from, envelope_to, auth_results, attempts, next_attempt_at, status, created_at, delivered_at, application_bounce)
		SELECT b.endpoint_id, b.route_id, ?, '', m.from_addr, '', 0, ?, 'queued', ?, '', 1
		FROM application_bounce_reports b
		JOIN messages m ON m.id = b.message_row_id
		JOIN inbound_webhook_endpoints e ON e.id = b.endpoint_id AND e.owner_did = m.member_did
		WHERE b.message_row_id = ? AND b.handled_at = '' AND b.failed_at != ''
		AND b.route_id = ? AND b.endpoint_id = ? AND m.member_did = ?
		AND e.disabled_at = '' AND m.is_test = 0 AND m.cleared_at = ''`, payload, now, now, b.MessageRowID, b.RouteID, endpointID, owner)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	deliveryID, err := res.LastInsertId()
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE application_bounce_reports SET handled_at = ?, delivery_id = ? WHERE message_row_id = ?`, now, deliveryID, b.MessageRowID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ApplicationBounceForDelivery(ctx context.Context, deliveryID int64) (*ApplicationBounceReport, error) {
	var b ApplicationBounceReport
	err := s.db.QueryRowContext(ctx, `SELECT b.message_row_id, b.route_id, b.endpoint_id, m.member_did, m.from_addr,
		(m.is_test != 0 OR m.cleared_at != '')
		FROM application_bounce_reports b JOIN messages m ON m.id = b.message_row_id WHERE b.delivery_id = ? AND b.delivery_id != 0`, deliveryID).
		Scan(&b.MessageRowID, &b.RouteID, &b.EndpointID, &b.MemberDID, &b.ReturnPath, &b.Suppressed)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &b, err
}

// RecordApplicationDSN saves a report for the application without changing the
// original message status or send counts. Normal bounce handling still updates
// reputation. The original Message-ID, member and recipient must match exactly
// one saved message.
func (s *Store) RecordApplicationDSN(ctx context.Context, did, recipient, messageID, status, diagnostic string) (matched bool, err error) {
	defer func() { err = s.recordIfBusy("record_application_bounce", err) }()
	if messageID == "" {
		return false, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT m.id FROM messages m JOIN application_bounce_reports b ON b.message_row_id = m.id
		WHERE m.member_did = ? AND lower(m.to_addr) = lower(?) AND m.message_id = ? AND m.is_test = 0 AND m.cleared_at = '' LIMIT 2`, did, recipient, messageID)
	if err != nil {
		return false, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return false, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return false, err
	}
	if len(ids) != 1 {
		return false, nil
	}
	diagnostic = loghash.ScrubAddresses(strings.Join(strings.Fields(diagnostic), " "))
	if len(diagnostic) > 4096 {
		diagnostic = diagnostic[:4096]
	}
	res, err := s.db.ExecContext(ctx, `UPDATE application_bounce_reports SET
		failed_status = CASE WHEN failed_at = '' THEN ? ELSE failed_status END,
		diagnostic = CASE WHEN failed_at = '' THEN ? ELSE diagnostic END,
		failed_at = CASE WHEN failed_at = '' THEN ? ELSE failed_at END
		WHERE message_row_id = ?`, status, diagnostic, formatTime(time.Now().UTC()), ids[0])
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n != 0, err
}

// DiscardApplicationBounce marks a report as handled when its destination was
// disabled or changed, so it cannot hold up newer reports waiting to be sent.
func (s *Store) DiscardApplicationBounce(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE application_bounce_reports SET handled_at = ? WHERE message_row_id = ? AND handled_at = ''`, formatTime(time.Now().UTC()), id)
	return err
}
