// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"golang.org/x/sync/semaphore"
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
	CREATE TABLE IF NOT EXISTS application_bounce_preferences (
		member_did TEXT PRIMARY KEY NOT NULL,
		enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
		revision INTEGER NOT NULL CHECK (revision > 0)
	);
	CREATE INDEX IF NOT EXISTS idx_application_bounces_pending ON application_bounce_reports(failed_at)
		WHERE failed_at != '' AND handled_at = '';
	CREATE UNIQUE INDEX IF NOT EXISTS idx_application_bounce_delivery ON application_bounce_reports(delivery_id) WHERE delivery_id != 0;`)
	if err != nil {
		return err
	}
	var hasRevision int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('application_bounce_reports')
		WHERE name = 'preference_revision'`).Scan(&hasRevision); err != nil {
		return err
	}
	if hasRevision == 0 {
		if _, err := tx.Exec(`ALTER TABLE application_bounce_reports ADD COLUMN preference_revision INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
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

// ApplicationBouncePreference is the owner's saved choice. Revision zero
// belongs to reports recorded under the legacy operator rollout.
type ApplicationBouncePreference struct {
	Enabled  bool
	Revision int64
}

type applicationBounceLock struct {
	gate  *semaphore.Weighted
	users int
}

// LockApplicationBounceReporting serializes an owner's setting changes with
// the final preference check and POST for that account.
func (s *Store) LockApplicationBounceReporting(ctx context.Context, did string) (func(), error) {
	s.applicationBounceMu.Lock()
	if s.applicationBounceLocks == nil {
		s.applicationBounceLocks = make(map[string]*applicationBounceLock)
	}
	lock := s.applicationBounceLocks[did]
	if lock == nil {
		lock = &applicationBounceLock{gate: semaphore.NewWeighted(1)}
		s.applicationBounceLocks[did] = lock
	}
	lock.users++
	s.applicationBounceMu.Unlock()

	releaseReference := func() {
		s.applicationBounceMu.Lock()
		lock.users--
		if lock.users == 0 {
			delete(s.applicationBounceLocks, did)
		}
		s.applicationBounceMu.Unlock()
	}
	if err := lock.gate.Acquire(ctx, 1); err != nil {
		releaseReference()
		return nil, err
	}
	return func() {
		lock.gate.Release(1)
		releaseReference()
	}, nil
}

func (s *Store) GetApplicationBouncePreference(ctx context.Context, did string) (*ApplicationBouncePreference, error) {
	var p ApplicationBouncePreference
	err := s.db.QueryRowContext(ctx, `SELECT enabled, revision FROM application_bounce_preferences
		WHERE member_did = ?`, did).Scan(&p.Enabled, &p.Revision)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// SetApplicationBouncePreference leaves a durable opt-out. Re-enabling
// advances the revision so delayed feedback cannot revive earlier reports.
// The owner API holds LockApplicationBounceReporting when saving a change.
func (s *Store) SetApplicationBouncePreference(ctx context.Context, did string, enabled bool) error {
	_, err := s.execMailForMember(ctx, did, `
		INSERT INTO application_bounce_preferences (member_did, enabled, revision) VALUES (?, ?, 1)
		ON CONFLICT(member_did) DO UPDATE SET enabled = excluded.enabled, revision = revision + 1
		WHERE enabled <> excluded.enabled`, did, enabled)
	return err
}

// InsertMessageWithBounceRoute saves the message and its bounce-report route
// together. Callers use the inbound resolver to find the original return
// address's route, checking feature flags and giving email aliases priority.
func (s *Store) InsertMessageWithBounceRoute(ctx context.Context, m *Message, routeID int64) (int64, error) {
	return s.insertSubmissionMessage(ctx, m, routeID, "", "")
}

// InsertPDSMessageWithBounceRoute binds a new message to its charged recipient
// in the same transaction as the message and its optional bounce report.
func (s *Store) InsertPDSMessageWithBounceRoute(ctx context.Context, m *Message, routeID int64, operation string) (int64, error) {
	if operation == "" {
		return 0, ErrPDSAccountingUnavailable
	}
	return s.insertSubmissionMessage(ctx, m, routeID, operation, "")
}

// InsertCreditBatchMessageWithBounceRoute is InsertMessageWithBounceRoute
// plus the message's credit batch membership, recorded in the same
// transaction. Startup cleanup uses the membership to delete rows left by a
// submission that crashed before its batch was accepted.
func (s *Store) InsertCreditBatchMessageWithBounceRoute(ctx context.Context, m *Message, routeID int64, creditMessageID string) (int64, error) {
	return s.insertSubmissionMessage(ctx, m, routeID, "", creditMessageID)
}

// InsertCreditBatchPDSMessageWithBounceRoute is
// InsertPDSMessageWithBounceRoute plus the credit batch membership.
func (s *Store) InsertCreditBatchPDSMessageWithBounceRoute(ctx context.Context, m *Message, routeID int64, operation, creditMessageID string) (int64, error) {
	if operation == "" {
		return 0, ErrPDSAccountingUnavailable
	}
	return s.insertSubmissionMessage(ctx, m, routeID, operation, creditMessageID)
}

func (s *Store) insertSubmissionMessage(ctx context.Context, m *Message, routeID int64, operation, creditMessageID string) (id int64, err error) {
	if creditMessageID == "" && operation == "" && (routeID == 0 || m.IsTest) {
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
	if creditMessageID != "" {
		// The membership commits with the row so a crash after this
		// point always leaves enough information for startup cleanup.
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO credit_batch_messages (message_row_id, credit_message_id, created_at)
			VALUES (?, ?, ?)
			ON CONFLICT(message_row_id) DO UPDATE SET
				credit_message_id = excluded.credit_message_id,
				created_at = excluded.created_at
		`, id, creditMessageID, m.CreatedAt.UnixNano()); err != nil {
			return 0, err
		}
	}
	if operation != "" {
		if err := s.bindPDSMessage(ctx, tx, m.MemberDID, operation, m.ToAddr, id); err != nil {
			return 0, fmt.Errorf("%w: %w", ErrPDSAccountingUnavailable, err)
		}
	}
	if routeID != 0 && !m.IsTest {
		owner, endpointID, active, err := inboundRouteBounceTarget(ctx, s.accountsDB, routeID)
		if err != nil && err != sql.ErrNoRows {
			return 0, err
		}
		if err == nil && owner != m.MemberDID {
			return 0, ErrRouteNotFound
		}
		// A missing or disabled route does not prevent submission.
		if active {
			if _, err := tx.ExecContext(ctx, `INSERT INTO application_bounce_reports(message_row_id, route_id, endpoint_id, preference_revision)
				SELECT ?, ?, e.id, COALESCE(p.revision, 0) FROM inbound_webhook_endpoints e
				LEFT JOIN application_bounce_preferences p ON p.member_did = e.owner_did
				WHERE e.id = ? AND e.owner_did = ? AND e.disabled_at = '' AND COALESCE(p.enabled, 1) = 1`,
				id, routeID, endpointID, owner); err != nil {
				return 0, err
			}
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
	MessageRowID       int64
	RouteID            int64
	EndpointID         int64
	MemberDID          string
	ReturnPath         string
	Recipient          string
	MessageID          string
	Status             string
	Diagnostic         string
	FailedAt           time.Time
	Suppressed         bool
	PreferenceRevision int64
}

func (s *Store) PendingApplicationBounces(ctx context.Context, limit int) ([]ApplicationBounceReport, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT b.message_row_id, b.route_id, b.endpoint_id, m.member_did, m.from_addr, m.to_addr, m.message_id,
		b.failed_status, b.diagnostic, b.failed_at, b.preference_revision, (m.is_test != 0 OR m.cleared_at != '')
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
		if err := rows.Scan(&b.MessageRowID, &b.RouteID, &b.EndpointID, &b.MemberDID, &b.ReturnPath, &b.Recipient, &b.MessageID, &b.Status, &b.Diagnostic, &failedAt, &b.PreferenceRevision, &b.Suppressed); err != nil {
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
	now := formatTime(time.Now().UTC())
	// A target invalidated after the worker's preflight can never be
	// queued. Mark the report handled in this transaction instead of
	// leaving an unhandled row that stalls the pending queue.
	discard := func() error {
		if _, err := tx.ExecContext(ctx, `UPDATE application_bounce_reports SET handled_at = ? WHERE message_row_id = ? AND handled_at = ''`, now, b.MessageRowID); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err == sql.ErrNoRows {
		return discard()
	}
	if err != nil {
		return err
	}
	if !active {
		return discard()
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO inbound_webhook_deliveries
		(endpoint_id, alias_id, payload, envelope_from, envelope_to, auth_results, attempts, next_attempt_at, status, created_at, delivered_at, application_bounce)
		SELECT b.endpoint_id, b.route_id, ?, '', m.from_addr, '', 0, ?, 'queued', ?, '', 1
		FROM application_bounce_reports b
		JOIN messages m ON m.id = b.message_row_id
		JOIN inbound_webhook_endpoints e ON e.id = b.endpoint_id AND e.owner_did = m.member_did
		LEFT JOIN application_bounce_preferences p ON p.member_did = m.member_did
		WHERE b.message_row_id = ? AND b.handled_at = '' AND b.failed_at != ''
		AND b.route_id = ? AND b.endpoint_id = ? AND m.member_did = ?
		AND b.preference_revision = COALESCE(p.revision, 0) AND COALESCE(p.enabled, 1) = 1
		AND e.disabled_at = '' AND m.is_test = 0 AND m.cleared_at = ''`, payload, now, now, b.MessageRowID, b.RouteID, endpointID, owner)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return discard()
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
	err := s.db.QueryRowContext(ctx, `SELECT b.message_row_id, b.route_id, b.endpoint_id, m.member_did, m.from_addr, b.preference_revision,
		(m.is_test != 0 OR m.cleared_at != '')
		FROM application_bounce_reports b JOIN messages m ON m.id = b.message_row_id WHERE b.delivery_id = ? AND b.delivery_id != 0`, deliveryID).
		Scan(&b.MessageRowID, &b.RouteID, &b.EndpointID, &b.MemberDID, &b.ReturnPath, &b.PreferenceRevision, &b.Suppressed)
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
