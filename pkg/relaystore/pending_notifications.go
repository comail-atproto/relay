// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Notification kinds must also be handled by the worker's Deliver dispatch.
// Unknown kinds fail delivery and eventually reach the dead-letter limit.
const (
	NotificationKindWelcome           = "welcome"
	NotificationKindKeyRegenerated    = "key_regenerated"
	NotificationKindFBLComplaint      = "fbl_complaint"
	NotificationKindEmailVerification = "email_verification"
	// NotificationKindSignupVerification uses the account signup template,
	// which does not require a domain.
	NotificationKindSignupVerification = "signup_verification"
	// NotificationKindNewsletterWelcome identifies retired queue rows. The worker
	// acknowledges them without sending mail.
	NotificationKindNewsletterWelcome = "newsletter_welcome"
)

// MaxNotificationAttempts is the failed-attempt limit before dead-lettering
// stops automatic delivery retries.
const MaxNotificationAttempts = 10

// Notification is a durable queued email. Its per-kind payload is stored
// as JSON so additional fields do not require table columns.
type Notification struct {
	ID            int64
	Kind          string
	Recipient     string
	Payload       map[string]any
	Attempts      int
	LastError     string
	CreatedAt     time.Time
	NextAttemptAt time.Time
}

// migratePendingNotifications creates the queue and its ready-row index
// if absent. Unix-second next_attempt_at supports due-time comparisons;
// the partial index excludes dead-letter rows.
func (s *Store) migratePendingNotifications() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS pending_notifications (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			kind            TEXT NOT NULL,
			recipient       TEXT NOT NULL,
			payload         TEXT NOT NULL,
			created_at      INTEGER NOT NULL,
			attempts        INTEGER NOT NULL DEFAULT 0,
			next_attempt_at INTEGER NOT NULL,
			last_error      TEXT,
			dead_letter     INTEGER NOT NULL DEFAULT 0
		);
		CREATE INDEX IF NOT EXISTS idx_pending_notifications_ready
			ON pending_notifications(next_attempt_at)
			WHERE dead_letter = 0;
	`)
	if err != nil {
		return fmt.Errorf("create pending_notifications: %w", err)
	}
	return nil
}

// EnqueueNotification stores a JSON payload with next_attempt_at set to the
// current time and returns its row ID. Kind and recipient are required;
// a nil payload is stored as an empty object.
func (s *Store) EnqueueNotification(ctx context.Context, kind, recipient string, payload map[string]any) (int64, error) {
	if kind == "" {
		return 0, fmt.Errorf("enqueue notification: kind required")
	}
	if recipient == "" {
		return 0, fmt.Errorf("enqueue notification: recipient required")
	}
	if payload == nil {
		payload = map[string]any{}
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("enqueue notification: marshal payload: %w", err)
	}

	now := time.Now().UTC().Unix()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO pending_notifications (kind, recipient, payload, created_at, next_attempt_at)
		 VALUES (?, ?, ?, ?, ?)`,
		kind, recipient, string(payloadBytes), now, now,
	)
	if err != nil {
		return 0, fmt.Errorf("enqueue notification: insert: %w", err)
	}
	return res.LastInsertId()
}

// ClaimPendingNotifications reads live rows due at or before now, ordered
// by next_attempt_at. It does not claim or change rows. Use one delivery
// worker per database to avoid concurrent delivery of the same row. Record
// each outcome with MarkNotificationAttempted. Nonpositive limits default to 50.
func (s *Store) ClaimPendingNotifications(ctx context.Context, now int64, limit int) ([]Notification, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, kind, recipient, payload, attempts, COALESCE(last_error, ''), created_at, next_attempt_at
		 FROM pending_notifications
		 WHERE dead_letter = 0 AND next_attempt_at <= ?
		 ORDER BY next_attempt_at ASC
		 LIMIT ?`,
		now, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("claim notifications: %w", err)
	}
	defer rows.Close()

	var out []Notification
	for rows.Next() {
		var n Notification
		var payloadStr string
		var createdAt, nextAttemptAt int64
		if err := rows.Scan(&n.ID, &n.Kind, &n.Recipient, &payloadStr, &n.Attempts, &n.LastError, &createdAt, &nextAttemptAt); err != nil {
			return nil, fmt.Errorf("scan notification: %w", err)
		}
		n.CreatedAt = time.Unix(createdAt, 0).UTC()
		n.NextAttemptAt = time.Unix(nextAttemptAt, 0).UTC()
		// Decode errors set LastError without aborting the batch. Keep the
		// decoded payload so the worker can handle the row and record failure.
		n.Payload = map[string]any{}
		if payloadStr != "" {
			if err := json.Unmarshal([]byte(payloadStr), &n.Payload); err != nil {
				n.LastError = fmt.Sprintf("corrupt payload: %v", err)
			}
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// MarkNotificationAttempted deletes successful deliveries. Failures update
// attempts, error, next-attempt time and the dead-letter threshold in one
// UPDATE, keeping the threshold check atomic with the increment.
func (s *Store) MarkNotificationAttempted(ctx context.Context, id int64, success bool, backoffSeconds int, lastError string) error {
	if success {
		_, err := s.db.ExecContext(ctx, `DELETE FROM pending_notifications WHERE id = ?`, id)
		if err != nil {
			return fmt.Errorf("delete delivered notification: %w", err)
		}
		return nil
	}

	next := time.Now().UTC().Unix() + int64(backoffSeconds)
	// SQLite SET expressions read the prior attempts value, so test attempts+1.
	_, err := s.db.ExecContext(ctx,
		`UPDATE pending_notifications
		 SET attempts = attempts + 1,
		     last_error = ?,
		     next_attempt_at = ?,
		     dead_letter = CASE WHEN (attempts + 1) >= ? THEN 1 ELSE 0 END
		 WHERE id = ?`,
		lastError, next, MaxNotificationAttempts, id,
	)
	if err != nil {
		return fmt.Errorf("mark notification attempted: %w", err)
	}
	return nil
}

// ListDeadLetterNotifications returns every dead-letter row ordered by
// next_attempt_at DESC, the retry time recorded when delivery stopped.
// The dashboard uses ListDeadLetterNotificationsPage for bounded reads.
func (s *Store) ListDeadLetterNotifications(ctx context.Context) ([]Notification, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, kind, recipient, payload, attempts, COALESCE(last_error, ''), created_at, next_attempt_at
		 FROM pending_notifications
		 WHERE dead_letter = 1
		 ORDER BY next_attempt_at DESC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list dead letter: %w", err)
	}
	defer rows.Close()

	var out []Notification
	for rows.Next() {
		var n Notification
		var payloadStr string
		var createdAt, nextAttemptAt int64
		if err := rows.Scan(&n.ID, &n.Kind, &n.Recipient, &payloadStr, &n.Attempts, &n.LastError, &createdAt, &nextAttemptAt); err != nil {
			return nil, fmt.Errorf("scan dead letter: %w", err)
		}
		n.CreatedAt = time.Unix(createdAt, 0).UTC()
		n.NextAttemptAt = time.Unix(nextAttemptAt, 0).UTC()
		n.Payload = map[string]any{}
		if payloadStr != "" {
			_ = json.Unmarshal([]byte(payloadStr), &n.Payload)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ListDeadLetterNotificationsPage returns dead-letter rows ordered by
// next_attempt_at DESC. Limits outside 1..500 default to 50; negative
// offsets become zero.
func (s *Store) ListDeadLetterNotificationsPage(ctx context.Context, limit, offset int) ([]Notification, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, kind, recipient, payload, attempts, COALESCE(last_error, ''), created_at, next_attempt_at
		 FROM pending_notifications
		 WHERE dead_letter = 1
		 ORDER BY next_attempt_at DESC LIMIT ? OFFSET ?`,
		limit, offset,
	)
	if err != nil {
		return nil, fmt.Errorf("list dead letter page: %w", err)
	}
	defer rows.Close()
	var out []Notification
	for rows.Next() {
		var n Notification
		var payloadStr string
		var createdAt, nextAttemptAt int64
		if err := rows.Scan(&n.ID, &n.Kind, &n.Recipient, &payloadStr, &n.Attempts, &n.LastError, &createdAt, &nextAttemptAt); err != nil {
			return nil, fmt.Errorf("scan dead letter page: %w", err)
		}
		n.CreatedAt = time.Unix(createdAt, 0).UTC()
		n.NextAttemptAt = time.Unix(nextAttemptAt, 0).UTC()
		n.Payload = map[string]any{}
		if payloadStr != "" {
			_ = json.Unmarshal([]byte(payloadStr), &n.Payload)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// CountDeadLetterNotifications supplies the total across all dashboard pages.
func (s *Store) CountDeadLetterNotifications(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pending_notifications WHERE dead_letter = 1`,
	).Scan(&n); err != nil {
		return 0, fmt.Errorf("count dead letter: %w", err)
	}
	return n, nil
}

// DeleteDeadLetterNotification deletes only dead-letter rows, protecting
// notifications still being retried. Missing or live IDs return false.
func (s *Store) DeleteDeadLetterNotification(ctx context.Context, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM pending_notifications WHERE id = ? AND dead_letter = 1`, id,
	)
	if err != nil {
		return false, fmt.Errorf("delete dead letter: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("delete dead letter rows affected: %w", err)
	}
	return n > 0, nil
}

// RedriveDeadLetterNotification resets attempts and makes a dead-letter row
// immediately due. LastError is retained as failure history. Missing or live
// IDs return false, so an operator cannot reset a live row's backoff.
func (s *Store) RedriveDeadLetterNotification(ctx context.Context, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE pending_notifications
		 SET dead_letter = 0, attempts = 0, next_attempt_at = ?
		 WHERE id = ? AND dead_letter = 1`,
		time.Now().Unix(), id,
	)
	if err != nil {
		return false, fmt.Errorf("redrive dead letter: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("redrive dead letter rows affected: %w", err)
	}
	return n > 0, nil
}

// GetNotification reads one queue row, including dead-letter rows.
// Missing IDs return nil, nil; database errors are returned separately.
func (s *Store) GetNotification(ctx context.Context, id int64) (*Notification, error) {
	var n Notification
	var payloadStr string
	var createdAt, nextAttemptAt int64
	var deadLetter int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, kind, recipient, payload, attempts, COALESCE(last_error, ''), created_at, next_attempt_at, dead_letter
		 FROM pending_notifications WHERE id = ?`, id,
	).Scan(&n.ID, &n.Kind, &n.Recipient, &payloadStr, &n.Attempts, &n.LastError, &createdAt, &nextAttemptAt, &deadLetter)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get notification: %w", err)
	}
	n.CreatedAt = time.Unix(createdAt, 0).UTC()
	n.NextAttemptAt = time.Unix(nextAttemptAt, 0).UTC()
	n.Payload = map[string]any{}
	if payloadStr != "" {
		_ = json.Unmarshal([]byte(payloadStr), &n.Payload)
	}
	return &n, nil
}

// IsDeadLetter reads a row's dead-letter flag. Missing IDs return false, nil.
func (s *Store) IsDeadLetter(ctx context.Context, id int64) (bool, error) {
	var flag int
	err := s.db.QueryRowContext(ctx,
		`SELECT dead_letter FROM pending_notifications WHERE id = ?`, id,
	).Scan(&flag)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("is dead letter: %w", err)
	}
	return flag == 1, nil
}
