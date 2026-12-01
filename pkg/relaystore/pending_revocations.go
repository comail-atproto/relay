// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Durable revocation requests let member deletion complete while the labeler
// is unavailable. pkg/relay/revoke_worker.go retries /admin/revoke using the
// persisted attempt count, due time and error. One pending row is kept per DID.

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// PendingRevocation is one row of the durable revoke queue.
type PendingRevocation struct {
	DID           string
	Reason        string
	AttemptCount  int
	NextAttemptAt time.Time // zero-value == due now (RFC3339 sentinel "" on disk)
	LastError     string
	CreatedAt     time.Time
}

// migratePendingRevocations creates the table and due-time index if absent.
// Empty next_attempt_at means immediately due; formatTime timestamps compare
// lexicographically. Attempt state survives restarts.
func (s *Store) migratePendingRevocations() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS pending_revocations (
			did             TEXT NOT NULL PRIMARY KEY,
			reason          TEXT NOT NULL DEFAULT '',
			attempt_count   INTEGER NOT NULL DEFAULT 0,
			next_attempt_at TEXT NOT NULL DEFAULT '',
			last_error      TEXT NOT NULL DEFAULT '',
			created_at      TEXT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_pending_revocations_next
			ON pending_revocations(next_attempt_at);
	`)
	if err != nil {
		return fmt.Errorf("create pending_revocations: %w", err)
	}
	return nil
}

// EnqueueRevocation records a DID for labeler-side revocation after the
// primary state change succeeds. Re-enqueue replaces the pending row and
// resets attempts, error and next_attempt_at so it is immediately due.
func (s *Store) EnqueueRevocation(ctx context.Context, did, reason string) error {
	if did == "" {
		return fmt.Errorf("enqueue revocation: did required")
	}
	now := formatTime(time.Now().UTC())
	_, err := s.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO pending_revocations
		   (did, reason, attempt_count, next_attempt_at, last_error, created_at)
		 VALUES (?, ?, 0, '', '', ?)`,
		did, reason, now,
	)
	if err != nil {
		return fmt.Errorf("enqueue revocation: %w", err)
	}
	return nil
}

// DueRevocations reads rows with an empty due time or a due time at or
// before now, ordered by created_at ASC. It does not claim rows; the worker
// must serialize processing to avoid concurrent delivery of the same request.
func (s *Store) DueRevocations(ctx context.Context, now time.Time) ([]PendingRevocation, error) {
	nowStr := formatTime(now.UTC())
	rows, err := s.db.QueryContext(ctx,
		`SELECT did, reason, attempt_count, next_attempt_at, last_error, created_at
		   FROM pending_revocations
		  WHERE next_attempt_at = '' OR next_attempt_at <= ?
		  ORDER BY created_at ASC`,
		nowStr,
	)
	if err != nil {
		return nil, fmt.Errorf("query due revocations: %w", err)
	}
	defer rows.Close()

	var out []PendingRevocation
	for rows.Next() {
		var r PendingRevocation
		var nextAt, createdAt string
		if err := rows.Scan(&r.DID, &r.Reason, &r.AttemptCount, &nextAt, &r.LastError, &createdAt); err != nil {
			return nil, fmt.Errorf("scan due revocation: %w", err)
		}
		r.NextAttemptAt = parseTime(nextAt)
		r.CreatedAt = parseTime(createdAt)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate due revocations: %w", err)
	}
	return out, nil
}

// RecordRevocationFailure stores retry state without changing the original
// reason or enqueue time. Missing rows are a no-op.
func (s *Store) RecordRevocationFailure(ctx context.Context, did string, attemptCount int, nextAttemptAt time.Time, lastError string) error {
	if did == "" {
		return fmt.Errorf("record revocation failure: did required")
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE pending_revocations
		    SET attempt_count = ?,
		        next_attempt_at = ?,
		        last_error = ?
		  WHERE did = ?`,
		attemptCount, formatTime(nextAttemptAt.UTC()), lastError, did,
	)
	if err != nil {
		return fmt.Errorf("update pending_revocations: %w", err)
	}
	return nil
}

// DeleteRevocation removes a request after /admin/revoke succeeds.
// Missing rows are a no-op.
func (s *Store) DeleteRevocation(ctx context.Context, did string) error {
	if did == "" {
		return fmt.Errorf("delete revocation: did required")
	}
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM pending_revocations WHERE did = ?`, did,
	)
	if err != nil {
		return fmt.Errorf("delete pending_revocation: %w", err)
	}
	return nil
}

// CountPendingRevocations reports depth and oldest enqueue age in seconds,
// including rows in backoff. An empty queue has zero age; future enqueue
// timestamps also have zero age.
func (s *Store) CountPendingRevocations(ctx context.Context) (count int, oldestAgeSeconds int64, err error) {
	var oldestStr sql.NullString
	row := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), MIN(created_at) FROM pending_revocations`,
	)
	if err := row.Scan(&count, &oldestStr); err != nil {
		return 0, 0, fmt.Errorf("count pending_revocations: %w", err)
	}
	if count == 0 || !oldestStr.Valid || oldestStr.String == "" {
		return count, 0, nil
	}
	oldest := parseTime(oldestStr.String)
	if oldest.IsZero() {
		return count, 0, nil
	}
	age := time.Since(oldest)
	if age < 0 {
		age = 0
	}
	return count, int64(age / time.Second), nil
}
