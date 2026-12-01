// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Authenticated re-enrollment queues removal of a revoked-DID tombstone.
// pkg/relay/unrevoke_worker.go retries /admin/unrevoke so the labeler can
// accept new attestations after clearing the tombstone. Requests persist
// independently of the revocation queue, one row per DID.

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// PendingUnrevocation is one row of the durable unrevoke queue.
type PendingUnrevocation struct {
	DID           string
	Reason        string
	AttemptCount  int
	NextAttemptAt time.Time
	LastError     string
	CreatedAt     time.Time
}

// migratePendingUnrevocations creates the queue and due-time index if absent.
// Empty next_attempt_at means immediately due, as in pending_revocations.
func (s *Store) migratePendingUnrevocations() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS pending_unrevocations (
			did             TEXT NOT NULL PRIMARY KEY,
			reason          TEXT NOT NULL DEFAULT '',
			attempt_count   INTEGER NOT NULL DEFAULT 0,
			next_attempt_at TEXT NOT NULL DEFAULT '',
			last_error      TEXT NOT NULL DEFAULT '',
			created_at      TEXT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_pending_unrevocations_next
			ON pending_unrevocations(next_attempt_at);
	`)
	if err != nil {
		return fmt.Errorf("create pending_unrevocations: %w", err)
	}
	return nil
}

// EnqueueUnrevocation records a request to clear a revoked-DID tombstone
// only after authenticated re-enrollment succeeds. Unauthenticated ingest
// must never enqueue one. Re-enqueue replaces the row and resets attempts,
// error and due time so the worker can retry immediately.
func (s *Store) EnqueueUnrevocation(ctx context.Context, did, reason string) error {
	if did == "" {
		return fmt.Errorf("enqueue unrevocation: did required")
	}
	now := formatTime(time.Now().UTC())
	_, err := s.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO pending_unrevocations
		   (did, reason, attempt_count, next_attempt_at, last_error, created_at)
		 VALUES (?, ?, 0, '', '', ?)`,
		did, reason, now,
	)
	if err != nil {
		return fmt.Errorf("enqueue unrevocation: %w", err)
	}
	return nil
}

// DueUnrevocations reads rows with an empty due time or a due time at or
// before now, ordered by created_at ASC. It does not claim rows; workers
// must serialize processing of the same request.
func (s *Store) DueUnrevocations(ctx context.Context, now time.Time) ([]PendingUnrevocation, error) {
	nowStr := formatTime(now.UTC())
	rows, err := s.db.QueryContext(ctx,
		`SELECT did, reason, attempt_count, next_attempt_at, last_error, created_at
		   FROM pending_unrevocations
		  WHERE next_attempt_at = '' OR next_attempt_at <= ?
		  ORDER BY created_at ASC`,
		nowStr,
	)
	if err != nil {
		return nil, fmt.Errorf("query due unrevocations: %w", err)
	}
	defer rows.Close()

	var out []PendingUnrevocation
	for rows.Next() {
		var r PendingUnrevocation
		var nextAt, createdAt string
		if err := rows.Scan(&r.DID, &r.Reason, &r.AttemptCount, &nextAt, &r.LastError, &createdAt); err != nil {
			return nil, fmt.Errorf("scan due unrevocation: %w", err)
		}
		r.NextAttemptAt = parseTime(nextAt)
		r.CreatedAt = parseTime(createdAt)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate due unrevocations: %w", err)
	}
	return out, nil
}

// RecordUnrevocationFailure stamps an attempt count + next-attempt time
// + last-error onto an existing queue row. A missing row is a no-op.
func (s *Store) RecordUnrevocationFailure(ctx context.Context, did string, attemptCount int, nextAttemptAt time.Time, lastError string) error {
	if did == "" {
		return fmt.Errorf("record unrevocation failure: did required")
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE pending_unrevocations
		    SET attempt_count = ?,
		        next_attempt_at = ?,
		        last_error = ?
		  WHERE did = ?`,
		attemptCount, formatTime(nextAttemptAt.UTC()), lastError, did,
	)
	if err != nil {
		return fmt.Errorf("update pending_unrevocations: %w", err)
	}
	return nil
}

// DeleteUnrevocation removes a request after /admin/unrevoke succeeds.
// Missing rows are a no-op.
func (s *Store) DeleteUnrevocation(ctx context.Context, did string) error {
	if did == "" {
		return fmt.Errorf("delete unrevocation: did required")
	}
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM pending_unrevocations WHERE did = ?`, did,
	)
	if err != nil {
		return fmt.Errorf("delete pending_unrevocation: %w", err)
	}
	return nil
}

// CountPendingUnrevocations reports depth and oldest enqueue age in seconds,
// including rows in backoff. An empty queue or future enqueue time has zero age.
func (s *Store) CountPendingUnrevocations(ctx context.Context) (count int, oldestAgeSeconds int64, err error) {
	var oldestStr sql.NullString
	row := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), MIN(created_at) FROM pending_unrevocations`,
	)
	if err := row.Scan(&count, &oldestStr); err != nil {
		return 0, 0, fmt.Errorf("count pending_unrevocations: %w", err)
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
