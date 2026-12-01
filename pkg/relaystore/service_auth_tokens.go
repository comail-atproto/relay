// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
)

// ConsumeServiceAuthToken uses the existing durable ticket store with a
// separate namespace and a digest that does not retain the issuer or token ID.
func (s *Store) ConsumeServiceAuthToken(ctx context.Context, issuer, jti string, expiresAt time.Time) (bool, error) {
	if issuer == "" || jti == "" {
		return false, errors.New("service auth token: issuer and token ID required")
	}
	digest := sha256.Sum256([]byte(fmt.Sprintf("%q:%q", issuer, jti)))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("service auth token: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	prune := "DELETE FROM consumed_console_tickets WHERE expires_at <= ? AND jti GLOB 'service-auth:*'"
	if _, err := tx.ExecContext(ctx, prune, time.Now().Unix()); err != nil {
		return false, fmt.Errorf("service auth token: prune: %w", err)
	}
	// DELETE acquires SQLite's write lock, even when no rows are pruned. Check
	// expiry after that wait; a delayed request must not insert an expired claim
	// that the next request could prune and consume again.
	if time.Now().After(expiresAt) {
		return false, nil
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO consumed_console_tickets (jti, expires_at) VALUES (?, ?)
		 ON CONFLICT(jti) DO NOTHING`,
		fmt.Sprintf("service-auth:%x", digest), expiresAt.Add(time.Second).Unix(),
	)
	if err != nil {
		return false, fmt.Errorf("service auth token: insert: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("service auth token: rows affected: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("service auth token: commit: %w", err)
	}
	return n == 1, nil
}
