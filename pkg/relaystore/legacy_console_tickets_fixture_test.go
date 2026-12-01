// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var errEmptyConsoleTicketJTI = errors.New("console ticket: empty jti")

func (s *Store) ConsumeConsoleTicket(ctx context.Context, jti string, expiresAt time.Time) (bool, error) {
	if jti == "" {
		return false, errEmptyConsoleTicketJTI
	}
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return false, fmt.Errorf("console ticket: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM consumed_console_tickets WHERE expires_at <= ?`, time.Now().Unix(),
	); err != nil {
		return false, fmt.Errorf("console ticket: prune: %w", err)
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO consumed_console_tickets (jti, expires_at) VALUES (?, ?)
		 ON CONFLICT(jti) DO NOTHING`,
		jti, expiresAt.Unix(),
	)
	if err != nil {
		return false, fmt.Errorf("console ticket: insert: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("console ticket: rows affected: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("console ticket: commit: %w", err)
	}
	return n == 1, nil
}
