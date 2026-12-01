// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

func (s *Store) SetEmailVerifyToken(ctx context.Context, domain, token string, expiresAt time.Time) error {
	var did string
	if err := s.accountsDB.QueryRowContext(ctx, `SELECT did FROM member_domains WHERE domain=?`, domain).Scan(&did); err != nil {
		return err
	}
	if err := s.requireLegacyContactWriter(ctx, did); err != nil {
		return err
	}
	tokenHash := hashEmailVerifyToken(token)
	res, err := s.execAccountWrite(ctx,
		`UPDATE member_domains SET email_verify_token = ?, email_verify_expires = ? WHERE domain = ? AND NOT EXISTS (SELECT 1 FROM accounts_contacts WHERE did=member_domains.did)`,
		tokenHash, formatTime(expiresAt), domain,
	)
	if err != nil {
		return fmt.Errorf("set email verify token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set email verify token rows: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("domain %q not registered", domain)
	}
	return nil
}

func (s *Store) VerifyEmailByToken(ctx context.Context, token string) (string, error) {
	if token == "" {
		return "", fmt.Errorf("empty verification token")
	}
	tokenHash := hashEmailVerifyToken(token)
	var domain, did, expiresAtStr string
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT domain, did, email_verify_expires FROM member_domains WHERE email_verify_token = ?`,
		tokenHash,
	).Scan(&domain, &did, &expiresAtStr)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("verification token not found")
	}
	if err != nil {
		return "", fmt.Errorf("verify email lookup: %w", err)
	}
	expiresAt := parseTime(expiresAtStr)
	if !expiresAt.IsZero() && time.Now().UTC().After(expiresAt) {
		// Best-effort cleanup; verification is rejected even if this write fails.
		s.execAccountWrite(ctx,
			`UPDATE member_domains SET email_verify_token = '', email_verify_expires = '' WHERE domain = ?`,
			domain,
		)
		return "", fmt.Errorf("verification token expired")
	}

	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return "", fmt.Errorf("begin verify-email tx: %w", err)
	}
	defer tx.Rollback()

	if _, err = tx.ExecContext(ctx,
		`UPDATE member_domains SET email_verify_token = '', email_verify_expires = '' WHERE domain = ?`,
		domain,
	); err != nil {
		return "", fmt.Errorf("clear verify token: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE members SET email_verified = 1 WHERE did = ? AND NOT EXISTS (SELECT 1 FROM accounts_contacts WHERE did=members.did)`, did)
	if err != nil {
		return "", err
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return "", ErrAccountsContactConflict
	}
	if err = tx.Commit(); err != nil {
		return "", fmt.Errorf("commit verify-email tx: %w", err)
	}
	return domain, nil
}
