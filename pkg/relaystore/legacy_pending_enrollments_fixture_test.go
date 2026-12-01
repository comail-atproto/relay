// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"time"
)

func (s *Store) DeletePendingEnrollment(ctx context.Context, token string) error {
	_, err := s.execAccountWrite(ctx,
		`DELETE FROM pending_enrollments WHERE token = ?`, token,
	)
	if err != nil {
		return fmt.Errorf("delete pending enrollment: %w", err)
	}
	return nil
}

func (s *Store) DeletePendingEnrollmentByDIDDomain(ctx context.Context, did, domain string) (int64, error) {
	res, err := s.execAccountWrite(ctx,
		`DELETE FROM pending_enrollments WHERE did = ? AND domain = ?`, did, domain,
	)
	if err != nil {
		return 0, fmt.Errorf("delete pending enrollment by did+domain: %w", err)
	}
	return res.RowsAffected()
}

func (s *Store) CleanExpiredPendingEnrollments(ctx context.Context, cutoff time.Time) (int64, error) {
	var lastErr error
	for attempt, backoff := 0, 250*time.Millisecond; attempt < 3; attempt, backoff = attempt+1, backoff*2 {
		res, err := s.execAccountWrite(ctx,
			`DELETE FROM pending_enrollments WHERE expires_at < ?`,
			formatTime(cutoff),
		)
		if err == nil {
			return res.RowsAffected()
		}
		lastErr = err
		if !IsSQLiteBusy(err) {
			break
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(backoff):
		}
	}
	return 0, fmt.Errorf("clean expired pending enrollments: %w", lastErr)
}

func (s *Store) CreatePendingEnrollment(ctx context.Context, p *PendingEnrollment) error {
	encEmail, err := s.encryptPrivateText(p.ContactEmail, "pending_enrollments", "contact_email", p.Token)
	if err != nil {
		return fmt.Errorf("encrypt contact_email: %w", err)
	}
	_, err = s.execAccountWrite(ctx,
		`INSERT OR REPLACE INTO pending_enrollments (token, did, domain, contact_email, terms_accepted, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		p.Token, p.DID, p.Domain, encEmail, boolToInt(p.TermsAccepted),
		formatTime(p.CreatedAt), formatTime(p.ExpiresAt),
	)
	if err != nil {
		return fmt.Errorf("create pending enrollment: %w", err)
	}
	return nil
}
