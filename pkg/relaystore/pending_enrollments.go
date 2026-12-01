// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Pending enrollments hold unfinished domain proofs. The domain is unique,
// so a repeated attempt replaces the prior row. Expired rows are pruned
// separately; lookup callers must check expiry.

// GetPendingEnrollment returns a row by token or nil when missing. It does
// not filter expiry: callers must check ExpiresAt so they can distinguish a
// missing proof from an expired one.
func (s *Store) GetPendingEnrollment(ctx context.Context, token string) (*PendingEnrollment, error) {
	var p PendingEnrollment
	var createdAt, expiresAt string
	var termsAccepted int
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT token, did, domain, contact_email, terms_accepted, created_at, expires_at
		 FROM pending_enrollments WHERE token = ?`, token,
	).Scan(&p.Token, &p.DID, &p.Domain, &p.ContactEmail, &termsAccepted, &createdAt, &expiresAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get pending enrollment: %w", err)
	}
	p.ContactEmail, err = s.decryptPrivateText(p.ContactEmail, "pending_enrollments", "contact_email", p.Token)
	if err != nil {
		return nil, fmt.Errorf("decrypt contact_email: %w", err)
	}
	p.TermsAccepted = termsAccepted != 0
	p.CreatedAt = parseTime(createdAt)
	p.ExpiresAt = parseTime(expiresAt)
	return &p, nil
}

// ListActivePendingEnrollmentsByDID lists a DID's unexpired attempts, newest
// first. The account page uses these to resume or cancel unfinished proofs,
// which also count toward the member's domain limit.
func (s *Store) ListActivePendingEnrollmentsByDID(ctx context.Context, did string) ([]*PendingEnrollment, error) {
	rows, err := s.accountsDB.QueryContext(ctx,
		`SELECT token, did, domain, contact_email, terms_accepted, created_at, expires_at
		 FROM pending_enrollments WHERE did = ? AND expires_at > ?
		 ORDER BY created_at DESC`,
		did, formatTime(time.Now().UTC()),
	)
	if err != nil {
		return nil, fmt.Errorf("list pending enrollments by did: %w", err)
	}
	defer rows.Close()
	var out []*PendingEnrollment
	for rows.Next() {
		var p PendingEnrollment
		var createdAt, expiresAt, encEmail string
		var termsAccepted int
		if err := rows.Scan(&p.Token, &p.DID, &p.Domain, &encEmail, &termsAccepted, &createdAt, &expiresAt); err != nil {
			return nil, fmt.Errorf("scan pending enrollment: %w", err)
		}
		p.ContactEmail, err = s.decryptPrivateText(encEmail, "pending_enrollments", "contact_email", p.Token)
		if err != nil {
			return nil, fmt.Errorf("decrypt contact_email: %w", err)
		}
		p.TermsAccepted = termsAccepted != 0
		p.CreatedAt = parseTime(createdAt)
		p.ExpiresAt = parseTime(expiresAt)
		out = append(out, &p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending enrollments: %w", err)
	}
	return out, nil
}

// CountActivePendingEnrollments returns the number of non-expired pending
// enrollments for a DID. Used alongside ListMemberDomains to enforce the
// per-account domain limit: verified + in-flight must not exceed the cap.
func (s *Store) CountActivePendingEnrollments(ctx context.Context, did string) (int, error) {
	var n int
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pending_enrollments WHERE did = ? AND expires_at > ?`,
		did, formatTime(time.Now().UTC()),
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count pending enrollments: %w", err)
	}
	return n, nil
}
