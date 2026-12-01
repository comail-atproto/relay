// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Account signup can create email_unverified members before domain
// enrollment. Verification tokens are random secrets; only their SHA-256
// hashes are stored. See docs/account-first-onboarding-spec.md.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// AccountEmailVerifyTTL is the lifetime of a newly issued verification link.
const AccountEmailVerifyTTL = 24 * time.Hour

// VerifyMemberEmail distinguishes expiry, token mismatch, completed
// verification and a missing member so handlers can map those outcomes.
var (
	// ErrEmailVerifyExpired means the matched token has passed its deadline.
	ErrEmailVerifyExpired = errors.New("relaystore: email verification token expired")

	// ErrEmailVerifyTokenMismatch means the presented token hash did not match.
	ErrEmailVerifyTokenMismatch = errors.New("relaystore: email verification token mismatch")

	// ErrEmailAlreadyVerified means verification is complete without a pending
	// change, or the selected pending change was replaced before promotion.
	ErrEmailAlreadyVerified = errors.New("relaystore: email already verified")

	// ErrMemberNotFound means the DID lookup or update matched no member.
	ErrMemberNotFound = errors.New("relaystore: member not found")
)

// ErrSignupBlockedByStatus prevents signup from replacing a member that
// is no longer email_unverified.
var ErrSignupBlockedByStatus = errors.New("relaystore: signup overwrite blocked: member is past email_unverified")

// IsMemberEmailVerified reads members.email_verified only. Missing
// members return false; an empty DID is an error.
func (s *Store) IsMemberEmailVerified(ctx context.Context, did string) (bool, error) {
	if did == "" {
		return false, fmt.Errorf("relaystore: did required")
	}
	var memberVerified int
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT email_verified FROM members WHERE did = ?`, did,
	).Scan(&memberVerified)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("relaystore: read members.email_verified: %w", err)
	}
	return memberVerified != 0, nil
}

func hashEmailVerifyToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
