// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"
)

func (s *Store) CreateUnverifiedMember(ctx context.Context, did, handle, contactEmail string) (string, error) {
	if err := s.requireLegacyContactWriter(ctx, did); err != nil {
		return "", err
	}
	if did == "" {
		return "", fmt.Errorf("relaystore: did required")
	}
	if contactEmail == "" {
		return "", fmt.Errorf("relaystore: contact email required")
	}

	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("relaystore: token entropy: %w", err)
	}
	rawToken := hex.EncodeToString(raw[:])
	tokenHash := hashEmailVerifyToken(rawToken)

	now := time.Now().UTC()
	expires := now.Add(AccountEmailVerifyTTL)

	encEmail, err := s.encryptPrivateText(contactEmail, "members", "contact_email", did)
	if err != nil {
		return "", fmt.Errorf("relaystore: encrypt contact_email: %w", err)
	}

	_, err = s.execAccountWrite(ctx,
		`INSERT INTO members (
			did, status, suspend_reason, hourly_limit, daily_limit,
			did_verified, terms_accepted_at, terms_version,
			contact_email, email_verified, email_verify_token, email_verify_expires,
			created_at, updated_at
		) VALUES (?, ?, '', ?, ?, 1, ?, ?, ?, 0, ?, ?, ?, ?)`,
		did,
		StatusEmailUnverified,
		DefaultHourlyLimit, DefaultDailyLimit,
		formatTime(now), CurrentTermsVersion,
		encEmail,
		tokenHash,
		formatTime(expires),
		formatTime(now), formatTime(now),
	)
	if err != nil {
		return "", fmt.Errorf("relaystore: insert unverified member: %w", err)
	}
	return rawToken, nil
}

func (s *Store) UpsertEmailUnverifiedMember(ctx context.Context, did, handle, contactEmail string) (string, error) {
	if err := s.requireLegacyContactWriter(ctx, did); err != nil {
		return "", err
	}
	if did == "" {
		return "", fmt.Errorf("relaystore: did required")
	}
	if contactEmail == "" {
		return "", fmt.Errorf("relaystore: contact email required")
	}

	var existingStatus string
	err := s.accountsDB.QueryRowContext(ctx, `SELECT status FROM members WHERE did = ?`, did).Scan(&existingStatus)
	if err != nil && err != sql.ErrNoRows {
		return "", fmt.Errorf("relaystore: lookup member: %w", err)
	}

	if err == nil && existingStatus != StatusEmailUnverified {
		return "", ErrSignupBlockedByStatus
	}

	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("relaystore: token entropy: %w", err)
	}
	rawToken := hex.EncodeToString(raw[:])
	tokenHash := hashEmailVerifyToken(rawToken)

	now := time.Now().UTC()
	expires := now.Add(AccountEmailVerifyTTL)

	encEmail, encErr := s.encryptPrivateText(contactEmail, "members", "contact_email", did)
	if encErr != nil {
		return "", fmt.Errorf("relaystore: encrypt contact_email: %w", encErr)
	}

	if err == sql.ErrNoRows {
		_, ierr := s.execAccountWrite(ctx,
			`INSERT INTO members (
				did, status, suspend_reason, hourly_limit, daily_limit,
				did_verified, terms_accepted_at, terms_version,
				contact_email, email_verified, email_verify_token, email_verify_expires,
				created_at, updated_at
			) VALUES (?, ?, '', ?, ?, 1, ?, ?, ?, 0, ?, ?, ?, ?)`,
			did,
			StatusEmailUnverified,
			DefaultHourlyLimit, DefaultDailyLimit,
			formatTime(now), CurrentTermsVersion,
			encEmail,
			tokenHash,
			formatTime(expires),
			formatTime(now), formatTime(now),
		)
		if ierr != nil {
			return "", fmt.Errorf("relaystore: insert unverified member: %w", ierr)
		}
		return rawToken, nil
	}

	// Preserve identity, terms and creation fields. Recheck status in the
	// UPDATE so a concurrently promoted member cannot be overwritten.
	res, err := s.execAccountWrite(ctx,
		`UPDATE members
		    SET contact_email = ?,
		        email_verify_token = ?,
		        email_verify_expires = ?,
		        email_verified = 0,
		        updated_at = ?
		  WHERE did = ? AND status = ? AND NOT EXISTS (SELECT 1 FROM accounts_contacts WHERE did=members.did)`,
		encEmail, tokenHash, formatTime(expires), formatTime(now),
		did, StatusEmailUnverified,
	)
	if err != nil {
		return "", fmt.Errorf("relaystore: upsert unverified member: %w", err)
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return "", fmt.Errorf("relaystore: upsert rows: %w", rerr)
	}
	if n == 0 {
		return "", ErrSignupBlockedByStatus
	}
	return rawToken, nil
}

func (s *Store) VerifyMemberEmail(ctx context.Context, did, rawToken string) error {
	if err := s.requireLegacyContactWriter(ctx, did); err != nil {
		return err
	}
	if did == "" {
		return fmt.Errorf("relaystore: did required")
	}
	if rawToken == "" {
		return ErrEmailVerifyTokenMismatch
	}

	var (
		storedHash    string
		storedExpires string
		emailVerified int
		status        string
		pendingEmail  string
	)
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT email_verify_token, email_verify_expires, email_verified, status, pending_email FROM members WHERE did = ?`,
		did,
	).Scan(&storedHash, &storedExpires, &emailVerified, &status, &pendingEmail)
	if err == sql.ErrNoRows {
		return ErrMemberNotFound
	}
	if err != nil {
		return fmt.Errorf("relaystore: lookup member: %w", err)
	}

	// A pending email change still requires token verification.
	if emailVerified != 0 && pendingEmail == "" {
		return ErrEmailAlreadyVerified
	}

	presented := hashEmailVerifyToken(rawToken)
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(presented)) != 1 {
		return ErrEmailVerifyTokenMismatch
	}

	expires := parseTime(storedExpires)
	if !expires.IsZero() && time.Now().UTC().After(expires) {
		// Cleanup is best effort; return expiry even if the write fails.
		_, _ = s.execAccountWrite(ctx,
			`UPDATE members SET email_verify_token = '', email_verify_expires = '', pending_email = '', updated_at = ? WHERE did = ? AND NOT EXISTS (SELECT 1 FROM accounts_contacts WHERE did=members.did)`,
			formatTime(time.Now().UTC()), did,
		)
		return ErrEmailVerifyExpired
	}

	now := time.Now().UTC()
	if pendingEmail != "" {
		// Match the stored pending value so a different concurrent email-change
		// request cannot be promoted by this redemption.
		promoted, err := s.memberEmailForCopy(pendingEmail, did, "pending_email", "contact_email")
		if err != nil {
			return fmt.Errorf("relaystore: promote pending email: %w", err)
		}
		res, err := s.execAccountWrite(ctx,
			`UPDATE members
			    SET contact_email = ?,
			        pending_email = '',
			        email_verify_token = '',
			        email_verify_expires = '',
			        updated_at = ?
			  WHERE did = ? AND pending_email = ? AND NOT EXISTS (SELECT 1 FROM accounts_contacts WHERE did=members.did)`,
			promoted, formatTime(now), did, pendingEmail,
		)
		if err != nil {
			return fmt.Errorf("relaystore: promote pending email: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("relaystore: pending-promote rows: %w", err)
		}
		if n == 0 {
			return ErrEmailAlreadyVerified
		}
		return nil
	}

	res, err := s.execAccountWrite(ctx,
		`UPDATE members
		    SET email_verified = 1,
		        email_verify_token = '',
		        email_verify_expires = '',
		        status = CASE WHEN status = ? THEN ? ELSE status END,
		        updated_at = ?
		  WHERE did = ? AND NOT EXISTS (SELECT 1 FROM accounts_contacts WHERE did=members.did)`,
		StatusEmailUnverified, StatusNoDomain, formatTime(now), did,
	)
	if err != nil {
		return fmt.Errorf("relaystore: mark email verified: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("relaystore: verify rows: %w", err)
	}
	if n == 0 {
		return ErrMemberNotFound
	}
	return nil
}

func (s *Store) SetPendingEmail(ctx context.Context, did, newEmail string) (string, error) {
	if err := s.requireLegacyContactWriter(ctx, did); err != nil {
		return "", err
	}
	if did == "" {
		return "", fmt.Errorf("relaystore: did required")
	}
	if newEmail == "" {
		return "", fmt.Errorf("relaystore: newEmail required")
	}

	rawToken, err := generateEmailVerifyToken()
	if err != nil {
		return "", fmt.Errorf("relaystore: mint token: %w", err)
	}
	tokenHash := hashEmailVerifyToken(rawToken)
	now := time.Now().UTC()
	expires := now.Add(AccountEmailVerifyTTL)

	// Verification compares the stored ciphertext read from pending_email,
	// without encrypting it again; randomized encryption still permits the
	// conditional byte-for-byte UPDATE.
	encNewEmail, err := s.encryptPrivateText(newEmail, "members", "pending_email", did)
	if err != nil {
		return "", fmt.Errorf("relaystore: encrypt pending_email: %w", err)
	}

	res, err := s.execAccountWrite(ctx,
		`UPDATE members
		    SET pending_email = ?,
		        email_verify_token = ?,
		        email_verify_expires = ?,
		        updated_at = ?
		  WHERE did = ? AND NOT EXISTS (SELECT 1 FROM accounts_contacts WHERE did=members.did)`,
		encNewEmail, tokenHash, formatTime(expires), formatTime(now), did,
	)
	if err != nil {
		return "", fmt.Errorf("relaystore: set pending email: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return "", fmt.Errorf("relaystore: set-pending rows: %w", err)
	}
	if n == 0 {
		return "", ErrMemberNotFound
	}
	return rawToken, nil
}

func generateEmailVerifyToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
