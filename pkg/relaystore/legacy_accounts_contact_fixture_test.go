// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/mail"
	"strings"
	"time"
)

type AccountContact struct {
	MessageHash string `json:"messageHash"`
	DID         string `json:"did"`
	Handle      string `json:"handle"`
	Email       string `json:"email"`
	Operation   string `json:"operation"`
	Previous    string `json:"previous"`
	Signup      bool   `json:"signup"`
}

func (s *Store) contactDigest(c AccountContact) string {
	b, _ := json.Marshal(c)
	h := hmac.New(sha256.New, s.piiKey)
	_, _ = h.Write([]byte("accounts-contact-v1\x00"))
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Store) requireLegacyContactWriter(ctx context.Context, did string) error {
	var n int
	if err := s.accountsDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM accounts_contacts WHERE did=?`, did).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return ErrAccountsContactConflict
	}
	return nil
}

func (s *Store) StageAccountContact(ctx context.Context, c AccountContact) error {
	if len(s.piiKey) != 32 {
		return ErrAccountsContactConflict
	}
	address, err := mail.ParseAddress(c.Email)
	if err != nil || address.Address != c.Email || len(c.Email) > 254 || strings.ContainsAny(c.Email, "\r\n") || !strings.HasPrefix(c.DID, "did:") || !validContactOperation(c.Operation) || !validContactOperation(c.MessageHash) || c.Previous != "" && !validContactOperation(c.Previous) || c.Signup && c.Handle == "" {
		return ErrAccountsContactConflict
	}
	column := "contact_email"
	if !c.Signup {
		column = "pending_email"
	}
	encrypted, err := s.encryptPrivateText(c.Email, "members", column, c.DID)
	if err != nil {
		return err
	}
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var status, requested, completed string
	err = tx.QueryRowContext(ctx, `SELECT status,deletion_requested_at,deletion_completed_at FROM members WHERE did=?`, c.DID).Scan(&status, &requested, &completed)
	missing := err == sql.ErrNoRows
	if err != nil && !missing {
		return err
	}
	if !missing && (requested != "" || completed != "" || status != StatusActive && status != StatusNoDomain && status != StatusEmailUnverified) {
		return ErrAccountsContactConflict
	}
	var operation, digest string
	err = tx.QueryRowContext(ctx, `SELECT operation,digest FROM accounts_contacts WHERE did=?`, c.DID).Scan(&operation, &digest)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if missing && (operation != "" || !c.Signup || c.Previous != "") {
		return ErrAccountsContactConflict
	}
	if operation == c.Operation {
		if digest != s.contactDigest(c) {
			return ErrAccountsContactConflict
		}
		return nil
	}
	if operation != c.Previous || c.Signup && !missing && status != StatusEmailUnverified || !c.Signup && (missing || status == StatusEmailUnverified) {
		return ErrAccountsContactConflict
	}
	now := formatTime(time.Now().UTC())
	if missing {
		_, err = tx.ExecContext(ctx, `INSERT INTO members(did,status,suspend_reason,hourly_limit,daily_limit,did_verified,terms_accepted_at,terms_version,contact_email,email_verified,email_verify_token,email_verify_expires,created_at,updated_at) VALUES (?,?,'',?,?,1,?,?,?,0,'','',?,?)`, c.DID, StatusEmailUnverified, DefaultHourlyLimit, DefaultDailyLimit, now, CurrentTermsVersion, encrypted, now, now)
	} else if c.Signup {
		_, err = tx.ExecContext(ctx, `UPDATE members SET contact_email=?,pending_email='',email_verified=0,email_verify_token='',email_verify_expires='',updated_at=? WHERE did=?`, encrypted, now, c.DID)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE members SET pending_email=?,email_verify_token='',email_verify_expires='',updated_at=? WHERE did=?`, encrypted, now, c.DID)
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO accounts_contacts(did,operation,digest,message_hash,applied) VALUES (?,?,?,?,0) ON CONFLICT(did) DO UPDATE SET operation=excluded.operation,digest=excluded.digest,message_hash=excluded.message_hash,applied=0`, c.DID, c.Operation, s.contactDigest(c), c.MessageHash)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CompleteAccountContact(ctx context.Context, c AccountContact) error {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var operation, digest, status, requested, completed, pending string
	var applied int
	err = tx.QueryRowContext(ctx, `SELECT a.operation,a.digest,a.applied,m.status,m.deletion_requested_at,m.deletion_completed_at,m.pending_email FROM accounts_contacts a JOIN members m ON m.did=a.did WHERE a.did=?`, c.DID).Scan(&operation, &digest, &applied, &status, &requested, &completed, &pending)
	if err == sql.ErrNoRows {
		return ErrAccountsContactConflict
	}
	if err != nil {
		return err
	}
	if operation != c.Operation || digest != s.contactDigest(c) || requested != "" || completed != "" || status != StatusActive && status != StatusNoDomain && status != StatusEmailUnverified {
		return ErrAccountsContactConflict
	}
	if applied != 0 {
		return nil
	}
	promoted, err := s.memberEmailForCopy(pending, c.DID, "pending_email", "contact_email")
	if err != nil {
		return err
	}
	now := formatTime(time.Now().UTC())
	_, err = tx.ExecContext(ctx, `UPDATE members SET contact_email=CASE WHEN pending_email!='' THEN ? ELSE contact_email END,pending_email='',email_verified=1,email_verify_token='',email_verify_expires='',status=CASE WHEN status=? THEN ? ELSE status END,updated_at=? WHERE did=?`, promoted, StatusEmailUnverified, StatusNoDomain, now, c.DID)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE accounts_contacts SET applied=1 WHERE did=? AND operation=?`, c.DID, c.Operation)
	if err != nil {
		return err
	}
	return tx.Commit()
}
