// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

const (
	AccountEffectDeletionReminder  = "member.deletion_reminder"
	AccountEffectDeletionCompleted = "member.deletion_completed"
	AccountEffectDomainEnrolled    = "domain.enrolled_notice"
	AccountEffectEmailVerification = "domain.email_verification"
	AccountEffectKeyRotated        = "member.key_rotated"
	AccountEffectMemberWelcome     = "member.welcome"
	NotificationKindAccountNotice  = "account_notice"
)

type AccountNotice struct {
	ContactEmail      string    `json:"contact_email,omitempty"`
	Handle            string    `json:"handle,omitempty"`
	CooldownEndsAt    time.Time `json:"cooldown_ends_at,omitzero"`
	VerificationToken string    `json:"verification_token,omitempty"`
}

func (e AccountEffect) IsNotice() bool {
	switch e.Kind {
	case AccountEffectDeletionReminder, AccountEffectDeletionCompleted, AccountEffectDomainEnrolled,
		AccountEffectEmailVerification, AccountEffectKeyRotated, AccountEffectMemberWelcome:
		return true
	}
	return false
}

func (e AccountEffect) ValidNotice() bool {
	if e.ID <= 0 || e.DID == "" || e.Notice == nil {
		return false
	}
	if email := e.Notice.ContactEmail; email != "" {
		addr, err := mail.ParseAddress(email)
		if err != nil || addr.Address != email || strings.ContainsAny(email, "\r\n") {
			return false
		}
	}
	switch e.Kind {
	case AccountEffectDeletionReminder:
		return !e.Notice.CooldownEndsAt.IsZero()
	case AccountEffectDeletionCompleted:
		return true
	case AccountEffectEmailVerification:
		return e.Domain != "" && e.OwnershipID != "" && e.Notice.VerificationToken != ""
	case AccountEffectDomainEnrolled, AccountEffectKeyRotated, AccountEffectMemberWelcome:
		return e.Domain != "" && e.OwnershipID != ""
	}
	return false
}

func (s *Store) applyAccountNotice(ctx context.Context, tx *sql.Tx, accounts rowQuerier, e AccountEffect, didHash []byte) error {
	if !e.ValidNotice() {
		return ErrAccountHandoffConflict
	}
	current, err := s.accountNoticeCurrent(ctx, accounts, e)
	if err != nil {
		return err
	}
	if current && (e.Notice.ContactEmail != "" || e.Kind == AccountEffectDomainEnrolled) {
		clear, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if err := s.enqueuePrivateNotification(ctx, tx, NotificationKindAccountNotice, clear, time.Now().Unix()); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO account_notice_receipts(did_hash,last_id) VALUES (?,?)
		ON CONFLICT(did_hash) DO UPDATE SET last_id=excluded.last_id`, didHash, e.ID)
	return err
}

func (s *Store) AccountNoticeForDelivery(ctx context.Context, n Notification) (AccountEffect, bool, error) {
	var e AccountEffect
	sealed, ok := n.Payload["sealed"].(string)
	if !ok || !strings.HasPrefix(sealed, piiPrefix) || n.Kind != NotificationKindAccountNotice || n.ID <= 0 {
		return e, false, errors.New("invalid account notice")
	}
	clear, err := s.decryptPrivateText(sealed, "pending_notifications", "payload", strconv.FormatInt(n.ID, 10))
	if err != nil {
		return e, false, err
	}
	if json.Unmarshal([]byte(clear), &e) != nil || !e.ValidNotice() {
		return e, false, errors.New("invalid account notice")
	}
	current, err := s.accountNoticeCurrent(ctx, s.accountsDB, e)
	return e, current, err
}

func (s *Store) accountNoticeCurrent(ctx context.Context, accounts rowQuerier, e AccountEffect) (bool, error) {
	switch e.Kind {
	case AccountEffectDeletionCompleted:
		// The outbox survives deletion and carries the captured address.
		return true, nil
	case AccountEffectDeletionReminder:
		var email, cooldown string
		err := accounts.QueryRowContext(ctx, `SELECT deletion_contact_email,deletion_cooldown_ends_at FROM members
			WHERE did=? AND deletion_requested_at<>'' AND deletion_completed_at='' AND deletion_operation_id=''`, e.DID).
			Scan(&email, &cooldown)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		end := parseTime(cooldown)
		if !end.Equal(e.Notice.CooldownEndsAt) || !time.Now().Before(end) {
			return false, nil
		}
		email, err = s.decryptPrivateText(email, "members", "deletion_contact_email", e.DID)
		return email == e.Notice.ContactEmail, err
	}

	var email, token, expiry, memberEmail string
	var verified, managed bool
	err := accounts.QueryRowContext(ctx, `SELECT d.contact_email,d.email_verify_token,d.email_verify_expires,
		m.contact_email,m.email_verified,EXISTS(SELECT 1 FROM accounts_contacts WHERE did=m.did)
		FROM member_domains d JOIN members m ON m.did=d.did
		WHERE d.domain=? AND d.did=? AND d.ownership_id=? AND d.deletion_operation_id=''
		AND m.deletion_operation_id='' AND m.deletion_requested_at=''`, e.Domain, e.DID, e.OwnershipID).
		Scan(&email, &token, &expiry, &memberEmail, &verified, &managed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	email, err = s.decryptPrivateText(email, "member_domains", "contact_email", e.Domain)
	if err != nil || email != e.Notice.ContactEmail {
		return false, err
	}
	if e.Kind == AccountEffectEmailVerification {
		if managed || token != hashEmailVerifyToken(e.Notice.VerificationToken) || !time.Now().Before(parseTime(expiry)) {
			return false, nil
		}
		if verified {
			memberEmail, err = s.decryptPrivateText(memberEmail, "members", "contact_email", e.DID)
			return !strings.EqualFold(memberEmail, email), err
		}
	}
	return true, nil
}
