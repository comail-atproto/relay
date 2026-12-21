// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
)

var ErrAccountHandoffConflict = errors.New("account handoff no longer current")

const accountActivationEffect = `kind='member.status' AND current_status='active'`

type AccountEffect struct {
	ID             int64  `json:"effect_id"`
	DID            string `json:"did"`
	Kind           string `json:"kind"`
	Domain         string `json:"domain,omitempty"`
	OwnershipID    string `json:"ownership_id,omitempty"`
	PreviousStatus string `json:"previous_status,omitempty"`
	CurrentStatus  string `json:"current_status,omitempty"`
	Reason         string `json:"reason,omitempty"`
	OccurredAt     string `json:"occurred_at,omitempty"`

	Notice *AccountNotice `json:"notice,omitempty"`
}

func (s *Store) ApplyAccountEffect(ctx context.Context, e AccountEffect) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockDeliverySenderWrite(ctx, tx); err != nil {
		return err
	}
	last, err := lastAccountEffect(ctx, tx, e.DID)
	if err != nil {
		return err
	}
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return err
	}
	defer closeAccounts()
	isNotice := e.IsNotice()
	didHash := sha256.Sum256([]byte(e.DID))
	lastNotice, err := checkAccountEffectOrder(ctx, tx, accounts, e, didHash[:])
	if err != nil {
		return err
	}
	if isNotice && e.ID <= lastNotice || !isNotice && e.ID <= last {
		return nil
	}
	var fenced bool
	err = accounts.QueryRowContext(ctx, "SELECT deletion_operation_id<>'' FROM members WHERE did=?", e.DID).Scan(&fenced)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	live := err == nil && !fenced
	if !live && !isNotice {
		return nil
	}
	var kind, domain, ownership string
	err = accounts.QueryRowContext(ctx, "SELECT kind,domain,ownership_id FROM account_effects WHERE id=? AND did=?", e.ID, e.DID).
		Scan(&kind, &domain, &ownership)
	if errors.Is(err, sql.ErrNoRows) {
		if isNotice {
			// Accounts can cancel or erase a notice after reading its outbox.
			return nil
		}
		return ErrAccountHandoffConflict
	}
	if err != nil {
		return err
	}
	if kind != e.Kind || isNotice && (domain != e.Domain || ownership != e.OwnershipID) {
		return ErrAccountHandoffConflict
	}
	if live {
		if err := s.applyPendingAccountEffects(ctx, tx, accounts, e.DID, e.ID); err != nil {
			return err
		}
	}
	if isNotice {
		if err := s.applyAccountNotice(ctx, tx, accounts, e, didHash[:]); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func checkAccountEffectOrder(ctx context.Context, tx *sql.Tx, accounts rowQuerier, e AccountEffect, didHash []byte) (int64, error) {
	var lastNotice int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT last_id FROM account_notice_receipts WHERE did_hash=?),0)`,
		didHash).Scan(&lastNotice); err != nil {
		return 0, err
	}
	if e.ID <= lastNotice {
		return lastNotice, nil
	}
	var earlier bool
	err := accounts.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM account_effects WHERE did=? AND id>? AND id<?
		AND kind NOT IN ('domain.verified','member.status'))`, e.DID, lastNotice, e.ID).Scan(&earlier)
	if earlier {
		return 0, ErrAccountHandoffConflict
	}
	return lastNotice, err
}

func lastAccountEffect(ctx context.Context, q rowQuerier, did string) (int64, error) {
	var last int64
	err := q.QueryRowContext(ctx, `SELECT COALESCE((SELECT last_account_effect_id FROM member_mail_state WHERE member_did=?),0)`, did).Scan(&last)
	return last, err
}

// Apply committed state changes before changing a hold. Notices have their
// own cursor because only the HTTP handoff carries their decrypted payload.
func (s *Store) applyPendingAccountEffects(ctx context.Context, tx *sql.Tx, accounts sqlReader, did string, through int64) error {
	last, err := lastAccountEffect(ctx, tx, did)
	if err != nil {
		return err
	}
	rows, err := accounts.QueryContext(ctx, `SELECT id, kind, domain, ownership_id, previous_status, current_status, reason, occurred_at
		FROM account_effects WHERE did=? AND id>? AND (?=0 OR id<=?)
		AND kind IN ('domain.verified','member.status') ORDER BY id`, did, last, through, through)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		e := AccountEffect{DID: did}
		if err := rows.Scan(&e.ID, &e.Kind, &e.Domain, &e.OwnershipID, &e.PreviousStatus, &e.CurrentStatus, &e.Reason, &e.OccurredAt); err != nil {
			return err
		}
		if err := s.applyAccountEffect(ctx, tx, accounts, e); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *Store) applyAccountEffect(ctx context.Context, tx *sql.Tx, accounts rowQuerier, e AccountEffect) error {
	var status, statusChangedAt string
	switch e.Kind {
	case "domain.verified":
		var current bool
		query := "SELECT EXISTS(SELECT 1 FROM member_domains WHERE domain=? AND did=?"
		args := []any{e.Domain, e.DID}
		query += " AND ownership_id=? AND deletion_operation_id=''"
		args = append(args, e.OwnershipID)
		if err := accounts.QueryRowContext(ctx, query+")", args...).Scan(&current); err != nil {
			return err
		}
		if current {
			if err := s.recordDomainVerifiedAt(ctx, tx, e.DID, e.Domain, parseTime(e.OccurredAt)); err != nil {
				return err
			}
		}
	case "member.status":
		mail, err := readMemberMailState(ctx, tx, e.DID)
		if err != nil {
			return err
		}
		previous, _ := mail.statusAndReason(e.PreviousStatus, "")
		if s.InboxDeliverySendersEnabled() && (e.CurrentStatus == StatusActive || e.CurrentStatus == StatusSuspended) {
			if _, err := tx.ExecContext(ctx, "UPDATE delivery_senders SET inbox_suspended=CASE WHEN ?='suspended' THEN 'suspended' ELSE '' END WHERE did=? AND inbox_first_seen<>''", e.CurrentStatus, e.DID); err != nil {
				return err
			}
		}
		if e.CurrentStatus == StatusActive {
			if _, err := tx.ExecContext(ctx, "DELETE FROM member_mail_holds WHERE member_did=?", e.DID); err != nil {
				return err
			}
			mail.holdReason = sql.NullString{}
		}
		current, _ := mail.statusAndReason(e.CurrentStatus, "")
		if err := s.notifyMemberStatusEffect(ctx, tx, e.DID, previous, current, e.Reason, e.ID); err != nil {
			return err
		}
		if e.PreviousStatus != e.CurrentStatus {
			status, statusChangedAt = e.CurrentStatus, e.OccurredAt
		}
	default:
		return fmt.Errorf("unknown account effect kind")
	}
	// Accounts removes effects after acknowledgement. If an older Relay advanced
	// the cursor, a later effect without a status change cannot restore the date.
	_, err := tx.ExecContext(ctx, `INSERT INTO member_mail_state
		(member_did,last_account_effect_id,mail_updated_at,account_status,account_status_changed_at,account_status_checked_effect_id)
		VALUES (?,?,?,?,?,?)
		ON CONFLICT(member_did) DO UPDATE SET last_account_effect_id=excluded.last_account_effect_id,
		mail_updated_at=MAX(mail_updated_at,excluded.mail_updated_at),
		account_status=CASE WHEN excluded.account_status<>'' THEN excluded.account_status
			WHEN account_status_checked_effect_id=last_account_effect_id THEN account_status ELSE '' END,
		account_status_changed_at=CASE WHEN excluded.account_status<>'' THEN excluded.account_status_changed_at
			WHEN account_status_checked_effect_id=last_account_effect_id THEN account_status_changed_at ELSE '' END,
		account_status_checked_effect_id=excluded.account_status_checked_effect_id`,
		e.DID, e.ID, e.OccurredAt, status, statusChangedAt, e.ID)
	return err
}

// Read the marker with the hold so an applied activation cannot hide a newer hold.
func (s *Store) readEffectiveMemberMailState(ctx context.Context, accounts, relay rowQuerier, did string) (memberMailState, error) {
	mail, err := readMemberMailState(ctx, relay, did)
	if err != nil || !mail.holdReason.Valid {
		return mail, err
	}
	var cleared bool
	err = accounts.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM account_effects
		WHERE did=? AND id>? AND `+accountActivationEffect+`)`, did, mail.lastEffect).Scan(&cleared)
	if cleared {
		mail.holdReason = sql.NullString{}
	}
	return mail, err
}
