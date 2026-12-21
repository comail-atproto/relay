// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	MailHoldBounce   = "bounce"
	MailHoldSentinel = "sentinel"
)

// Show the account suspension first, otherwise show the most recent hold.
const memberMailHoldJoin = ` LEFT JOIN member_mail_holds h ON h.rowid = (
	SELECT rowid FROM member_mail_holds WHERE member_did = m.did ORDER BY held_at DESC, source DESC LIMIT 1)`
const memberMailColumns = `h.reason, COALESCE(h.held_at, ''),
	COALESCE(ms.send_count, 0), COALESCE(ms.warming_override, ''), COALESCE(ms.mail_updated_at, ''), COALESCE(ms.last_account_effect_id, 0)`

type memberMailState struct {
	holdReason      sql.NullString
	heldAt          string
	sendCount       int64
	warmingOverride string
	updatedAt       string
	lastEffect      int64
}

func readMemberMailState(ctx context.Context, q rowQuerier, did string) (memberMailState, error) {
	var state memberMailState
	err := q.QueryRowContext(ctx, `SELECT `+memberMailColumns+` FROM (SELECT ? AS did) m`+memberMailHoldJoin+memberMailStateJoin, did).
		Scan(&state.holdReason, &state.heldAt, &state.sendCount, &state.warmingOverride, &state.updatedAt, &state.lastEffect)
	return state, err
}

func readMemberMailBatch(ctx context.Context, tx *sql.Tx, dids []string, apply func(int, memberMailState)) error {
	rows, err := tx.QueryContext(ctx, `SELECT m.idx, `+memberMailColumns+`
		FROM (SELECT key AS idx, value AS did FROM json_each(?)) m`+memberMailHoldJoin+memberMailStateJoin, sqlIDs(dids))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var idx int
		var state memberMailState
		if err := rows.Scan(&idx, &state.holdReason, &state.heldAt, &state.sendCount, &state.warmingOverride, &state.updatedAt, &state.lastEffect); err != nil {
			return err
		}
		apply(idx, state)
	}
	return rows.Err()
}

func (m memberMailState) apply(member *Member, updatedAt string) {
	member.Status, member.SuspendReason = m.statusAndReason(member.Status, member.SuspendReason)
	member.SendCount, member.WarmingOverride = m.sendCount, m.warmingOverride
	member.UpdatedAt = parseTime(max(updatedAt, m.heldAt, m.updatedAt))
}

func (m memberMailState) statusAndReason(status, reason string) (string, string) {
	if m.holdReason.Valid && status != StatusSuspended {
		return StatusSuspended, m.holdReason.String
	}
	return status, reason
}

func (s *Store) SetMemberMailHold(ctx context.Context, did, source, reason string) error {
	_, _, err := s.changeMemberMailHold(ctx, did, source, reason, false)
	return err
}

// ReleaseSentinelMailHold returns the prior effective status and the reason of the hold it removed.
func (s *Store) ReleaseSentinelMailHold(ctx context.Context, did string) (status, reason string, err error) {
	return s.changeMemberMailHold(ctx, did, MailHoldSentinel, "", true)
}

func (s *Store) changeMemberMailHold(ctx context.Context, did, source, reason string, release bool) (string, string, error) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()

	inboxEnabled := s.InboxDeliverySendersEnabled()
	if err := lockDeliverySenderWrite(ctx, tx); err != nil {
		return "", "", err
	}
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return "", "", err
	}
	defer closeAccounts()
	if err := s.applyPendingAccountEffects(ctx, tx, accounts, did, 0); err != nil {
		return "", "", err
	}
	previous, err := s.readMemberStatus(ctx, accounts, tx, did)
	inboxOnly := inboxEnabled && errors.Is(err, sql.ErrNoRows)
	if inboxOnly {
		err = checkRegisteredInboxSender(ctx, tx, did)
	}
	if err != nil {
		return "", "", err
	}
	var released string
	if release {
		err = tx.QueryRowContext(ctx, `DELETE FROM member_mail_holds WHERE member_did = ? AND source = ? RETURNING reason`, did, source).Scan(&released)
		if errors.Is(err, sql.ErrNoRows) {
			return previous, "", nil
		}
	} else {
		now := formatTime(time.Now().UTC())
		_, err = tx.ExecContext(ctx, `INSERT INTO member_mail_holds (member_did, source, reason, held_at, started_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (member_did, source) DO UPDATE SET reason = excluded.reason, held_at = excluded.held_at,
			started_at = COALESCE(NULLIF(started_at, ''), held_at)`, did, source, reason, now, now)
	}
	if err != nil {
		return "", "", err
	}
	if inboxOnly {
		return previous, released, tx.Commit()
	}
	current, err := s.readMemberStatus(ctx, accounts, tx, did)
	if err != nil {
		return "", "", err
	}
	if err := s.notifyMemberStatusTransition(ctx, tx, did, previous, current, reason); err != nil {
		return "", "", err
	}
	return previous, released, tx.Commit()
}

func (s *Store) readAccountMemberStatus(ctx context.Context, q rowQuerier, did string) (string, error) {
	var status string
	var deleting bool
	err := q.QueryRowContext(ctx, "SELECT status, "+memberDeletionCondition+" FROM members m WHERE did = ?", did).Scan(&status, &deleting)
	if err == nil && deleting {
		err = ErrAccountDeleting
	}
	return status, err
}

func (s *Store) readMemberStatus(ctx context.Context, accounts, relay rowQuerier, did string) (string, error) {
	status, err := s.readAccountMemberStatus(ctx, accounts, did)
	if err != nil {
		return "", err
	}
	var held bool
	if err := relay.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM member_mail_holds WHERE member_did = ?)`, did).Scan(&held); err != nil {
		return "", err
	}
	if held {
		return StatusSuspended, nil
	}
	return status, nil
}
