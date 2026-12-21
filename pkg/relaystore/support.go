// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SupportPolicy is operator configuration, independent of sender class and plan.
type SupportPolicy struct {
	Tier                  string `json:"tier"`
	URL                   string `json:"url,omitempty"`
	ResponseTargetMinutes int    `json:"responseTargetMinutes,omitempty"`
	EscalationChannel     string `json:"escalationChannel,omitempty"`
}

// MemberSupport contains only the support policy safe to show to its owner.
type MemberSupport struct {
	Tier                  string `json:"tier"`
	URL                   string `json:"url,omitempty"`
	ResponseTargetMinutes int    `json:"response_target_minutes,omitempty"`
}

// member_support_tiers lives in the Relay database beside the operator audit
// log. The members table lives in the separate Accounts database, so no
// cross-database foreign key can enforce the link; member deletion cleanup
// removes these rows through memberPurgeTables instead.
func (s *Store) migrateSupportTiers() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS member_support_tiers (
 member_did TEXT PRIMARY KEY, tier TEXT NOT NULL, updated_at TEXT NOT NULL)`)
	return err
}

func (s *Store) GetSupportTier(ctx context.Context, did string) (string, error) {
	var tier string
	err := s.db.QueryRowContext(ctx, `SELECT tier FROM member_support_tiers WHERE member_did = ?`, did).Scan(&tier)
	if err == sql.ErrNoRows {
		return "community", nil
	}
	return tier, err
}

func (s *Store) AssignSupportTier(ctx context.Context, did, tier, actor, reason string) error {
	if strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" || len(reason) > 2000 || tier == "" {
		return fmt.Errorf("support assignment requires tier, actor and reason")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Take the same Relay write lock as deletion cleanup before checking the
	// member, so the check and the tier write cannot interleave with cleanup
	// deleting the tier row (cleanup receipts make retries skip re-deleting).
	if err := lockDeliverySenderWrite(ctx, tx); err != nil {
		return err
	}
	if s.accountsDB != nil {
		accounts, closeAccounts, err := s.accountSnapshot(ctx)
		if err != nil {
			return err
		}
		_, statusErr := s.readAccountMemberStatus(ctx, accounts, did)
		closeAccounts()
		if errors.Is(statusErr, sql.ErrNoRows) {
			return fmt.Errorf("member not found: %w", sql.ErrNoRows)
		}
		if statusErr != nil {
			return statusErr
		}
	} else {
		var deleting bool
		err := tx.QueryRowContext(ctx, "SELECT "+memberDeletionCondition+" FROM members m WHERE m.did=?", did).Scan(&deleting)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("member not found: %w", sql.ErrNoRows)
		}
		if err != nil {
			return err
		}
		if deleting {
			return ErrAccountDeleting
		}
	}
	stamp := formatTime(time.Now().UTC())
	if _, err := tx.ExecContext(ctx, `INSERT INTO member_support_tiers (member_did,tier,updated_at) VALUES (?,?,?)
 ON CONFLICT(member_did) DO UPDATE SET tier=excluded.tier,updated_at=excluded.updated_at`, did, tier, stamp); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO operator_action_audit (actor,actor_source,action,target,detail,created_at) VALUES (?,'operator','support.assign',?,?,?)`, actor, did, tier+": "+strings.TrimSpace(reason), stamp)
	if err != nil {
		return err
	}
	return tx.Commit()
}
