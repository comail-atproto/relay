// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"strings"
	"time"
)

type SentinelReviewResult struct {
	AlertID     int64
	Rule        string
	Tier        string
	Changed     bool
	Reactivated bool
}

// ReviewSentinelFalsePositive adjudicates one immutable alert. Its review,
// audit, tier change and any Sentinel-owned unblock commit together. New alerts
// and independent holds remain effective, including after a replayed review.
func (s *Store) ReviewSentinelFalsePositive(ctx context.Context, did string, alertID int64, actor, reason string, now time.Time) (SentinelReviewResult, error) {
	result := SentinelReviewResult{AlertID: alertID}
	if strings.TrimSpace(did) == "" || alertID <= 0 || strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" || len(reason) > 2000 {
		return result, fmt.Errorf("sentinel review requires member, alert, actor and reason")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	// Acquire SQLite's writer reservation before loading the evidence.
	if _, err := tx.ExecContext(ctx, `UPDATE sentinel_alerts SET id = id WHERE id = ? AND member_did = ?`, alertID, did); err != nil {
		return result, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT rule_name FROM sentinel_alerts WHERE id = ? AND member_did = ?`, alertID, did).Scan(&result.Rule); err != nil {
		return result, err
	}
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return result, err
	}
	defer closeAccounts()
	if _, err := s.readAccountMemberStatus(ctx, accounts, did); err != nil {
		return result, err
	}
	if err := s.applyPendingAccountEffects(ctx, tx, accounts, did, 0); err != nil {
		return result, err
	}
	var reviewed int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sentinel_alert_reviews WHERE alert_id = ?`, alertID).Scan(&reviewed); err != nil {
		return result, err
	}
	if reviewed != 0 {
		return result, nil
	}
	stamp := formatTime(now.UTC())
	if _, err := tx.ExecContext(ctx, `INSERT INTO sentinel_alert_reviews (alert_id, actor, reason, reviewed_at) VALUES (?, ?, ?, ?)`, alertID, actor, strings.TrimSpace(reason), stamp); err != nil {
		return result, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sentinel_alerts SET resolved_at = CASE WHEN resolved_at = '' THEN ? ELSE resolved_at END WHERE id = ?`, stamp, alertID); err != nil {
		return result, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sentinel_alerts SET delivery_status = ?, last_delivery_error = '' WHERE id = ? AND delivery_status = ?`, SentinelDeliveryReviewed, alertID, SentinelDeliveryPending); err != nil {
		return result, err
	}
	if result.Rule == SentinelRuleTransactionalBypass {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT tier FROM sentinel_profiles WHERE member_did = ?), ?)`, did, sentinelTierGreen).Scan(&result.Tier); err != nil {
			return result, err
		}
	} else {
		var rank int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(CASE alert_tier WHEN 'red' THEN 3 WHEN 'orange' THEN 2 WHEN 'yellow' THEN 1 ELSE 0 END), 0)
			FROM sentinel_alerts WHERE member_did = ? AND resolved_at = '' AND rule_name <> ?`, did, SentinelRuleTransactionalBypass).Scan(&rank); err != nil {
			return result, err
		}
		result.Tier = []string{"green", "yellow", "orange", "red"}[rank]
		if _, err := tx.ExecContext(ctx, `UPDATE sentinel_profiles SET tier = ?, clean_windows = 0, tier_changed_at = ?, updated_at = ? WHERE member_did = ?`, result.Tier, stamp, stamp, did); err != nil {
			return result, err
		}
		if rank < 3 {
			// Resolved alerts still need review before lifting their rule's suspension.
			res, err := tx.ExecContext(ctx, `DELETE FROM member_mail_holds
				WHERE member_did = ? AND source = ? AND EXISTS (
					SELECT 1 FROM sentinel_alerts a JOIN sentinel_alert_reviews r ON r.alert_id = a.id
					WHERE a.member_did = member_mail_holds.member_did AND member_mail_holds.reason = 'sentinel:red:' || a.rule_name
				) AND NOT EXISTS (
					SELECT 1 FROM sentinel_alerts a
					WHERE a.member_did = member_mail_holds.member_did AND member_mail_holds.reason = 'sentinel:red:' || a.rule_name
					AND NOT EXISTS (SELECT 1 FROM sentinel_alert_reviews r WHERE r.alert_id = a.id)
				)`, did, MailHoldSentinel)
			if err != nil {
				return result, err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return result, err
			}
			if n != 0 {
				status, err := s.readMemberStatus(ctx, accounts, tx, did)
				if err != nil {
					return result, err
				}
				result.Reactivated = status == StatusActive
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO operator_action_audit (actor, actor_source, action, target, detail, created_at) VALUES (?, 'operator', 'sentinel.false_positive', ?, ?, ?)`, actor, did, fmt.Sprintf("alert=%d rule=%s: %s", alertID, result.Rule, strings.TrimSpace(reason)), stamp); err != nil {
		return result, err
	}
	if err := tx.Commit(); err != nil {
		return result, err
	}
	result.Changed = true
	return result, nil
}

func (s *Store) migrateSentinelReviews() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS sentinel_alert_reviews (
 alert_id INTEGER PRIMARY KEY REFERENCES sentinel_alerts(id) ON DELETE CASCADE,
 actor TEXT NOT NULL, reason TEXT NOT NULL, reviewed_at TEXT NOT NULL)`)
	return err
}

// SentinelAlertReviewed fences delivery batches selected before review committed.
func (s *Store) SentinelAlertReviewed(ctx context.Context, id int64) (bool, error) {
	var reviewed bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sentinel_alert_reviews WHERE alert_id = ?)`, id).Scan(&reviewed)
	return reviewed, err
}
