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

func (s *Store) GrantFoundingMemberAudited(ctx context.Context, did, actor, actorSource, reason string) (bool, error) {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return false, fmt.Errorf("begin founding member grant transaction: %w", err)
	}
	defer tx.Rollback()

	changed, err := grantFoundingMemberAuditedTx(ctx, tx, did, actor, actorSource, reason)
	if err != nil || !changed {
		return changed, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit founding member grant: %w", err)
	}
	return true, nil
}

func grantFoundingMemberAuditedTx(ctx context.Context, tx *sql.Tx, did, actor, actorSource, reason string) (bool, error) {
	if strings.TrimSpace(did) == "" {
		return false, fmt.Errorf("grant founding member audited: did required")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return false, fmt.Errorf("grant founding member audited: reason required")
	}
	if actor == "" {
		actor = "unknown"
	}

	var founding bool
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT founding_member, status FROM members WHERE did = ?`, did).Scan(&founding, &status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrMemberNotFound
		}
		return false, fmt.Errorf("read founding member state: %w", err)
	}
	// Permanent deletion normally removes the member row. Keep this explicit
	// guard for legacy/tombstone rows so they cannot regain entitlements.
	if status == "deleted" {
		return false, ErrMemberNotFound
	}
	if founding {
		return false, nil
	}

	now := formatTime(time.Now().UTC())
	detail := "founding seat granted: " + reason
	result, err := tx.ExecContext(ctx,
		`UPDATE members SET founding_member = 1, updated_at = ? WHERE did = ? AND founding_member = 0`,
		now, did,
	)
	if err != nil {
		return false, fmt.Errorf("grant founding member: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("grant founding member rows affected: %w", err)
	}
	if updated == 0 {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO member_review_notes (member_did, action, actor, note, reviewed_at) VALUES (?, ?, ?, ?, ?)`,
		did, ReviewActionFoundingMemberGranted, actor, detail, now,
	); err != nil {
		return false, fmt.Errorf("insert founding member review note: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO operator_action_audit (actor, actor_source, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		actor, actorSource, "founding_member.grant", did, detail, now,
	); err != nil {
		return false, fmt.Errorf("insert founding member operator audit: %w", err)
	}
	return true, nil
}
