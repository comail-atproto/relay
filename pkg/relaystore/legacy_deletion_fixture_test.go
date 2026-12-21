// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

func (s *Store) CreateDeletionRequest(ctx context.Context, did, reason string, now time.Time, cooldown time.Duration) (*DeletionRequest, error) {
	if did == "" {
		return nil, fmt.Errorf("CreateDeletionRequest: did required")
	}
	if cooldown <= 0 {
		return nil, fmt.Errorf("CreateDeletionRequest: cooldown must be > 0")
	}
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	var requestedAt, completedAt, contactEmail string
	err = tx.QueryRowContext(ctx,
		`SELECT deletion_requested_at, deletion_completed_at, contact_email
		 FROM members WHERE did = ?`, did).
		Scan(&requestedAt, &completedAt, &contactEmail)
	if err == sql.ErrNoRows {
		return nil, ErrMemberNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("select deletion state: %w", err)
	}
	if requestedAt != "" && completedAt == "" {
		return nil, ErrDeletionAlreadyRequested
	}

	// Decrypt the source for the caller and preserve a readable snapshot.
	plainContactEmail, err := s.decryptPrivateText(contactEmail, "members", "contact_email", did)
	if err != nil {
		return nil, fmt.Errorf("decrypt members.contact_email did=%s: %w", loghash.ForLog(did), err)
	}

	snapshot, err := s.memberEmailForCopy(contactEmail, did, "contact_email", "deletion_contact_email")
	if err != nil {
		return nil, fmt.Errorf("copy contact email: %w", err)
	}

	nowStr := formatTime(now.UTC())
	cooldownEnds := formatTime(now.UTC().Add(cooldown))
	_, err = tx.ExecContext(ctx,
		`UPDATE members SET
		   deletion_requested_at = ?,
		   deletion_cooldown_ends_at = ?,
		   deletion_completed_at = '',
		   deletion_reason = ?,
		   deletion_export_ready_at = ?,
		   deletion_reminder_sent_at = '',
		   deletion_contact_email = ?,
		   updated_at = ?
		 WHERE did = ?`,
		nowStr, cooldownEnds, reason, nowStr, snapshot, nowStr, did)
	if err != nil {
		return nil, fmt.Errorf("update deletion request: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit deletion request: %w", err)
	}
	return &DeletionRequest{
		DID:            did,
		RequestedAt:    now.UTC(),
		CooldownEndsAt: now.UTC().Add(cooldown),
		Reason:         reason,
		ExportReadyAt:  now.UTC(),
		ContactEmail:   plainContactEmail,
	}, nil
}

func (s *Store) CancelDeletionRequest(ctx context.Context, did string, now time.Time) error {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	var requestedAt, cooldownEnds, completedAt string
	err = tx.QueryRowContext(ctx,
		`SELECT deletion_requested_at, deletion_cooldown_ends_at, deletion_completed_at
		 FROM members WHERE did = ?`, did).
		Scan(&requestedAt, &cooldownEnds, &completedAt)
	if err == sql.ErrNoRows {
		return ErrMemberNotFound
	}
	if err != nil {
		return fmt.Errorf("select deletion state: %w", err)
	}
	if requestedAt == "" {
		return ErrNoDeletionRequest
	}
	if completedAt != "" {
		return ErrDeletionCooldownPassed
	}
	if !parseTime(cooldownEnds).IsZero() && now.UTC().After(parseTime(cooldownEnds)) {
		return ErrDeletionCooldownPassed
	}
	_, err = tx.ExecContext(ctx,
		`UPDATE members SET
		   deletion_requested_at = '',
		   deletion_cooldown_ends_at = '',
		   deletion_completed_at = '',
		   deletion_reason = '',
		   deletion_export_ready_at = '',
		   deletion_reminder_sent_at = '',
		   deletion_contact_email = '',
		   updated_at = ?
		 WHERE did = ?`, formatTime(now.UTC()), did)
	if err != nil {
		return fmt.Errorf("clear deletion request: %w", err)
	}
	return tx.Commit()
}

func (s *Store) AnonymizeFeedbackEvents(ctx context.Context, did, anonDID string, recipientFn func(recipient string) string) (int, error) {
	if anonDID == "" || recipientFn == nil {
		return 0, fmt.Errorf("AnonymizeFeedbackEvents: anonDID + recipientFn required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tx feedback_events: %w", err)
	}
	defer tx.Rollback()
	n, err := s.anonymizeFeedbackEventsTx(ctx, tx, did, anonDID, recipientFn)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

func (s *Store) AnonymizeSuppressions(ctx context.Context, did, anonDID string, recipientFn func(recipient string) string) (int, error) {
	if anonDID == "" || recipientFn == nil {
		return 0, fmt.Errorf("AnonymizeSuppressions: anonDID + recipientFn required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()
	n, err := s.anonymizeSuppressionsTx(ctx, tx, did, anonDID, recipientFn)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

func (s *Store) AnonymizeSendTestResults(ctx context.Context, did string, recipientFn func(recipient string) string) (int, error) {
	if recipientFn == nil {
		return 0, fmt.Errorf("AnonymizeSendTestResults: recipientFn required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tx send_test_results: %w", err)
	}
	defer tx.Rollback()
	// Reserve the write lock before reading ownership so a reassignment
	// cannot race the rewrite of that domain's retained results.
	if _, err := tx.ExecContext(ctx, `UPDATE send_test_results SET id = id WHERE 0`); err != nil {
		return 0, fmt.Errorf("lock send_test_results: %w", err)
	}
	domains, err := memberDomainNames(ctx, tx, did)
	if err != nil || len(domains) == 0 {
		return 0, err
	}
	n, err := anonymizeSendTestResultsTx(ctx, tx, domains, recipientFn)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

func (s *Store) ListExpiredDeletionRequests(ctx context.Context, now time.Time, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.accountsDB.QueryContext(ctx,
		`SELECT did FROM members
		 WHERE deletion_cooldown_ends_at != ''
		   AND deletion_cooldown_ends_at <= ?
		   AND deletion_completed_at = ''
		 ORDER BY deletion_cooldown_ends_at ASC
		 LIMIT ?`, formatTime(now.UTC()), limit)
	if err != nil {
		return nil, fmt.Errorf("list expired deletion requests: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var did string
		if err := rows.Scan(&did); err != nil {
			return nil, fmt.Errorf("scan expired deletion: %w", err)
		}
		out = append(out, did)
	}
	return out, rows.Err()
}

func (s *Store) ListReminderDueDeletionRequests(ctx context.Context, now time.Time, lead time.Duration, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 50
	}
	threshold := formatTime(now.UTC().Add(lead))
	rows, err := s.accountsDB.QueryContext(ctx,
		`SELECT did FROM members
		 WHERE deletion_cooldown_ends_at != ''
		   AND deletion_cooldown_ends_at <= ?
		   AND deletion_completed_at = ''
		   AND deletion_reminder_sent_at = ''
		 ORDER BY deletion_cooldown_ends_at ASC
		 LIMIT ?`, threshold, limit)
	if err != nil {
		return nil, fmt.Errorf("list reminder-due deletions: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var did string
		if err := rows.Scan(&did); err != nil {
			return nil, fmt.Errorf("scan reminder-due: %w", err)
		}
		out = append(out, did)
	}
	return out, rows.Err()
}

func (s *Store) RecordReminderSent(ctx context.Context, did string, now time.Time) error {
	res, err := s.execAccountWrite(ctx,
		`UPDATE members SET deletion_reminder_sent_at = ?, updated_at = ?
		 WHERE did = ? AND deletion_requested_at != '' AND deletion_completed_at = ''`,
		formatTime(now.UTC()), formatTime(now.UTC()), did)
	if err != nil {
		return fmt.Errorf("stamp reminder sent: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNoDeletionRequest
	}
	return nil
}

func (s *Store) RecordDeletionCompleted(ctx context.Context, did, anonDID, reason string, labelerRevoked bool, now time.Time) error {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	revokedInt := 0
	if labelerRevoked {
		revokedInt = 1
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO deletion_audit (anon_did, completed_at, reason, labeler_revoked)
		 VALUES (?, ?, ?, ?)`, anonDID, formatTime(now.UTC()), reason, revokedInt); err != nil {
		return fmt.Errorf("insert deletion_audit: %w", err)
	}
	// The ownership pass may have deleted the member already; keep the
	// audit insert even when this update matches no row.
	if _, err := tx.ExecContext(ctx,
		`UPDATE members SET deletion_completed_at = ?, updated_at = ? WHERE did = ?`,
		formatTime(now.UTC()), formatTime(now.UTC()), did); err != nil {
		return fmt.Errorf("stamp deletion_completed_at: %w", err)
	}
	return tx.Commit()
}

func (s *Store) AnonymizeOAuthSignins(ctx context.Context, did, anonDID string, retention time.Duration) (int, error) {
	if anonDID == "" {
		return 0, fmt.Errorf("AnonymizeOAuthSignins: anonDID required")
	}
	if retention <= 0 {
		retention = 12 * 30 * 24 * time.Hour
	}
	cutoff := formatTime(time.Now().UTC().Add(-retention))
	res, err := s.execAccountWrite(ctx,
		`UPDATE oauth_signins SET did = ?, handle = ''
		 WHERE did = ? AND created_at >= ?`,
		anonDID, did, cutoff)
	if err != nil {
		return 0, fmt.Errorf("update oauth_signins: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (s *Store) DeleteMemberOwnership(ctx context.Context, did string) error {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("delete ownership begin tx: %w", err)
	}
	defer tx.Rollback()
	if err := checkMemberInboxUse(ctx, tx, did); err != nil {
		return err
	}
	domains, err := memberDomainNames(ctx, tx, did)
	if err != nil {
		return err
	}
	if err := deleteMemberMailOwnership(ctx, tx, did, domains); err != nil {
		return err
	}
	if err := deleteMemberAccountRows(ctx, tx, did); err != nil {
		return err
	}
	return tx.Commit()
}

func memberDomainNames(ctx context.Context, q sqlReader, did string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT domain FROM member_domains WHERE did = ?`, did)
	if err != nil {
		return nil, fmt.Errorf("select member domains: %w", err)
	}
	defer rows.Close()
	var domains []string
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			return nil, fmt.Errorf("scan member domain: %w", err)
		}
		domains = append(domains, domain)
	}
	return domains, rows.Err()
}
