// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Storage for self-service deletion (GDPR Article 17) and export
// (Article 15). pkg/gdpr coordinates the cleanup and anonymization passes.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

var (
	// ErrDeletionAlreadyRequested means the DID has an unfinished request.
	// The request endpoint returns 409 and shows the existing cooldown.
	ErrDeletionAlreadyRequested = errors.New("relaystore: deletion already requested for this DID")

	// ErrNoDeletionRequest means there is no active request to cancel or
	// mark reminded. GetDeletionRequest instead returns nil when unrequested.
	ErrNoDeletionRequest = errors.New("relaystore: no active deletion request for DID")

	// ErrDeletionCooldownPassed rejects cancellation after completion or
	// a nonzero cooldown deadline. The cancel endpoint returns 410.
	ErrDeletionCooldownPassed = errors.New("relaystore: deletion cooldown already elapsed")
)

// DeletionRequest holds lifecycle state and the contact-email snapshot
// needed to send confirmation after ownership rows have been removed.
type DeletionRequest struct {
	DID            string
	RequestedAt    time.Time
	CooldownEndsAt time.Time
	CompletedAt    time.Time // zero when still pending
	Reason         string
	ExportReadyAt  time.Time // zero when no export has been prepared
	ReminderSentAt time.Time // zero when reminder hasn't fired yet
	ContactEmail   string    // snapshot at request time; survives anonymization
	Handle         string    // optional handle supplied by callers
}

// IsActive reports a requested, unfinished deletion. Outbound submission
// remains blocked until cancellation or completion, even past the cooldown.
func (d DeletionRequest) IsActive() bool {
	return !d.RequestedAt.IsZero() && d.CompletedAt.IsZero()
}

// GetDeletionRequest returns nil for an unrequested member and
// ErrMemberNotFound for an unknown DID. ContactEmail is decrypted for mail.
func (s *Store) GetDeletionRequest(ctx context.Context, did string) (*DeletionRequest, error) {
	var requestedAt, cooldownEnds, completedAt, reason, exportReady, reminderSent, contactEmail string
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT deletion_requested_at, deletion_cooldown_ends_at, deletion_completed_at,
		        deletion_reason, deletion_export_ready_at, deletion_reminder_sent_at,
		        deletion_contact_email
		 FROM members WHERE did = ?`, did).
		Scan(&requestedAt, &cooldownEnds, &completedAt, &reason, &exportReady, &reminderSent, &contactEmail)
	if err == sql.ErrNoRows {
		return nil, ErrMemberNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("select deletion state: %w", err)
	}
	if requestedAt == "" {
		return nil, nil
	}
	plainEmail, err := s.decryptPrivateText(contactEmail, "members", "deletion_contact_email", did)
	if err != nil {
		return nil, fmt.Errorf("decrypt deletion_contact_email did=%s: %w", loghash.ForLog(did), err)
	}
	return &DeletionRequest{
		DID:            did,
		RequestedAt:    parseTime(requestedAt),
		CooldownEndsAt: parseTime(cooldownEnds),
		CompletedAt:    parseTime(completedAt),
		Reason:         reason,
		ExportReadyAt:  parseTime(exportReady),
		ReminderSentAt: parseTime(reminderSent),
		ContactEmail:   plainEmail,
	}, nil
}

// IsDeletionPending blocks SMTP submission for requested, unfinished
// deletions, including after cooldown expiry. Unknown DIDs return false.
func (s *Store) IsDeletionPending(ctx context.Context, did string) (bool, error) {
	var pending bool
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT `+memberDeletionCondition+` FROM members m WHERE did = ?`, did).Scan(&pending)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check deletion pending: %w", err)
	}
	return pending, nil
}

func (s *Store) anonymizeFeedbackEventsTx(ctx context.Context, tx *sql.Tx, did, anonDID string, recipientFn func(string) string) (int, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id, recipient FROM feedback_events WHERE member_did = ?`, did)
	if err != nil {
		return 0, fmt.Errorf("select feedback_events: %w", err)
	}
	type rowRef struct {
		id        int64
		recipient string
	}
	var batch []rowRef
	for rows.Next() {
		var r rowRef
		if err := rows.Scan(&r.id, &r.recipient); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan feedback_events: %w", err)
		}
		batch = append(batch, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("iter feedback_events: %w", err)
	}

	// Roll back the entire rewrite batch if any row update fails.

	if len(batch) != 0 && s.InboxDeliverySendersEnabled() {
		if _, err := tx.ExecContext(ctx, "INSERT INTO delivery_senders(did) VALUES(?) ON CONFLICT DO NOTHING", anonDID); err != nil {
			return 0, err
		}
	}
	if did != anonDID {
		// A late report can recreate a claim after an earlier erasure pass.
		// Merge duplicate keys so retrying erasure remains safe.
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO fbl_report_claims
			(member_did, message_id_hash, recipient_hash, claimed_at)
			SELECT ?, message_id_hash, recipient_hash, claimed_at FROM fbl_report_claims WHERE member_did = ?`, anonDID, did); err != nil {
			return 0, fmt.Errorf("anonymize FBL replay claims: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM fbl_report_claims WHERE member_did = ?`, did); err != nil {
			return 0, fmt.Errorf("delete original FBL replay claims: %w", err)
		}
	}

	updated := 0
	for _, r := range batch {
		anonRecip := r.recipient
		if !strings.HasPrefix(anonRecip, "anon:") && anonRecip != "" {
			anonRecip = recipientFn(r.recipient)
		}
		// Details can contain sender or recipient addresses. Retain the event
		// type and counts, but remove this free text.
		if _, err := tx.ExecContext(ctx,
			`UPDATE feedback_events SET member_did = ?, recipient = ?, details = '' WHERE id = ?`,
			anonDID, anonRecip, r.id); err != nil {
			return 0, fmt.Errorf("update feedback_events id=%d: %w", r.id, err)
		}
		updated++
	}
	return updated, nil
}

func (s *Store) anonymizeSuppressionsTx(ctx context.Context, tx *sql.Tx, did, anonDID string, recipientFn func(string) string) (int, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT recipient_addr, source, created_at FROM suppressions WHERE member_did = ?`, did)
	if err != nil {
		return 0, fmt.Errorf("select suppressions: %w", err)
	}
	type rowRef struct {
		recipient, source, createdAt string
	}
	var batch []rowRef
	for rows.Next() {
		var r rowRef
		if err := rows.Scan(&r.recipient, &r.source, &r.createdAt); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan suppressions: %w", err)
		}
		batch = append(batch, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("iter suppressions: %w", err)
	}

	// The new primary key may already exist from an earlier pass. Delete
	// the old rows and INSERT OR IGNORE the replacements in one transaction.

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM suppressions WHERE member_did = ?`, did); err != nil {
		return 0, fmt.Errorf("delete old suppressions: %w", err)
	}
	updated := 0
	for _, r := range batch {
		anonRecip := r.recipient
		if !strings.HasPrefix(anonRecip, "anon:") && anonRecip != "" {
			anonRecip = recipientFn(r.recipient)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO suppressions (member_did, recipient_addr, source, created_at)
			 VALUES (?, ?, ?, ?)`,
			anonDID, anonRecip, r.source, r.createdAt); err != nil {
			return updated, fmt.Errorf("insert anonymized suppression: %w", err)
		}
		updated++
	}
	return updated, nil
}

func anonymizeSendTestResultsTx(ctx context.Context, tx *sql.Tx, domains []string, recipientFn func(string) string) (int, error) {
	if len(domains) == 0 {
		return 0, nil
	}
	args := make([]any, len(domains))
	for i, domain := range domains {
		args[i] = domain
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")
	rows, err := tx.QueryContext(ctx,
		`SELECT id, receiver FROM send_test_results WHERE domain IN (`+placeholders+`)`, args...)
	if err != nil {
		return 0, fmt.Errorf("select send_test_results: %w", err)
	}
	type rowRef struct {
		id       int64
		receiver string
	}
	var batch []rowRef
	for rows.Next() {
		var r rowRef
		if err := rows.Scan(&r.id, &r.receiver); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan send_test_results: %w", err)
		}
		batch = append(batch, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("iter send_test_results: %w", err)
	}

	updated := 0
	for _, r := range batch {
		anonRecip := r.receiver
		if !strings.HasPrefix(anonRecip, "anon:") && anonRecip != "" {
			anonRecip = recipientFn(r.receiver)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE send_test_results SET receiver = ? WHERE id = ?`,
			anonRecip, r.id); err != nil {
			return 0, fmt.Errorf("update send_test_results id=%d: %w", r.id, err)
		}
		updated++
	}
	return updated, nil
}

func deleteMemberMailOwnership(ctx context.Context, tx *sql.Tx, did string, domains []string) error {
	// Message metadata contains recipient addresses and headers, so it
	// is removed rather than retained with reputation history.
	if _, err := tx.ExecContext(ctx, `DELETE FROM messages WHERE member_did = ?`, did); err != nil {
		return fmt.Errorf("delete messages: %w", err)
	}
	// Erasure must not destroy the only record of a charge Accounts may
	// still debit. Outbound sends are already blocked during deletion
	// cooldown, so wait for the settlement worker like feedback
	// anonymization below.
	var pendingSettlement bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM credit_usage WHERE payer_did = ? AND settled_seq = 0)`, did).Scan(&pendingSettlement); err != nil {
		return fmt.Errorf("check credit settlement: %w", err)
	}
	if pendingSettlement {
		return fmt.Errorf("delete member: credit usage still needs settlement")
	}
	// Keep ownership available for retry if anonymization failed or feedback arrived later.
	var pendingFeedback bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM feedback_events WHERE member_did = ?)`, did).Scan(&pendingFeedback); err != nil {
		return fmt.Errorf("check feedback erasure: %w", err)
	}
	if pendingFeedback {
		return fmt.Errorf("delete member: feedback still needs anonymization")
	}
	// Inbound envelopes and headers also contain private addresses.
	// Delete only this member's attributed rows, in the same transaction.
	if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_messages WHERE member_did = ?`, did); err != nil {
		return fmt.Errorf("delete inbound_messages: %w", err)
	}
	// Late bounces and complaints may have no attributed member. Match
	// those by this member's VERP hash or domains, always requiring
	// member_did = ''. Rows attributed to another member cannot match.
	if err := deleteUnattributedInbound(ctx, tx, did, domains); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM rate_counters WHERE member_did = ?`, did); err != nil {
		return fmt.Errorf("delete rate_counters: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM bypass_dids WHERE did = ?`, did); err != nil {
		return fmt.Errorf("delete bypass_dids: %w", err)
	}
	// Replay claims carry recipient hashes, like sentinel_recipient_attempts.
	if _, err := tx.ExecContext(ctx, `DELETE FROM verp_bounce_claims WHERE member_did = ?`, did); err != nil {
		return fmt.Errorf("delete verp_bounce_claims: %w", err)
	}
	// Clear claims arriving after anonymization before removing their owner.
	if _, err := tx.ExecContext(ctx, `DELETE FROM fbl_report_claims WHERE member_did = ?`, did); err != nil {
		return fmt.Errorf("delete fbl_report_claims: %w", err)
	}
	for _, t := range memberMailPurgeTables {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+t.table+" WHERE "+t.col+" = ?", did); err != nil {
			return fmt.Errorf("delete from %s: %w", t.table, err)
		}
	}
	// Every charge is settled (checked above): remove the financial rows
	// and the cached budget account with the rest of the member's mail data.
	if _, err := tx.ExecContext(ctx, `DELETE FROM credit_usage WHERE payer_did = ?`, did); err != nil {
		return fmt.Errorf("delete credit_usage: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM credit_budget_accounts WHERE did = ?`, did); err != nil {
		return fmt.Errorf("delete credit_budget_accounts: %w", err)
	}
	return deleteInboxDeliverySender(ctx, tx, did)
}

func deleteUnattributedInbound(ctx context.Context, tx *sql.Tx, did string, domains []string) error {
	residueArgs := []any{"bounces+" + memberVERPHash(did) + "+%"}
	residueClause := "envelope_to LIKE ?"
	if len(domains) > 0 {
		residueClause += " OR domain IN (" + strings.TrimSuffix(strings.Repeat("?,", len(domains)), ",") + ")"
		for _, d := range domains {
			residueArgs = append(residueArgs, d)
		}
	}
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM inbound_messages WHERE member_did = '' AND ("+residueClause+")",
		residueArgs...); err != nil {
		return fmt.Errorf("delete inbound residue: %w", err)
	}
	return nil
}

// memberVERPHash must match relay.shortHash: the first eight SHA-256
// bytes of the DID as 16 hex characters. It identifies this member's
// unattributed bounces; the residue test uses an independently computed hash.
func memberVERPHash(did string) string {
	sum := sha256.Sum256([]byte(did))
	return hex.EncodeToString(sum[:8])
}
