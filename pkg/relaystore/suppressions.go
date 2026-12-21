// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// Suppression records a member-recipient pair and the evidence for
// blocking delivery. The caller uses Source to decide what mail to block.
type Suppression struct {
	MemberDID     string
	RecipientAddr string
	Source        string // "list-unsubscribe-post", "list-unsubscribe-web", "admin", etc.
	CreatedAt     time.Time
}

// InsertSuppression records that a recipient has unsubscribed from a member.
// Idempotent on (member_did, recipient_addr) — re-clicking the same
// unsubscribe link is harmless. The recipient address is lower-cased for
// consistent matching; DKIM/SMTP recipient addresses are case-insensitive
// for the domain part and conventionally treated so for the local part.
func (s *Store) InsertSuppression(ctx context.Context, memberDID, recipient, source string) error {
	_, err := s.insertOrUpgradeSuppression(ctx, memberDID, recipient, source)
	if err != nil {
		return fmt.Errorf("insert suppression: %w", err)
	}
	return nil
}

// InsertBounceSuppression records or strengthens source='bounce' evidence.
// Stronger admin and complaint evidence remains unchanged.
func (s *Store) InsertBounceSuppression(ctx context.Context, memberDID, recipient string) (added bool, err error) {
	res, err := s.insertOrUpgradeSuppression(ctx, memberDID, recipient, SuppressionSourceBounce)
	if err != nil {
		return false, fmt.Errorf("insert bounce suppression: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("insert bounce suppression rows affected: %w", err)
	}
	return n > 0, nil
}

func (s *Store) insertOrUpgradeSuppression(ctx context.Context, memberDID, recipient, source string) (sql.Result, error) {
	recipient, err := s.privateRecipient(ctx, memberDID, recipient)
	if err != nil {
		return nil, err
	}
	return upsertSuppression(ctx, s.db, memberDID, recipient, source)
}

func upsertSuppression(ctx context.Context, execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, memberDID, recipient, source string) (sql.Result, error) {
	return execer.ExecContext(ctx, `
		INSERT INTO suppressions (member_did, recipient_addr, source, created_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(member_did, recipient_addr) DO UPDATE SET
			source = excluded.source
		WHERE CASE source
			WHEN 'admin' THEN ?
			WHEN 'complaint' THEN ?
			WHEN 'fbl' THEN ?
			WHEN 'bounce' THEN ?
			WHEN 'list-unsubscribe-post' THEN ?
			WHEN 'list-unsubscribe-web' THEN ?
			ELSE ?
		END < ?`, memberDID, strings.ToLower(strings.TrimSpace(recipient)), source, formatTime(time.Now().UTC()),
		suppressionRank(SuppressionSourceAdmin), suppressionRank(SuppressionSourceComplaint),
		suppressionRank(SuppressionSourceFBL), suppressionRank(SuppressionSourceBounce),
		suppressionRank(SuppressionSourceUnsubscribePost), suppressionRank(SuppressionSourceUnsubscribeWeb),
		suppressionRank(""), suppressionRank(source))
}

// GetSuppressionSource returns the stored evidence and whether a suppression
// row exists. A legacy row with an empty source is still a suppression.
func (s *Store) GetSuppressionSource(ctx context.Context, memberDID, recipient string) (string, bool, error) {
	var source string
	err := s.db.QueryRowContext(ctx,
		`SELECT source FROM suppressions WHERE member_did = ? AND recipient_addr IN (?, ?)`,
		memberDID, strings.ToLower(strings.TrimSpace(recipient)), s.recipientKey(memberDID, recipient)).Scan(&source)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("get suppression source: %w", err)
	}
	return source, true, nil
}

func suppressionRank(source string) int {
	switch source {
	case SuppressionSourceAdmin:
		return 5
	case SuppressionSourceComplaint, SuppressionSourceFBL:
		return 4
	case SuppressionSourceBounce:
		return 3
	case SuppressionSourceUnsubscribePost, SuppressionSourceUnsubscribeWeb:
		return 1
	default:
		return 2
	}
}

// ProcessFBLReport atomically claims an authenticated report and stores its
// feedback event and any exact-recipient suppression. Deduplication uses the
// authenticated Message-ID plus a canonical recipient resolved from deliveries.
// senderDomain comes from the authenticated original From header.
func (s *Store) ProcessFBLReport(ctx context.Context, memberDID, senderDomain, messageID, originalRecipient, recipientHash, feedbackType, providerUA string) (claimed, recipientMatched, suppressionChanged bool, err error) {
	if memberDID == "" || strings.TrimSpace(messageID) == "" {
		return false, false, false, fmt.Errorf("process FBL report: member and original Message-ID required")
	}
	feedbackType = strings.ToLower(strings.TrimSpace(feedbackType))
	negative := feedbackType == "abuse" || feedbackType == "fraud" || feedbackType == "virus"
	if !negative {
		return false, false, false, nil
	}
	originalRecipient = strings.TrimSpace(originalRecipient)
	if strings.HasPrefix(strings.ToLower(originalRecipient), "redacted@") {
		originalRecipient = ""
	}
	// Resolve the deduplication recipient before opening the write transaction.
	// SQLite cannot reliably upgrade a deferred transaction after concurrent
	// readers have started; the claim insert below is the transaction's first
	// operation and serializes concurrent reports through the unique index.
	dedupRecipient, dedupMatched, err := s.resolveFBLRecipient(ctx, s.db, memberDID, messageID, "", recipientHash)
	if err != nil {
		return false, false, false, err
	}
	if !dedupMatched {
		// A missing or invalid hash still gets a stable key for a unique
		// stored delivery. It cannot select a recipient from a fan-out.
		dedupRecipient, dedupMatched, err = s.resolveFBLRecipient(ctx, s.db, memberDID, messageID, "", "")
		if err != nil {
			return false, false, false, err
		}
	}
	canonicalRecipientHash := ""
	if dedupMatched {
		h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(dedupRecipient))))
		canonicalRecipientHash = hex.EncodeToString(h[:])
	}
	mid := sha256.Sum256([]byte(strings.TrimSpace(messageID)))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, false, false, s.recordIfBusy("process_fbl_report", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.checkDeliverySender(ctx, tx, memberDID); err != nil {
		return false, false, false, err
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO fbl_report_claims (member_did, message_id_hash, recipient_hash, claimed_at)
		VALUES (?, ?, ?, ?) ON CONFLICT(member_did, message_id_hash, recipient_hash) DO NOTHING`,
		memberDID, hex.EncodeToString(mid[:]), canonicalRecipientHash, formatTime(time.Now().UTC()))
	if err != nil {
		return false, false, false, s.recordIfBusy("process_fbl_report", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, false, false, fmt.Errorf("FBL claim rows affected: %w", err)
	}
	if n == 0 {
		_, recipientMatched, resolveErr := s.resolveFBLRecipient(ctx, tx, memberDID, messageID, originalRecipient, recipientHash)
		if resolveErr != nil {
			return false, false, false, resolveErr
		}
		if err := tx.Commit(); err != nil {
			return false, false, false, s.recordIfBusy("process_fbl_report", err)
		}
		return false, recipientMatched, false, nil
	}
	if err := s.checkDeliverySender(ctx, tx, memberDID); err != nil {
		return false, false, false, fmt.Errorf("check FBL feedback member: %w", err)
	}
	recipient, recipientMatched, err := s.resolveFBLRecipient(ctx, tx, memberDID, messageID, originalRecipient, recipientHash)
	if err != nil {
		return false, false, false, err
	}
	hosted, err := s.hostedSender(ctx, tx, memberDID)
	if err != nil {
		return false, false, false, err
	}
	messageID = strings.TrimSpace(messageID)
	storedMessageID := messageID
	if hosted {
		storedMessageID = s.messageKey(messageID)
	}
	event, err := tx.ExecContext(ctx, `
			INSERT INTO feedback_events (member_did, event_type, message_id, recipient, details, created_at)
			VALUES (?, 'complaint', ?, '', ?, ?)`,
		memberDID, storedMessageID, "provider="+NormalizeComplaintProvider(providerUA), formatTime(time.Now().UTC()))
	if err != nil {
		return false, false, false, fmt.Errorf("persist FBL feedback event: %w", err)
	}
	feedbackID, err := event.LastInsertId()
	if err != nil {
		return false, false, false, fmt.Errorf("read FBL feedback ID: %w", err)
	}
	// A late report can outlive its delivery, so require any supplied recipient
	// evidence to match before linking the report to a retained delivery.
	hasRecipientEvidence := originalRecipient != "" || recipientHash != ""
	if !hasRecipientEvidence || recipientMatched {
		if err := s.linkComplaintDeliveries(ctx, tx, feedbackID, memberDID, senderDomain, messageID, recipient); err != nil {
			return false, false, false, fmt.Errorf("link FBL feedback to deliveries: %w", err)
		}
	}
	if recipientMatched {
		source := SuppressionSourceFBL
		if feedbackType == "abuse" {
			source = SuppressionSourceComplaint
		}
		res, err := upsertSuppression(ctx, tx, memberDID, recipient, source)
		if err != nil {
			return false, false, false, fmt.Errorf("persist FBL suppression: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return false, false, false, fmt.Errorf("FBL suppression rows affected: %w", err)
		} else {
			suppressionChanged = n > 0
		}
	}
	if err := tx.Commit(); err != nil {
		return false, false, false, s.recordIfBusy("process_fbl_report", err)
	}
	return true, recipientMatched, suppressionChanged, nil
}

func (s *Store) resolveFBLRecipient(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, memberDID, messageID, originalRecipient, recipientHash string) (string, bool, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT DISTINCT to_addr, recipient_verp_key FROM messages WHERE member_did = ? AND message_id IN (?, ?)`, memberDID, strings.TrimSpace(messageID), s.messageKey(messageID))
	if err != nil {
		return "", false, fmt.Errorf("resolve FBL message: %w", err)
	}
	defer rows.Close()
	var match string
	count := 0
	seen := map[string]bool{}
	for rows.Next() {
		var recipient, verpKey string
		if err := rows.Scan(&recipient, &verpKey); err != nil {
			return "", false, fmt.Errorf("scan FBL recipient: %w", err)
		}
		if recipientHash != "" {
			h := sha256.Sum256([]byte(recipient))
			if verpKey != "" {
				if verpKey != s.hostedKey("verp", memberDID, strings.ToLower(recipientHash)) {
					continue
				}
			} else if !strings.EqualFold(recipientHash, hex.EncodeToString(h[:8])) {
				continue
			}
		}
		if !seen[recipient] {
			match = recipient
			count++
			seen[recipient] = true
		}
	}
	if err := rows.Err(); err != nil {
		return "", false, fmt.Errorf("iterate FBL recipients: %w", err)
	}
	// Original-Rcpt-To is provider-supplied and must not select one recipient
	// from a fan-out. It can only confirm a recipient selected by a VERP hash,
	// or confirm the sole stored recipient for this message ID.
	if count != 1 {
		return "", false, nil
	}
	if originalRecipient != "" && !strings.EqualFold(originalRecipient, match) && s.recipientKey(memberDID, originalRecipient) != match {
		return "", false, nil
	}
	return match, true, nil
}

// IsSuppressed checks for any stored suppression, including older rows
// that store the address in a different format.
func (s *Store) IsSuppressed(ctx context.Context, memberDID, recipient string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM suppressions WHERE member_did = ? AND recipient_addr IN (?, ?) LIMIT 1`,
		memberDID, strings.ToLower(recipient), s.recipientKey(memberDID, recipient),
	).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("is suppressed: %w", err)
	}
	return true, nil
}

// ListSuppressions returns all suppressions for a given member, ordered
// by most-recent first.
func (s *Store) ListSuppressions(ctx context.Context, memberDID string) ([]Suppression, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT member_did, recipient_addr, source, created_at
		 FROM suppressions WHERE member_did = ?
		 ORDER BY created_at DESC`,
		memberDID,
	)
	if err != nil {
		return nil, fmt.Errorf("list suppressions: %w", err)
	}
	defer rows.Close()

	var out []Suppression
	for rows.Next() {
		var s Suppression
		var created string
		if err := rows.Scan(&s.MemberDID, &s.RecipientAddr, &s.Source, &created); err != nil {
			return nil, err
		}
		s.CreatedAt = parseTime(created)
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListSuppressionsPage returns a member's suppressions, newest first.
// Limits outside 1..500 default to 50; negative offsets become zero.
// ListSuppressions retains all rows for the deletion export.
func (s *Store) ListSuppressionsPage(ctx context.Context, memberDID string, limit, offset int) ([]Suppression, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT member_did, recipient_addr, source, created_at
		 FROM suppressions WHERE member_did = ?
		 ORDER BY created_at DESC LIMIT ? OFFSET ?`,
		memberDID, limit, offset,
	)
	if err != nil {
		return nil, fmt.Errorf("list suppressions page: %w", err)
	}
	defer rows.Close()

	var out []Suppression
	for rows.Next() {
		var sup Suppression
		var created string
		if err := rows.Scan(&sup.MemberDID, &sup.RecipientAddr, &sup.Source, &created); err != nil {
			return nil, err
		}
		sup.CreatedAt = parseTime(created)
		out = append(out, sup)
	}
	return out, rows.Err()
}

// DeleteSuppression removes a suppression entry (admin override /
// member unsubscribes themselves via their own UI).
func (s *Store) DeleteSuppression(ctx context.Context, memberDID, recipient string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM suppressions WHERE member_did = ? AND recipient_addr IN (?, ?)`,
		memberDID, strings.ToLower(recipient), s.recipientKey(memberDID, recipient),
	)
	if err != nil {
		return fmt.Errorf("delete suppression: %w", err)
	}
	return nil
}

// SuppressionSourceAdmin identifies a suppression added by an operator,
// separately from automated unsubscribe and bounce sources.
const SuppressionSourceAdmin = "admin"

// SuppressionSourceBounce marks a suppression written automatically when a
// hard bounce says the recipient address itself is gone. Only
// address-level permanent failures qualify — see
// relay.RecipientAddressFailure — because a bounce-sourced row holds for
// every category, transactional mail included.
const SuppressionSourceBounce = "bounce"

const SuppressionSourceComplaint = "complaint"

const SuppressionSourceFBL = "fbl"

const (
	SuppressionSourceUnsubscribePost = "list-unsubscribe-post"
	SuppressionSourceUnsubscribeWeb  = "list-unsubscribe-web"
)

func IsUnsubscribeSuppressionSource(source string) bool {
	return source == SuppressionSourceUnsubscribePost || source == SuppressionSourceUnsubscribeWeb
}

// SuppressionSources supplies the admin filter dropdown; source queries
// require an exact match.
var SuppressionSources = []string{
	SuppressionSourceAdmin,
	SuppressionSourceBounce,
	SuppressionSourceComplaint,
	SuppressionSourceFBL,
	SuppressionSourceUnsubscribePost,
	SuppressionSourceUnsubscribeWeb,
}

// SuppressionListFilter narrows ListAllSuppressions. All fields optional;
// the zero value lists the most recent suppressions across every member.
type SuppressionListFilter struct {
	MemberDID     string
	RecipientAddr string    // substring match
	Source        string    // exact match
	Since         time.Time // created_at >= Since
	Until         time.Time // created_at <  Until (zero = no upper bound)
	Limit, Offset int
}

// SuppressionRecord is one cross-member suppression row.
type SuppressionRecord struct {
	MemberDID     string
	RecipientAddr string
	Source        string
	CreatedAt     time.Time
}

// ListAllSuppressions returns suppressions across members, newest first,
// using the operator filters and offset pagination in f.
func (s *Store) ListAllSuppressions(ctx context.Context, f SuppressionListFilter) ([]SuppressionRecord, error) {
	var where []string
	var args []any
	if did := strings.TrimSpace(f.MemberDID); did != "" {
		where = append(where, "member_did = ?")
		args = append(args, did)
	}
	if rcpt := strings.TrimSpace(f.RecipientAddr); rcpt != "" {
		where = append(where, "recipient_addr LIKE ?")
		args = append(args, "%"+strings.ToLower(rcpt)+"%")
	}
	if src := strings.TrimSpace(f.Source); src != "" {
		where = append(where, "source = ?")
		args = append(args, src)
	}
	if !f.Since.IsZero() {
		where = append(where, "created_at >= ?")
		args = append(args, formatTime(f.Since))
	}
	if !f.Until.IsZero() {
		where = append(where, "created_at < ?")
		args = append(args, formatTime(f.Until))
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	args = append(args, limit, offset)

	query := `SELECT member_did, recipient_addr, source, created_at FROM suppressions`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY created_at DESC, recipient_addr ASC LIMIT ? OFFSET ?"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list all suppressions: %w", err)
	}
	defer rows.Close()

	var out []SuppressionRecord
	for rows.Next() {
		var rec SuppressionRecord
		var created string
		if err := rows.Scan(&rec.MemberDID, &rec.RecipientAddr, &rec.Source, &created); err != nil {
			return nil, fmt.Errorf("scan suppression: %w", err)
		}
		rec.CreatedAt = parseTime(created)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// AdminAddSuppression inserts source=admin and a member review note in one
// transaction. The DID, recipient, actor and reason must be nonempty.
// Recipients are trimmed and lowercased. An existing pair is upgraded to
// admin evidence when needed, and that change receives an audit row.
func (s *Store) AdminAddSuppression(ctx context.Context, memberDID, recipient, actor, reason string) (added bool, err error) {
	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)
	recipient = strings.ToLower(strings.TrimSpace(recipient))
	memberDID = strings.TrimSpace(memberDID)
	if memberDID == "" || recipient == "" || actor == "" || reason == "" {
		return false, fmt.Errorf("add suppression: member_did, recipient, actor and reason are required")
	}

	recipient, err = s.privateRecipient(ctx, memberDID, recipient)
	if err != nil {
		return false, err
	}
	if isHostedKey(recipient) {
		reason = loghash.ScrubAddresses(reason)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("add suppression begin tx: %w", err)
	}
	defer tx.Rollback()

	now := formatTime(time.Now().UTC())
	res, err := tx.ExecContext(ctx, `
		INSERT INTO suppressions (member_did, recipient_addr, source, created_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(member_did, recipient_addr) DO UPDATE SET
			source = excluded.source, created_at = excluded.created_at
		WHERE source != 'admin'`, memberDID, recipient, SuppressionSourceAdmin, now)
	if err != nil {
		return false, fmt.Errorf("add suppression insert: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("add suppression rows affected: %w", err)
	}
	if n == 0 {
		// Admin evidence already exists — no change, no duplicate audit row.
		return false, tx.Commit()
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO member_review_notes (member_did, action, actor, note, reviewed_at)
		 VALUES (?, ?, ?, ?, ?)`,
		memberDID, ReviewActionSuppressionAdded, actor,
		"added "+recipient+": "+reason, now,
	); err != nil {
		return false, fmt.Errorf("add suppression audit: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("add suppression commit: %w", err)
	}
	return true, nil
}

// AdminRemoveSuppression deletes a suppression and writes a member review
// note in one transaction. The DID, recipient, actor and reason are required.
// A missing pair returns false without an audit row.
func (s *Store) AdminRemoveSuppression(ctx context.Context, memberDID, recipient, actor, reason string) (removed bool, err error) {
	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)
	recipient = strings.ToLower(strings.TrimSpace(recipient))
	memberDID = strings.TrimSpace(memberDID)
	if memberDID == "" || recipient == "" || actor == "" || reason == "" {
		return false, fmt.Errorf("remove suppression: member_did, recipient, actor and reason are required")
	}

	recipient, err = s.privateRecipient(ctx, memberDID, recipient)
	if err != nil {
		return false, err
	}
	if isHostedKey(recipient) {
		reason = loghash.ScrubAddresses(reason)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("remove suppression begin tx: %w", err)
	}
	defer tx.Rollback()

	now := formatTime(time.Now().UTC())
	res, err := tx.ExecContext(ctx,
		`DELETE FROM suppressions WHERE member_did = ? AND recipient_addr IN (?, ?)`,
		memberDID, recipient, s.recipientKey(memberDID, recipient),
	)
	if err != nil {
		return false, fmt.Errorf("remove suppression delete: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("remove suppression rows affected: %w", err)
	}
	if n == 0 {
		return false, tx.Commit()
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO member_review_notes (member_did, action, actor, note, reviewed_at)
		 VALUES (?, ?, ?, ?, ?)`,
		memberDID, ReviewActionSuppressionRemoved, actor,
		"removed "+recipient+": "+reason, now,
	); err != nil {
		return false, fmt.Errorf("remove suppression audit: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("remove suppression commit: %w", err)
	}
	return true, nil
}
