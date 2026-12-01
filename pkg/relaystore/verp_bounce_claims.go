// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Replay guard for signed VERP bounces.
//
// A signed VERP Return-Path is fixed per (member, recipient hash, issue day)
// and verifies for 30 days. A receiving MX that got one legitimate message
// can send the same bounce back any number of times. verp_bounce_claims records
// each counted bounce under the tuple the HMAC covers, plus the bounce class,
// so a replay cannot update the BounceProcessor or Sentinel again.
//
// The bounce class is part of the key because RFC 3464 allows a "delayed"
// report followed by a "failed" report for the same message. Keying on the
// signed tuple alone would let the soft report swallow the final failure
// (and its address-failure suppression).

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// VERPBounceClaimRetention is how long a claim row is kept. It must be at
// least the VERP address lifetime (verpMaxAge in pkg/relay, 30 days): the
// first claim for an address happens no earlier than its issue day, so a
// claim kept this long outlives every address that could replay it. The
// extra day is margin for clock skew.
const VERPBounceClaimRetention = 31 * 24 * time.Hour

// VERPBounceClaim identifies one signed VERP bounce. MemberDID is the
// member the verified address resolved to; RecipientHash and IssuedDay are
// the recipient-hash and timestamp fields of the signed address; and
// BounceClass is the DSN classification ("hard", "soft" or "unknown").
type VERPBounceClaim struct {
	MemberDID     string
	RecipientHash string
	IssuedDay     string
	BounceClass   string
}

const verpBounceClaimsSchemaSQL = `
CREATE TABLE IF NOT EXISTS verp_bounce_claims (
	member_did     TEXT NOT NULL,
	recipient_hash TEXT NOT NULL,
	issued_day     TEXT NOT NULL,
	bounce_class   TEXT NOT NULL,
	claimed_at     TEXT NOT NULL,
	PRIMARY KEY (member_did, recipient_hash, issued_day, bounce_class)
);
CREATE INDEX IF NOT EXISTS idx_verp_bounce_claims_claimed ON verp_bounce_claims(claimed_at);
`

// migrateVERPBounceClaims is additive compatibility DDL. It runs before the
// schema-version completion fast path because deployed databases already
// report a completed version. The table has no foreign key and older
// binaries never read it, so it needs no rollback boundary. Table and index
// creation commit together.
func (s *Store) migrateVERPBounceClaims() error {
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return fmt.Errorf("begin verp bounce claims migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(verpBounceClaimsSchemaSQL); err != nil {
		return fmt.Errorf("create verp_bounce_claims: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit verp bounce claims migration: %w", err)
	}
	return nil
}

// ClaimVERPBounce records that the bounce identified by c has been counted.
// It returns true only for the first claim of a tuple; a replay returns
// false and the caller must not count it again. The insert relies on the
// primary key with ON CONFLICT DO NOTHING, so concurrent replays cannot both
// win. Claims older than VERPBounceClaimRetention are pruned in the same
// transaction.
func (s *Store) ClaimVERPBounce(ctx context.Context, c VERPBounceClaim, now time.Time) (bool, error) {
	if c.MemberDID == "" || c.RecipientHash == "" || c.IssuedDay == "" || c.BounceClass == "" {
		return false, errors.New("verp bounce claim: incomplete key")
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		_ = s.recordIfBusy("insert", err)
		return false, fmt.Errorf("verp bounce claim begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM verp_bounce_claims WHERE claimed_at < ?`,
		formatTime(now.Add(-VERPBounceClaimRetention)),
	); err != nil {
		_ = s.recordIfBusy("delete", err)
		return false, fmt.Errorf("prune verp bounce claims: %w", err)
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO verp_bounce_claims (member_did, recipient_hash, issued_day, bounce_class, claimed_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(member_did, recipient_hash, issued_day, bounce_class) DO NOTHING`,
		c.MemberDID, c.RecipientHash, c.IssuedDay, c.BounceClass, formatTime(now),
	)
	if err != nil {
		_ = s.recordIfBusy("insert", err)
		return false, fmt.Errorf("insert verp bounce claim: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("verp bounce claim rows affected: %w", err)
	}
	if err := tx.Commit(); err != nil {
		_ = s.recordIfBusy("insert", err)
		return false, fmt.Errorf("commit verp bounce claim: %w", err)
	}
	return n == 1, nil
}
