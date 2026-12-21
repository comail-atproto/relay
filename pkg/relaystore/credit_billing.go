// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"time"
)

var (
	ErrInsufficientCredits     = errors.New("insufficient sending credits")
	ErrCreditBudgetUnavailable = errors.New("credit budget unavailable")
)

type CreditBudgetSnapshot struct {
	Revision          int64     `json:"revision"`
	GeneratedAt       time.Time `json:"generatedAt"`
	ExpiresAt         time.Time `json:"expiresAt"`
	EnforcementActive bool      `json:"enforcementActive"`
	// EnforcementExpiresAt is the Accounts enforcement rollout deadline.
	// It matches Accounts' enforcementExpiresAt field and is absent when
	// enforcement has no rollout expiry. Relay stops charging once the
	// deadline passes instead of treating the expired snapshot as an
	// outage and using its grace allowance.
	EnforcementExpiresAt *time.Time            `json:"enforcementExpiresAt,omitempty"`
	OverdraftCredits     int64                 `json:"overdraftCredits"`
	Accounts             []CreditBudgetAccount `json:"accounts"`
}

type CreditBudgetAccount struct {
	DID                 string `json:"did"`
	Enforced            bool   `json:"enforced"`
	SpendableCredits    int64  `json:"spendableCredits"`
	SettledUsageCredits int64  `json:"settledUsageCredits"`
	// SettledUsageIDs lists local usage rows Accounts has already debited
	// at or before this snapshot revision. Replacing budgets marks matching
	// pending rows settled so a lost settlement reply, or a debit recorded
	// by a sibling Relay, is never subtracted twice.
	SettledUsageIDs []string `json:"settledUsageIDs,omitempty"`
}

// CreditUsage is the complete payload allowed in a financial record.
type CreditUsage struct {
	MessageID      string    `json:"messageId"`
	PayerDID       string    `json:"payerDid"`
	RecipientCount int64     `json:"recipientCount"`
	AcceptedAt     time.Time `json:"acceptedAt"`
}

type CreditUsageSettlement struct {
	MessageID      string `json:"messageId"`
	Seq            int64  `json:"seq"`
	ChargedCredits int64  `json:"chargedCredits"`
	Duplicate      bool   `json:"duplicate"`
}

type CreditPolicy struct {
	Enforce            bool
	MaxOutageGrace     time.Duration
	MaxOutageOverdraft int64
}

// SetCreditNow replaces the clock used to stamp a credit batch after SQLite's
// writer lock is acquired. A nil clock restores time.Now. Tests use it to prove
// the acceptance timestamp is read after a blocked writer, not on entry.
func (s *Store) SetCreditNow(now func() time.Time) {
	s.creditClockMu.Lock()
	defer s.creditClockMu.Unlock()
	s.creditNow = now
}

func (s *Store) nowUTC() time.Time {
	s.creditClockMu.RLock()
	now := s.creditNow
	s.creditClockMu.RUnlock()
	if now == nil {
		return time.Now().UTC()
	}
	return now().UTC()
}

// markCreditBatchMessagesCharged marks the PDS recipients accepted by this
// credit batch. It runs in the same transaction that commits the batch's
// acceptance, before its membership rows change, so a retry of the PDS
// operation never charges an accepted recipient again.
func markCreditBatchMessagesCharged(ctx context.Context, tx *sql.Tx, creditMessageID string) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE pds_submission_accounting SET credit_charged = 1
		WHERE message_id IN (SELECT message_row_id FROM credit_batch_messages WHERE credit_message_id = ?)
	`, creditMessageID)
	return err
}

// RecordCreditBatchMessage adds an already persisted message row to a credit
// batch. A retried PDS submission reuses the row an earlier attempt inserted;
// recording its membership lets the batch's acceptance mark that recipient
// credit_charged in the same commit.
func (s *Store) RecordCreditBatchMessage(ctx context.Context, messageRowID int64, creditMessageID string) error {
	if messageRowID == 0 || creditMessageID == "" {
		return errors.New("invalid credit batch message")
	}
	// This row already existed before the attempt: inserted_by_batch=0
	// tells startup cleanup that a crash must never delete it or reset its
	// PDS accounting binding. accepted=1 memberships are left untouched.
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO credit_batch_messages (message_row_id, credit_message_id, created_at, inserted_by_batch)
		VALUES (?, ?, ?, 0)
		ON CONFLICT(message_row_id) DO UPDATE SET
			credit_message_id = excluded.credit_message_id,
			created_at = excluded.created_at,
			inserted_by_batch = 0
		WHERE credit_batch_messages.accepted = 0
	`, messageRowID, creditMessageID, time.Now().UnixNano())
	return err
}

// DeleteCreditBatchMembership removes one attempt's unaccepted batch
// membership. accepted memberships are kept: their .credit files may still
// be the only copies of the message.
func (s *Store) DeleteCreditBatchMembership(ctx context.Context, messageRowID int64) error {
	if messageRowID == 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM credit_batch_messages WHERE message_row_id = ? AND accepted = 0`, messageRowID)
	return err
}

func (s *Store) migrateCreditBilling() error {
	// Additive tables are safe for binaries that predate billing.
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS credit_budget_snapshot (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			revision INTEGER NOT NULL,
			generated_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			enforcement_active INTEGER NOT NULL,
			overdraft_credits INTEGER NOT NULL,
			enforcement_expires_at INTEGER NOT NULL DEFAULT 0,
			unmatched_enforced INTEGER NOT NULL DEFAULT 0
		);
		CREATE TABLE IF NOT EXISTS credit_budget_accounts (
			did TEXT PRIMARY KEY NOT NULL,
			enforced INTEGER NOT NULL,
			spendable_credits INTEGER NOT NULL,
			settled_usage_credits INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS credit_usage (
			message_id TEXT PRIMARY KEY NOT NULL,
			payer_did TEXT NOT NULL,
			recipient_count INTEGER NOT NULL CHECK (recipient_count > 0),
			accepted_at INTEGER NOT NULL,
			settled_seq INTEGER NOT NULL DEFAULT 0,
			settling INTEGER NOT NULL DEFAULT 0
		);
		CREATE INDEX IF NOT EXISTS credit_usage_payer_seq ON credit_usage(payer_did, settled_seq);
		CREATE INDEX IF NOT EXISTS credit_usage_payer_time ON credit_usage(payer_did, accepted_at);
		CREATE INDEX IF NOT EXISTS credit_usage_pending ON credit_usage(accepted_at, message_id)
			WHERE settled_seq = 0;
		CREATE TABLE IF NOT EXISTS credit_accepted_batches (
			message_id TEXT PRIMARY KEY NOT NULL,
			accepted_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS credit_batch_messages (
			message_row_id INTEGER PRIMARY KEY NOT NULL,
			credit_message_id TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			accepted INTEGER NOT NULL DEFAULT 0,
			inserted_by_batch INTEGER NOT NULL DEFAULT 1
		);
		CREATE INDEX IF NOT EXISTS idx_credit_batch_messages_batch ON credit_batch_messages(credit_message_id);
	`)
	if err != nil {
		return err
	}
	// Existing billing stores predate the rollout deadline column.
	var hasEnforcementExpiry int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('credit_budget_snapshot')
		WHERE name = 'enforcement_expires_at'`).Scan(&hasEnforcementExpiry); err != nil {
		return err
	}
	if hasEnforcementExpiry == 0 {
		if _, err := s.db.Exec(`ALTER TABLE credit_budget_snapshot ADD COLUMN enforcement_expires_at INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	// Existing billing stores predate the marker that keeps an enforced
	// cohort DID without a local member row from being treated as outside
	// the cohort.
	var hasUnmatchedEnforced int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('credit_budget_snapshot')
		WHERE name = 'unmatched_enforced'`).Scan(&hasUnmatchedEnforced); err != nil {
		return err
	}
	if hasUnmatchedEnforced == 0 {
		if _, err := s.db.Exec(`ALTER TABLE credit_budget_snapshot ADD COLUMN unmatched_enforced INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	// Existing billing stores predate the durable settlement claim.
	var hasSettling int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('credit_usage')
		WHERE name = 'settling'`).Scan(&hasSettling); err != nil {
		return err
	}
	if hasSettling == 0 {
		if _, err := s.db.Exec(`ALTER TABLE credit_usage ADD COLUMN settling INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	// Existing billing stores predate credit batch acceptance tracking.
	// accepted=1 keeps an uncharged batch's membership row while its
	// .credit files are still the only copies of the message.
	var hasBatchAccepted int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('credit_batch_messages')
		WHERE name = 'accepted'`).Scan(&hasBatchAccepted); err != nil {
		return err
	}
	if hasBatchAccepted == 0 {
		if _, err := s.db.Exec(`ALTER TABLE credit_batch_messages ADD COLUMN accepted INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	// Existing billing stores predate the marker that keeps startup cleanup
	// from deleting a message row that an earlier attempt inserted.
	var hasBatchInserted int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('credit_batch_messages')
		WHERE name = 'inserted_by_batch'`).Scan(&hasBatchInserted); err != nil {
		return err
	}
	if hasBatchInserted == 0 {
		if _, err := s.db.Exec(`ALTER TABLE credit_batch_messages ADD COLUMN inserted_by_batch INTEGER NOT NULL DEFAULT 1`); err != nil {
			return err
		}
	}
	// Startup cleanup scans only unaccepted rows, so the partial index keeps
	// that scan O(1) on the normal path where every batch is accepted.
	_, err = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_credit_batch_messages_unaccepted
		ON credit_batch_messages(message_row_id) WHERE accepted = 0`)
	return err
}

func (s *Store) ReplaceCreditBudgets(ctx context.Context, snapshot CreditBudgetSnapshot) error {
	if snapshot.Revision < 0 || snapshot.GeneratedAt.IsZero() || !snapshot.ExpiresAt.After(snapshot.GeneratedAt) || snapshot.OverdraftCredits < 0 {
		return errors.New("invalid credit budget snapshot")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	enforcementExpiresAt := int64(0)
	if snapshot.EnforcementExpiresAt != nil {
		enforcementExpiresAt = snapshot.EnforcementExpiresAt.UnixNano()
	}
	// A stored snapshot is a healthy poll: clear the recorded outage so a
	// bucket-clamped expiry between polls never inherits outage overdraft.
	result, err := tx.ExecContext(ctx, `
		INSERT INTO credit_budget_snapshot (id, revision, generated_at, expires_at, enforcement_active, enforcement_expires_at, overdraft_credits, unmatched_enforced) VALUES (1, ?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT(id) DO UPDATE SET revision=excluded.revision, generated_at=excluded.generated_at,
			expires_at=excluded.expires_at, enforcement_active=excluded.enforcement_active,
			enforcement_expires_at=excluded.enforcement_expires_at,
			overdraft_credits=excluded.overdraft_credits,
			unmatched_enforced=0
		WHERE excluded.revision >= credit_budget_snapshot.revision
		  AND excluded.generated_at >= credit_budget_snapshot.generated_at
	`, snapshot.Revision, snapshot.GeneratedAt.UnixNano(), snapshot.ExpiresAt.UnixNano(),
		snapshot.EnforcementActive, enforcementExpiresAt, snapshot.OverdraftCredits)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		// A stale snapshot still proves the feed is healthy, so close any
		// recorded outage. Keep unsavedCreditBudgetSnapshot set: only a
		// committed fresh snapshot may re-enable outage overdraft.
		s.creditOutageSince.Store(0)
		return nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM credit_budget_accounts`); err != nil {
		return err
	}
	insert, err := tx.PrepareContext(ctx, `INSERT INTO credit_budget_accounts VALUES (?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer insert.Close()
	// Historical payers can outlive their member row in the Accounts feed.
	// Reading the live members once keeps an erased member's DID, balance,
	// and settled-usage tally from being restored after GDPR erasure.
	var accounts sqlReader
	var closeAccounts func()
	if s.accountsDB != nil {
		accounts, closeAccounts, err = s.accountSnapshot(ctx)
		if err != nil {
			return err
		}
		defer closeAccounts()
	}
	if accounts != nil {
		// Cache every live member, not only the enforced cohort, so a DID
		// that enrolls between polls is a known account instead of a
		// sender outside the cohort. Deleting and erased members get no
		// row, and non-members are never stored.
		rows, err := accounts.QueryContext(ctx, `
			SELECT did FROM members
			WHERE deletion_completed_at = '' AND deletion_operation_id = ''
		`)
		if err != nil {
			return err
		}
		var liveDIDs []string
		for rows.Next() {
			var did string
			if err := rows.Scan(&did); err != nil {
				rows.Close()
				return err
			}
			liveDIDs = append(liveDIDs, did)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, did := range liveDIDs {
			if _, err := insert.ExecContext(ctx, did, false, 0, 0); err != nil {
				return err
			}
		}
	}
	updateEnforced, err := tx.PrepareContext(ctx, `UPDATE credit_budget_accounts SET enforced = 1, spendable_credits = ? WHERE did = ?`)
	if err != nil {
		return err
	}
	defer updateEnforced.Close()
	// unmatchedEnforced records that an enforced cohort DID had no local
	// member row when this snapshot was cached. If that DID enrolls before
	// the next poll, budget checks must defer retryably instead of treating
	// the missing cache row as outside the cohort.
	unmatchedEnforced := 0
	settledSeq := max(snapshot.Revision, 1)
	for _, account := range snapshot.Accounts {
		if account.DID == "" || account.SettledUsageCredits < 0 {
			return errors.New("invalid credit budget account")
		}
		// Accounts has already debited these rows and the new spendable
		// balance reflects them. Marking them settled in this same
		// transaction keeps the pending sum from subtracting them again.
		for _, messageID := range account.SettledUsageIDs {
			if messageID == "" {
				return errors.New("invalid settled credit usage id")
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE credit_usage SET settled_seq=?, settling=0
				WHERE payer_did=? AND message_id=? AND settled_seq=0
			`, settledSeq, account.DID, messageID); err != nil {
				return err
			}
		}
		// A row posted to Accounts but absent from SettledUsageIDs may be
		// outside the settled-ID window: it is unknown whether this
		// balance already reflects its debit. Mark it ambiguous (2) so
		// budget checks defer retryably instead of subtracting it twice
		// or spending its credit. Rows never posted (settling=0) stay
		// unambiguous: Accounts cannot have debited them.
		if _, err := tx.ExecContext(ctx, `
			UPDATE credit_usage SET settling=2
			WHERE payer_did=? AND settled_seq=0 AND settling=1
		`, account.DID); err != nil {
			return err
		}
		// Unenforced accounts behave identically through the read-side
		// LEFT JOIN, and nothing in Relay reads settled_usage_credits, so
		// only enforced accounts get their balance stored.
		if !account.Enforced {
			continue
		}
		if accounts == nil {
			if _, err := insert.ExecContext(ctx, account.DID, true, account.SpendableCredits, 0); err != nil {
				return err
			}
			continue
		}
		res, err := updateEnforced.ExecContext(ctx, account.SpendableCredits, account.DID)
		if err != nil {
			return err
		}
		matched, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if matched == 0 && unmatchedEnforced == 0 {
			var existsInMembers bool
			if err := accounts.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM members WHERE did = ?)`, account.DID).Scan(&existsInMembers); err != nil {
				return err
			}
			if !existsInMembers {
				unmatchedEnforced = 1
			}
		}
	}
	if unmatchedEnforced == 1 {
		if _, err := tx.ExecContext(ctx, `UPDATE credit_budget_snapshot SET unmatched_enforced = 1 WHERE id = 1`); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.unsavedCreditBudgetSnapshot.Store(false)
	s.creditOutageSince.Store(0)
	return nil
}

// ClearCreditBudgetPollFailure closes outage overdraft after Accounts returns
// a valid snapshot that Relay failed to save locally. The in-memory guard
// closes overdraft immediately, and stays set until ReplaceCreditBudgets
// commits a fresh snapshot.
func (s *Store) ClearCreditBudgetPollFailure(_ context.Context) error {
	s.unsavedCreditBudgetSnapshot.Store(true)
	s.creditOutageSince.Store(0)
	return nil
}

// CreditBudgetOutageSince returns the first recorded budget poll failure, or
// the zero time when no outage is recorded. It is in memory only, so a
// restarted process starts with no outage and defers against an expired
// snapshot until its own first poll succeeds or fails.
func (s *Store) CreditBudgetOutageSince() time.Time {
	ns := s.creditOutageSince.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
}

// RecordCreditBudgetPollFailure marks the cached snapshot as coming from an
// outage. The first failure is kept: later failures must not extend the
// bounded grace window. A healthy ReplaceCreditBudgets clears it.
func (s *Store) RecordCreditBudgetPollFailure(_ context.Context, at time.Time) error {
	if s.unsavedCreditBudgetSnapshot.Load() {
		// Relay already dropped a valid Accounts snapshot on a local save
		// error: keep outage overdraft closed until ReplaceCreditBudgets
		// commits a fresh snapshot.
		return nil
	}
	if at.IsZero() {
		at = s.nowUTC()
	}
	s.creditOutageSince.CompareAndSwap(0, at.UTC().UnixNano())
	return nil
}

// ReserveCreditUsage checks the whole message under SQLite's writer lock.
// A retry of an already accepted message skips the current budget check.
// The cohort decision is made in this transaction after the insert takes
// the write lock: if the current snapshot no longer enforces this payer,
// the inserted row rolls back and the caller proceeds uncharged, so a
// sender removed from the cohort is never reported for settlement.
func (s *Store) ReserveCreditUsage(ctx context.Context, usage CreditUsage, policy CreditPolicy) error {
	_, err := s.ReserveCreditUsageCharged(ctx, usage, policy)
	return err
}

// ReserveCreditUsageCharged is ReserveCreditUsage plus whether a
// credit_usage row was committed. It reports false when the batch is
// accepted uncharged: either the payer left the enforced cohort during
// the reservation, or a retry finds the message already accepted
// uncharged. SQLite is the single acceptance point in both cases: a
// charged batch commits its credit_usage row, an uncharged batch commits
// a credit_accepted_batches row instead, and neither leaves a settlement
// row. Spool staging uses this because only a committed acceptance row
// lets restart recovery trust a leftover .credit file.
func (s *Store) ReserveCreditUsageCharged(ctx context.Context, usage CreditUsage, policy CreditPolicy) (bool, error) {
	if usage.MessageID == "" || usage.PayerDID == "" || usage.RecipientCount <= 0 {
		return false, errors.New("invalid credit usage")
	}
	// A zero AcceptedAt means the caller wants acceptance stamped after
	// SQLite's writer lock is acquired. The provisional insert below uses 0
	// and waits for any concurrent writer; only then is the real time read,
	// so the rollout deadline and budget checks see when the charge actually
	// commits, not when the request arrived.
	stampAtLock := usage.AcceptedAt.IsZero()
	acceptedAt := usage.AcceptedAt.UnixNano()
	if stampAtLock {
		acceptedAt = 0
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	// Insert first so concurrent requests and snapshot replacements serialize
	// before reading the balance. Rejected reservations remove this row.
	result, err := tx.ExecContext(ctx, `
		INSERT INTO credit_usage (message_id, payer_did, recipient_count, accepted_at)
		VALUES (?, ?, ?, ?) ON CONFLICT(message_id) DO NOTHING
	`, usage.MessageID, usage.PayerDID, usage.RecipientCount, acceptedAt)
	if err != nil {
		return false, err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if stampAtLock {
		usage.AcceptedAt = s.nowUTC()
		if inserted > 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE credit_usage SET accepted_at = ? WHERE message_id = ?`, usage.AcceptedAt.UnixNano(), usage.MessageID); err != nil {
				return false, err
			}
		}
	}
	if inserted > 0 {
		// A retry of an uncharged accepted batch has no credit_usage row
		// to find, so check its acceptance marker after taking the write
		// lock. Re-reporting it as uncharged keeps the caller from waiting
		// for a promotion that already happened.
		var acceptedUncharged bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS(SELECT 1 FROM credit_accepted_batches WHERE message_id=?)
		`, usage.MessageID).Scan(&acceptedUncharged); err != nil {
			return false, err
		}
		if acceptedUncharged {
			if _, err := tx.ExecContext(ctx, `DELETE FROM credit_usage WHERE message_id = ?`, usage.MessageID); err != nil {
				return false, err
			}
			// Keep the membership rows: the accepted batch's .credit files
			// may still be the only copies until they are promoted.
			if err := markCreditBatchMessagesCharged(ctx, tx, usage.MessageID); err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE credit_batch_messages SET accepted = 1 WHERE credit_message_id = ?`, usage.MessageID); err != nil {
				return false, err
			}
			if err := tx.Commit(); err != nil {
				return false, err
			}
			return false, nil
		}
	}
	if inserted == 0 {
		var payer string
		var count int64
		err := tx.QueryRowContext(ctx, `SELECT payer_did, recipient_count FROM credit_usage WHERE message_id=?`, usage.MessageID).Scan(&payer, &count)
		if err != nil {
			return false, err
		}
		if payer != usage.PayerDID || count != usage.RecipientCount {
			return false, errors.New("credit usage retry does not match accepted message")
		}
		if err := markCreditBatchMessagesCharged(ctx, tx, usage.MessageID); err != nil {
			return false, err
		}
		// Keep the membership until retention purges the settled usage row:
		// it tells PurgeOldMessages whether a queued/deferred message still
		// depends on an unpromoted .credit file.
		if _, err := tx.ExecContext(ctx, `UPDATE credit_batch_messages SET accepted = 1 WHERE credit_message_id = ?`, usage.MessageID); err != nil {
			return false, err
		}
		if err := tx.Commit(); err != nil {
			return false, err
		}
		return true, nil
	}
	var enforcementActive, enforced, hasAccount, unmatchedEnforced int
	var enforcementExpiresAt int64
	err = tx.QueryRowContext(ctx, `
		SELECT s.enforcement_active, s.enforcement_expires_at, COALESCE(a.enforced, 0),
			CASE WHEN a.did IS NOT NULL THEN 1 ELSE 0 END, s.unmatched_enforced
		FROM credit_budget_snapshot s
		LEFT JOIN credit_budget_accounts a ON a.did = ?
		WHERE s.id = 1
	`, usage.PayerDID).Scan(&enforcementActive, &enforcementExpiresAt, &enforced, &hasAccount, &unmatchedEnforced)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if policy.Enforce {
			// No snapshot yet: fail closed and roll the row back.
			return false, ErrCreditBudgetUnavailable
		}
		// No snapshot can show a cohort removal. Keep the unenforced
		// cold-cache behaviour of recording the row.
	case err != nil:
		return false, err
	case enforcementExpiresAt > 0 && !usage.AcceptedAt.Before(time.Unix(0, enforcementExpiresAt)):
		// Accounts ended credit enforcement at the rollout deadline.
		// The cached snapshot is expired by design, not because the feed
		// is down, so do not use the outage grace and do not charge.
		// Commit acceptance without a settlement row instead.
		return s.acceptUnchargedCreditUsage(ctx, tx, usage)
	case enforcementActive == 1 && hasAccount == 0 && unmatchedEnforced == 1:
		// An enforced cohort DID had no local member row when the
		// snapshot was cached, and this sender may be it after enrolling.
		// Defer until the next poll stores their budget instead of
		// accepting the send as if they were outside the cohort.
		if policy.Enforce {
			return false, ErrCreditBudgetUnavailable
		}
		return s.acceptUnchargedCreditUsage(ctx, tx, usage)
	case enforcementActive != 1 || enforced != 1:
		// The payer left the enforced cohort (or enforcement turned
		// off) after any earlier check. Never commit a settlement row
		// Accounts would debit without a cohort check: accept the batch
		// uncharged instead.
		return s.acceptUnchargedCreditUsage(ctx, tx, usage)
	}
	if policy.Enforce {
		if err := s.checkCreditBudget(ctx, tx, usage, policy, 0); err != nil {
			return false, err
		}
	}
	if err := markCreditBatchMessagesCharged(ctx, tx, usage.MessageID); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE credit_batch_messages SET accepted = 1 WHERE credit_message_id = ?`, usage.MessageID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// acceptUnchargedCreditUsage commits an uncharged batch's acceptance.
// The provisional credit_usage row is removed so no settlement event or
// credit deduction exists, and credit_accepted_batches records that the
// batch's staged .credit files are deliverable. Restart recovery reads
// that row exactly like a charged batch's credit_usage row.
func (s *Store) acceptUnchargedCreditUsage(ctx context.Context, tx *sql.Tx, usage CreditUsage) (bool, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM credit_usage WHERE message_id = ?`, usage.MessageID); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO credit_accepted_batches (message_id, accepted_at) VALUES (?, ?)
		ON CONFLICT(message_id) DO NOTHING
	`, usage.MessageID, usage.AcceptedAt.UnixNano()); err != nil {
		return false, err
	}
	if err := markCreditBatchMessagesCharged(ctx, tx, usage.MessageID); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE credit_batch_messages SET accepted = 1 WHERE credit_message_id = ?`, usage.MessageID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return false, nil
}

// CheckCreditBudget applies the same snapshot, cohort, expiry, outage,
// and spendable rules as ReserveCreditUsageCharged without inserting a
// credit_usage row. Callers run it before staging spool files so an
// unfunded submission fails without writing message copies to disk; the
// transactional reservation after staging remains authoritative when
// submissions race. The expiry, snapshot, and usage reads run in one
// read-only transaction so a concurrent snapshot replacement and
// reservation cannot pair an old balance with new usage.
func (s *Store) CheckCreditBudget(ctx context.Context, payerDID string, credits int64, acceptedAt time.Time, policy CreditPolicy) error {
	if payerDID == "" || credits <= 0 || acceptedAt.IsZero() {
		return errors.New("invalid credit budget check")
	}
	if !policy.Enforce {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var enforcementExpiresAt int64
	err = tx.QueryRowContext(ctx, `
		SELECT enforcement_expires_at FROM credit_budget_snapshot WHERE id = 1
	`).Scan(&enforcementExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCreditBudgetUnavailable
	}
	if err != nil {
		return err
	}
	if enforcementExpiresAt > 0 && !acceptedAt.Before(time.Unix(0, enforcementExpiresAt)) {
		// Enforcement ended at the rollout deadline: the send proceeds
		// uncharged, exactly as in ReserveCreditUsageCharged.
		return nil
	}
	return s.checkCreditBudget(ctx, tx, CreditUsage{
		PayerDID: payerDID, RecipientCount: credits, AcceptedAt: acceptedAt,
	}, policy, credits)
}

type creditBudgetQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// checkCreditBudget verifies one whole message against the cached budget.
// includedCredits is added to the usage sums: the reservation passes 0
// because its just-inserted row is already counted, while the read-only
// precheck passes the batch size it has not inserted.
func (s *Store) checkCreditBudget(ctx context.Context, q creditBudgetQuerier, usage CreditUsage, policy CreditPolicy, includedCredits int64) error {
	var revision, expiresAt, overdraft, allowance int64
	var enforcementActive, enforced, hasAccount, unmatchedEnforced int
	err := q.QueryRowContext(ctx, `
		SELECT s.revision, s.expires_at, s.overdraft_credits, s.enforcement_active,
			COALESCE(a.enforced, 0), COALESCE(a.spendable_credits, 0),
			CASE WHEN a.did IS NOT NULL THEN 1 ELSE 0 END, s.unmatched_enforced
		FROM credit_budget_snapshot s
		LEFT JOIN credit_budget_accounts a ON a.did = ?
		WHERE s.id = 1
	`, usage.PayerDID).Scan(&revision, &expiresAt, &overdraft, &enforcementActive, &enforced, &allowance, &hasAccount, &unmatchedEnforced)
	if errors.Is(err, sql.ErrNoRows) {
		// The first budget poll has not stored a snapshot yet. Enforced sends
		// fail closed instead of skipping the check for an unknown balance.
		return ErrCreditBudgetUnavailable
	}
	if err != nil {
		return err
	}
	outageSince := s.creditOutageSince.Load()
	if s.unsavedCreditBudgetSnapshot.Load() {
		// A valid snapshot was dropped on a local save error: treat the
		// cached outage marker as closed so its overdraft cannot be spent.
		outageSince = 0
	}
	if enforcementActive == 1 && hasAccount == 0 && unmatchedEnforced == 1 {
		// An enforced cohort DID had no local member row when the
		// snapshot was cached, and this sender may be it after enrolling.
		// Defer until the next poll stores their budget instead of
		// assuming they are outside the cohort.
		return ErrCreditBudgetUnavailable
	}
	if enforcementActive != 1 || enforced != 1 {
		// Enforcement is inactive or the sender is outside the enforced cohort.
		return nil
	}
	// Sum the two ranges separately so SQLite uses the (payer_did, settled_seq)
	// index for each. A single OR predicate made it scan every settled row for
	// the payer while holding the writer lock.
	var used int64
	err = q.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(recipient_count), 0) FROM (
			SELECT recipient_count FROM credit_usage WHERE payer_did=? AND settled_seq=0
			UNION ALL
			SELECT recipient_count FROM credit_usage WHERE payer_did=? AND settled_seq>?
		)
	`, usage.PayerDID, usage.PayerDID, revision).Scan(&used)
	if err != nil {
		return err
	}
	used += includedCredits
	expiry := time.Unix(0, expiresAt)
	expired := usage.AcceptedAt.After(expiry)
	if expired && outageSince == 0 {
		// No budget poll has failed since this snapshot was stored:
		// Accounts simply clamped ExpiresAt to a bucket or grant that
		// expired between two healthy polls. This is not an outage, so
		// admit nothing and grant no outage overdraft.
		return ErrCreditBudgetUnavailable
	}
	if expired {
		overdraft = min(overdraft, max(0, policy.MaxOutageOverdraft))
		if usage.AcceptedAt.After(expiry.Add(policy.MaxOutageGrace)) || overdraft == 0 {
			// The cached budget is too stale to trust and no outage
			// allowance remains. This is a temporary feed outage, not a
			// funded sender's empty balance: callers defer retryably
			// instead of permanently rejecting the message.
			return ErrCreditBudgetUnavailable
		}
		var postExpiry int64
		err := q.QueryRowContext(ctx, `
			SELECT COALESCE(SUM(recipient_count), 0) FROM credit_usage
			WHERE payer_did=? AND accepted_at>?
		`, usage.PayerDID, expiresAt).Scan(&postExpiry)
		if err != nil {
			return err
		}
		postExpiry += includedCredits
		withOverdraft := allowance + min(overdraft, math.MaxInt64-max(allowance, 0))
		if postExpiry > overdraft {
			// The send exceeds only the outage cap. The cached balance
			// may still cover it, so defer retryably until a fresh
			// snapshot arrives instead of permanently rejecting.
			return ErrCreditBudgetUnavailable
		}
		allowance = withOverdraft
	}
	if used > allowance {
		if expired {
			// The snapshot is stale but still inside the outage grace
			// window. The sender may have added credits since the last
			// successful poll, so defer retryably instead of bouncing.
			return ErrCreditBudgetUnavailable
		}
		// In-flight rows posted before this snapshot but not listed as
		// settled may already be debited from allowance (they aged out
		// of Accounts' settled-ID window). If the balance covers the
		// send without them, defer retryably: a receipt from the usage
		// endpoint will either clear them or prove them uncharged, while
		// bouncing now could permanently reject a funded sender.
		var ambiguous int64
		err := q.QueryRowContext(ctx, `
			SELECT COALESCE(SUM(recipient_count), 0) FROM credit_usage
			WHERE payer_did=? AND settled_seq=0 AND settling=2
		`, usage.PayerDID).Scan(&ambiguous)
		if err != nil {
			return err
		}
		if ambiguous > 0 && used-ambiguous <= allowance {
			return ErrCreditBudgetUnavailable
		}
		return ErrInsufficientCredits
	}
	return nil
}

type creditUsageQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func queryCreditUsage(ctx context.Context, q creditUsageQuerier, query string, args ...any) ([]CreditUsage, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []CreditUsage
	for rows.Next() {
		var usage CreditUsage
		var acceptedAt int64
		if err := rows.Scan(&usage.MessageID, &usage.PayerDID, &usage.RecipientCount, &acceptedAt); err != nil {
			return nil, err
		}
		usage.AcceptedAt = time.Unix(0, acceptedAt).UTC()
		events = append(events, usage)
	}
	return events, rows.Err()
}

func (s *Store) ListPendingCreditUsageSettlements(ctx context.Context, limit int) ([]CreditUsage, error) {
	return queryCreditUsage(ctx, s.db, `
		SELECT message_id, payer_did, recipient_count, accepted_at FROM credit_usage
		WHERE settled_seq=0 ORDER BY accepted_at, message_id LIMIT ?
	`, min(max(limit, 1), 500))
}

// ClaimPendingCreditUsage returns one settlement batch and durably marks
// it settling. Rows already marked settling (1 = posted, 2 = posted and
// ambiguous after a snapshot that did not list them) stay pinned, in
// order, until a settlement acknowledgment or budget snapshot clears
// them, even across process restarts: re-querying by accepted_at after a
// lost reply could let a newly inserted earlier row displace an event
// Accounts already debited, pushing it outside the snapshot's settled-ID
// window. When nothing is pinned it claims up to limit pending rows in
// the same write transaction.
func (s *Store) ClaimPendingCreditUsage(ctx context.Context, limit int) ([]CreditUsage, error) {
	limit = min(max(limit, 1), 500)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	claimed, err := queryCreditUsage(ctx, tx, `
		SELECT message_id, payer_did, recipient_count, accepted_at FROM credit_usage
		WHERE settled_seq=0 AND settling>0 ORDER BY accepted_at, message_id
	`)
	if err != nil {
		return nil, err
	}
	if len(claimed) == 0 {
		claimed, err = queryCreditUsage(ctx, tx, `
			SELECT message_id, payer_did, recipient_count, accepted_at FROM credit_usage
			WHERE settled_seq=0 ORDER BY accepted_at, message_id LIMIT ?
		`, limit)
		if err != nil {
			return nil, err
		}
		for _, usage := range claimed {
			if _, err := tx.ExecContext(ctx, `
				UPDATE credit_usage SET settling=1 WHERE message_id=? AND settled_seq=0
			`, usage.MessageID); err != nil {
				return nil, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return claimed, nil
}

func (s *Store) AcknowledgeCreditUsage(ctx context.Context, settlements []CreditUsageSettlement) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, settled := range settlements {
		result, err := tx.ExecContext(ctx, `
			UPDATE credit_usage SET settled_seq=?, settling=0
			WHERE message_id=? AND recipient_count=? AND (settled_seq=0 OR settled_seq=?)
		`, settled.Seq, settled.MessageID, settled.ChargedCredits, settled.Seq)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 || settled.Seq <= 0 {
			return errors.New("settlement does not match accepted credit usage")
		}
	}
	return tx.Commit()
}

// CleanupUnacceptedCreditBatchMessages settles membership rows left by a
// submission that crashed before its credit batch was accepted in SQLite.
// Only unaccepted rows are considered. A charged batch's leftover
// membership is deleted. An uncharged accepted batch is marked accepted so
// its message rows and .credit files survive for promotion. A row whose
// credit_message_id has neither a credit_usage nor a credit_accepted_batches
// row can never be delivered: its staged .credit files are discarded at
// spool load, and leaving the row lets the orphan worker mark it failed
// forever. Startup calls this before loading the spool, so spool recovery
// sees the already-deleted rows as rejected and removes their files.
func (s *Store) CleanupUnacceptedCreditBatchMessages(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `
		SELECT message_row_id, credit_message_id, inserted_by_batch
		FROM credit_batch_messages WHERE accepted = 0 ORDER BY message_row_id`)
	if err != nil {
		return err
	}
	type batchMessage struct {
		rowID           int64
		creditID        string
		insertedByBatch bool
	}
	var pending []batchMessage
	for rows.Next() {
		var m batchMessage
		var insertedByBatch int
		if err := rows.Scan(&m.rowID, &m.creditID, &insertedByBatch); err != nil {
			rows.Close()
			return err
		}
		m.insertedByBatch = insertedByBatch != 0
		pending = append(pending, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, m := range pending {
		var charged, accepted bool
		if err := s.db.QueryRowContext(ctx, `
			SELECT EXISTS(SELECT 1 FROM credit_usage WHERE message_id=?),
				EXISTS(SELECT 1 FROM credit_accepted_batches WHERE message_id=?)
		`, m.creditID, m.creditID).Scan(&charged, &accepted); err != nil {
			return err
		}
		switch {
		case !accepted && !m.insertedByBatch:
			// The message row predates this attempt. Drop only the
			// membership: deleting the row or resetting its PDS
			// accounting binding would destroy an earlier attempt's
			// live queued/failed message and its spool copy.
			if _, err := s.db.ExecContext(ctx, `DELETE FROM credit_batch_messages WHERE message_row_id = ?`, m.rowID); err != nil {
				return err
			}
		case charged:
			// Charged acceptance keeps membership until retention; a
			// leftover unaccepted row is stale.
			if _, err := s.db.ExecContext(ctx, `DELETE FROM credit_batch_messages WHERE message_row_id = ?`, m.rowID); err != nil {
				return err
			}
		case accepted:
			// The batch is accepted uncharged: keep the row and its
			// .credit files for promotion.
			if _, err := s.db.ExecContext(ctx, `UPDATE credit_batch_messages SET accepted = 1 WHERE message_row_id = ? AND accepted = 0`, m.rowID); err != nil {
				return err
			}
		default:
			if err := s.deleteUnacceptedCreditBatchMessage(ctx, m.rowID); err != nil {
				return err
			}
		}
	}
	return nil
}

// deleteUnacceptedCreditBatchMessage removes one message row whose credit
// batch never committed acceptance, together with its batch membership and
// PDS accounting binding. The orphan worker may already have marked the row
// failed, so both queued and failed rows with no delivery are removed;
// the empty delivered_at check keeps a row that actually reached
// delivery. The
// membership goes even when the message row is already gone, so a stranded
// row cannot survive forever.
func (s *Store) deleteUnacceptedCreditBatchMessage(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM messages WHERE id = ? AND status IN (?, ?) AND delivered_at = ''`, id, MsgQueued, MsgFailed)
	if err != nil {
		return err
	}
	deleted, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if deleted > 0 {
		// A charged PDS recipient keeps its idempotency record, but a retry
		// must not treat the removed row as already persisted.
		if _, err := tx.ExecContext(ctx, `UPDATE pds_submission_accounting SET message_id = 0 WHERE message_id = ?`, id); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM credit_batch_messages WHERE message_row_id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// HasAcceptedCreditUsage distinguishes committed spool writes from a batch
// interrupted before acceptance. A charged batch has a credit_usage row;
// an uncharged one has a credit_accepted_batches row. It does not consult
// the budget.
func (s *Store) HasAcceptedCreditUsage(ctx context.Context, messageID string) (bool, error) {
	var accepted bool
	err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM credit_usage WHERE message_id=?)
			OR EXISTS(SELECT 1 FROM credit_accepted_batches WHERE message_id=?)
	`, messageID, messageID).Scan(&accepted)
	return accepted, err
}
