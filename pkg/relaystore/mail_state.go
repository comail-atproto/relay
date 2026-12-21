// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type MemberMailState struct {
	SendCount       int64
	WarmingOverride string
	Domains         map[string]DomainMailState
}

type DomainMailState struct {
	Ready           bool      `json:"-"`
	PauseRecorded   bool      `json:"-"`
	PausedAt        time.Time `json:"-"`
	PauseReason     string    `json:"-"`
	LastUsedAt      time.Time
	WarmingPhase    string
	WarmStartAt     time.Time
	WarmingOverride string
}

// GetMemberMailState returns Relay mail fields for a member and their current Accounts domains.
func (s *Store) GetMemberMailState(ctx context.Context, did string) (*MemberMailState, error) {
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	defer closeAccounts()
	var found int
	if err := accounts.QueryRowContext(ctx, "SELECT 1 FROM members WHERE did = ?", did).Scan(&found); err != nil {
		return nil, fmt.Errorf("read member account: %w", err)
	}

	relay, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer relay.Rollback()
	member, err := readMemberMailState(ctx, relay, did)
	if err != nil {
		return nil, fmt.Errorf("read member mail state: %w", err)
	}
	domains, err := readOwnedDomainMailState(ctx, accounts, relay, did)
	if err != nil {
		return nil, err
	}
	return &MemberMailState{
		SendCount: member.sendCount, WarmingOverride: member.warmingOverride, Domains: domains,
	}, nil
}

func readOwnedDomainMailState(ctx context.Context, accounts, relay sqlReader, did string) (map[string]DomainMailState, error) {
	rows, err := accounts.QueryContext(ctx, `SELECT domain, ownership_id FROM member_domains
		WHERE did = ? AND deletion_operation_id = ''`, did)
	if err != nil {
		return nil, fmt.Errorf("list owned domains: %w", err)
	}
	defer rows.Close()
	var names, ownershipIDs []string
	for rows.Next() {
		var name, ownershipID string
		if err := rows.Scan(&name, &ownershipID); err != nil {
			return nil, err
		}
		names = append(names, name)
		ownershipIDs = append(ownershipIDs, ownershipID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	domains := make(map[string]DomainMailState, len(names))
	if len(names) == 0 {
		return domains, nil
	}
	mail, err := queryDomainMailState(ctx, relay, "ids.value, "+domainMailColumns+`, ds.domain IS NOT NULL, COALESCE(ds.paused_at, ''), COALESCE(ds.pause_reason, '')`, did, names, ownershipIDs)
	if err != nil {
		return nil, err
	}
	defer mail.Close()
	for mail.Next() {
		var domain DomainMailState
		var name, lastUsedAt, warmStartAt, pausedAt string
		if err := mail.Scan(&name, &lastUsedAt, &domain.WarmingPhase, &warmStartAt, &domain.WarmingOverride, &domain.Ready, &pausedAt, &domain.PauseReason); err != nil {
			return nil, err
		}
		if domain.LastUsedAt, err = parseOptionalMailTime(lastUsedAt); err != nil {
			return nil, fmt.Errorf("read domain last use: %w", err)
		}
		if domain.WarmStartAt, err = parseOptionalMailTime(warmStartAt); err != nil {
			return nil, fmt.Errorf("read domain warming start: %w", err)
		}
		domain.PauseRecorded = pausedAt != ""
		domain.PausedAt = parseTime(pausedAt)
		domains[name] = domain
	}
	return domains, mail.Err()
}

func parseOptionalMailTime(stamp string) (time.Time, error) {
	if stamp == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, stamp)
}

func (s *Store) migrateSendingSafetyAges() error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, field := range []struct{ table, column, definition string }{
		{"member_mail_state", "account_status", "TEXT NOT NULL DEFAULT ''"},
		{"member_mail_state", "account_status_changed_at", "TEXT NOT NULL DEFAULT ''"},
		{"member_mail_state", "account_status_checked_effect_id", "INTEGER NOT NULL DEFAULT 0"},
		{"member_mail_holds", "started_at", "TEXT NOT NULL DEFAULT ''"},
	} {
		exists, err := columnExists(ctx, tx, field.table, field.column)
		if err != nil {
			return err
		}
		if !exists {
			if _, err := tx.ExecContext(ctx, "ALTER TABLE "+field.table+" ADD COLUMN "+field.column+" "+field.definition); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *Store) execMailForMember(ctx context.Context, did, query string, args ...any) (sql.Result, error) {
	return s.execMailForSender(ctx, did, false, query, args...)
}

func (s *Store) execMailForDeliverySender(ctx context.Context, did, query string, args ...any) (sql.Result, error) {
	return s.execMailForSender(ctx, did, true, query, args...)
}

func (s *Store) execMailForSender(ctx context.Context, did string, delivery bool, query string, args ...any) (sql.Result, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if delivery {
		if err := s.checkDeliverySender(ctx, tx, did); err != nil {
			return nil, fmt.Errorf("check mail sender: %w", err)
		}
	}
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	if !delivery {
		if _, err := s.readAccountMemberStatus(ctx, s.accountsDB, did); err != nil {
			return nil, fmt.Errorf("check mail member: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return res, nil
}

const mailStateSchema = `
CREATE TABLE IF NOT EXISTS member_mail_state (
	member_did TEXT PRIMARY KEY,
	send_count INTEGER NOT NULL DEFAULT 0,
	warming_override TEXT NOT NULL DEFAULT '',
	mail_updated_at TEXT NOT NULL DEFAULT '',
	last_account_effect_id INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS domain_mail_state (
	domain TEXT PRIMARY KEY,
	member_did TEXT NOT NULL,
	dkim_rsa_privkey BLOB NOT NULL,
	dkim_ed_privkey BLOB NOT NULL,
	paused_at TEXT NOT NULL DEFAULT '',
	pause_reason TEXT NOT NULL DEFAULT '',
	warmup_eligible INTEGER NOT NULL DEFAULT 0,
	warming_phase TEXT NOT NULL DEFAULT '',
	warm_start_at TEXT NOT NULL DEFAULT '',
	warming_override TEXT NOT NULL DEFAULT '',
	api_key_last_used_at TEXT NOT NULL DEFAULT '',
	ownership_id TEXT NOT NULL DEFAULT '',
	selector TEXT NOT NULL DEFAULT '',
	inbox_claim_id TEXT NOT NULL DEFAULT '',
	pending_selector TEXT NOT NULL DEFAULT '',
	pending_dkim_rsa_privkey BLOB NOT NULL DEFAULT x'',
	pending_dkim_ed_privkey BLOB NOT NULL DEFAULT x'',
	previous_selector TEXT NOT NULL DEFAULT '',
	previous_dkim_rsa_privkey BLOB NOT NULL DEFAULT x'',
	previous_dkim_ed_privkey BLOB NOT NULL DEFAULT x'',
	dkim_rotation_state TEXT NOT NULL DEFAULT '',
	dkim_rotation_started_at TEXT NOT NULL DEFAULT '',
	dkim_rotation_activated_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_domain_mail_state_member ON domain_mail_state(member_did);
CREATE TABLE IF NOT EXISTS api_key_mail_state (
	key_id TEXT PRIMARY KEY,
	member_did TEXT NOT NULL,
	last_used_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_api_key_mail_state_member ON api_key_mail_state(member_did);
CREATE TABLE IF NOT EXISTS alias_mail_state (
	alias_id INTEGER PRIMARY KEY,
	member_did TEXT NOT NULL,
	last_forwarded_at TIMESTAMP,
	bounce_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alias_mail_state_member ON alias_mail_state(member_did);
`

const memberMailStateJoin = ` LEFT JOIN member_mail_state ms ON ms.member_did = m.did`

var memberMailPurgeTables = append([]memberChild{
	{"member_mail_holds", "member_did"},
	{"application_bounce_preferences", "member_did"},
	{"member_mail_state", "member_did"},
	{"domain_mail_state", "member_did"},
	{"api_key_mail_state", "member_did"},
	{"alias_mail_state", "member_did"},
}, sentinelSenderTables...)
