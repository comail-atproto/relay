// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const memberDeletionCondition = "((m.deletion_requested_at <> '' AND m.deletion_completed_at = '') OR m.deletion_operation_id <> '')"

var ErrAccountDeleting = errors.New("account deletion pending")

func openAccountsDatabase(path, relayDSN string) (*sql.DB, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	relayPath, _, _ := strings.Cut(relayDSN, "?")
	if raw, ok := strings.CutPrefix(relayPath, "file:"); ok {
		relayPath, err = url.PathUnescape(raw)
		if err != nil {
			return nil, err
		}
	}
	if relayFile, err := os.Stat(relayPath); err == nil {
		if accountFile, err := os.Stat(path); err == nil && os.SameFile(relayFile, accountFile) {
			return nil, errors.New("database paths for Accounts and Relay must differ")
		}
	}
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", withSQLitePragmas(uri.String(), "busy_timeout(250)", "query_only(ON)"))
	if err != nil {
		return nil, err
	}
	for _, table := range strings.Fields(`
		members member_domains api_keys email_aliases address_allocations app_grants
		inbound_routes domain_inbound_modes inbox_domain_usage
		pending_enrollments accounts_contacts oauth_signins
		operator_roles account_lifetime_counters
		account_effects
	`) {
		var exists bool
		err = db.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)", table).Scan(&exists)
		if err == nil && !exists {
			err = fmt.Errorf("missing table %s", table)
		}
		if err != nil {
			db.Close()
			return nil, err
		}
	}
	for _, query := range []string{
		"SELECT deletion_operation_id, deletion_cleanup_started_at, deletion_kind FROM members LIMIT 0",
		"SELECT ownership_id, deletion_operation_id, deletion_cleanup_started_at FROM member_domains LIMIT 0",
		"SELECT id, did, kind, domain, ownership_id, previous_status, current_status, reason, occurred_at FROM account_effects LIMIT 0",
	} {
		rows, err := db.Query(query)
		if err != nil {
			db.Close()
			return nil, err
		}
		rows.Close()
	}
	return db, nil
}

type sqlReader interface {
	rowQuerier
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (s *Store) accountSnapshot(ctx context.Context) (sqlReader, func(), error) {
	tx, err := s.accountsDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	return tx, func() { _ = tx.Rollback() }, nil
}
