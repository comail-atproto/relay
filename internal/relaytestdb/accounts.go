// SPDX-License-Identifier: AGPL-3.0-or-later

// Package relaytestdb prepares temporary databases for Relay tests.
package relaytestdb

import (
	"database/sql"
	_ "embed"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const accountSchema = `
	ALTER TABLE members ADD COLUMN deletion_operation_id TEXT NOT NULL DEFAULT '';
	ALTER TABLE members ADD COLUMN deletion_cleanup_started_at TEXT NOT NULL DEFAULT '';
	ALTER TABLE members ADD COLUMN deletion_kind TEXT NOT NULL DEFAULT '';
	ALTER TABLE member_domains ADD COLUMN ownership_id TEXT NOT NULL DEFAULT '';
	ALTER TABLE member_domains ADD COLUMN deletion_operation_id TEXT NOT NULL DEFAULT '';
	ALTER TABLE member_domains ADD COLUMN deletion_cleanup_started_at TEXT NOT NULL DEFAULT '';
	UPDATE member_domains SET ownership_id = 'legacy:' || domain;
	CREATE TABLE account_effects (
		id INTEGER PRIMARY KEY, did TEXT NOT NULL, kind TEXT NOT NULL,
		domain TEXT NOT NULL DEFAULT '', ownership_id TEXT NOT NULL DEFAULT '',
		previous_status TEXT NOT NULL DEFAULT '', current_status TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '', occurred_at TEXT NOT NULL
	);
`

//go:embed legacy_accounts.sql
var legacyAccountsSchema string

// OpenAccounts opens a fixture with a separate read-only authority for Relay.
func OpenAccounts(path string) (*sql.DB, error) {
	if _, err := os.Stat(path); err == nil {
		return openFixture(path)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	accounts, _, _ := strings.Cut(legacyAccountsSchema, "-- Relay-only schema below this line.")
	return createFixture(path, accounts+accountSchema)
}

// OpenLegacyAccountSource creates an empty v23 Relay database for upgrade and import tests.
func OpenLegacyAccountSource(path string) (*sql.DB, error) {
	return createFixture(path, legacyAccountsSchema)
}

func createFixture(path, schema string) (*sql.DB, error) {
	if err := os.WriteFile(path, nil, 0600); err != nil {
		return nil, err
	}
	db, err := openFixture(path)
	if err != nil {
		return nil, err
	}
	// Commit the fixture schema once instead of syncing each statement to disk.
	tx, err := db.Begin()
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(schema); err != nil {
		_ = tx.Rollback()
		_ = db.Close()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func openFixture(path string) (*sql.DB, error) {
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"}
	return sql.Open("sqlite", uri.String())
}

func AccountsPath(dir, relayDSN string) string {
	if parsed, err := url.Parse(relayDSN); err == nil && parsed.Scheme == "file" && filepath.IsAbs(parsed.Path) {
		return parsed.Path + ".accounts"
	}
	if filepath.IsAbs(relayDSN) {
		return relayDSN + ".accounts"
	}
	return filepath.Join(dir, "accounts.sqlite")
}

// PrepareLegacyReads adds Accounts columns to a temporary migration fixture
// whose assertions also read the old account rows through Relay's projections.
func PrepareLegacyReads(db *sql.DB) error {
	var ready bool
	if err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='account_effects')").Scan(&ready); err != nil || ready {
		return err
	}
	_, err := db.Exec(accountSchema)
	return err
}
