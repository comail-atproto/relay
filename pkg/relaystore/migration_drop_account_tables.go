// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"strings"
)

// Children precede their parents. SQLite removes the attached indexes and
// triggers with each table. The v23 Relay schema has no views over these tables.
var relayAccountTablesToDrop = strings.Fields(`
	inbox_domain_usage domain_inbound_mode_events domain_inbound_modes
	api_keys app_grants member_domains email_aliases address_allocations inbound_routes
	pending_enrollments accounts_contacts deletion_audit oauth_auth_requests oauth_sessions oauth_signins
	operator_roles operator_role_audit newsletter_subscribers account_lifetime_counters members
`)

func (s *Store) migrateDropAccountTables() error {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	// Disable foreign keys before BEGIN so dropping the old tables cannot
	// affect their children. Legacy rename allows references to the final
	// table name during the gap between DROP and RENAME.
	defer func() {
		if _, err := conn.ExecContext(ctx, "PRAGMA legacy_alter_table=OFF; PRAGMA foreign_keys=ON"); err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON"); err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	dropped := "'" + strings.Join(relayAccountTablesToDrop, "','") + "'"
	retainedReferences := ` FROM sqlite_schema s, pragma_foreign_key_list(s.name) fk
		WHERE s.type='table' AND lower(s.name) NOT IN (` + dropped + `)
		AND lower(fk."table") IN (` + dropped + `)`
	if err := rebuildRetainedAccountReferences(tx, retainedReferences); err != nil {
		return err
	}

	// No retained table may point to a parent we are about to drop.
	var dependent, parent string
	err = tx.QueryRow(`SELECT s.name, fk."table"`+retainedReferences+` LIMIT 1`).Scan(&dependent, &parent)
	if err == nil {
		return fmt.Errorf("retained table %s still references %s", dependent, parent)
	}
	if err != sql.ErrNoRows {
		return fmt.Errorf("inspect legacy account foreign keys: %w", err)
	}

	if _, err := tx.Exec(`DROP TRIGGER IF EXISTS trg_lifetime_signups`); err != nil {
		return err
	}
	for _, table := range relayAccountTablesToDrop {
		if _, err := tx.Exec("DROP TABLE IF EXISTS " + table); err != nil {
			return fmt.Errorf("drop %s: %w", table, err)
		}
	}
	err = tx.QueryRow(`SELECT "table", parent FROM pragma_foreign_key_check LIMIT 1`).Scan(&dependent, &parent)
	if err == nil {
		return fmt.Errorf("foreign key check failed for %s referencing %s", dependent, parent)
	}
	if err != sql.ErrNoRows {
		return fmt.Errorf("check retained foreign keys: %w", err)
	}
	if err := recordSchemaVersion(tx, 24, "Drop legacy Accounts tables", ""); err != nil {
		return err
	}
	return tx.Commit()
}

func rebuildRetainedAccountReferences(tx *sql.Tx, retainedReferences string) error {
	rows, err := tx.Query("SELECT DISTINCT s.name, s.sql" + retainedReferences + " ORDER BY s.name")
	if err != nil {
		return fmt.Errorf("find tables with legacy account foreign keys: %w", err)
	}
	defer rows.Close()
	type tableDefinition struct{ name, ddl string }
	var tables []tableDefinition
	for rows.Next() {
		var table tableDefinition
		if err := rows.Scan(&table.name, &table.ddl); err != nil {
			return err
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, table := range tables {
		if err := rebuildRetainedTable(tx, table.name, table.ddl); err != nil {
			return fmt.Errorf("rebuild %s: %w", table.name, err)
		}
	}
	return nil
}

// Match the known v23 inline reference on the domain key. The final guard
// rejects any remaining references, including any unfamiliar definitions.
func rebuildRetainedTable(tx *sql.Tx, table, ddl string) error {
	body, hasHeader := strings.CutPrefix(ddl, "CREATE TABLE "+table+" (")
	domainKey, body, hasReference := strings.Cut(body, " REFERENCES member_domains(domain),")
	if !hasHeader || !hasReference || strings.Join(strings.Fields(domainKey), " ") != "domain TEXT PRIMARY KEY" {
		return nil
	}

	rows, err := tx.Query(`SELECT sql FROM sqlite_schema
		WHERE tbl_name=? AND type IN ('index','trigger') AND sql IS NOT NULL ORDER BY rowid`, table)
	if err != nil {
		return err
	}
	defer rows.Close()
	var objects []string
	for rows.Next() {
		var stmt string
		if err := rows.Scan(&stmt); err != nil {
			return err
		}
		objects = append(objects, stmt)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	var columns string
	if err := tx.QueryRow(`SELECT group_concat(printf('"%w"', name), ', ' ORDER BY cid)
		FROM pragma_table_xinfo(?) WHERE hidden=0`, table).Scan(&columns); err != nil {
		return err
	}
	quoteName := func(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }
	original, replacement := quoteName(table), quoteName("v24_new_"+table)
	if _, err := tx.Exec("CREATE TABLE " + replacement + " (" + domainKey + "," + body +
		"; INSERT INTO " + replacement + " (rowid, " + columns + ") SELECT rowid, " + columns + " FROM " + original +
		"; DROP TABLE " + original +
		"; ALTER TABLE " + replacement + " RENAME TO " + original); err != nil {
		return err
	}
	for _, stmt := range objects {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}
