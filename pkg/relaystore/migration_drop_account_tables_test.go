// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/internal/relaytestdb"
)

const retiredAccountTables = `
	members member_domains api_keys app_grants email_aliases address_allocations inbound_routes
	domain_inbound_modes domain_inbound_mode_events inbox_domain_usage pending_enrollments
	accounts_contacts deletion_audit oauth_auth_requests oauth_sessions oauth_signins operator_roles
	operator_role_audit newsletter_subscribers account_lifetime_counters
`

func TestDropRelayAccountTables(t *testing.T) {
	t.Run("upgrade", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "relay.sqlite")
		old := openPreDropFixture(t, path)
		addV23DomainOfferings(t, old)
		if _, err := old.Exec(`
			INSERT INTO members (did, created_at, updated_at) VALUES ('did:plc:test','2026-11-20','2026-11-20');
			INSERT INTO member_domains (domain, did, api_key_hash, dkim_rsa_privkey, dkim_ed_privkey, dkim_selector, created_at)
				VALUES ('example.test','did:plc:test',X'01',X'02',X'03','legacy','2026-11-20');
			INSERT INTO api_keys (id, member_did, key_hash, created_at) VALUES ('key','did:plc:test',X'01','2026-11-20');
			INSERT INTO app_grants (member_did, app_did, domain, created_at) VALUES ('did:plc:test','did:plc:app','example.test','2026-11-20');
			INSERT INTO inbox_domain_usage VALUES ('example.test');
			INSERT INTO domain_inbound_modes (domain, desired_mode, effective_mode, updated_at)
				VALUES ('example.test','external','external','2026-11-20');
			INSERT INTO domain_offerings (rowid, domain, did, eligibility_mode, provisioning, account_type, created_at, updated_at)
				VALUES (7,'example.test','did:plc:test','open','auto','mailbox','2026-11-20','2026-11-21');
			INSERT INTO domain_offering_provider_policies (rowid, domain, provider_did, platform_default, created_at, updated_at)
				VALUES (9,'example.test','did:plc:provider',1,'2026-11-20','2026-11-21');
			INSERT INTO domain_offering_claims (domain, claimant_did, localpart, address, created_at)
				VALUES ('example.test','did:plc:claimant','claimed','claimed@example.test','2026-11-21');
			CREATE TRIGGER test_offering_account_type BEFORE UPDATE OF account_type ON domain_offerings
			WHEN NEW.account_type <> OLD.account_type
			BEGIN SELECT RAISE(ABORT,'offering account type is immutable'); END;
			INSERT INTO member_mail_state (member_did) VALUES ('did:plc:test');
			INSERT INTO domain_mail_state (domain, member_did, dkim_rsa_privkey, dkim_ed_privkey, ownership_id, selector)
				VALUES ('example.test','did:plc:test',X'02',X'03','owned','kept');
			INSERT INTO api_key_mail_state VALUES ('key','did:plc:test','2026-11-21');
			INSERT INTO alias_mail_state (alias_id, member_did, last_forwarded_at) VALUES (7,'did:plc:test','2026-11-21');
			INSERT INTO accounts_mail_receipts VALUES ('mail','digest','did:plc:test',17);
			INSERT INTO account_notice_receipts VALUES (X'01',18);
			INSERT INTO account_cleanup_receipts VALUES ('cleanup','digest');
			INSERT INTO member_review_notes (member_did, action, reviewed_at) VALUES ('did:plc:test','reviewed','2026-11-21');
			INSERT INTO operator_action_audit (action, created_at) VALUES ('reviewed','2026-11-21');
			INSERT INTO consumed_console_tickets VALUES ('service-auth:test',19);
			INSERT INTO messages (member_did, from_addr, to_addr, message_id, status, created_at)
				VALUES ('did:plc:test','from@example.test','to@example.test','message','queued','2026-11-21');
		`); err != nil {
			t.Fatal(err)
		}

		// Compare the account-table drop separately from additive migrations.
		if err := (&Store{db: old}).migrateInboxSendingPauses(); err != nil {
			t.Fatal(err)
		}
		if err := (&Store{db: old}).migrateInboxDomainClaims(); err != nil {
			t.Fatal(err)
		}
		if err := (&Store{db: old}).migrateHostedMessageColumns(); err != nil {
			t.Fatal(err)
		}
		if err := (&Store{db: old}).migrateApplicationBounces(); err != nil {
			t.Fatal(err)
		}
		if err := (&Store{db: old}).migrateSendingSafetyAges(); err != nil {
			t.Fatal(err)
		}
		if err := (&Store{db: old}).migrateComplaintDeliveries(); err != nil {
			t.Fatal(err)
		}
		if err := (&Store{db: old}).migrateDKIMRotationColumns(); err != nil {
			t.Fatal(err)
		}
		if err := (&Store{db: old}).migrateCreditBilling(); err != nil {
			t.Fatal(err)
		}
		if err := (&Store{db: old}).migratePDSAccounting(); err != nil {
			t.Fatal(err)
		}

		wantSchema := map[string]string{}
		retired := strings.Fields(retiredAccountTables)
		for _, row := range dropFixtureRows(t, old, "SELECT name, tbl_name, coalesce(sql,'') FROM sqlite_schema") {
			name, ddl := row[0].(string), row[2].(string)
			if name == "domain_offerings" || name == "domain_offering_provider_policies" {
				ddl = strings.Replace(ddl, " REFERENCES member_domains(domain),", ",", 1)
				// SQLite quotes the final table name after ALTER TABLE RENAME.
				ddl = strings.Replace(ddl, "CREATE TABLE "+name+" ", `CREATE TABLE "`+name+`" `, 1)
			}
			if !slices.Contains(retired, row[1].(string)) {
				wantSchema[name] = ddl
			}
		}
		wantRows := map[string][][]any{}
		for _, table := range strings.Fields(`
			member_review_notes operator_action_audit consumed_console_tickets
			member_mail_state domain_mail_state api_key_mail_state alias_mail_state
			accounts_mail_receipts account_notice_receipts account_cleanup_receipts messages lifetime_counters
			domain_offerings domain_offering_provider_policies domain_offering_claims
		`) {
			wantRows[table] = dropFixtureRows(t, old, "SELECT rowid, * FROM "+table)
			if len(wantRows[table]) == 0 {
				t.Fatalf("fixture has no rows in %s", table)
			}
		}
		if err := old.Close(); err != nil {
			t.Fatal(err)
		}

		if err := InitializeDatabase(path); err != nil {
			t.Fatal(err)
		}
		db := checkDroppedAccountTables(t, path)
		gotSchema := map[string]string{}
		for _, row := range dropFixtureRows(t, db, "SELECT name, coalesce(sql,'') FROM sqlite_schema") {
			gotSchema[row[0].(string)] = row[1].(string)
		}
		if !reflect.DeepEqual(gotSchema, wantSchema) {
			for name, ddl := range wantSchema {
				if gotSchema[name] != ddl {
					t.Errorf("retained schema changed for %s", name)
				}
			}
			for name := range gotSchema {
				if _, ok := wantSchema[name]; !ok {
					t.Errorf("unexpected schema object %s", name)
				}
			}
		}
		for table, want := range wantRows {
			if got := dropFixtureRows(t, db, "SELECT rowid, * FROM "+table); !reflect.DeepEqual(got, want) {
				t.Errorf("retained rows changed in %s", table)
			}
		}
		if _, err := db.Exec("UPDATE messages SET status='sent' WHERE message_id='message'"); err != nil {
			t.Fatal(err)
		}
		if got := dropFixtureRows(t, db, "SELECT value FROM lifetime_counters WHERE name='messages_sent_total'"); !reflect.DeepEqual(got, [][]any{{int64(1)}}) {
			t.Errorf("delivery counter = %v, want 1", got)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}

		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := InitializeDatabase(path); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(before, after) {
			t.Error("repeat open changed the database file")
		}
	})

	t.Run("deployed schema", func(t *testing.T) {
		schemaPath := os.Getenv("RELAY_V23_SCHEMA_SQL")
		if schemaPath == "" {
			t.Skip("set RELAY_V23_SCHEMA_SQL to a schema-only v23 Relay dump")
		}
		schema, err := os.ReadFile(schemaPath)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "relay.sqlite")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		// SQLite creates this internal table with the first AUTOINCREMENT table.
		ddl := strings.Replace(string(schema), "CREATE TABLE sqlite_sequence(name,seq);\n", "", 1)
		if _, err := db.Exec(ddl); err != nil {
			t.Fatal(err)
		}
		// Both deployed schemas include the optional v18 Inbox delivery feature.
		if _, err := db.Exec("INSERT INTO schema_version(version, applied_at) VALUES (18, '2026-11-20'), (23, '2026-11-20')"); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		if err := InitializeDatabase(path); err != nil {
			t.Fatal(err)
		}
		checkDroppedAccountTables(t, path)
	})

	t.Run("fresh", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "relay.sqlite")
		if err := InitializeDatabase(path); err != nil {
			t.Fatal(err)
		}
		checkDroppedAccountTables(t, path)
	})

	t.Run("rollback on version write failure", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "relay.sqlite")
		old := openPreDropFixture(t, path)
		addV23DomainOfferings(t, old)
		if _, err := old.Exec(`
			INSERT INTO members (did, created_at, updated_at) VALUES ('did:plc:test','2026-11-20','2026-11-20');
			CREATE TRIGGER fail_version_write BEFORE INSERT ON schema_version WHEN NEW.version=24
			BEGIN SELECT RAISE(ABORT,'synthetic failure'); END;
		`); err != nil {
			t.Fatal(err)
		}
		before := dropFixtureRows(t, old, "SELECT name, sql FROM sqlite_schema ORDER BY name")
		if err := old.Close(); err != nil {
			t.Fatal(err)
		}
		if err := InitializeDatabase(path); err == nil || !strings.Contains(err.Error(), "synthetic failure") {
			t.Fatalf("version-write failure: %v", err)
		}
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if got := dropFixtureRows(t, db, "SELECT name, sql FROM sqlite_schema ORDER BY name"); !reflect.DeepEqual(got, before) {
			t.Error("failed migration changed the schema")
		}
		if got := dropFixtureRows(t, db, "SELECT did FROM members"); !reflect.DeepEqual(got, [][]any{{"did:plc:test"}}) {
			t.Errorf("failed migration changed account rows: %v", got)
		}
		if got := dropFixtureRows(t, db, "SELECT MAX(version) FROM schema_version"); !reflect.DeepEqual(got, [][]any{{int64(23)}}) {
			t.Errorf("failed migration recorded a version: %v", got)
		}
	})

	t.Run("too old", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "relay.sqlite")
		old := openPreDropFixture(t, path)
		if _, err := old.Exec("DELETE FROM schema_version WHERE version > 21"); err != nil {
			t.Fatal(err)
		}
		if err := old.Close(); err != nil {
			t.Fatal(err)
		}
		if err := InitializeDatabase(path); err == nil || !strings.Contains(err.Error(), "schema v23") {
			t.Fatalf("opening v21: %v, want an error naming the minimum schema v23", err)
		}
	})
}

func addV23DomainOfferings(t *testing.T, db *sql.DB) {
	t.Helper()
	ddl, err := os.ReadFile("testdata/v23_domain_offerings.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(ddl)); err != nil {
		t.Fatal(err)
	}
}

func openPreDropFixture(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := relaytestdb.OpenLegacyAccountSource(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func checkDroppedAccountTables(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, name := range strings.Fields(retiredAccountTables + " trg_lifetime_signups") {
		query := fmt.Sprintf("SELECT name FROM sqlite_schema WHERE name='%s' OR tbl_name='%s'", name, name)
		if rows := dropFixtureRows(t, db, query); len(rows) != 0 {
			t.Errorf("schema still has %s or its dependent objects", name)
		}
	}
	// The pre-drop binary rejects MAX(version) > 23 before its schema migrations.
	if got := dropFixtureRows(t, db, "SELECT MAX(version) FROM schema_version"); !reflect.DeepEqual(got, [][]any{{int64(CurrentSchemaVersion)}}) {
		t.Errorf("schema version = %v, want %d", got, CurrentSchemaVersion)
	}
	if got := dropFixtureRows(t, db, "PRAGMA integrity_check"); !reflect.DeepEqual(got, [][]any{{"ok"}}) {
		t.Errorf("integrity_check = %v", got)
	}
	if got := dropFixtureRows(t, db, "PRAGMA foreign_key_check"); len(got) != 0 {
		t.Errorf("foreign_key_check = %v", got)
	}
	return db
}

func dropFixtureRows(t *testing.T, db *sql.DB, query string) [][]any {
	t.Helper()
	rows, err := db.Query(query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var result [][]any
	for rows.Next() {
		values := make([]any, len(cols))
		args := make([]any, len(cols))
		for i := range args {
			args[i] = &values[i]
		}
		if err := rows.Scan(args...); err != nil {
			t.Fatal(err)
		}
		result = append(result, values)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}
