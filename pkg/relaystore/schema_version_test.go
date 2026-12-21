// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func newTempStore(t *testing.T) *Store {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "test.db") + "?_journal=WAL"
	s, err := openRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSchemaVersion_FreshDBRecordsCurrent(t *testing.T) {
	if CurrentSchemaVersion != 25 {
		t.Fatalf("CurrentSchemaVersion = %d, want 25", CurrentSchemaVersion)
	}
	s := newTempStore(t)
	v, err := s.SchemaVersion()
	if err != nil {
		t.Fatalf("SchemaVersion: %v", err)
	}
	if v != CurrentSchemaVersion {
		t.Errorf("fresh DB schema_version = %d, want %d", v, CurrentSchemaVersion)
	}
	var description string
	if err := s.db.QueryRow(`SELECT description FROM schema_version WHERE version = ?`, CurrentSchemaVersion).Scan(&description); err != nil {
		t.Fatalf("read current schema description: %v", err)
	}
	if description != "Protect hosted Inbox delivery metadata" {
		t.Errorf("current schema description = %q, want Protect hosted Inbox delivery metadata", description)
	}
	complete, err := s.schemaMigrationComplete(v)
	if err != nil {
		t.Fatalf("schemaMigrationComplete: %v", err)
	}
	if !complete {
		t.Error("fresh fully migrated DB is not marked complete")
	}
	if _, err := s.db.Exec(`SELECT feedback_id, delivery_id FROM complaint_deliveries LIMIT 0`); err != nil {
		t.Fatalf("fresh complaint deliveries: %v", err)
	}
	if _, err := s.db.Exec(`SELECT account_status, account_status_changed_at, account_status_checked_effect_id
		FROM member_mail_state LIMIT 0`); err != nil {
		t.Fatalf("fresh status transition fields: %v", err)
	}
	if _, err := s.db.Exec(`SELECT started_at FROM member_mail_holds LIMIT 0`); err != nil {
		t.Fatalf("fresh hold start field: %v", err)
	}
}

func TestSchemaVersion_ReopenIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	dsn := "file:" + filepath.Join(dir, "test.db") + "?_journal=WAL"

	s1, err := openRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatalf("New (1): %v", err)
	}
	s1.Close()

	s2, err := openRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatalf("New (2): %v", err)
	}
	defer s2.Close()

	var rows int
	if err := s2.db.QueryRow(`SELECT COUNT(*) FROM schema_version WHERE version = ?`, CurrentSchemaVersion).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 {
		t.Errorf("schema_version row count = %d, want 1 (INSERT OR IGNORE should dedupe)", rows)
	}
}

func TestSchemaVersion_CompletedDatabaseAddsComplaintAndStatusSchema(t *testing.T) {
	dsn := "file:" + filepath.Join(t.TempDir(), "test.db") + "?_journal=WAL"
	store, err := openRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.db.Exec(`DROP TABLE IF EXISTS complaint_deliveries;
		ALTER TABLE member_mail_state DROP COLUMN account_status;
		ALTER TABLE member_mail_state DROP COLUMN account_status_changed_at;
		ALTER TABLE member_mail_state DROP COLUMN account_status_checked_effect_id;
		ALTER TABLE member_mail_holds DROP COLUMN started_at;
		INSERT INTO member_mail_state (member_did, send_count) VALUES ('did:plc:fixture', 10);
		INSERT INTO member_mail_holds (member_did, source, reason, held_at)
		VALUES ('did:plc:fixture', 'bounce', 'test hold', '2026-09-01T12:00:00Z')`)
	closeErr := store.Close()
	if err != nil || closeErr != nil {
		t.Fatal(errors.Join(err, closeErr))
	}
	store, err = openRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.db.Exec(`SELECT feedback_id, delivery_id FROM complaint_deliveries LIMIT 0`); err != nil {
		t.Fatalf("migrated complaint deliveries: %v", err)
	}
	var sends, checkedEffect int
	var status, changedAt string
	if err := store.db.QueryRow(`SELECT send_count, account_status, account_status_changed_at, account_status_checked_effect_id
		FROM member_mail_state WHERE member_did='did:plc:fixture'`).Scan(&sends, &status, &changedAt, &checkedEffect); err != nil {
		t.Fatal(err)
	}
	if sends != 10 || status != "" || changedAt != "" || checkedEffect != 0 {
		t.Errorf("migrated state = (%d, %q, %q, %d), want (10, empty, empty, 0)", sends, status, changedAt, checkedEffect)
	}
	var heldAt, startedAt string
	if err := store.db.QueryRow(`SELECT held_at, started_at FROM member_mail_holds WHERE member_did='did:plc:fixture'`).
		Scan(&heldAt, &startedAt); err != nil {
		t.Fatal(err)
	}
	if heldAt != "2026-09-01T12:00:00Z" || startedAt != "" {
		t.Errorf("migrated hold = (%q, %q), want original update and empty start", heldAt, startedAt)
	}
}

func TestSchemaVersion_IncompleteCurrentVersionRunsFullMigration(t *testing.T) {
	// A recorded version without a completion marker must repair missing schema
	// objects on reopen before it can use the fast path.
	dir := t.TempDir()
	dsn := "file:" + filepath.Join(dir, "test.db") + "?_journal=WAL"

	s1, err := openRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatalf("New (1): %v", err)
	}
	if _, err := s1.db.Exec(`
		UPDATE schema_version SET binary_marker = '' WHERE version = ?;
		DROP TABLE webhook_deliveries;
	`, CurrentSchemaVersion); err != nil {
		t.Fatalf("simulate incomplete migration: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close (1): %v", err)
	}

	s2, err := openRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatalf("New (2): %v", err)
	}
	defer s2.Close()
	var tables int
	if err := s2.db.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'webhook_deliveries'`,
	).Scan(&tables); err != nil {
		t.Fatalf("query repaired table: %v", err)
	}
	if tables != 1 {
		t.Errorf("webhook_deliveries table count = %d, want 1", tables)
	}
	complete, err := s2.schemaMigrationComplete(CurrentSchemaVersion)
	if err != nil {
		t.Fatalf("schemaMigrationComplete: %v", err)
	}
	if !complete {
		t.Error("repaired schema is not marked complete")
	}
}

func TestSchemaVersion_SkippedDataMigrationsAreNotMarkedComplete(t *testing.T) {
	previous, hadPrevious := os.LookupEnv("ATMOS_SKIP_DATA_MIGRATIONS")
	if err := os.Setenv("ATMOS_SKIP_DATA_MIGRATIONS", "1"); err != nil {
		t.Fatalf("Setenv: %v", err)
	}
	t.Cleanup(func() {
		if hadPrevious {
			_ = os.Setenv("ATMOS_SKIP_DATA_MIGRATIONS", previous)
		} else {
			_ = os.Unsetenv("ATMOS_SKIP_DATA_MIGRATIONS")
		}
	})

	s := newTempStore(t)
	version, err := s.SchemaVersion()
	if err != nil {
		t.Fatalf("SchemaVersion: %v", err)
	}
	if version != CurrentSchemaVersion {
		t.Fatalf("schema version = %d, want %d", version, CurrentSchemaVersion)
	}
	complete, err := s.schemaMigrationComplete(version)
	if err != nil {
		t.Fatalf("schemaMigrationComplete: %v", err)
	}
	if complete {
		t.Error("schema with skipped data migrations was marked complete")
	}
}

func TestSchemaVersion_RefusesNewerDB(t *testing.T) {
	dir := t.TempDir()
	dsn := "file:" + filepath.Join(dir, "test.db") + "?_journal=WAL"

	s1, err := openRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatalf("New (1): %v", err)
	}
	if _, err := s1.db.Exec(
		`INSERT INTO schema_version (version, description, applied_at, binary_marker)
		 VALUES (?, 'future', '2099-01-01T00:00:00Z', 'future-binary')`,
		CurrentSchemaVersion+5,
	); err != nil {
		t.Fatalf("inject future version: %v", err)
	}
	s1.Close()

	_, err = openRelayDatabase(dsn, nil, StoreOptions{})
	if err == nil {
		t.Fatal("expected New to refuse a newer DB, got nil error")
	}
	if !errors.Is(err, ErrSchemaTooNew) {
		t.Errorf("error chain missing ErrSchemaTooNew: %v", err)
	}
}

func TestSchemaVersion_TableExistsAfterMigrate(t *testing.T) {
	s := newTempStore(t)
	var count int
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_version'`,
	).Scan(&count); err != nil {
		t.Fatalf("query sqlite_master: %v", err)
	}
	if count != 1 {
		t.Errorf("schema_version table not created: count=%d", count)
	}
}

func TestSchemaVersion_RecordIsIdempotentExplicit(t *testing.T) {
	s := newTempStore(t)
	for i := 0; i < 5; i++ {
		if err := s.RecordSchemaVersion("retry", "marker-v2"); err != nil {
			t.Fatalf("RecordSchemaVersion (%d): %v", i, err)
		}
	}
	var rows int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_version WHERE version = ?`, CurrentSchemaVersion).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 {
		t.Errorf("expected exactly 1 row after 6 calls, got %d", rows)
	}
}
