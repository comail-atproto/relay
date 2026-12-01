// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
)

// fakeMigration lets tests control the counted rows and transaction work.
func fakeMigration(name string, count int, apply func(context.Context, *Store, *sql.Tx, AuditLogger) (int, error)) DataMigration {
	return DataMigration{
		Name:        name,
		Description: "test " + name,
		CountAffected: func(_ context.Context, _ *Store, _ *sql.Tx) (int, error) {
			return count, nil
		},
		Apply: apply,
	}
}

func TestRunDataMigration_HappyPath_RecordsApplication(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	if err := s.ensureDataMigrationsTable(); err != nil {
		t.Fatalf("ensureDataMigrationsTable: %v", err)
	}

	calls := 0
	m := fakeMigration("test-happy-path", 3,
		func(_ context.Context, _ *Store, _ *sql.Tx, audit AuditLogger) (int, error) {
			calls++
			audit.Row("did:plc:a", "rewrite", "ok")
			audit.Row("did:plc:b", "rewrite", "ok")
			audit.Row("did:plc:c", "rewrite", "ok")
			return 3, nil
		},
	)

	if err := s.RunDataMigration(ctx, m); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if calls != 1 {
		t.Errorf("Apply call count = %d, want 1", calls)
	}

	var affected int
	var notes string
	if err := s.db.QueryRow(
		`SELECT affected_rows, notes FROM data_migrations WHERE name = ?`, m.Name,
	).Scan(&affected, &notes); err != nil {
		t.Fatalf("read data_migrations row: %v", err)
	}
	if affected != 3 {
		t.Errorf("affected_rows = %d, want 3", affected)
	}
	if !strings.Contains(notes, "did:plc:a/rewrite") {
		t.Errorf("notes summary missing audit detail: %q", notes)
	}

	if err := s.RunDataMigration(ctx, m); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if calls != 1 {
		t.Errorf("Apply re-invoked on already-applied migration; calls = %d", calls)
	}
}

func TestRunDataMigration_ZeroRows_RecordsAndShortCircuits(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.ensureDataMigrationsTable(); err != nil {
		t.Fatalf("ensureDataMigrationsTable: %v", err)
	}

	applyCalled := false
	m := fakeMigration("test-zero-rows", 0,
		func(_ context.Context, _ *Store, _ *sql.Tx, _ AuditLogger) (int, error) {
			applyCalled = true
			return 0, nil
		},
	)
	if err := s.RunDataMigration(ctx, m); err != nil {
		t.Fatalf("run: %v", err)
	}
	if applyCalled {
		t.Error("Apply called for a 0-count migration; runner must skip")
	}
	var affected int
	if err := s.db.QueryRow(
		`SELECT affected_rows FROM data_migrations WHERE name = ?`, m.Name,
	).Scan(&affected); err != nil {
		t.Fatalf("expected data_migrations row even for empty migration: %v", err)
	}
	if affected != 0 {
		t.Errorf("affected_rows = %d, want 0", affected)
	}
}

func TestRunDataMigration_RowCapAborts(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.ensureDataMigrationsTable(); err != nil {
		t.Fatalf("ensureDataMigrationsTable: %v", err)
	}

	applyCalled := false
	m := DataMigration{
		Name:        "test-cap-overflow",
		Description: "tries to migrate 50, cap is 10",
		CountCap:    10,
		CountAffected: func(_ context.Context, _ *Store, _ *sql.Tx) (int, error) {
			return 50, nil
		},
		Apply: func(_ context.Context, _ *Store, _ *sql.Tx, _ AuditLogger) (int, error) {
			applyCalled = true
			return 50, nil
		},
	}

	err := s.RunDataMigration(ctx, m)
	if err == nil {
		t.Fatal("expected error when count exceeds cap, got nil")
	}
	if !strings.Contains(err.Error(), "would affect 50") || !strings.Contains(err.Error(), "cap=10") {
		t.Errorf("error must surface count + cap; got %v", err)
	}
	if applyCalled {
		t.Error("Apply called despite cap exceeded; runner must abort first")
	}
	var rows int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM data_migrations WHERE name = ?`, m.Name).Scan(&rows); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if rows != 0 {
		t.Errorf("data_migrations recorded a cap-aborted migration; rows=%d", rows)
	}
}

func TestRunDataMigration_GlobalKillSwitch(t *testing.T) {
	t.Setenv("ATMOS_SKIP_DATA_MIGRATIONS", "1")
	s := testStore(t)
	ctx := context.Background()
	if err := s.ensureDataMigrationsTable(); err != nil {
		t.Fatalf("ensureDataMigrationsTable: %v", err)
	}

	applyCalled := false
	m := fakeMigration("test-killswitch-global", 5,
		func(_ context.Context, _ *Store, _ *sql.Tx, _ AuditLogger) (int, error) {
			applyCalled = true
			return 5, nil
		},
	)
	if err := s.RunDataMigration(ctx, m); err != nil {
		t.Fatalf("run with kill-switch: %v", err)
	}
	if applyCalled {
		t.Error("Apply called despite ATMOS_SKIP_DATA_MIGRATIONS=1")
	}
	var rows int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM data_migrations WHERE name = ?`, m.Name).Scan(&rows)
	if rows != 0 {
		t.Errorf("kill-switched migration recorded; rows=%d", rows)
	}
}

func TestRunDataMigration_PerMigrationKillSwitch(t *testing.T) {
	t.Setenv("ATMOS_SKIP_TEST_KILLSWITCH_PER", "1")
	s := testStore(t)
	ctx := context.Background()
	if err := s.ensureDataMigrationsTable(); err != nil {
		t.Fatalf("ensureDataMigrationsTable: %v", err)
	}

	applyCalled := false
	m := fakeMigration("test-killswitch-per", 5,
		func(_ context.Context, _ *Store, _ *sql.Tx, _ AuditLogger) (int, error) {
			applyCalled = true
			return 5, nil
		},
	)
	if err := s.RunDataMigration(ctx, m); err != nil {
		t.Fatalf("run with per-migration kill-switch: %v", err)
	}
	if applyCalled {
		t.Error("Apply called despite ATMOS_SKIP_TEST_KILLSWITCH_PER=1")
	}
}

func TestRunDataMigration_DryRun(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.ensureDataMigrationsTable(); err != nil {
		t.Fatalf("ensureDataMigrationsTable: %v", err)
	}

	calls := 0
	m := fakeMigration("test-dry-run", 2,
		func(_ context.Context, _ *Store, _ *sql.Tx, audit AuditLogger) (int, error) {
			calls++
			audit.Row("did:plc:a", "rewrite", "preview")
			audit.Row("did:plc:b", "rewrite", "preview")
			return 2, nil
		},
	)

	t.Setenv("ATMOS_DATA_MIGRATION_DRY_RUN", "1")
	if err := s.RunDataMigration(ctx, m); err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if calls != 1 {
		t.Errorf("dry-run Apply call count = %d, want 1", calls)
	}
	var rows int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM data_migrations WHERE name = ?`, m.Name).Scan(&rows)
	if rows != 0 {
		t.Errorf("dry-run wrote to data_migrations; rows=%d", rows)
	}

	t.Setenv("ATMOS_DATA_MIGRATION_DRY_RUN", "")
	if err := s.RunDataMigration(ctx, m); err != nil {
		t.Fatalf("post-dry-run real run: %v", err)
	}
	if calls != 2 {
		t.Errorf("real run did not invoke Apply after dry-run; calls=%d", calls)
	}
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM data_migrations WHERE name = ?`, m.Name).Scan(&rows)
	if rows != 1 {
		t.Errorf("real run did not record migration; rows=%d", rows)
	}
}

func TestRunDataMigration_ApplyErrorRollsBack(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.ensureDataMigrationsTable(); err != nil {
		t.Fatalf("ensureDataMigrationsTable: %v", err)
	}

	wantErr := errors.New("simulated mid-Apply failure")
	m := fakeMigration("test-rollback", 5,
		func(_ context.Context, _ *Store, tx *sql.Tx, audit AuditLogger) (int, error) {
			// Write before failing so rollback is checked against a real SQL change.
			if _, err := tx.Exec(`INSERT INTO data_migrations (name, applied_at, affected_rows, notes) VALUES ('half-written', '2026-01-01T00:00:00Z', 1, 'should be rolled back')`); err != nil {
				return 0, err
			}
			audit.Row("did:plc:a", "rewrite", "before-fail")
			return 0, wantErr
		},
	)

	err := s.RunDataMigration(ctx, m)
	if err == nil || !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want wraps %v", err, wantErr)
	}

	// Count only this test's rows; store startup already recorded other migrations.
	var rows int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM data_migrations WHERE name IN (?, ?)`,
		m.Name, "half-written",
	).Scan(&rows)
	if rows != 0 {
		t.Errorf("rollback failed: %d test-scoped rows persisted; expected 0", rows)
	}
}

func TestRunDataMigration_ValidatesInputs(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	cases := []struct {
		name string
		m    DataMigration
		want string
	}{
		{
			name: "no-name",
			m:    DataMigration{},
			want: "Name required",
		},
		{
			name: "no-funcs",
			m:    DataMigration{Name: "test"},
			want: "CountAffected and Apply both required",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := s.RunDataMigration(ctx, tc.m)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestPerMigrationSkipEnv(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"2026-05-08-legacy-member-contact-email", "ATMOS_SKIP_2026_05_08_LEGACY_MEMBER_CONTACT_EMAIL"},
		{"foo.bar-baz", "ATMOS_SKIP_FOO_BAR_BAZ"},
		{"simple", "ATMOS_SKIP_SIMPLE"},
	}
	for _, tc := range cases {
		got := perMigrationSkipEnv(tc.in)
		if got != tc.want {
			t.Errorf("perMigrationSkipEnv(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func dataMigrationRecordCount(t *testing.T, s *Store, name string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM data_migrations WHERE name = ?`, name,
	).Scan(&n); err != nil {
		t.Fatalf("data_migrations lookup %s: %v", name, err)
	}
	return n
}

// A closed migration gate must neither execute nor record work, allowing a
// later run with the gate open to apply it.
func TestRunDataMigration_GateClosed_SkipsWithoutRecording(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.ensureDataMigrationsTable(); err != nil {
		t.Fatalf("ensureDataMigrationsTable: %v", err)
	}

	gateOpen := false
	countCalls, applyCalls := 0, 0
	m := DataMigration{
		Name:        "test-gate-closed",
		Description: "test gate semantics",
		Gate:        func() bool { return gateOpen },
		CountAffected: func(_ context.Context, _ *Store, _ *sql.Tx) (int, error) {
			countCalls++
			return 1, nil
		},
		Apply: func(_ context.Context, _ *Store, _ *sql.Tx, audit AuditLogger) (int, error) {
			applyCalls++
			audit.Row("", "noop", "test")
			return 1, nil
		},
	}

	if err := s.RunDataMigration(ctx, m); err != nil {
		t.Fatalf("gate-closed run: %v", err)
	}
	if countCalls != 0 || applyCalls != 0 {
		t.Errorf("gate-closed run must not touch the migration: count=%d apply=%d", countCalls, applyCalls)
	}
	if n := dataMigrationRecordCount(t, s, m.Name); n != 0 {
		t.Errorf("gate-closed run must not record; data_migrations rows = %d", n)
	}

	gateOpen = true
	if err := s.RunDataMigration(ctx, m); err != nil {
		t.Fatalf("gate-open run: %v", err)
	}
	if applyCalls != 1 {
		t.Errorf("gate-open run: Apply calls = %d, want 1", applyCalls)
	}
	if n := dataMigrationRecordCount(t, s, m.Name); n != 1 {
		t.Errorf("gate-open run: data_migrations rows = %d, want 1", n)
	}
}

func resetMigrationRecord(t *testing.T, s *Store, name string) {
	t.Helper()
	if _, err := s.db.Exec(`DELETE FROM data_migrations WHERE name = ?`, name); err != nil {
		t.Fatalf("reset data_migrations row %q: %v", name, err)
	}
}
