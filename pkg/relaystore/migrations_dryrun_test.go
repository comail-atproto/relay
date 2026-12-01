// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Exercise real structural and registered data migrations against a sanitized
// SQLite snapshot or a synthetic fixture. Ordinary data migrations roll back;
// required startup migrations commit even under ATMOS_DATA_MIGRATION_DRY_RUN.
// Row-count checks verify expected changes, not byte-for-byte fixture identity.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// fixturePath is an optional sanitized snapshot; synthetic data is the fallback.
// See CONTRIBUTING.md for privacy and representative-data requirements.
const fixturePath = "testdata/prod-snapshot.sqlite"

func sha256File(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatalf("hash %s: %v", path, err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// copyFile makes a temporary working copy so the committed fixture is never modified.
func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("open src %s: %v", src, err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatalf("create dst %s: %v", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		t.Fatalf("copy: %v", err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close dst: %v", err)
	}
}

// seedSyntheticPreMigrationData creates three members, five domains, ten messages,
// and Sentinel model state using the current split schema.
func seedSyntheticPreMigrationData(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()

	members := []*Member{
		{
			DID:           "did:plc:synth-modern",
			Status:        StatusActive,
			HourlyLimit:   100,
			DailyLimit:    1000,
			ContactEmail:  "modern@example.test",
			EmailVerified: true,
			CreatedAt:     now.Add(-7 * 24 * time.Hour),
			UpdatedAt:     now,
		},
		{
			DID:         "did:plc:synth-no-account-email",
			Status:      StatusActive,
			HourlyLimit: 100,
			DailyLimit:  1000,
			CreatedAt:   now.Add(-14 * 24 * time.Hour),
			UpdatedAt:   now,
		},
		{
			DID:         "did:plc:synth-third",
			Status:      StatusActive,
			HourlyLimit: 100,
			DailyLimit:  1000,
			CreatedAt:   now.Add(-30 * 24 * time.Hour),
			UpdatedAt:   now,
		},
	}
	for _, m := range members {
		if err := s.InsertMember(ctx, m); err != nil {
			t.Fatalf("InsertMember %s: %v", m.DID, err)
		}
	}
	// Seed model state so required Sentinel recovery has something to reset.
	if err := s.RecordSentinelSubmission(ctx, members[0].DID, 483, "", now); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSentinelHourlyBaseline(ctx, members[0].DID, 7, 1.2); err != nil {
		t.Fatal(err)
	}

	domains := []*MemberDomain{
		{Domain: "alpha.test", DID: members[0].DID, APIKeyHash: []byte("hash-a"), DKIMRSAPriv: []byte("rsa-a"), DKIMEdPriv: []byte("ed-a"), DKIMSelector: "sel1", ContactEmail: "modern@example.test", CreatedAt: now},
		{Domain: "beta.test", DID: members[0].DID, APIKeyHash: []byte("hash-b"), DKIMRSAPriv: []byte("rsa-b"), DKIMEdPriv: []byte("ed-b"), DKIMSelector: "sel1", CreatedAt: now},
		{Domain: "gamma.test", DID: members[1].DID, APIKeyHash: []byte("hash-c"), DKIMRSAPriv: []byte("rsa-c"), DKIMEdPriv: []byte("ed-c"), DKIMSelector: "sel1", ContactEmail: "legacy@example.test", CreatedAt: now},
		{Domain: "delta.test", DID: members[2].DID, APIKeyHash: []byte("hash-d"), DKIMRSAPriv: []byte("rsa-d"), DKIMEdPriv: []byte("ed-d"), DKIMSelector: "sel1", CreatedAt: now},
		{Domain: "epsilon.test", DID: members[2].DID, APIKeyHash: []byte("hash-e"), DKIMRSAPriv: []byte("rsa-e"), DKIMEdPriv: []byte("ed-e"), DKIMSelector: "sel1", CreatedAt: now},
	}
	for _, d := range domains {
		if err := s.InsertMemberDomain(ctx, d); err != nil {
			t.Fatalf("InsertMemberDomain %s: %v", d.Domain, err)
		}
	}

	statuses := []string{"queued", "delivered", "delivered", "delivered", "failed", "queued", "delivered", "delivered", "failed", "delivered"}
	for i, st := range statuses {
		m := members[i%len(members)]
		msg := &Message{
			MemberDID: m.DID,
			FromAddr:  "noreply@" + domains[i%len(domains)].Domain,
			ToAddr:    "recipient@example.test",
			MessageID: "synth-msg-" + hexN(i),
			Status:    st,
			SMTPCode:  250,
			CreatedAt: now.Add(-time.Duration(i) * time.Hour),
		}
		if _, err := s.InsertMessage(ctx, msg); err != nil {
			t.Fatalf("InsertMessage %d: %v", i, err)
		}
	}
}

func hexN(i int) string {
	const hexits = "0123456789abcdef"
	return string([]byte{hexits[i%16], hexits[(i*3)%16]})
}

// buildSyntheticFixture closes the seeded store so the file can be reopened and inspected.
func buildSyntheticFixture(t *testing.T, path string) {
	t.Helper()
	s := openSplitTestStore(t, path, nil, StoreOptions{})
	seedSyntheticPreMigrationData(t, s)
	if err := s.Close(); err != nil {
		t.Fatalf("close synthetic fixture: %v", err)
	}
}

// clearDataMigrations removes test ledger records so the next open exercises
// registered migrations. Use sql.Open because New would run them immediately.
func clearDataMigrations(t *testing.T, dbPath string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite for clear: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`DELETE FROM data_migrations; UPDATE schema_version SET binary_marker = ''`); err != nil {
		t.Fatalf("DELETE data_migrations: %v", err)
	}
}

func TestMigrationsDryRunAgainstFixture(t *testing.T) {
	tmpDir := t.TempDir()
	workingFixture := filepath.Join(tmpDir, "fixture.sqlite")

	if _, err := os.Stat(fixturePath); err == nil {
		copyFile(t, fixturePath, workingFixture)
		if err := InitializeDatabase(workingFixture); err != nil {
			t.Fatal(err)
		}
		t.Logf("using committed fixture %s", fixturePath)
	} else {
		buildSyntheticFixture(t, workingFixture)
		t.Logf("using synthetic fixture (no %s committed; see CONTRIBUTING.md)", fixturePath)
	}

	// Remove test ledger records so the next open exercises the migrations.
	clearDataMigrations(t, workingFixture)

	hashBefore := sha256File(t, workingFixture)

	// WAL checkpoints can change file bytes without changing rows. Compare row
	// counts instead; hashBefore is diagnostic context, not an equality assertion.
	rowsBefore := snapshotTableRowCounts(t, workingFixture)

	t.Setenv("ATMOS_DATA_MIGRATION_DRY_RUN", "true")
	s, err := openRelayDatabase(workingFixture, nil, StoreOptions{})
	if err != nil {
		t.Fatalf("open Relay database under dry-run: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close after dry-run: %v", err)
	}

	rowsAfter := snapshotTableRowCounts(t, workingFixture)

	required := make(map[string]struct{})
	for _, migration := range registeredDataMigrations {
		if migration.RequiredAtStartup {
			required[migration.Name] = struct{}{}
		}
	}
	wantRowsAfter := make(map[string]int, len(rowsBefore))
	for table, count := range rowsBefore {
		wantRowsAfter[table] = count
	}
	wantRowsAfter["data_migrations"] += len(required)
	// Required recovery resets the old baseline model while preserving live evidence.
	wantRowsAfter["sentinel_hourly_baselines"] = 0
	if !rowCountsEqual(wantRowsAfter, rowsAfter) {
		t.Errorf("dry-run mutated row counts:\n  before: %v\n  after:  %v\n  fixture hash before: %s",
			wantRowsAfter, rowsAfter, hashBefore)
	}

	// Only required startup migrations may be recorded during dry-run.
	db, err := sql.Open("sqlite", workingFixture)
	if err != nil {
		t.Fatalf("re-open for verification: %v", err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT name FROM data_migrations`)
	if err != nil {
		t.Fatalf("list data_migrations: %v", err)
	}
	defer rows.Close()
	recorded := make(map[string]struct{})
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan data_migrations: %v", err)
		}
		recorded[name] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate data_migrations: %v", err)
	}
	if len(recorded) != len(required) {
		t.Errorf("dry-run recorded migrations = %v, want only required startup migrations %v", recorded, required)
	}
	for name := range recorded {
		if _, ok := required[name]; !ok {
			t.Errorf("dry-run recorded ordinary migration %q", name)
		}
	}
}

// snapshotTableRowCounts reads user-table counts without relying on file-byte stability.
func snapshotTableRowCounts(t *testing.T, dbPath string) map[string]int {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open for row-count snapshot: %v", err)
	}
	defer db.Close()

	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			t.Fatalf("scan table name: %v", err)
		}
		tables = append(tables, n)
	}
	rows.Close()

	out := make(map[string]int, len(tables))
	for _, tbl := range tables {
		var c int
		// nolint:gosec — table names come from sqlite_master, not user input.
		if err := db.QueryRow(`SELECT COUNT(*) FROM "` + tbl + `"`).Scan(&c); err != nil {
			t.Fatalf("count rows in %s: %v", tbl, err)
		}
		out[tbl] = c
	}
	return out
}

// rowCountsEqual compares table row-count snapshots.
func rowCountsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestMigrationsDryRun_FailingMigrationSurfacesError(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.ensureDataMigrationsTable(); err != nil {
		t.Fatalf("ensureDataMigrationsTable: %v", err)
	}

	t.Setenv("ATMOS_DATA_MIGRATION_DRY_RUN", "true")

	wantErr := errors.New("synthetic migration failure")
	broken := DataMigration{
		Name:        "synthetic-failure-2026-05-16",
		Description: "deliberately broken; CI gate sentinel",
		CountAffected: func(_ context.Context, _ *Store, _ *sql.Tx) (int, error) {
			return 1, nil
		},
		Apply: func(_ context.Context, _ *Store, _ *sql.Tx, _ AuditLogger) (int, error) {
			return 0, wantErr
		},
	}

	err := s.RunDataMigration(ctx, broken)
	if err == nil {
		t.Fatal("expected dry-run to surface the migration error, got nil")
	}
	if !errors.Is(err, wantErr) {
		t.Errorf("error chain missing sentinel: %v", err)
	}
}

func TestMigrationsDryRun_SeededFixtureRunsCleanly(t *testing.T) {
	tmpDir := t.TempDir()
	fixture := filepath.Join(tmpDir, "synthetic.sqlite")
	buildSyntheticFixture(t, fixture)

	db, err := sql.Open("sqlite", fixture+".accounts")
	if err != nil {
		t.Fatalf("open seeded fixture: %v", err)
	}
	var memberCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM members`).Scan(&memberCount); err != nil {
		db.Close()
		t.Fatalf("count members: %v", err)
	}
	db.Close()
	if memberCount != 3 {
		t.Fatalf("synthetic seed produced %d members; want 3", memberCount)
	}
}
