// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"path/filepath"
	"testing"
)

// Existing warming-send tables may lack kind. Add the column before creating
// its index; reversing that order prevents the store from opening.
func TestMigrateWarmupTables_ExistingPreKindInstall(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "warmup-prekind.db")

	// Seed the older table shape without subject, kind, or sender_did.
	seed := openPreDropFixture(t, dsn)
	if _, err := seed.Exec(`
		DROP TABLE operator_warmup_sends;
		CREATE TABLE operator_warmup_sends (
			id               INTEGER PRIMARY KEY AUTOINCREMENT,
			message_id       TEXT NOT NULL UNIQUE,
			recipient        TEXT NOT NULL,
			recipient_domain TEXT NOT NULL,
			sender_domain    TEXT NOT NULL,
			from_addr        TEXT NOT NULL,
			status           TEXT NOT NULL DEFAULT 'queued',
			smtp_code        INTEGER NOT NULL DEFAULT 0,
			error            TEXT NOT NULL DEFAULT '',
			created_at       TEXT NOT NULL,
			delivered_at     TEXT NOT NULL DEFAULT ''
		)
	`); err != nil {
		t.Fatalf("seed pre-#1356 table: %v", err)
	}
	// Include a row to verify the new column receives its default.
	if _, err := seed.Exec(`INSERT INTO operator_warmup_sends
		(message_id, recipient, recipient_domain, sender_domain, from_addr, created_at)
		VALUES ('m1', 'a@b.com', 'b.com', 'comail.at', 'x@comail.at', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed pre-existing row: %v", err)
	}
	if err := seed.Close(); err != nil {
		t.Fatalf("close seed db: %v", err)
	}

	s, err := openRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatalf("New on a pre-#1356 operator_warmup_sends db failed — this is the crash-loop regression: %v", err)
	}
	defer s.Close()

	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('operator_warmup_sends') WHERE name = 'kind'`).Scan(&n); err != nil {
		t.Fatalf("check kind column: %v", err)
	}
	if n != 1 {
		t.Errorf("kind column was not backfilled (pragma count=%d, want 1)", n)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_operator_warmup_sends_kind'`).Scan(&n); err != nil {
		t.Fatalf("check kind index: %v", err)
	}
	if n != 1 {
		t.Errorf("idx_operator_warmup_sends_kind was not created (count=%d, want 1)", n)
	}

	var kind string
	if err := s.db.QueryRow(`SELECT kind FROM operator_warmup_sends WHERE message_id = 'm1'`).Scan(&kind); err != nil {
		t.Fatalf("read backfilled row: %v", err)
	}
	if kind != "shared_platform" {
		t.Errorf("pre-existing row kind = %q, want the default 'shared_platform'", kind)
	}
}
