// SPDX-License-Identifier: AGPL-3.0-or-later

package relaytestdb

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestFixturesStayIsolatedAndKeepForeignKeys(t *testing.T) {
	for name, open := range map[string]func(string) (*sql.DB, error){
		"accounts": OpenAccounts,
		"legacy":   OpenLegacyAccountSource,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			one, err := open(filepath.Join(dir, "one.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer one.Close()
			if _, err := one.Exec("INSERT INTO consumed_console_tickets (jti, expires_at) VALUES ('fixture', 1)"); err != nil {
				t.Fatal(err)
			}
			two, err := open(filepath.Join(dir, "two.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer two.Close()
			var rows, foreignKeys int
			if err := two.QueryRow("SELECT count(*) FROM consumed_console_tickets").Scan(&rows); err != nil {
				t.Fatal(err)
			}
			if rows != 0 {
				t.Fatalf("second fixture contains %d tickets", rows)
			}
			if err := two.QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
				t.Fatal(err)
			}
			if foreignKeys != 1 {
				t.Fatal("foreign keys are disabled")
			}
		})
	}
}

func TestCreateFixtureRollsBackInvalidSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.sqlite")
	db, err := createFixture(path, "CREATE TABLE partial (id INTEGER); INSERT INTO missing VALUES (1);")
	if err == nil {
		_ = db.Close()
		t.Fatal("invalid schema succeeded")
	}
	db, err = openFixture(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var tables int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type='table'").Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Fatalf("failed fixture left %d tables", tables)
	}
}

func BenchmarkOpenAccounts(b *testing.B) {
	dir := b.TempDir()
	for b.Loop() {
		b.StopTimer()
		path := filepath.Join(dir, "accounts.sqlite")
		b.StartTimer()
		db, err := OpenAccounts(path)
		if err != nil {
			b.Fatal(err)
		}
		if err := db.Close(); err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		if err := os.Remove(path); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
	}
}
