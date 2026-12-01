// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestMessageCategoryUpgradeV23Schema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.sqlite")
	old := openPreDropFixture(t, path)
	result, err := old.Exec(`DROP INDEX idx_messages_category;
		ALTER TABLE messages DROP COLUMN category;
		INSERT INTO messages (member_did, from_addr, to_addr, message_id, status, created_at)
		VALUES ('did:plc:category-upgrade', 'sender@example.test', 'recipient@example.test', '<preserved@example.test>', 'queued', '')`)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	const did = "did:plc:category-upgrade"
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	s := openSplitTestStore(t, path, nil, StoreOptions{})
	insertCategoryTestMember(t, s, did)
	var n int
	if err = s.db.QueryRow(`SELECT count(*) FROM pragma_table_info('messages') WHERE name='category'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("completed legacy schema bypassed category migration")
	}
	message, err := s.GetMessage(t.Context(), id)
	if err != nil || message == nil {
		t.Fatalf("read migrated message: %v", err)
	}
	if message.Category != "" || message.Status != MsgQueued || message.MessageID != "<preserved@example.test>" {
		t.Fatal("migration changed accepted mail")
	}
	if _, err := s.InsertMessage(t.Context(), &Message{
		MemberDID: "did:plc:category-upgrade", FromAddr: "sender@example.test", ToAddr: "recipient@example.test",
		MessageID: "<new@example.test>", Status: MsgQueued, CreatedAt: time.Now().UTC(), Category: "mfa-otp",
	}); err != nil {
		t.Fatalf("write after upgrade: %v", err)
	}
}
func TestMessageCategoryUpgradeInterruptedBeforeIndex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.sqlite")
	s, err := openRelayDatabase(path, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Column DDL committed, but index creation and completion did not.
	if _, err = s.db.Exec(`DROP INDEX idx_messages_category; UPDATE schema_version SET binary_marker=''`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = openRelayDatabase(path, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var n int
	if err = s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_messages_category'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("interrupted category migration left its index missing")
	}
}

func TestMessageCategoryMigrationRollsBackColumnOnIndexFailure(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// Missing created_at forces the index DDL to fail after column creation.
	if _, err := db.Exec(`CREATE TABLE messages (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	s := &Store{db: db}
	if err := s.migrateMessageCategory(); err == nil {
		t.Fatal("expected index creation failure")
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('messages') WHERE name='category'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("failed index creation committed a partial schema")
	}
}
