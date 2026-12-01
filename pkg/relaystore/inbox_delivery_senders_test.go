// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestInboxDeliverySenderIsSeparateFromRelayMembership(t *testing.T) {
	store := testStoreWithPIIKey(t)
	ctx := t.Context()
	const owner = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	insertTestMemberWithDomain(t, store, owner, "comail.at")
	if err := store.EnableInboxDeliverySenders(ctx); err != nil {
		t.Fatal(err)
	}
	const member = "did:plc:dddddddddddddddddddddddd"
	if err := store.InsertMember(ctx, &Member{DID: member, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InsertMessage(ctx, &Message{MemberDID: member, Status: MsgQueued}); err != nil {
		t.Fatalf("new member delivery: %v", err)
	}
	for _, did := range []string{"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "did:plc:cccccccccccccccccccccccc"} {
		if _, err := store.InboxDeliverySender(ctx, did); err != nil {
			t.Fatal(err)
		}
		if _, err := store.InsertMessage(ctx, &Message{MemberDID: did, FromAddr: "alice@comail.at", ToAddr: "recipient@example.test", Status: MsgQueued, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := store.RecordSentinelSubmission(ctx, did, 1, "fingerprint", time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := store.SetMemberMailHold(ctx, did, MailHoldSentinel, "sentinel:red:test"); err != nil {
			t.Fatal(err)
		}
		if err := store.CheckInboxDeliverySender(ctx, did); !errors.Is(err, ErrInboxSenderSuspended) {
			t.Fatalf("mail hold did not block Inbox delivery: %v", err)
		}
		if member, err := store.GetMember(ctx, did); err != nil || member != nil {
			t.Fatalf("mailbox enrolled as member: %v, %v", member, err)
		}
		rows, err := store.ListSentEmailsForMember(ctx, did, SentEmailsFilter{}, 20, 0)
		if err != nil || len(rows) != 1 || rows[0].MemberDID != did {
			t.Fatalf("sender history length=%d, err=%v", len(rows), err)
		}
	}
	rows, err := store.ListSentEmailsForMember(ctx, owner, SentEmailsFilter{}, 20, 0)
	if err != nil || len(rows) != 0 {
		t.Fatalf("signing domain owner saw mailbox history: %d, %v", len(rows), err)
	}
}

func TestInboxDeliveryMigrationRecovery(t *testing.T) {
	ctx := t.Context()
	key := PIIKey(bytes.Repeat([]byte{7}, 32))
	dir := t.TempDir()
	path, backup := filepath.Join(dir, "live.sqlite"), filepath.Join(dir, "backup.sqlite")
	s := openSplitTestStore(t, path, key, StoreOptions{})
	defer s.Close()
	const owner = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	insertTestMemberWithDomain(t, s, owner, "comail.at")
	message := &Message{MemberDID: owner, FromAddr: "alice@comail.at", ToAddr: "first@example.test", Status: MsgQueued, CreatedAt: time.Now().UTC()}
	id, err := s.InsertMessage(ctx, message)
	if err != nil {
		t.Fatal(err)
	}
	discarded, err := s.InsertMessage(ctx, message)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("DELETE FROM messages WHERE id=?", discarded); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertFeedbackEvent(ctx, &FeedbackEvent{MemberDID: owner, Recipient: message.ToAddr, EventType: "bounce_soft", MessageID: "<prior@example.test>", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSentinelSubmission(ctx, owner, 1, "fixture", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("VACUUM INTO ?", backup); err != nil {
		t.Fatal(err)
	}
	// Force the last rebuild to fail after the previous eight have copied their rows.
	if _, err := s.db.Exec("CREATE TABLE before_inbox_sentinel_hourly_baselines(marker INTEGER)"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableInboxDeliverySenders(ctx); err == nil {
		t.Fatal("migration accepted a conflicting table")
	}
	check := func(s *Store, parent string, wantVersion int) {
		t.Helper()
		for _, table := range deliverySenderTables {
			var found int
			if err := s.db.QueryRow(`SELECT count(*) FROM pragma_foreign_key_list(?) WHERE "from"=? AND (?='' OR "table"=?)`, table.table, table.col, parent, parent).Scan(&found); err != nil || (found == 1) != (parent != "") {
				t.Fatalf("%s parent %s: found=%d, err=%v", table.table, parent, found, err)
			}
		}
		version, err := s.SchemaVersion()
		if err != nil || version != wantVersion {
			t.Fatalf("schema version %d, %v", version, err)
		}
		saved, err := s.GetMessage(ctx, id)
		if err != nil || saved.MemberDID != owner || saved.ToAddr != message.ToAddr {
			t.Fatalf("delivery record changed: %v", err)
		}
		for _, table := range []string{"feedback_events", "sentinel_window_fingerprints"} {
			var rows int
			if err := s.db.QueryRow("SELECT count(*) FROM "+table+" WHERE member_did=?", owner).Scan(&rows); err != nil || rows != 1 {
				t.Fatalf("%s persisted rows=%d, err=%v", table, rows, err)
			}
		}
		var fk, broken int
		if err := s.db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
			t.Fatalf("foreign keys disabled: %v", err)
		}
		if err := s.db.QueryRow("SELECT count(*) FROM pragma_foreign_key_check").Scan(&broken); err != nil || broken != 0 {
			t.Fatalf("broken foreign keys=%d, err=%v", broken, err)
		}
	}
	check(s, "", CurrentSchemaVersion)
	if _, err := s.db.Exec("DROP TABLE before_inbox_sentinel_hourly_baselines"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.EnableInboxDeliverySenders(ctx); err != nil {
			t.Fatal(err)
		}
		check(s, "delivery_senders", CurrentSchemaVersion)
	}
	next, err := s.InsertMessage(ctx, message)
	if err != nil || next <= discarded {
		t.Fatalf("reused message ID %d after %d, err=%v", next, discarded, err)
	}
	if err := s.UpdateMessageStatus(ctx, id, MsgSent, 250); err != nil {
		t.Fatal(err)
	}
	var sent int
	if err := s.db.QueryRow("SELECT value FROM lifetime_counters WHERE name='messages_sent_total'").Scan(&sent); err != nil || sent != 1 {
		t.Fatalf("sent trigger total=%d, err=%v", sent, err)
	}
	reopened := openSplitTestStore(t, path, key, StoreOptions{})
	defer reopened.Close()
	check(reopened, "delivery_senders", CurrentSchemaVersion)
	if !reopened.InboxDeliverySendersEnabled() {
		t.Fatal("Inbox delivery was disabled after reopening")
	}
	if bound, err := openRelayDatabase(path, key, StoreOptions{PIIMode: PIIModeStrict}); err == nil {
		bound.Close()
		t.Fatal("hosted activation enabled bound private-field mode")
	}
	restored, err := openRelayDatabase(backup, key, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	check(restored, "", CurrentSchemaVersion)
	if restored.InboxDeliverySendersEnabled() {
		t.Fatal("opening a database without Inbox delivery activated it")
	}
}
