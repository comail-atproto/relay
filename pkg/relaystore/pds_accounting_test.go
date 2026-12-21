// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestPDSAccountingReusesChargesAndFailsClosedAfterLoss(t *testing.T) {
	store := testStoreWithPIIKey(t)
	ctx := t.Context()
	actor := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	insertTestMemberWithDomain(t, store, actor, "sender.example.test")
	recipients := []string{"bob@example.test"}
	rows, err := store.PreparePDSAccounting(ctx, actor, "operation", 1, recipients)
	if err != nil || len(rows) != 1 || rows[0].State != "uncharged" {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	if count, err := store.CheckAndIncrementPDSSendRates(ctx, actor, "sender.example.test", "operation", recipients, 100, 100, 100, 100, time.Now()); err != nil || count != 1 {
		t.Fatalf("first charge=%d error=%v", count, err)
	}
	if count, err := store.CheckAndIncrementPDSSendRates(ctx, actor, "sender.example.test", "operation", recipients, 100, 100, 100, 100, time.Now()); err != nil || count != 0 {
		t.Fatalf("repeated charge=%d error=%v", count, err)
	}
	rows, err = store.PreparePDSAccounting(ctx, actor, "operation", 2, recipients)
	if err != nil || rows[0].State != "charged" {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	fresh := testStoreWithPIIKey(t)
	if _, err := fresh.PreparePDSAccounting(ctx, actor, "operation", 2, recipients); err == nil {
		t.Fatal("missing recovery metadata accepted")
	}
}

func TestDeleteRejectedMessageReleasesPDSBindingAndKeepsDeliveredRows(t *testing.T) {
	store := testStoreWithPIIKey(t)
	ctx := t.Context()
	actor := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	insertTestMemberWithDomain(t, store, actor, "sender.example.test")
	recipients := []string{"bob@example.test"}
	if _, err := store.PreparePDSAccounting(ctx, actor, "operation", 1, recipients); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckAndIncrementPDSSendRates(ctx, actor, "sender.example.test", "operation", recipients, 100, 100, 100, 100, time.Now()); err != nil {
		t.Fatal(err)
	}
	id, err := store.InsertPDSMessageWithBounceRoute(ctx, &Message{MemberDID: actor, FromAddr: "alice@sender.example.test", ToAddr: recipients[0], Status: MsgQueued, CreatedAt: time.Now()}, 0, "operation")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteRejectedMessage(ctx, id); err != nil {
		t.Fatal(err)
	}
	if msg, err := store.GetMessage(ctx, id); err != nil || msg != nil {
		t.Fatalf("rejected message remains: %+v %v", msg, err)
	}
	// The charged recipient keeps its idempotency record, but the removed row
	// must not look persisted on a retry.
	rows, err := store.PreparePDSAccounting(ctx, actor, "operation", 2, recipients)
	if err != nil || len(rows) != 1 || rows[0].State != "charged" || rows[0].MessageID != 0 {
		t.Fatalf("accounting after rejection = %+v, %v", rows, err)
	}
	// Only queued rows are rejected submissions; delivered history stays.
	sentID, err := store.InsertMessage(ctx, &Message{MemberDID: actor, FromAddr: "alice@sender.example.test", ToAddr: "bob@example.test", MessageID: "<sent@test>", Status: MsgSent, CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteRejectedMessage(ctx, sentID); err != nil {
		t.Fatal(err)
	}
	if msg, err := store.GetMessage(ctx, sentID); err != nil || msg == nil {
		t.Fatalf("delivered row removed: %+v %v", msg, err)
	}
}

func TestPDSAccountingKeepsBodyFreeMessageOutOfSpoolJanitor(t *testing.T) {
	store := testStoreWithPIIKey(t)
	ctx := t.Context()
	actor := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	insertTestMemberWithDomain(t, store, actor, "sender.example.test")
	recipients := []string{"bob@example.test"}
	if _, err := store.PreparePDSAccounting(ctx, actor, "operation", 1, recipients); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckAndIncrementPDSSendRates(ctx, actor, "sender.example.test", "operation", recipients, 100, 100, 100, 100, time.Now()); err != nil {
		t.Fatal(err)
	}
	id, err := store.InsertPDSMessageWithBounceRoute(ctx, &Message{MemberDID: actor, FromAddr: "alice@sender.example.test", ToAddr: recipients[0], Status: MsgQueued, CreatedAt: time.Now().Add(-time.Hour)}, 0, "operation")
	if err != nil {
		t.Fatal(err)
	}
	ids, err := store.ListQueuedMessageIDsOlderThan(ctx, 5*time.Minute, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, got := range ids {
		if got == id {
			t.Fatal("body-free PDS message was treated as a missing spool")
		}
	}
}

func TestPDSAccountingBoundsRecipientBatch(t *testing.T) {
	store := testStoreWithPIIKey(t)
	recipients := make([]string, 101)
	for i := range recipients {
		recipients[i] = fmt.Sprintf("recipient-%d@example.test", i)
	}
	rows, err := store.PreparePDSAccounting(t.Context(), "did:plc:accounting", "bounded-batch", 1, recipients[:100])
	if err != nil || len(rows) != 100 {
		t.Fatalf("maximum batch returned %d rows: %v", len(rows), err)
	}
	for _, batch := range [][]string{nil, recipients} {
		rows, err := store.PreparePDSAccounting(t.Context(), "did:plc:accounting", "invalid-batch", 1, batch)
		if !errors.Is(err, ErrPDSAccountingUnavailable) || len(rows) != 0 {
			t.Errorf("batch of %d returned %d rows: %v", len(batch), len(rows), err)
		}
	}
}

func TestPDSLocalTargetKeepsTheFirstMailbox(t *testing.T) {
	store := preparedTestStore(t, testKey(t))
	ctx := t.Context()
	actor := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	if target, err := store.PDSLocalTarget(ctx, actor, "operation", "bob@comail.at"); err != nil || target != "" {
		t.Fatalf("unsent recipient = %q, %v", target, err)
	}
	for _, target := range []string{"first", "second"} {
		if pinned, err := store.PinPDSLocalTarget(ctx, actor, "operation", "bob@comail.at", target); err != nil || pinned != "first" {
			t.Fatalf("pin %q = %q, %v; want the first mailbox", target, pinned, err)
		}
	}
	if target, err := store.PDSLocalTarget(ctx, actor, "other operation", "bob@comail.at"); err != nil || target != "" {
		t.Fatalf("another send = %q, %v", target, err)
	}
	if _, err := store.PinPDSLocalTarget(ctx, actor, "operation", "carol@comail.at", ""); err == nil {
		t.Fatal("empty mailbox binding saved")
	}
}

func TestCompletedSchemaMigrationAddsAdditiveMailTablesAndColumns(t *testing.T) {
	dbPath := t.TempDir() + "/relay.db"
	key := testKey(t)
	store := openSplitTestStore(t, dbPath, key, StoreOptions{})

	// Simulate an existing deployment database where CurrentSchemaVersion was
	// already marked complete before later additive tables and columns existed.
	if _, err := store.db.Exec(`
		DROP TABLE pds_local_delivery_targets;
		ALTER TABLE sentinel_profiles DROP COLUMN window_suppression_bypasses;
	`); err != nil {
		t.Fatalf("prepare completed-schema state: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close initial store: %v", err)
	}

	reopened, err := NewWithOptions(dbPath, key, StoreOptions{
		AccountsDatabasePath: dbPath + ".accounts",
	})
	if err != nil {
		t.Fatalf("reopen completed-schema store: %v", err)
	}
	defer reopened.Close()

	actor := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	target, err := reopened.PDSLocalTarget(t.Context(), actor, "op-1", "bob@comail.at")
	if err != nil || target != "" {
		t.Fatalf("PDSLocalTarget after completed-schema reopen = (%q, %v), want (\"\", nil)", target, err)
	}
	if _, err := reopened.GetSentinelProfile(t.Context(), actor); !errors.Is(err, ErrSentinelProfileNotFound) {
		t.Fatalf("GetSentinelProfile after completed-schema reopen = %v, want ErrSentinelProfileNotFound", err)
	}
}
