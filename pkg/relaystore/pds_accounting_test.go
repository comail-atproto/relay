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
	id, err := store.InsertMessage(ctx, &Message{MemberDID: actor, FromAddr: "alice@sender.example.test", ToAddr: recipients[0], Status: MsgQueued, CreatedAt: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BindPDSMessage(ctx, actor, "operation", recipients[0], id); err != nil {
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
