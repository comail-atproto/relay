// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// TestSendOperatorBatch_RecordsStoreRows verifies that when a store is wired
// into the WarmupSender, SendOperatorBatch inserts one operator_warmup_sends
// row per active seed before enqueueing.
func TestSendOperatorBatch_RecordsStoreRows(t *testing.T) {
	keys, err := GenerateDKIMKeys("teststore20260626")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}

	store, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := store.InsertWarmupSeed(ctx, "seed-a@example.com"); err != nil {
		t.Fatalf("InsertWarmupSeed a: %v", err)
	}
	if err := store.InsertWarmupSeed(ctx, "seed-b@example.com"); err != nil {
		t.Fatalf("InsertWarmupSeed b: %v", err)
	}

	q := NewQueue(func(_ DeliveryResult) {}, QueueConfig{MaxRetries: 1})
	w := NewWarmupSender(WarmupConfig{
		SeedAddresses:      []string{"legacy@example.com"}, // should be ignored when store is wired
		OwnedSenderDomains: []string{"comail.at"},
		OperatorKeys:       keys,
		OperatorDKIMDomain: "comail.at",
		RelayDomain:        "comail.at",
		Queue:              q,
	})
	w.SetStore(store)

	res, err := w.SendOperatorBatch(ctx)
	if err != nil {
		t.Fatalf("SendOperatorBatch: %v", err)
	}
	if res.Sent != 2 {
		t.Fatalf("res.Sent = %d, want 2", res.Sent)
	}

	sends, err := store.ListOperatorWarmupSends(ctx, 10, time.Time{})
	if err != nil {
		t.Fatalf("ListOperatorWarmupSends: %v", err)
	}
	if len(sends) != 2 {
		t.Fatalf("expected 2 stored sends, got %d", len(sends))
	}
	for _, send := range sends {
		if send.Status != relaystore.OpWarmupQueued {
			t.Errorf("send status = %q, want queued", send.Status)
		}
		if send.SenderDomain != "comail.at" {
			t.Errorf("sender domain = %q, want comail.at", send.SenderDomain)
		}
	}
}
