// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Tests for the alias forward-bounce store glue (chainlink #1100 part
// 4/5, gitea #1428): newAliasBounceRecorder adapts
// relaystore.IncrementAliasBounce into the alias-bounce handler the
// inbound server fires on a verified alias VERP bounce. Record + surface
// only — no auto-disable, no threshold logic. Best-effort posture: store
// errors (e.g. the email_aliases table absent because the flag was
// flipped without a reboot) are logged, never a panic.

import (
	"context"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestAliasBounceRecorder_IncrementsBounceCount(t *testing.T) {
	store := newAliasWiringStore(t)
	ctx := context.Background()

	created, err := relaystoretest.CreateAlias(ctx, store, "did:plc:alice", "shop", "alias.example", "real@inbox.example")
	if err != nil {
		t.Fatalf("CreateAlias: %v", err)
	}

	record := newAliasBounceRecorder(store)
	record(ctx, created.ID)
	record(ctx, created.ID)

	aliases, err := store.ListAliasesByMember(ctx, "did:plc:alice")
	if err != nil {
		t.Fatalf("ListAliasesByMember: %v", err)
	}
	if len(aliases) != 1 {
		t.Fatalf("got %d aliases, want 1", len(aliases))
	}
	if aliases[0].BounceCount != 2 {
		t.Errorf("bounce_count = %d, want 2 (the list API surfaces this; no auto-disable)", aliases[0].BounceCount)
	}
	if !aliases[0].Enabled || aliases[0].Revoked() {
		t.Error("alias was disabled/revoked by bounce recording — auto-disable is explicitly out of scope for part 4/5")
	}

	// Best-effort contract: unknown id is a no-op, never a panic, and
	// never touches existing rows.
	record(ctx, 999999)
	aliases, err = store.ListAliasesByMember(ctx, "did:plc:alice")
	if err != nil {
		t.Fatalf("ListAliasesByMember: %v", err)
	}
	if aliases[0].BounceCount != 2 {
		t.Errorf("unknown-id record changed bounce_count to %d", aliases[0].BounceCount)
	}
}

// TestAliasBounceRecorder_SchemaAbsentFailsSoft: a store built with the
// flag OFF has no email_aliases table; the recorder must swallow the
// error (log only), never panic — same posture as newAliasForwardedTouch.
func TestAliasBounceRecorder_SchemaAbsentFailsSoft(t *testing.T) {
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	defer store.Close()

	record := newAliasBounceRecorder(store)
	record(context.Background(), 1) // must not panic
}
