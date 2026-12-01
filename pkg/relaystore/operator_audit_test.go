// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestOperatorActionAudit(t *testing.T) {
	store := preparedTestStore(t, nil)
	ctx := context.Background()

	// action is required.
	if err := store.RecordOperatorAction(ctx, "did:plc:a", "atproto", "", "tgt", "d"); err == nil {
		t.Error("empty action should error")
	}
	// empty actor is stored as "unknown" (a row is never silently unattributed).
	if err := store.RecordOperatorAction(ctx, "", "", "test.noactor", "tgt", ""); err != nil {
		t.Fatalf("record (empty actor): %v", err)
	}
	// Two real, attributed actions.
	for _, act := range []string{"warming_override.set", "suppression.add"} {
		if err := store.RecordOperatorAction(ctx, "did:plc:scott", "atproto", act, "did:plc:member", "reason"); err != nil {
			t.Fatalf("record %s: %v", act, err)
		}
	}

	rows, err := store.ListOperatorActions(ctx, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want 3", len(rows))
	}
	// Newest first.
	if rows[0].Action != "suppression.add" {
		t.Errorf("rows[0].Action = %q, want suppression.add (newest first)", rows[0].Action)
	}
	if rows[0].Actor != "did:plc:scott" || rows[0].ActorSource != "atproto" {
		t.Errorf("attribution wrong: actor=%q source=%q", rows[0].Actor, rows[0].ActorSource)
	}
	var foundUnknown bool
	for _, row := range rows {
		if row.Action == "test.noactor" && row.Actor == "unknown" {
			foundUnknown = true
		}
	}
	if !foundUnknown {
		t.Error("empty actor should be persisted as 'unknown'")
	}
}

// TestListOperatorActionsPage_KeysetAndFilters pins #1290: keyset pagination
// (id DESC cursor, peek-based hasMore) + server-side actor/action/source filters.
func TestListOperatorActionsPage_KeysetAndFilters(t *testing.T) {
	store := preparedTestStore(t, nil)
	ctx := context.Background()

	seed := []struct{ actor, src, action string }{
		{"did:plc:scott", "atproto", "suppression.add"},
		{"did:plc:scott", "atproto", "suppression.remove"},
		{"op@example.com", "tailscale", "flags.set"},
		{"did:plc:scott", "atproto", "warming_override.set"},
		{"op@example.com", "tailscale", "flags.clear"},
	}
	for _, s := range seed {
		if err := store.RecordOperatorAction(ctx, s.actor, s.src, s.action, "tgt", "d"); err != nil {
			t.Fatalf("record: %v", err)
		}
	}

	// Page 1 (limit 2): newest first + hasMore.
	p1, more, err := store.ListOperatorActionsPage(ctx, OperatorActionFilter{Limit: 2})
	if err != nil {
		t.Fatalf("page1: %v", err)
	}
	if len(p1) != 2 || !more {
		t.Fatalf("page1 len=%d more=%v, want 2,true", len(p1), more)
	}
	if p1[0].Action != "flags.clear" {
		t.Errorf("newest = %q, want flags.clear", p1[0].Action)
	}

	// Page 2 via keyset cursor: strictly older than page1's last row.
	p2, _, err := store.ListOperatorActionsPage(ctx, OperatorActionFilter{Limit: 2, BeforeID: p1[1].ID})
	if err != nil {
		t.Fatalf("page2: %v", err)
	}
	if len(p2) != 2 || p2[0].ID >= p1[1].ID {
		t.Fatalf("page2 must be strictly older than the cursor (len=%d)", len(p2))
	}

	// Filters.
	if got, _, _ := store.ListOperatorActionsPage(ctx, OperatorActionFilter{Actor: "scott"}); len(got) != 3 {
		t.Errorf("actor=scott → %d rows, want 3", len(got))
	}
	if got, _, _ := store.ListOperatorActionsPage(ctx, OperatorActionFilter{Source: "tailscale"}); len(got) != 2 {
		t.Errorf("source=tailscale → %d rows, want 2", len(got))
	}
	if got, _, _ := store.ListOperatorActionsPage(ctx, OperatorActionFilter{Action: "suppression"}); len(got) != 2 {
		t.Errorf("action~suppression → %d rows, want 2", len(got))
	}
}

// TestListOperatorActionsPage_DateRange pins the Since/Until filter (#1313):
// it was untested, yet the audit page exposes a date-range filter.
func TestListOperatorActionsPage_DateRange(t *testing.T) {
	store := preparedTestStore(t, nil)
	ctx := context.Background()

	before := time.Now().UTC()
	if err := store.RecordOperatorAction(ctx, "did:plc:a", "atproto", "act.one", "t", "d"); err != nil {
		t.Fatalf("record: %v", err)
	}

	// Until at/just before the insert excludes it (created_at < Until).
	if got, _, _ := store.ListOperatorActionsPage(ctx, OperatorActionFilter{Until: before}); len(got) != 0 {
		t.Errorf("until=before-insert → %d, want 0", len(got))
	}
	// Since in the past includes it.
	if got, _, _ := store.ListOperatorActionsPage(ctx, OperatorActionFilter{Since: before.Add(-time.Hour)}); len(got) != 1 {
		t.Errorf("since=past → %d, want 1", len(got))
	}
	// Until in the future includes it.
	if got, _, _ := store.ListOperatorActionsPage(ctx, OperatorActionFilter{Until: before.Add(time.Hour)}); len(got) != 1 {
		t.Errorf("until=future → %d, want 1", len(got))
	}
	// Since in the future excludes it.
	if got, _, _ := store.ListOperatorActionsPage(ctx, OperatorActionFilter{Since: before.Add(time.Hour)}); len(got) != 0 {
		t.Errorf("since=future → %d, want 0", len(got))
	}
}
