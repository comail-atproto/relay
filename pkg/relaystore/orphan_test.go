// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestUpdateMessageStatus_ReturnsErrMessageNotFound pins the orphan
// detection contract: updating a non-existent ID surfaces a typed
// error so the delivery callback can increment the orphan metric
// instead of silently dropping the update (#208).
func TestUpdateMessageStatus_ReturnsErrMessageNotFound(t *testing.T) {
	s := testStore(t)
	err := s.UpdateMessageStatus(context.Background(), 999_999, MsgSent, 250)
	if !errors.Is(err, ErrMessageNotFound) {
		t.Fatalf("expected ErrMessageNotFound, got %v", err)
	}
}

// TestUpdateMessageStatus_ExistingRowReturnsNil — happy path, the
// orphan-detecting code must not break the normal delivery callback.
func TestUpdateMessageStatus_ExistingRowReturnsNil(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.InsertMember(ctx, &Member{
		DID:         "did:plc:orphan",
		Status:      StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	id, err := s.InsertMessage(ctx, &Message{
		MemberDID: "did:plc:orphan", FromAddr: "a@b", ToAddr: "c@d",
		MessageID: "<x@y>", Status: MsgQueued, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}
	if err := s.UpdateMessageStatus(ctx, id, MsgSent, 250); err != nil {
		t.Errorf("update existing row: %v", err)
	}
}

// TestListQueuedMessageIDsOlderThan_FiltersByAgeAndStatus is the
// janitor's contract: returns only rows that are status=queued AND
// older than the cutoff. Excludes recent rows (would race with
// just-Enqueued messages whose spool file is still landing) and
// excludes terminal-state rows.
func TestListQueuedMessageIDsOlderThan_FiltersByAgeAndStatus(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:janitortest", Status: StatusActive, HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	mk := func(status string, age time.Duration) int64 {
		t.Helper()
		id, err := s.InsertMessage(ctx, &Message{
			MemberDID: "did:plc:janitortest", FromAddr: "a@b", ToAddr: "c@d",
			MessageID: "<id@x>", Status: status, CreatedAt: now.Add(-age),
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	oldQueued := mk(MsgQueued, 10*time.Minute) // should appear
	mk(MsgQueued, 30*time.Second)              // too recent — should NOT appear
	mk(MsgSent, 1*time.Hour)                   // wrong status — should NOT appear
	mk(MsgBounced, 1*time.Hour)                // wrong status — should NOT appear
	oldQueued2 := mk(MsgQueued, 1*time.Hour)   // should appear

	ids, err := s.ListQueuedMessageIDsOlderThan(ctx, 5*time.Minute, 100)
	if err != nil {
		t.Fatalf("ListQueuedMessageIDsOlderThan: %v", err)
	}
	got := map[int64]bool{}
	for _, id := range ids {
		got[id] = true
	}
	if !got[oldQueued] || !got[oldQueued2] {
		t.Errorf("missing expected ids; got=%v want both %d and %d", ids, oldQueued, oldQueued2)
	}
	if len(ids) != 2 {
		t.Errorf("returned %d ids, want exactly 2 — recent / non-queued rows leaked through", len(ids))
	}
}

// TestListQueuedMessageIDsOlderThan_RespectsLimit confirms the limit
// is honored so the janitor can bound its work per pass.
func TestListQueuedMessageIDsOlderThan_RespectsLimit(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:janitorlimit", Status: StatusActive, HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-1 * time.Hour)
	for i := 0; i < 7; i++ {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: "did:plc:janitorlimit", FromAddr: "a@b", ToAddr: "c@d",
			MessageID: "<id@x>", Status: MsgQueued, CreatedAt: old,
		}); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := s.ListQueuedMessageIDsOlderThan(ctx, 5*time.Minute, 3)
	if err != nil {
		t.Fatalf("ListQueuedMessageIDsOlderThan: %v", err)
	}
	if len(ids) != 3 {
		t.Errorf("returned %d ids, want 3 (limit)", len(ids))
	}
}
