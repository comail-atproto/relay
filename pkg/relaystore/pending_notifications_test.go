// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestEnqueueNotificationRoundTrip(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	id, err := s.EnqueueNotification(ctx, NotificationKindWelcome, "member@example.com", map[string]any{
		"domain": "example.com",
		"did":    "did:plc:abc",
	})
	if err != nil {
		t.Fatalf("EnqueueNotification: %v", err)
	}
	if id == 0 {
		t.Fatalf("expected non-zero id")
	}

	// Claim: should return the row we just inserted.
	now := time.Now().UTC().Unix()
	claimed, err := s.ClaimPendingNotifications(ctx, now, 10)
	if err != nil {
		t.Fatalf("ClaimPendingNotifications: %v", err)
	}
	if len(claimed) != 1 {
		t.Fatalf("expected 1 claimed, got %d", len(claimed))
	}
	got := claimed[0]
	if got.ID != id {
		t.Errorf("ID: want %d got %d", id, got.ID)
	}
	if got.Kind != NotificationKindWelcome {
		t.Errorf("Kind: want %q got %q", NotificationKindWelcome, got.Kind)
	}
	if got.Recipient != "member@example.com" {
		t.Errorf("Recipient: want member@example.com got %q", got.Recipient)
	}
	if got.Payload["domain"] != "example.com" {
		t.Errorf("Payload[domain]: want example.com got %v", got.Payload["domain"])
	}
	if got.Payload["did"] != "did:plc:abc" {
		t.Errorf("Payload[did]: want did:plc:abc got %v", got.Payload["did"])
	}
	if got.Attempts != 0 {
		t.Errorf("Attempts: want 0 got %d", got.Attempts)
	}

	// Mark success — row should be gone afterwards.
	if err := s.MarkNotificationAttempted(ctx, id, true, 0, ""); err != nil {
		t.Fatalf("MarkNotificationAttempted success: %v", err)
	}

	claimed2, err := s.ClaimPendingNotifications(ctx, now, 10)
	if err != nil {
		t.Fatalf("ClaimPendingNotifications after success: %v", err)
	}
	if len(claimed2) != 0 {
		t.Errorf("expected 0 claimed after success, got %d", len(claimed2))
	}

	// GetNotification should return nil (row was deleted).
	n, err := s.GetNotification(ctx, id)
	if err != nil {
		t.Fatalf("GetNotification: %v", err)
	}
	if n != nil {
		t.Errorf("expected nil notification after success, got %+v", n)
	}
}

func TestEnqueueNotificationRetryBackoff(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	id, err := s.EnqueueNotification(ctx, NotificationKindKeyRegenerated, "ops@example.com", map[string]any{
		"domain": "example.com",
	})
	if err != nil {
		t.Fatalf("EnqueueNotification: %v", err)
	}

	now := time.Now().UTC().Unix()
	claimed, err := s.ClaimPendingNotifications(ctx, now, 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("initial claim: err=%v count=%d", err, len(claimed))
	}

	// Simulate a 60-second backoff on failure.
	if err := s.MarkNotificationAttempted(ctx, id, false, 60, "smtp timeout"); err != nil {
		t.Fatalf("MarkNotificationAttempted fail: %v", err)
	}

	// A claim at the same `now` must not see the row (next_attempt_at
	// bumped 60s into the future).
	earlyClaimed, err := s.ClaimPendingNotifications(ctx, now, 10)
	if err != nil {
		t.Fatalf("early claim: %v", err)
	}
	if len(earlyClaimed) != 0 {
		t.Errorf("expected 0 rows inside backoff window, got %d", len(earlyClaimed))
	}

	// A claim 61 seconds later should see the row, with attempts=1 and
	// LastError recorded.
	lateClaimed, err := s.ClaimPendingNotifications(ctx, now+61, 10)
	if err != nil {
		t.Fatalf("late claim: %v", err)
	}
	if len(lateClaimed) != 1 {
		t.Fatalf("expected 1 row after backoff, got %d", len(lateClaimed))
	}
	if lateClaimed[0].Attempts != 1 {
		t.Errorf("Attempts: want 1 got %d", lateClaimed[0].Attempts)
	}
	if lateClaimed[0].LastError != "smtp timeout" {
		t.Errorf("LastError: want 'smtp timeout' got %q", lateClaimed[0].LastError)
	}

	// Second success clears the row.
	if err := s.MarkNotificationAttempted(ctx, id, true, 0, ""); err != nil {
		t.Fatalf("MarkNotificationAttempted success: %v", err)
	}
	after, _ := s.ClaimPendingNotifications(ctx, now+9999, 10)
	if len(after) != 0 {
		t.Errorf("expected 0 after final success, got %d", len(after))
	}
}

func TestEnqueueNotificationDeadLetterAfterTenFails(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	id, err := s.EnqueueNotification(ctx, NotificationKindWelcome, "dead@example.com", nil)
	if err != nil {
		t.Fatalf("EnqueueNotification: %v", err)
	}

	// Fail MaxNotificationAttempts times in a row.
	for i := 0; i < MaxNotificationAttempts; i++ {
		if err := s.MarkNotificationAttempted(ctx, id, false, 0, "persistent failure"); err != nil {
			t.Fatalf("MarkNotificationAttempted iter %d: %v", i, err)
		}
	}

	// Row must now be dead_letter.
	dl, err := s.IsDeadLetter(ctx, id)
	if err != nil {
		t.Fatalf("IsDeadLetter: %v", err)
	}
	if !dl {
		t.Fatalf("expected dead_letter=1 after %d failures", MaxNotificationAttempts)
	}

	// Claim must not return dead-letter rows.
	now := time.Now().UTC().Unix()
	claimed, err := s.ClaimPendingNotifications(ctx, now+9999, 10)
	if err != nil {
		t.Fatalf("claim after dead letter: %v", err)
	}
	if len(claimed) != 0 {
		t.Errorf("expected 0 claimed after dead letter, got %d", len(claimed))
	}

	// ListDeadLetterNotifications must return the row.
	deadList, err := s.ListDeadLetterNotifications(ctx)
	if err != nil {
		t.Fatalf("ListDeadLetterNotifications: %v", err)
	}
	if len(deadList) != 1 {
		t.Fatalf("expected 1 dead-letter row, got %d", len(deadList))
	}
	if deadList[0].ID != id {
		t.Errorf("dead-letter ID: want %d got %d", id, deadList[0].ID)
	}
	if deadList[0].Attempts != MaxNotificationAttempts {
		t.Errorf("dead-letter attempts: want %d got %d", MaxNotificationAttempts, deadList[0].Attempts)
	}
	if deadList[0].LastError != "persistent failure" {
		t.Errorf("dead-letter LastError: want 'persistent failure' got %q", deadList[0].LastError)
	}
}

func TestDeleteDeadLetterNotification(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	// Seed a dead-letter row by failing it to the cap.
	deadID, err := s.EnqueueNotification(ctx, NotificationKindSignupVerification, "dead@example.com", nil)
	if err != nil {
		t.Fatalf("EnqueueNotification dead: %v", err)
	}
	for i := 0; i < MaxNotificationAttempts; i++ {
		if err := s.MarkNotificationAttempted(ctx, deadID, false, 0, "permanent"); err != nil {
			t.Fatalf("fail iter %d: %v", i, err)
		}
	}

	// A live row that must survive any purge attempt.
	liveID, err := s.EnqueueNotification(ctx, NotificationKindWelcome, "live@example.com", nil)
	if err != nil {
		t.Fatalf("EnqueueNotification live: %v", err)
	}

	// Deleting the live row is refused (returns false, no error) because
	// it isn't dead_letter.
	deleted, err := s.DeleteDeadLetterNotification(ctx, liveID)
	if err != nil {
		t.Fatalf("delete live: %v", err)
	}
	if deleted {
		t.Errorf("expected live row to be protected, but it was deleted")
	}
	if n, _ := s.GetNotification(ctx, liveID); n == nil {
		t.Errorf("live row was removed by purge")
	}

	// Deleting an unknown id reports no deletion, no error.
	deleted, err = s.DeleteDeadLetterNotification(ctx, 999999)
	if err != nil {
		t.Fatalf("delete unknown: %v", err)
	}
	if deleted {
		t.Errorf("expected false for unknown id")
	}

	// Deleting the dead-letter row succeeds and removes it.
	deleted, err = s.DeleteDeadLetterNotification(ctx, deadID)
	if err != nil {
		t.Fatalf("delete dead: %v", err)
	}
	if !deleted {
		t.Fatalf("expected dead-letter row to be deleted")
	}
	if n, _ := s.GetNotification(ctx, deadID); n != nil {
		t.Errorf("dead-letter row still present after delete")
	}
	deadList, err := s.ListDeadLetterNotifications(ctx)
	if err != nil {
		t.Fatalf("ListDeadLetterNotifications: %v", err)
	}
	if len(deadList) != 0 {
		t.Errorf("expected 0 dead-letter rows after purge, got %d", len(deadList))
	}

	// Idempotent: a second delete of the same id reports nothing deleted.
	deleted, err = s.DeleteDeadLetterNotification(ctx, deadID)
	if err != nil {
		t.Fatalf("delete dead again: %v", err)
	}
	if deleted {
		t.Errorf("expected false on second delete of same id")
	}
}

func TestEnqueueNotificationPayloadRoundTrip(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	payload := map[string]any{
		"domain":       "example.com",
		"retry_count":  float64(3), // JSON numbers unmarshal as float64
		"force":        true,
		"tags":         []any{"a", "b"},
		"nested":       map[string]any{"k": "v"},
		"retrievalURL": "https://atmos.email/recovery/xyz",
	}
	id, err := s.EnqueueNotification(ctx, NotificationKindKeyRegenerated, "ops@example.com", payload)
	if err != nil {
		t.Fatalf("EnqueueNotification: %v", err)
	}

	now := time.Now().UTC().Unix()
	claimed, err := s.ClaimPendingNotifications(ctx, now, 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim: err=%v count=%d", err, len(claimed))
	}
	got := claimed[0]
	if got.ID != id {
		t.Fatalf("ID mismatch")
	}
	for key, want := range payload {
		if got := got.Payload[key]; !deepEqualValue(got, want) {
			t.Errorf("Payload[%s]: want %v (%T) got %v (%T)", key, want, want, got, got)
		}
	}
}

func TestEnqueueNotificationRejectsEmptyArgs(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	if _, err := s.EnqueueNotification(ctx, "", "r@example.com", nil); err == nil {
		t.Errorf("expected error for empty kind, got nil")
	}
	if _, err := s.EnqueueNotification(ctx, NotificationKindWelcome, "", nil); err == nil {
		t.Errorf("expected error for empty recipient, got nil")
	}
}

func TestClaimPendingNotificationsLimit(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		_, err := s.EnqueueNotification(ctx, NotificationKindWelcome, "r@example.com", map[string]any{"i": i})
		if err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	now := time.Now().UTC().Unix()
	claimed, err := s.ClaimPendingNotifications(ctx, now, 3)
	if err != nil {
		t.Fatalf("ClaimPendingNotifications: %v", err)
	}
	if len(claimed) != 3 {
		t.Errorf("expected 3 with limit=3, got %d", len(claimed))
	}
}

func deepEqualValue(a, b any) bool {
	switch av := a.(type) {
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !deepEqualValue(av[i], bv[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k := range av {
			if !deepEqualValue(av[k], bv[k]) {
				return false
			}
		}
		return true
	default:
		return a == b
	}
}

func TestRedriveDeadLetterNotification(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	// Seed a dead-letter row by failing it to the cap.
	deadID, err := s.EnqueueNotification(ctx, NotificationKindWelcome, "revive@example.com", map[string]any{"domain": "revive.example.com"})
	if err != nil {
		t.Fatalf("EnqueueNotification dead: %v", err)
	}
	for i := 0; i < MaxNotificationAttempts; i++ {
		if err := s.MarkNotificationAttempted(ctx, deadID, false, 0, "tls: handshake broke"); err != nil {
			t.Fatalf("fail iter %d: %v", i, err)
		}
	}

	// A live row must be refused (false, no error) — re-drive can only
	// touch rows the worker has given up on.
	liveID, err := s.EnqueueNotification(ctx, NotificationKindWelcome, "live@example.com", nil)
	if err != nil {
		t.Fatalf("EnqueueNotification live: %v", err)
	}
	redriven, err := s.RedriveDeadLetterNotification(ctx, liveID)
	if err != nil {
		t.Fatalf("redrive live: %v", err)
	}
	if redriven {
		t.Errorf("expected live row to be refused")
	}

	// Unknown id: false, no error.
	redriven, err = s.RedriveDeadLetterNotification(ctx, 999999)
	if err != nil {
		t.Fatalf("redrive unknown: %v", err)
	}
	if redriven {
		t.Errorf("expected false for unknown id")
	}

	// Re-driving the dead row succeeds.
	before := time.Now().UTC()
	redriven, err = s.RedriveDeadLetterNotification(ctx, deadID)
	if err != nil {
		t.Fatalf("redrive dead: %v", err)
	}
	if !redriven {
		t.Fatalf("expected dead-letter row to be re-driven")
	}

	// Row is live again: attempts reset, immediately claimable, history kept.
	n, err := s.GetNotification(ctx, deadID)
	if err != nil || n == nil {
		t.Fatalf("GetNotification after redrive: n=%v err=%v", n, err)
	}
	if n.Attempts != 0 {
		t.Errorf("Attempts after redrive = %d, want 0", n.Attempts)
	}
	if n.LastError != "tls: handshake broke" {
		t.Errorf("LastError after redrive = %q, want preserved failure", n.LastError)
	}
	if n.NextAttemptAt.After(before.Add(2 * time.Second)) {
		t.Errorf("NextAttemptAt = %v, want <= now (immediately claimable)", n.NextAttemptAt)
	}
	deadList, err := s.ListDeadLetterNotifications(ctx)
	if err != nil {
		t.Fatalf("ListDeadLetterNotifications: %v", err)
	}
	if len(deadList) != 0 {
		t.Errorf("expected 0 dead-letter rows after redrive, got %d", len(deadList))
	}
	claimable, err := s.ClaimPendingNotifications(ctx, time.Now().Unix(), 10)
	if err != nil {
		t.Fatalf("ClaimPendingNotifications: %v", err)
	}
	var found bool
	for _, c := range claimable {
		if c.ID == deadID {
			found = true
		}
	}
	if !found {
		t.Errorf("re-driven row %d not claimable by the worker", deadID)
	}

	// Idempotent-ish: a second redrive reports false (row is live now).
	redriven, err = s.RedriveDeadLetterNotification(ctx, deadID)
	if err != nil {
		t.Fatalf("redrive again: %v", err)
	}
	if redriven {
		t.Errorf("expected false on redrive of already-live row")
	}
}
