// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestEnqueueRevocationFresh(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	const did = "did:plc:abc"
	if err := s.EnqueueRevocation(ctx, did, "admin_delete"); err != nil {
		t.Fatalf("EnqueueRevocation: %v", err)
	}

	due, err := s.DueRevocations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("DueRevocations: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("DueRevocations: want 1 row, got %d", len(due))
	}
	got := due[0]
	if got.DID != did {
		t.Errorf("DID: want %q got %q", did, got.DID)
	}
	if got.Reason != "admin_delete" {
		t.Errorf("Reason: want admin_delete got %q", got.Reason)
	}
	if got.AttemptCount != 0 {
		t.Errorf("AttemptCount: want 0 got %d", got.AttemptCount)
	}
	if !got.NextAttemptAt.IsZero() {
		t.Errorf("NextAttemptAt: want zero (due now sentinel), got %v", got.NextAttemptAt)
	}
	if got.CreatedAt.IsZero() {
		t.Errorf("CreatedAt: want non-zero")
	}
}

func TestEnqueueRevocationIdempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	const did = "did:plc:abc"
	if err := s.EnqueueRevocation(ctx, did, "admin_delete"); err != nil {
		t.Fatalf("EnqueueRevocation #1: %v", err)
	}

	// Simulate a prior failure: advance the row to 3 attempts + future
	// next_attempt_at.
	future := time.Now().UTC().Add(15 * time.Minute)
	if err := s.RecordRevocationFailure(ctx, did, 3, future, "labeler 500"); err != nil {
		t.Fatalf("RecordRevocationFailure: %v", err)
	}

	// Confirm the row is NOT due.
	due, err := s.DueRevocations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("DueRevocations mid: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("DueRevocations mid: want 0, got %d", len(due))
	}

	// Re-enqueue with a different reason; must replace + bump to due now.
	if err := s.EnqueueRevocation(ctx, did, "gdpr-erasure"); err != nil {
		t.Fatalf("EnqueueRevocation #2: %v", err)
	}

	due, err = s.DueRevocations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("DueRevocations after re-enqueue: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("DueRevocations after re-enqueue: want 1, got %d", len(due))
	}
	got := due[0]
	if got.AttemptCount != 0 {
		t.Errorf("AttemptCount after re-enqueue: want 0 (reset), got %d", got.AttemptCount)
	}
	if !got.NextAttemptAt.IsZero() {
		t.Errorf("NextAttemptAt after re-enqueue: want zero (due now), got %v", got.NextAttemptAt)
	}
	if got.Reason != "gdpr-erasure" {
		t.Errorf("Reason: want gdpr-erasure (latest), got %q", got.Reason)
	}
	if got.LastError != "" {
		t.Errorf("LastError after re-enqueue: want cleared, got %q", got.LastError)
	}
}

func TestDueRevocationsSemantics(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)

	// Row 1: due now (empty sentinel).
	if err := s.EnqueueRevocation(ctx, "did:plc:due-empty", "r"); err != nil {
		t.Fatalf("enqueue 1: %v", err)
	}
	// Row 2: explicit past timestamp.
	if err := s.EnqueueRevocation(ctx, "did:plc:due-past", "r"); err != nil {
		t.Fatalf("enqueue 2: %v", err)
	}
	if err := s.RecordRevocationFailure(ctx, "did:plc:due-past", 1, now.Add(-time.Minute), "x"); err != nil {
		t.Fatalf("set past: %v", err)
	}
	// Row 3: future timestamp.
	if err := s.EnqueueRevocation(ctx, "did:plc:future", "r"); err != nil {
		t.Fatalf("enqueue 3: %v", err)
	}
	if err := s.RecordRevocationFailure(ctx, "did:plc:future", 1, now.Add(time.Hour), "x"); err != nil {
		t.Fatalf("set future: %v", err)
	}

	due, err := s.DueRevocations(ctx, now)
	if err != nil {
		t.Fatalf("DueRevocations: %v", err)
	}
	if len(due) != 2 {
		t.Fatalf("DueRevocations: want 2 (empty + past), got %d", len(due))
	}
	seen := make(map[string]bool)
	for _, r := range due {
		seen[r.DID] = true
	}
	if !seen["did:plc:due-empty"] {
		t.Errorf("missing did:plc:due-empty")
	}
	if !seen["did:plc:due-past"] {
		t.Errorf("missing did:plc:due-past")
	}
	if seen["did:plc:future"] {
		t.Errorf("did:plc:future should be excluded")
	}
}

func TestRecordRevocationFailure(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	const did = "did:plc:abc"
	if err := s.EnqueueRevocation(ctx, did, "admin_delete"); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	next := time.Date(2026, 5, 27, 13, 0, 0, 0, time.UTC)
	if err := s.RecordRevocationFailure(ctx, did, 2, next, "labeler 503"); err != nil {
		t.Fatalf("RecordRevocationFailure: %v", err)
	}

	// Query at next+1s so the row is due.
	due, err := s.DueRevocations(ctx, next.Add(time.Second))
	if err != nil {
		t.Fatalf("DueRevocations: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("want 1 due row, got %d", len(due))
	}
	got := due[0]
	if got.AttemptCount != 2 {
		t.Errorf("AttemptCount: want 2 got %d", got.AttemptCount)
	}
	if !got.NextAttemptAt.Equal(next) {
		t.Errorf("NextAttemptAt: want %v got %v", next, got.NextAttemptAt)
	}
	if got.LastError != "labeler 503" {
		t.Errorf("LastError: want %q got %q", "labeler 503", got.LastError)
	}
	if got.Reason != "admin_delete" {
		t.Errorf("Reason changed: want admin_delete got %q", got.Reason)
	}
}

func TestDeleteRevocation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	if err := s.EnqueueRevocation(ctx, "did:plc:a", "r"); err != nil {
		t.Fatalf("enqueue a: %v", err)
	}
	if err := s.EnqueueRevocation(ctx, "did:plc:b", "r"); err != nil {
		t.Fatalf("enqueue b: %v", err)
	}
	if err := s.DeleteRevocation(ctx, "did:plc:a"); err != nil {
		t.Fatalf("DeleteRevocation: %v", err)
	}

	due, err := s.DueRevocations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("DueRevocations: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("want 1 remaining, got %d", len(due))
	}
	if due[0].DID != "did:plc:b" {
		t.Errorf("remaining DID: want did:plc:b got %q", due[0].DID)
	}
}

func TestCountPendingRevocations(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	// Empty store: zeros, no error.
	count, oldest, err := s.CountPendingRevocations(ctx)
	if err != nil {
		t.Fatalf("CountPendingRevocations empty: %v", err)
	}
	if count != 0 || oldest != 0 {
		t.Errorf("empty: want (0,0), got (%d,%d)", count, oldest)
	}

	// Inject two rows with crafted created_at via direct exec so the
	// oldest-age calc is deterministic.
	now := time.Now().UTC()
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO pending_revocations(did, reason, attempt_count, next_attempt_at, last_error, created_at)
		 VALUES (?, ?, 0, '', '', ?)`,
		"did:plc:old", "r", formatTime(now.Add(-2*time.Hour)),
	); err != nil {
		t.Fatalf("insert old: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO pending_revocations(did, reason, attempt_count, next_attempt_at, last_error, created_at)
		 VALUES (?, ?, 0, '', '', ?)`,
		"did:plc:new", "r", formatTime(now.Add(-30*time.Minute)),
	); err != nil {
		t.Fatalf("insert new: %v", err)
	}

	count, oldest, err = s.CountPendingRevocations(ctx)
	if err != nil {
		t.Fatalf("CountPendingRevocations: %v", err)
	}
	if count != 2 {
		t.Errorf("count: want 2 got %d", count)
	}
	// Oldest is ~2h old; tolerate clock drift in test.
	if oldest < int64(2*time.Hour/time.Second)-5 {
		t.Errorf("oldest_age: want ~%d, got %d", int64(2*time.Hour/time.Second), oldest)
	}
}

func TestPendingRevocationsSchemaIdempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	if err := s.EnqueueRevocation(ctx, "did:plc:abc", "r"); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	// Re-run migration explicitly — must be a no-op.
	if err := s.migratePendingRevocations(); err != nil {
		t.Fatalf("re-migrate: %v", err)
	}

	due, err := s.DueRevocations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("DueRevocations post-remigrate: %v", err)
	}
	if len(due) != 1 {
		t.Errorf("row count after re-migrate: want 1, got %d", len(due))
	}
}
