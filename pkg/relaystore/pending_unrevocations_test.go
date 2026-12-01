// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestEnqueueUnrevocationFresh(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	const did = "did:plc:abc"
	if err := s.EnqueueUnrevocation(ctx, did, "reenroll"); err != nil {
		t.Fatalf("EnqueueUnrevocation: %v", err)
	}

	due, err := s.DueUnrevocations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("DueUnrevocations: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("DueUnrevocations: want 1 row, got %d", len(due))
	}
	got := due[0]
	if got.DID != did {
		t.Errorf("DID: want %q got %q", did, got.DID)
	}
	if got.Reason != "reenroll" {
		t.Errorf("Reason: want reenroll got %q", got.Reason)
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

func TestEnqueueUnrevocationIdempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	const did = "did:plc:abc"
	if err := s.EnqueueUnrevocation(ctx, did, "reenroll"); err != nil {
		t.Fatalf("EnqueueUnrevocation #1: %v", err)
	}

	future := time.Now().UTC().Add(15 * time.Minute)
	if err := s.RecordUnrevocationFailure(ctx, did, 3, future, "labeler 500"); err != nil {
		t.Fatalf("RecordUnrevocationFailure: %v", err)
	}

	due, err := s.DueUnrevocations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("DueUnrevocations mid: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("DueUnrevocations mid: want 0, got %d", len(due))
	}

	if err := s.EnqueueUnrevocation(ctx, did, "reenroll_retry"); err != nil {
		t.Fatalf("EnqueueUnrevocation #2: %v", err)
	}

	due, err = s.DueUnrevocations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("DueUnrevocations after re-enqueue: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("DueUnrevocations after re-enqueue: want 1, got %d", len(due))
	}
	got := due[0]
	if got.AttemptCount != 0 {
		t.Errorf("AttemptCount after re-enqueue: want 0 (reset), got %d", got.AttemptCount)
	}
	if !got.NextAttemptAt.IsZero() {
		t.Errorf("NextAttemptAt after re-enqueue: want zero (due now), got %v", got.NextAttemptAt)
	}
	if got.Reason != "reenroll_retry" {
		t.Errorf("Reason: want reenroll_retry (latest), got %q", got.Reason)
	}
	if got.LastError != "" {
		t.Errorf("LastError after re-enqueue: want cleared, got %q", got.LastError)
	}
}

func TestDueUnrevocationsSemantics(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	if err := s.EnqueueUnrevocation(ctx, "did:plc:due-empty", "r"); err != nil {
		t.Fatalf("enqueue 1: %v", err)
	}
	if err := s.EnqueueUnrevocation(ctx, "did:plc:due-past", "r"); err != nil {
		t.Fatalf("enqueue 2: %v", err)
	}
	if err := s.RecordUnrevocationFailure(ctx, "did:plc:due-past", 1, now.Add(-time.Minute), "x"); err != nil {
		t.Fatalf("set past: %v", err)
	}
	if err := s.EnqueueUnrevocation(ctx, "did:plc:future", "r"); err != nil {
		t.Fatalf("enqueue 3: %v", err)
	}
	if err := s.RecordUnrevocationFailure(ctx, "did:plc:future", 1, now.Add(time.Hour), "x"); err != nil {
		t.Fatalf("set future: %v", err)
	}

	due, err := s.DueUnrevocations(ctx, now)
	if err != nil {
		t.Fatalf("DueUnrevocations: %v", err)
	}
	if len(due) != 2 {
		t.Fatalf("DueUnrevocations: want 2 (empty + past), got %d", len(due))
	}
	seen := make(map[string]bool)
	for _, r := range due {
		seen[r.DID] = true
	}
	if !seen["did:plc:due-empty"] || !seen["did:plc:due-past"] {
		t.Errorf("due set = %v, want due-empty + due-past", seen)
	}
}

func TestDeleteUnrevocation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	const did = "did:plc:deleted"
	if err := s.EnqueueUnrevocation(ctx, did, "r"); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if err := s.DeleteUnrevocation(ctx, did); err != nil {
		t.Fatalf("delete: %v", err)
	}
	due, err := s.DueUnrevocations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("DueUnrevocations: %v", err)
	}
	if len(due) != 0 {
		t.Errorf("after delete: want 0 rows, got %d", len(due))
	}
	// Delete on a missing row is a no-op.
	if err := s.DeleteUnrevocation(ctx, did); err != nil {
		t.Errorf("delete missing: %v", err)
	}
}

func TestCountPendingUnrevocations(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	count, oldest, err := s.CountPendingUnrevocations(ctx)
	if err != nil {
		t.Fatalf("CountPendingUnrevocations empty: %v", err)
	}
	if count != 0 || oldest != 0 {
		t.Fatalf("empty: count=%d oldest=%d, want 0/0", count, oldest)
	}

	if err := s.EnqueueUnrevocation(ctx, "did:plc:a", "r"); err != nil {
		t.Fatalf("enqueue a: %v", err)
	}
	if err := s.EnqueueUnrevocation(ctx, "did:plc:b", "r"); err != nil {
		t.Fatalf("enqueue b: %v", err)
	}

	count, oldest, err = s.CountPendingUnrevocations(ctx)
	if err != nil {
		t.Fatalf("CountPendingUnrevocations: %v", err)
	}
	if count != 2 {
		t.Errorf("count: want 2, got %d", count)
	}
	if oldest < 0 {
		t.Errorf("oldest: want >=0, got %d", oldest)
	}
}

func TestPendingUnrevocationsSchemaIdempotent(t *testing.T) {
	s := testStore(t)
	if err := s.migratePendingUnrevocations(); err != nil {
		t.Fatalf("re-run migration: %v", err)
	}
}
