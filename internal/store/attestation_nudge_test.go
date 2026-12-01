// SPDX-License-Identifier: AGPL-3.0-or-later

package store

// Re-upserting an attestation with event defaults must reset it to pending and
// due now, including previously verified or backed-off rows.

import (
	"context"
	"testing"
	"time"
)

func TestUpsertAttestationResetsRowToDue(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	const did = "did:plc:nudgeresetter"
	const domain = "nudge.example.com"

	// Seed the row, then drive it into a "settled, not due" state: verified
	// with a far-future next_check_at (the drift-check cadence). This is the
	// worst case for the nudge — the reconciler would not otherwise re-check
	// it for hours.
	if err := s.UpsertAttestation(ctx, &Attestation{
		DID:       did,
		Domain:    domain,
		RKey:      domain,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed upsert: %v", err)
	}
	future := time.Now().UTC().Add(6 * time.Hour)
	if err := s.UpdateVerificationState(ctx, did, domain, VerificationState{
		Status:       "verified",
		AttemptCount: 0,
		NextCheckAt:  future,
	}); err != nil {
		t.Fatalf("settle verified: %v", err)
	}

	// Sanity: the row is NOT due before the nudge.
	due, err := s.DueAttestations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("due before nudge: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("expected 0 due rows before nudge, got %d", len(due))
	}

	// The jetstream create/update path re-upserts with the zero-value
	// reconciliation fields (Status=="" → defaults to pending, NextCheckAt
	// zero → ''). This is exactly what handleAttestation builds.
	if err := s.UpsertAttestation(ctx, &Attestation{
		DID:       did,
		Domain:    domain,
		RKey:      domain,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("nudge upsert: %v", err)
	}

	got, err := s.GetAttestation(ctx, did, domain)
	if err != nil {
		t.Fatalf("get after nudge: %v", err)
	}
	if got == nil {
		t.Fatal("attestation missing after nudge upsert")
	}
	if got.Status != "pending" {
		t.Errorf("status after nudge = %q, want %q", got.Status, "pending")
	}
	if !got.NextCheckAt.IsZero() {
		t.Errorf("next_check_at after nudge = %v, want zero (due now)", got.NextCheckAt)
	}

	due, err = s.DueAttestations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("due after nudge: %v", err)
	}
	if len(due) != 1 || due[0].Domain != domain {
		t.Fatalf("expected the nudged row to be due, got %d rows", len(due))
	}
}

// TestUpsertAttestationNudgeIsIdempotent pins that repeating the nudge upsert
// leaves the row in the same due state — a re-published attestation that fires
// multiple jetstream events must not accumulate state or thrash.
func TestUpsertAttestationNudgeIsIdempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	const did = "did:plc:idempotentnudge"
	const domain = "idem.example.com"

	for i := 0; i < 3; i++ {
		if err := s.UpsertAttestation(ctx, &Attestation{
			DID:       did,
			Domain:    domain,
			RKey:      domain,
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("upsert %d: %v", i, err)
		}
	}

	got, err := s.GetAttestation(ctx, did, domain)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Status != "pending" || !got.NextCheckAt.IsZero() {
		t.Errorf("after repeated nudges status=%q next_check_at=%v, want pending/zero",
			got.Status, got.NextCheckAt)
	}
	due, err := s.DueAttestations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("due: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("expected exactly 1 due row, got %d", len(due))
	}
}
