// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/store"
)

// Revocation must negate active labels even when stale attestations remain.
// Blocking new inserts alone cannot withdraw labels supported by existing rows.
func TestReconcileLabels_RevokedDID_NegatesActive(t *testing.T) {
	m, s := testManager(t)
	ctx := context.Background()
	const did = "did:plc:aaaaaaaaaaaaaaaayhwrc7ua"

	att := &store.Attestation{
		DID:           did,
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatalf("seed attestation: %v", err)
	}
	if _, _, err := m.ProcessAttestation(ctx, att); err != nil {
		t.Fatalf("seed labels: %v", err)
	}
	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil || len(labels) != 2 {
		t.Fatalf("precondition: got %d active labels (err=%v), want 2", len(labels), err)
	}

	// Mark revoked. The attestation row still exists (simulating the race
	// or a future ingest path that bypassed the trigger). ReconcileLabels
	// must negate everything.
	if err := s.MarkRevoked(ctx, did, "operator_delete"); err != nil {
		t.Fatalf("MarkRevoked: %v", err)
	}
	if err := m.ReconcileLabels(ctx, did); err != nil {
		t.Fatalf("ReconcileLabels: %v", err)
	}

	labels, err = s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatalf("GetActiveLabelsForDID: %v", err)
	}
	if len(labels) != 0 {
		var vals []string
		for _, l := range labels {
			vals = append(vals, l.Val)
		}
		t.Errorf("got %d active labels after revoke+reconcile, want 0: %v", len(labels), vals)
	}
}

// TestReconcileLabels_RevokedDID_DoesNotIssueNew pins the inverse: a revoked
// DID with a verified attestation must not have new labels issued, even on a
// fresh reconcile pass with no prior active labels.
func TestReconcileLabels_RevokedDID_DoesNotIssueNew(t *testing.T) {
	m, s := testManager(t)
	ctx := context.Background()
	const did = "did:plc:aaaaaaaaaaaaaaaaempnfiuy"

	att := &store.Attestation{
		DID:           did,
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		Verified:      true,
		Status:        "verified",
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatalf("seed attestation: %v", err)
	}
	if err := s.MarkRevoked(ctx, did, "test"); err != nil {
		t.Fatalf("MarkRevoked: %v", err)
	}

	if err := m.ReconcileLabels(ctx, did); err != nil {
		t.Fatalf("ReconcileLabels: %v", err)
	}
	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatalf("GetActiveLabelsForDID: %v", err)
	}
	if len(labels) != 0 {
		t.Errorf("got %d labels issued for revoked DID, want 0", len(labels))
	}
}
