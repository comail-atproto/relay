// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// A Jetstream update makes even a verified attestation due now so reconciliation
// can retry after an inline failure.

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/jetstream"
	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/dns"
)

// failDNS fails every DNS check so the inline ProcessAttestation attempt during
// handleAttestation cannot itself re-verify the row — isolating the nudge's
// effect on next_check_at/status from the inline verification.
type failDNS struct{}

func (failDNS) Verify(ctx context.Context, domain string, selectors []string) dns.Result {
	return dns.Result{} // all false → transient outcome, row stays failed/pending
}

func TestHandleAttestation_UpdateResetsRowToDue(t *testing.T) {
	ctx := context.Background()

	dbPath := t.TempDir() + "/nudge.sqlite"
	st, err := store.New(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	keyPath := t.TempDir() + "/signing.key"
	if err := label.GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	signer, err := label.NewSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	// DNS fails so the inline attempt never flips the row back to verified —
	// the nudge is the only thing under test.
	mgr := label.NewManager(signer, st, failDNS{}, &passDomain{method: "handle"})

	const did = "did:plc:aaaaaaaaaaaaaaaa664kvztp"
	const domain = "nudge-update.example"

	// Seed the row via a create event, then drive it into a settled verified
	// state with a far-future next_check_at (the drift cadence). This is the
	// case the reconciler would NOT otherwise re-check for hours.
	create := jetstream.ReceivedAttestation{
		DID:           did,
		RKey:          domain,
		Domain:        domain,
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     "2026-05-27T00:00:00Z",
		Operation:     "create",
		TimeUS:        1000,
	}
	if err := handleAttestation(ctx, st, mgr, create); err != nil {
		t.Fatalf("handleAttestation (create): %v", err)
	}
	future := time.Now().UTC().Add(6 * time.Hour)
	att, err := st.GetAttestation(ctx, did, domain)
	if err != nil || att == nil {
		t.Fatalf("get after create: %+v, %v", att, err)
	}
	if err := st.UpdateVerificationState(ctx, att, store.VerificationState{
		Status:      "verified",
		NextCheckAt: future,
	}); err != nil {
		t.Fatalf("settle verified: %v", err)
	}

	// Sanity: not due before the nudge.
	due, err := st.DueAttestations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("due before update: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("expected 0 due rows before update, got %d", len(due))
	}

	// The re-published attestation arrives as an update event.
	update := jetstream.ReceivedAttestation{
		DID:           did,
		RKey:          domain,
		Domain:        domain,
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     "2026-05-27T00:05:00Z",
		Operation:     "update",
		TimeUS:        2000,
	}
	if err := handleAttestation(ctx, st, mgr, update); err != nil {
		t.Fatalf("handleAttestation (update): %v", err)
	}

	got, err := st.GetAttestation(ctx, did, domain)
	if err != nil {
		t.Fatalf("get after update: %v", err)
	}
	if got == nil {
		t.Fatal("attestation missing after update")
	}
	// The inline failing-DNS attempt may have moved status to "failed" with a
	// backoff next_check_at, but the row MUST be due-or-soon and NOT sitting on
	// the 6h drift cadence. The key invariant: the nudge cleared the far-future
	// verified cadence so the reconciler will re-check promptly.
	if got.NextCheckAt.After(time.Now().UTC().Add(time.Hour)) {
		t.Errorf("next_check_at after update = %v; nudge must clear the far-future drift cadence", got.NextCheckAt)
	}
	if got.Status == "verified" {
		t.Errorf("status after update = %q; failing-DNS inline attempt must not leave it verified", got.Status)
	}

	// And it is due (the reconciler will pick it up on its next tick).
	due, err = st.DueAttestations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("due after update: %v", err)
	}
	if len(due) != 1 || due[0].Domain != domain {
		t.Fatalf("expected the nudged row to be due after update, got %d rows", len(due))
	}
}
