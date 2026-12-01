// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/store"
)

// Concurrent reconciliation for one DID must not create duplicate active labels.
func TestReconcileLabelsConcurrentSameDID(t *testing.T) {
	m, s := testManager(t)
	ctx := context.Background()

	const did = "did:plc:concurrenttest11112222333"

	// One verified relay-member attestation → desired set is exactly
	// {verified-mail-operator, relay-member}.
	att := &store.Attestation{
		DID:           did,
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}
	// Mark verified so ReconcileLabels wants the labels (ReconcileLabels reads
	// the Verified flag, not the evaluation result).
	if err := s.UpdateVerificationState(ctx, did, "example.com", store.VerificationState{
		Status: "verified",
	}); err != nil {
		t.Fatal(err)
	}

	// Give the per-DID limiter generous headroom so the test exercises the
	// lock, not the rate limiter.
	m.limiter = NewPerDIDRateLimiter(1000, 100000, 1000000, 1000)

	const goroutines = 32
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	start := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start // maximize contention: all fire together
			if err := m.ReconcileLabels(ctx, did); err != nil {
				errs <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("ReconcileLabels returned error: %v", err)
	}

	active, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}

	counts := map[string]int{}
	for _, l := range active {
		counts[l.Val]++
	}
	for val, n := range counts {
		if n != 1 {
			t.Errorf("label %q appears %d times in active set, want exactly 1 (duplicate active labels => lost the per-DID lock)", val, n)
		}
	}
	if len(active) != 2 {
		t.Fatalf("got %d active labels %v, want exactly 2 (verified-mail-operator + relay-member)", len(active), counts)
	}
	if counts["verified-mail-operator"] != 1 || counts["relay-member"] != 1 {
		t.Errorf("active set = %v, want one each of verified-mail-operator and relay-member", counts)
	}
}

// TestReconcileAndNegateConcurrentSameDID drives ReconcileLabels and
// NegateAllLabelsForDID against the same DID concurrently. Both do per-DID
// read-modify-write; the per-DID lock must serialize them so the run does not
// race (verified with -race) and the final state stays internally consistent
// (no duplicate active labels).
func TestReconcileAndNegateConcurrentSameDID(t *testing.T) {
	m, s := testManager(t)
	ctx := context.Background()

	const did = "did:plc:aaaaaaaaaaaaaaaaemkndpzy8"

	att := &store.Attestation{
		DID:           did,
		Domain:        "flap.com",
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateVerificationState(ctx, did, "flap.com", store.VerificationState{
		Status: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	m.limiter = NewPerDIDRateLimiter(1000, 100000, 1000000, 1000)

	const iterations = 16
	var wg sync.WaitGroup
	errs := make(chan error, iterations*2)
	start := make(chan struct{})

	for i := 0; i < iterations; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			if err := m.ReconcileLabels(ctx, did); err != nil {
				errs <- err
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			if err := m.NegateAllLabelsForDID(ctx, did, "concurrency-test"); err != nil {
				errs <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent op returned error: %v", err)
	}

	// Final reconcile to drive to the deterministic desired state.
	if err := m.ReconcileLabels(ctx, did); err != nil {
		t.Fatalf("final reconcile: %v", err)
	}

	active, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, l := range active {
		counts[l.Val]++
	}
	for val, n := range counts {
		if n != 1 {
			t.Errorf("label %q active %d times after concurrent reconcile/negate, want exactly 1", val, n)
		}
	}
}
