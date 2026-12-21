// SPDX-License-Identifier: AGPL-3.0-or-later

package scheduler

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/dns"
)

type mockDNS struct {
	result dns.Result
	before func()
}

func (m *mockDNS) Verify(ctx context.Context, domain string, selectors []string) dns.Result {
	if m.before != nil {
		m.before()
	}
	return m.result
}

type mockDomain struct {
	ok     bool
	method string
}

func (m *mockDomain) Verify(ctx context.Context, did, domain string) (bool, string, error) {
	return m.ok, m.method, nil
}

func (m *mockDomain) AtprotoConflict(ctx context.Context, did, domain string) (string, bool) {
	return "", false
}

func passDNS() *mockDNS {
	return &mockDNS{result: dns.Result{MX: true, SPF: true, DKIM: true, DMARC: true}}
}

func failDNS() *mockDNS {
	return &mockDNS{result: dns.Result{MX: true, SPF: false, DKIM: true, DMARC: true}}
}

func passDomain() *mockDomain {
	return &mockDomain{ok: true, method: "handle"}
}

func newSigner(t *testing.T) *label.Signer {
	t.Helper()
	keyPath := filepath.Join(t.TempDir(), "signing.key")
	if err := label.GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	signer, err := label.NewSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestReverifyLeavesReplacementDue(t *testing.T) {
	ctx := t.Context()
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	old := store.Attestation{
		DID: "did:plc:aaaaaaaaaaaaaaaaarhe6zhf", Domain: "example.com", RKey: "example.com",
		DKIMSelectors: []string{"oldr", "olde"},
	}
	if err := s.UpsertAttestation(ctx, &old); err != nil {
		t.Fatal(err)
	}
	check := passDNS()
	mgr := label.NewManager(newSigner(t), s, check, passDomain())
	check.before = func() {
		if err := mgr.RevokeDomain(ctx, old.DID, old.Domain, "old"); err != nil {
			t.Fatal(err)
		}
		replacement := old
		replacement.DKIMSelectors = []string{"newr", "newe"}
		if err := s.UpsertAttestation(ctx, &replacement); err != nil {
			t.Fatal(err)
		}
	}
	if err := New(mgr, s, time.Hour).RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetAttestation(ctx, old.DID, old.Domain)
	if err != nil || got == nil || got.Verified || got.Status != "pending" || !got.NextCheckAt.IsZero() {
		t.Fatalf("replacement must be pending and due: %+v, %v", got, err)
	}
	labels, err := s.GetActiveLabelsForDID(ctx, old.DID)
	if err != nil || len(labels) != 0 {
		t.Fatalf("stale verification issued labels: %+v, %v", labels, err)
	}
}

func TestReverifyMaintainsLabels(t *testing.T) {
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	signer := newSigner(t)
	dnsCheck := passDNS()
	mgr := label.NewManager(signer, s, dnsCheck, passDomain())

	att := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaaarhe6zhf",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	// Create labels through the manager (correct src DID)
	if _, _, err := mgr.ProcessAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 1 {
		t.Fatalf("setup: got %d active labels, want 1", len(labels))
	}

	// Re-verify with same passing DNS — labels should persist
	sched := New(mgr, s, 100*time.Millisecond)
	if err := sched.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}

	labels, err = s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 1 {
		t.Errorf("got %d active labels, want 1 (should persist)", len(labels))
	}
}

func TestReverifyNegatesOnDNSFailure(t *testing.T) {
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	signer := newSigner(t)
	dnsCheck := passDNS()
	mgr := label.NewManager(signer, s, dnsCheck, passDomain())

	att := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaaarhe6zhf",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	// Create labels with passing DNS
	if _, _, err := mgr.ProcessAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 1 {
		t.Fatalf("setup: got %d active labels, want 1", len(labels))
	}

	// Now re-verify with failing DNS — labels should be negated
	failMgr := label.NewManager(signer, s, failDNS(), passDomain())
	sched := New(failMgr, s, 100*time.Millisecond)
	if err := sched.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}

	labels, err = s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Errorf("got %d active labels, want 0 (DNS failed, should negate)", len(labels))
	}
}

// --- Layer 3: due-query reconciler (#898) ---

// failTransientDNS fails DKIM with an "absent" failure → transient outcome.
func failTransientDNS() *mockDNS {
	return &mockDNS{result: dns.Result{
		MX: true, SPF: true, DKIM: false, DMARC: true,
		Failures: []string{"DKIM: no record for selector default"},
	}}
}

func TestReconcileOnlyProcessesDueRows(t *testing.T) {
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	signer := newSigner(t)
	mgr := label.NewManager(signer, s, passDNS(), passDomain())

	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)

	// Due row (next_check_at='').
	due := &store.Attestation{DID: "did:plc:aaaaaaaaaaaaaaaaxv6kgh3i", Domain: "due.com", DKIMSelectors: []string{"default"}, CreatedAt: now}
	if err := s.UpsertAttestation(ctx, due); err != nil {
		t.Fatal(err)
	}
	// Not-due row: verified, next_check_at far in the future.
	notdue := &store.Attestation{DID: "did:plc:notdue234567notdue23456", Domain: "notdue.com", DKIMSelectors: []string{"default"}, CreatedAt: now}
	if err := s.UpsertAttestation(ctx, notdue); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateVerificationState(ctx, notdue, store.VerificationState{
		Status: "verified", NextCheckAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	sched := New(mgr, s, time.Hour)
	sched.now = func() time.Time { return now }
	if err := sched.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}

	// Due row should now be verified with a future next_check_at (drift cadence).
	gotDue, _ := s.GetAttestation(ctx, due.DID, due.Domain)
	if gotDue.Status != "verified" {
		t.Errorf("due row status = %q, want verified", gotDue.Status)
	}
	if !gotDue.NextCheckAt.After(now) {
		t.Errorf("due row next_check_at = %v, want after %v", gotDue.NextCheckAt, now)
	}
	// Not-due row must be untouched (next_check_at unchanged).
	gotND, _ := s.GetAttestation(ctx, notdue.DID, notdue.Domain)
	if !gotND.NextCheckAt.Equal(now.Add(time.Hour)) {
		t.Errorf("not-due row next_check_at changed to %v; should be untouched", gotND.NextCheckAt)
	}
}

func TestReconcileTransientIncrementsAttemptAndBacksOff(t *testing.T) {
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	signer := newSigner(t)
	mgr := label.NewManager(signer, s, failTransientDNS(), passDomain())

	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	att := &store.Attestation{DID: "did:plc:transient234567transien", Domain: "t.com", DKIMSelectors: []string{"default"}, CreatedAt: now}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	sched := New(mgr, s, time.Hour)
	sched.now = func() time.Time { return now }
	if err := sched.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}

	got, _ := s.GetAttestation(ctx, att.DID, att.Domain)
	if got.Status != "failed" || got.FailureKind != "transient" {
		t.Errorf("status=%q kind=%q, want failed/transient", got.Status, got.FailureKind)
	}
	if got.AttemptCount != 1 {
		t.Errorf("attempt_count = %d, want 1 after first transient failure", got.AttemptCount)
	}
	// First transient rung is +30s.
	if !got.NextCheckAt.Equal(now.Add(30 * time.Second)) {
		t.Errorf("next_check_at = %v, want %v (+30s)", got.NextCheckAt, now.Add(30*time.Second))
	}

	// Second tick (still failing) should increment attempt and push to +1m.
	now2 := now.Add(time.Minute) // make it due
	sched.now = func() time.Time { return now2 }
	if err := sched.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetAttestation(ctx, att.DID, att.Domain)
	if got.AttemptCount != 2 {
		t.Errorf("attempt_count = %d, want 2 after second failure", got.AttemptCount)
	}
	if !got.NextCheckAt.Equal(now2.Add(1 * time.Minute)) {
		t.Errorf("next_check_at = %v, want %v (+1m)", got.NextCheckAt, now2.Add(time.Minute))
	}
}

func TestReconcileVerifiedSetsDriftCadenceAndResetsAttempt(t *testing.T) {
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	signer := newSigner(t)
	mgr := label.NewManager(signer, s, passDNS(), passDomain())

	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	att := &store.Attestation{DID: "did:plc:aaaaaaaaaaaaaaaa2s5xwftn", Domain: "ok.com", DKIMSelectors: []string{"default"}, CreatedAt: now}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}
	// Seed a prior failed attempt count to prove it resets on success.
	if err := s.UpdateVerificationState(ctx, att, store.VerificationState{
		Status: "failed", FailureKind: "transient", AttemptCount: 4, // due now ('')
	}); err != nil {
		t.Fatal(err)
	}

	sched := New(mgr, s, 6*time.Hour)
	sched.now = func() time.Time { return now }
	if err := sched.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}

	got, _ := s.GetAttestation(ctx, att.DID, att.Domain)
	if got.Status != "verified" || !got.Verified {
		t.Errorf("status=%q verified=%v, want verified/true", got.Status, got.Verified)
	}
	if got.AttemptCount != 0 {
		t.Errorf("attempt_count = %d, want 0 (reset on success)", got.AttemptCount)
	}
	if !got.NextCheckAt.Equal(now.Add(6 * time.Hour)) {
		t.Errorf("next_check_at = %v, want %v (drift cadence)", got.NextCheckAt, now.Add(6*time.Hour))
	}
	// Label should exist.
	labels, _ := s.GetActiveLabelsForDID(ctx, att.DID)
	if len(labels) != 1 {
		t.Errorf("got %d labels, want 1", len(labels))
	}
}

func TestReconcileRestartSafetyUsesStoredState(t *testing.T) {
	// State lives in the store, not in-memory timers: a fresh Scheduler over the
	// same store must see the persisted next_check_at and skip a not-yet-due row.
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	signer := newSigner(t)
	mgr := label.NewManager(signer, s, passDNS(), passDomain())

	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	att := &store.Attestation{DID: "did:plc:restart234567restart234", Domain: "r.com", DKIMSelectors: []string{"default"}, CreatedAt: now}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateVerificationState(ctx, att, store.VerificationState{
		Status: "failed", FailureKind: "action_required", AttemptCount: 1, NextCheckAt: now.Add(30 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// New scheduler (simulating restart) at a time before next_check_at.
	sched := New(mgr, s, time.Hour)
	sched.now = func() time.Time { return now.Add(time.Minute) }
	if err := sched.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}

	got, _ := s.GetAttestation(ctx, att.DID, att.Domain)
	if got.AttemptCount != 1 {
		t.Errorf("attempt_count = %d, want 1 (row was not yet due, must be skipped)", got.AttemptCount)
	}
	if got.Status != "failed" {
		t.Errorf("status = %q, want failed (untouched)", got.Status)
	}
}
