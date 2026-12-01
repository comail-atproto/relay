// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/dns"
)

// mockDNSVerifier returns a fixed Result.
type mockDNSVerifier struct {
	result dns.Result
}

func (m *mockDNSVerifier) Verify(ctx context.Context, domain string, selectors []string) dns.Result {
	return m.result
}

// mockDomainVerifier returns a fixed domain control result.
type mockDomainVerifier struct {
	ok     bool
	method string
}

func (m *mockDomainVerifier) Verify(ctx context.Context, did, domain string) (bool, string, error) {
	return m.ok, m.method, nil
}

func (m *mockDomainVerifier) AtprotoConflict(ctx context.Context, did, domain string) (string, bool) {
	return "", false
}

func passAllDNS() *mockDNSVerifier {
	return &mockDNSVerifier{result: dns.Result{MX: true, SPF: true, DKIM: true, DMARC: true}}
}

func passAllDomain() *mockDomainVerifier {
	return &mockDomainVerifier{ok: true, method: "handle"}
}

func testManager(t *testing.T) (*Manager, *store.Store) {
	t.Helper()
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	keyPath := filepath.Join(t.TempDir(), "signing.key")
	if err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	m := NewManager(signer, s, passAllDNS(), passAllDomain())
	return m, s
}

func TestProcessAttestationSuccess(t *testing.T) {
	m, s := testManager(t)
	ctx := context.Background()

	att := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaaarhe6zhf",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		RelayMember:   false,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	if _, _, err := m.ProcessAttestation(ctx, att); err != nil {
		t.Fatalf("ProcessAttestation: %v", err)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 1 {
		t.Fatalf("got %d active labels, want 1", len(labels))
	}
	if labels[0].Val != "verified-mail-operator" {
		t.Errorf("label val = %q, want verified-mail-operator", labels[0].Val)
	}
}

func TestProcessAttestationWithRelay(t *testing.T) {
	m, s := testManager(t)
	ctx := context.Background()

	att := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaaarhe6zhf",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	if _, _, err := m.ProcessAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 2 {
		t.Fatalf("got %d active labels, want 2 (verified + relay)", len(labels))
	}

	vals := map[string]bool{}
	for _, l := range labels {
		vals[l.Val] = true
	}
	if !vals["verified-mail-operator"] {
		t.Error("missing verified-mail-operator label")
	}
	if !vals["relay-member"] {
		t.Error("missing relay-member label")
	}
}

func TestProcessAttestationDNSFail(t *testing.T) {
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	keyPath := filepath.Join(t.TempDir(), "signing.key")
	if err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	failDNS := &mockDNSVerifier{result: dns.Result{MX: true, SPF: false, DKIM: true, DMARC: true}}
	m := NewManager(signer, s, failDNS, passAllDomain())
	ctx := context.Background()

	att := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaaarhe6zhf",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	if _, _, err := m.ProcessAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Errorf("got %d active labels, want 0 (DNS failed)", len(labels))
	}
}

func TestProcessAttestationDomainControlFail(t *testing.T) {
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	keyPath := filepath.Join(t.TempDir(), "signing.key")
	if err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	failDomain := &mockDomainVerifier{ok: false}
	m := NewManager(signer, s, passAllDNS(), failDomain)
	ctx := context.Background()

	att := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaaarhe6zhf",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	if _, _, err := m.ProcessAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Errorf("got %d active labels, want 0 (domain control failed)", len(labels))
	}
}

func TestReconcileLabelsNegatesOnDelete(t *testing.T) {
	m, s := testManager(t)
	ctx := context.Background()

	att := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaaarhe6zhf",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	// Create labels via ProcessAttestation
	if _, _, err := m.ProcessAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 2 {
		t.Fatalf("setup: got %d labels, want 2", len(labels))
	}

	// Delete the attestation, then reconcile — labels should be negated
	if err := s.DeleteAttestation(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf", "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := m.ReconcileLabels(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf"); err != nil {
		t.Fatal(err)
	}

	labels, err = s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Errorf("got %d active labels after delete+reconcile, want 0", len(labels))
	}
}

func TestReconcileLabelsMultiDomain(t *testing.T) {
	m, s := testManager(t)
	ctx := context.Background()

	// DID has two domains, both verified
	att1 := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaafzfm7i7c",
		Domain:        "foo.com",
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     time.Now().UTC(),
	}
	att2 := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaafzfm7i7c",
		Domain:        "bar.com",
		DKIMSelectors: []string{"default"},
		RelayMember:   false,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att1); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertAttestation(ctx, att2); err != nil {
		t.Fatal(err)
	}

	// Process both — should get verified-mail-operator + relay-member
	if _, _, err := m.ProcessAttestation(ctx, att1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.ProcessAttestation(ctx, att2); err != nil {
		t.Fatal(err)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaafzfm7i7c")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 2 {
		t.Fatalf("setup: got %d labels, want 2", len(labels))
	}

	// Delete foo.com (the relay-member domain). verified-mail-operator should
	// stay because bar.com is still verified. relay-member should be negated.
	if err := s.DeleteAttestation(ctx, "did:plc:aaaaaaaaaaaaaaaafzfm7i7c", "foo.com"); err != nil {
		t.Fatal(err)
	}
	if err := m.ReconcileLabels(ctx, "did:plc:aaaaaaaaaaaaaaaafzfm7i7c"); err != nil {
		t.Fatal(err)
	}

	labels, err = s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaafzfm7i7c")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 1 {
		t.Fatalf("got %d active labels, want 1 (verified-mail-operator only)", len(labels))
	}
	if labels[0].Val != "verified-mail-operator" {
		t.Errorf("remaining label = %q, want verified-mail-operator", labels[0].Val)
	}
}

func TestGlobalRateLimiterRejectsAtBoundary(t *testing.T) {
	limiter := NewRateLimiter(2, 100, 1000) // 2 per second

	if !limiter.Allow() {
		t.Error("first call should be allowed")
	}
	if !limiter.Allow() {
		t.Error("second call should be allowed")
	}
	if limiter.Allow() {
		t.Error("third call should be rejected (limit=2/sec)")
	}
}

func TestGlobalRateLimiterResetsAfterWindow(t *testing.T) {
	limiter := NewRateLimiter(1, 100, 1000)

	if !limiter.Allow() {
		t.Fatal("first call should be allowed")
	}
	if limiter.Allow() {
		t.Fatal("second call should be rejected")
	}

	// Simulate time passing by resetting the window
	limiter.mu.Lock()
	limiter.lastSec = time.Now().Add(-2 * time.Second)
	limiter.mu.Unlock()

	if !limiter.Allow() {
		t.Error("should be allowed after window reset")
	}
}

func TestPerDIDRateLimiterIsolatesDIDs(t *testing.T) {
	// 100/sec global (won't trigger), 2/min per-DID
	limiter := NewPerDIDRateLimiter(100, 10000, 100000, 2)

	// DID A gets 2 allowed
	if _, ok := limiter.Allow("did:plc:a"); !ok {
		t.Error("A first call should be allowed")
	}
	if _, ok := limiter.Allow("did:plc:a"); !ok {
		t.Error("A second call should be allowed")
	}
	// DID A is now exhausted
	if reason, ok := limiter.Allow("did:plc:a"); ok {
		t.Error("A third call should be rejected")
	} else if reason != "per-DID rate limit" {
		t.Errorf("reason = %q, want per-DID rate limit", reason)
	}

	// DID B should still work — isolated from A
	if _, ok := limiter.Allow("did:plc:b"); !ok {
		t.Error("B first call should be allowed (independent of A)")
	}
}

func TestPerDIDRateLimiterGlobalCap(t *testing.T) {
	// 2/sec global, 100/min per-DID (per-DID won't trigger)
	limiter := NewPerDIDRateLimiter(2, 10000, 100000, 100)

	if _, ok := limiter.Allow("did:plc:a"); !ok {
		t.Error("first call should be allowed")
	}
	if _, ok := limiter.Allow("did:plc:b"); !ok {
		t.Error("second call should be allowed")
	}
	// Global limit exhausted even though per-DID limits are fine
	if reason, ok := limiter.Allow("did:plc:c"); ok {
		t.Error("third call should hit global limit")
	} else if reason != "global rate limit" {
		t.Errorf("reason = %q, want global rate limit", reason)
	}
}

// TestPerDIDRateLimiterRejectsEmptyDID guards against a code path that
// loses the DID and reaches the limiter with did="" — without the empty-
// DID guard, all such calls would share a single implicit window keyed
// on the empty string, and a single regression elsewhere could silently
// flood the global bucket. (#247)
func TestPerDIDRateLimiterRejectsEmptyDID(t *testing.T) {
	limiter := NewPerDIDRateLimiter(1000, 1000, 1000, 100)

	reason, ok := limiter.Allow("")
	if ok {
		t.Error("Allow(\"\") should be rejected")
	}
	if reason != "empty did" {
		t.Errorf("reason = %q, want empty did", reason)
	}
}

func TestProcessAttestationDropsInvalid(t *testing.T) {
	m, s := testManager(t)
	ctx := context.Background()

	// Attestation with empty DID — should be silently dropped
	att := &store.Attestation{
		DID:           "",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	_, _, err := m.ProcessAttestation(ctx, att)
	if err != nil {
		t.Fatalf("expected nil error for invalid attestation, got %v", err)
	}

	// No labels should be created
	labels, err := s.GetActiveLabelsForDID(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Errorf("got %d labels for invalid attestation, want 0", len(labels))
	}
}

func TestProcessAttestationRateLimitRejectsLabel(t *testing.T) {
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	keyPath := filepath.Join(t.TempDir(), "signing.key")
	if err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	m := NewManager(signer, s, passAllDNS(), passAllDomain())
	ctx := context.Background()

	// Exhaust the rate limiter (1/sec global, 1/min per-DID)
	m.limiter = NewPerDIDRateLimiter(1, 100, 1000, 1)

	att1 := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaawvsrlgfk",
		Domain:        "first.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att1); err != nil {
		t.Fatal(err)
	}
	// This consumes the 1/sec allowance
	if _, _, err := m.ProcessAttestation(ctx, att1); err != nil {
		t.Fatal(err)
	}

	// Second attestation should hit rate limit
	att2 := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaajvlyhq6x",
		Domain:        "second.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att2); err != nil {
		t.Fatal(err)
	}
	_, _, err = m.ProcessAttestation(ctx, att2)
	if err == nil {
		t.Fatal("expected rate limit error, got nil")
	}
	if !strings.Contains(err.Error(), "rate limit") {
		t.Errorf("expected rate limit error, got: %v", err)
	}
}

func TestReconcileLabelsCleanSender(t *testing.T) {
	m, s := testManager(t)
	ctx := context.Background()

	// Set up a relay-member attestation
	att := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaaarhe6zhf",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	// Wire a mock reputation querier that returns clean stats
	m.SetReputationQuerier(&mockReputationQuerier{
		rep: &SenderReputation{Sentinel: cleanTrustSignal(), Total: 200, Bounces: 3, Complaints: 0, SuspendedNow: false},
	})

	if _, _, err := m.ProcessAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatal(err)
	}

	vals := map[string]bool{}
	for _, l := range labels {
		vals[l.Val] = true
	}
	if !vals["verified-mail-operator"] {
		t.Error("missing verified-mail-operator label")
	}
	if !vals["relay-member"] {
		t.Error("missing relay-member label")
	}
	if !vals["clean-sender"] {
		t.Error("missing clean-sender label")
	}
	if len(labels) != 3 {
		t.Errorf("got %d labels, want 3", len(labels))
	}
}

func TestReconcileLabelsCleanSenderNegated(t *testing.T) {
	m, s := testManager(t)
	ctx := context.Background()

	att := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaaarhe6zhf",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	// First: clean reputation → label applied
	m.SetReputationQuerier(&mockReputationQuerier{
		rep: &SenderReputation{Sentinel: cleanTrustSignal(), Total: 200, Bounces: 3, Complaints: 0, SuspendedNow: false},
	})
	if _, _, err := m.ProcessAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	labels, _ := s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	vals := map[string]bool{}
	for _, l := range labels {
		vals[l.Val] = true
	}
	if !vals["clean-sender"] {
		t.Fatal("setup: clean-sender should be applied initially")
	}

	// Now: dirty reputation (high bounce rate) → clean-sender negated
	m.SetReputationQuerier(&mockReputationQuerier{
		rep: &SenderReputation{Sentinel: cleanTrustSignal(), Total: 100, Bounces: 10, Complaints: 0, SuspendedNow: false},
	})
	if err := m.ReconcileLabels(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf"); err != nil {
		t.Fatal(err)
	}

	labels, _ = s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	vals = map[string]bool{}
	for _, l := range labels {
		vals[l.Val] = true
	}
	if vals["clean-sender"] {
		t.Error("clean-sender should have been negated after dirty reputation")
	}
	if !vals["verified-mail-operator"] {
		t.Error("verified-mail-operator should still be active")
	}
	if !vals["relay-member"] {
		t.Error("relay-member should still be active")
	}
}

func TestReconcileLabelsCleanSenderNoReputationClient(t *testing.T) {
	m, s := testManager(t)
	ctx := context.Background()

	att := &store.Attestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaaarhe6zhf",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	// No reputation querier set — clean-sender should NOT be emitted
	if _, _, err := m.ProcessAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	labels, _ := s.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	for _, l := range labels {
		if l.Val == "clean-sender" {
			t.Error("clean-sender should not be emitted when no reputation client is configured")
		}
	}
	if len(labels) != 2 {
		t.Errorf("got %d labels, want 2 (verified + relay only)", len(labels))
	}
}
