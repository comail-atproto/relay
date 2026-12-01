// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/dns"
)

// outcomeDomainVerifier is a domain control mock that can report a #865-style
// _atproto collision (a different DID occupying _atproto.<domain>).
type outcomeDomainVerifier struct {
	ok          bool
	method      string
	conflictDID string
}

func (m *outcomeDomainVerifier) Verify(ctx context.Context, did, domain string) (bool, string, error) {
	return m.ok, m.method, nil
}

func (m *outcomeDomainVerifier) AtprotoConflict(ctx context.Context, did, domain string) (string, bool) {
	if m.conflictDID != "" {
		return m.conflictDID, true
	}
	return "", false
}

func outcomeManager(t *testing.T, d DNSVerifier, dom DomainVerifier) (*Manager, *store.Store) {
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
	return NewManager(signer, s, d, dom), s
}

func seedAttestation(t *testing.T, s *store.Store, did, domain string) *store.Attestation {
	t.Helper()
	att := &store.Attestation{
		DID: did, Domain: domain, DKIMSelectors: []string{"default"},
		CreatedAt: time.Now().UTC(),
	}
	if err := s.UpsertAttestation(context.Background(), att); err != nil {
		t.Fatal(err)
	}
	return att
}

func TestProcessAttestationOutcomeVerified(t *testing.T) {
	d := &mockDNSVerifier{result: dns.Result{MX: true, SPF: true, DKIM: true, DMARC: true}}
	dom := &outcomeDomainVerifier{ok: true, method: "handle"}
	m, s := outcomeManager(t, d, dom)
	ctx := context.Background()
	att := seedAttestation(t, s, "did:plc:verifiedaaaaaaaaaaaaaaaa", "v.com")

	outcome, reason, err := m.ProcessAttestation(ctx, att)
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeVerified {
		t.Fatalf("outcome = %v reason=%q, want OutcomeVerified", outcome, reason)
	}
	got, _ := s.GetAttestation(ctx, att.DID, att.Domain)
	if got.Status != "verified" || !got.Verified {
		t.Errorf("status=%q verified=%v, want verified/true", got.Status, got.Verified)
	}
}

func TestProcessAttestationOutcomeDKIMAbsentTransient(t *testing.T) {
	// DKIM absent ("no record") while domain control passes → transient.
	d := &mockDNSVerifier{result: dns.Result{
		MX: true, SPF: true, DKIM: false, DMARC: true,
		Failures: []string{"DKIM: no record for selector default"},
	}}
	dom := &outcomeDomainVerifier{ok: true, method: "handle"}
	m, s := outcomeManager(t, d, dom)
	ctx := context.Background()
	att := seedAttestation(t, s, "did:plc:dkimabsentaaaaaaaaaaaaaa", "dk.com")

	outcome, reason, err := m.ProcessAttestation(ctx, att)
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeTransient {
		t.Fatalf("outcome = %v reason=%q, want OutcomeTransient", outcome, reason)
	}
	got, _ := s.GetAttestation(ctx, att.DID, att.Domain)
	if got.Status != "failed" || got.FailureKind != "transient" {
		t.Errorf("status=%q kind=%q, want failed/transient", got.Status, got.FailureKind)
	}
	if got.LastError == "" {
		t.Error("last_error should be populated on transient failure")
	}
}

func TestProcessAttestationOutcomeSPFAbsentTransient(t *testing.T) {
	d := &mockDNSVerifier{result: dns.Result{
		MX: true, SPF: false, DKIM: true, DMARC: true,
		Failures: []string{"SPF: no v=spf1 record found"},
	}}
	dom := &outcomeDomainVerifier{ok: true, method: "handle"}
	m, s := outcomeManager(t, d, dom)
	ctx := context.Background()
	att := seedAttestation(t, s, "did:plc:spfabsentaaaaaaaaaaaaaaa", "spf.com")

	outcome, _, err := m.ProcessAttestation(ctx, att)
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeTransient {
		t.Fatalf("outcome = %v, want OutcomeTransient", outcome)
	}
}

func TestProcessAttestationOutcomeDMARCAbsentTransient(t *testing.T) {
	d := &mockDNSVerifier{result: dns.Result{
		MX: true, SPF: true, DKIM: true, DMARC: false,
		Failures: []string{"DMARC: no record at _dmarc.dm.com"},
	}}
	dom := &outcomeDomainVerifier{ok: true, method: "handle"}
	m, s := outcomeManager(t, d, dom)
	ctx := context.Background()
	att := seedAttestation(t, s, "did:plc:dmarcabsentaaaaaaaaaaaaa", "dm.com")

	outcome, _, err := m.ProcessAttestation(ctx, att)
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeTransient {
		t.Fatalf("outcome = %v, want OutcomeTransient", outcome)
	}
}

func TestProcessAttestationOutcomeAtprotoAbsentTransient(t *testing.T) {
	// Domain control fails with NO _atproto collision → records still
	// propagating → transient (the member.example.com / Marque-ordering case).
	d := &mockDNSVerifier{result: dns.Result{MX: true, SPF: true, DKIM: true, DMARC: true}}
	dom := &outcomeDomainVerifier{ok: false} // no conflict
	m, s := outcomeManager(t, d, dom)
	ctx := context.Background()
	att := seedAttestation(t, s, "did:plc:atprotoabsentaaaaaaaaaaa", "ap.com")

	outcome, _, err := m.ProcessAttestation(ctx, att)
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeTransient {
		t.Fatalf("outcome = %v, want OutcomeTransient (control absent)", outcome)
	}
	got, _ := s.GetAttestation(ctx, att.DID, att.Domain)
	if got.FailureKind != "transient" {
		t.Errorf("failure_kind = %q, want transient", got.FailureKind)
	}
}

func TestProcessAttestationOutcomeAtprotoCollisionActionRequired(t *testing.T) {
	// #865: control fails AND _atproto names a different DID → action_required.
	d := &mockDNSVerifier{result: dns.Result{MX: true, SPF: true, DKIM: true, DMARC: true}}
	dom := &outcomeDomainVerifier{ok: false, conflictDID: "did:plc:someoneelseaaaaaaaaaaaaa"}
	m, s := outcomeManager(t, d, dom)
	ctx := context.Background()
	att := seedAttestation(t, s, "did:plc:collideaaaaaaaaaaaaaaaaa", "co.com")

	outcome, reason, err := m.ProcessAttestation(ctx, att)
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeActionRequired {
		t.Fatalf("outcome = %v reason=%q, want OutcomeActionRequired", outcome, reason)
	}
	got, _ := s.GetAttestation(ctx, att.DID, att.Domain)
	if got.Status != "failed" || got.FailureKind != "action_required" {
		t.Errorf("status=%q kind=%q, want failed/action_required", got.Status, got.FailureKind)
	}
	if got.LastError == "" {
		t.Error("last_error should explain the collision")
	}
}

func TestProcessAttestationOutcomeSPFPlusAllActionRequired(t *testing.T) {
	// Control passes but SPF contains +all → structurally bad → action_required.
	d := &mockDNSVerifier{result: dns.Result{
		MX: true, SPF: false, DKIM: true, DMARC: true,
		Failures: []string{"SPF: contains +all (allows any sender)"},
	}}
	dom := &outcomeDomainVerifier{ok: true, method: "handle"}
	m, s := outcomeManager(t, d, dom)
	ctx := context.Background()
	att := seedAttestation(t, s, "did:plc:plusallaaaaaaaaaaaaaaaaa", "pa.com")

	outcome, _, err := m.ProcessAttestation(ctx, att)
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeActionRequired {
		t.Fatalf("outcome = %v, want OutcomeActionRequired (SPF +all)", outcome)
	}
	got, _ := s.GetAttestation(ctx, att.DID, att.Domain)
	if got.FailureKind != "action_required" {
		t.Errorf("failure_kind = %q, want action_required", got.FailureKind)
	}
}

func TestClassifyDNSFailuresTable(t *testing.T) {
	cases := []struct {
		name     string
		failures []string
		want     Outcome
	}{
		{"dkim no record", []string{"DKIM: no record for selector s"}, OutcomeTransient},
		{"dkim missing v=DKIM1", []string{"DKIM: selector s missing v=DKIM1"}, OutcomeTransient},
		{"spf no record", []string{"SPF: no v=spf1 record found"}, OutcomeTransient},
		{"spf no TXT", []string{"SPF: no TXT records found"}, OutcomeTransient},
		{"dmarc no record", []string{"DMARC: no record at _dmarc.x"}, OutcomeTransient},
		{"spf plus all", []string{"SPF: contains +all (allows any sender)"}, OutcomeActionRequired},
		{"plus all wins over absent", []string{"DKIM: no record for selector s", "SPF: contains +all (allows any sender)"}, OutcomeActionRequired},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := classifyDNSFailures(c.failures); got != c.want {
				t.Errorf("classifyDNSFailures(%v) = %v, want %v", c.failures, got, c.want)
			}
		})
	}
}
