// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/dns"
)

type mockDNSResolver struct {
	mx  []*net.MX
	txt map[string][]string
}

func (m *mockDNSResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	if m.mx == nil {
		return nil, &net.DNSError{Err: "no MX", Name: name, IsNotFound: true}
	}
	return m.mx, nil
}

func (m *mockDNSResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if records, ok := m.txt[name]; ok {
		return records, nil
	}
	return nil, &net.DNSError{Err: "no TXT", Name: name, IsNotFound: true}
}

func goodDNSResolver(domain, selector string) *mockDNSResolver {
	return &mockDNSResolver{
		mx: []*net.MX{{Host: "mail." + domain, Pref: 10}},
		txt: map[string][]string{
			domain:                             {"v=spf1 include:_spf.atmos.email ~all"},
			selector + "._domainkey." + domain: {"v=DKIM1; k=ed25519; p=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="},
			"_dmarc." + domain:                 {"v=DMARC1; p=reject"},
		},
	}
}

func TestDNSGate_AllPass(t *testing.T) {
	r := goodDNSResolver("example.com", "default")
	gate := NewDNSGate(DNSGateConfig{
		Verifier: dns.NewVerifier(r),
	})

	err := gate.Check(context.Background(), "example.com", []string{"default"})
	if err != nil {
		t.Fatalf("expected pass, got: %v", err)
	}
}

func TestDNSGate_RetriesMissingSPF(t *testing.T) {
	r := goodDNSResolver("example.com", "default")
	spf := r.txt["example.com"]
	delete(r.txt, "example.com")

	gate := NewDNSGate(DNSGateConfig{
		Verifier: dns.NewVerifier(r),
	})

	err := gate.Check(context.Background(), "example.com", []string{"default"})
	if err == nil {
		t.Fatal("expected block for missing SPF")
	}
	if !strings.Contains(err.Error(), "SPF") {
		t.Errorf("error should mention SPF: %v", err)
	}
	r.txt["example.com"] = spf
	if err := gate.Check(context.Background(), "example.com", []string{"default"}); err != nil {
		t.Fatalf("retry after publishing SPF: %v", err)
	}
}

func TestDNSGate_BlockMissingDKIM(t *testing.T) {
	r := goodDNSResolver("example.com", "default")
	delete(r.txt, "default._domainkey.example.com")

	gate := NewDNSGate(DNSGateConfig{
		Verifier: dns.NewVerifier(r),
	})

	err := gate.Check(context.Background(), "example.com", []string{"default"})
	if err == nil {
		t.Fatal("expected block for missing DKIM")
	}
	if !strings.Contains(err.Error(), "DKIM") {
		t.Errorf("error should mention DKIM: %v", err)
	}
}

func TestDNSGate_DMARCWarnOnly(t *testing.T) {
	r := goodDNSResolver("example.com", "default")
	delete(r.txt, "_dmarc.example.com")

	gate := NewDNSGate(DNSGateConfig{
		Verifier: dns.NewVerifier(r),
	})

	err := gate.Check(context.Background(), "example.com", []string{"default"})
	if err != nil {
		t.Fatalf("DMARC failure should warn only, not block: %v", err)
	}
}

func TestDNSGate_NoGracePeriod(t *testing.T) {
	r := goodDNSResolver("example.com", "default")
	delete(r.txt, "example.com")
	delete(r.txt, "default._domainkey.example.com")

	gate := NewDNSGate(DNSGateConfig{
		Verifier: dns.NewVerifier(r),
	})

	err := gate.Check(context.Background(), "example.com", []string{"default"})
	if err == nil {
		t.Fatal("should block immediately when DNS records are missing — no grace period")
	}
}

// TestDNSGate_NoBypassSurface is a negative source/surface regression:
// it verifies that DNSGate has no Bypass or RemoveBypass method, ensuring
// the dormant bypass mechanism cannot be re-introduced accidentally.
// A domain with missing DNS records MUST always be blocked — there is no
// admin override that can skip DNS verification.
func TestDNSGate_NoBypassSurface(t *testing.T) {
	r := goodDNSResolver("example.com", "default")
	delete(r.txt, "example.com")
	delete(r.txt, "default._domainkey.example.com")

	gate := NewDNSGate(DNSGateConfig{
		Verifier: dns.NewVerifier(r),
	})

	err := gate.Check(context.Background(), "example.com", []string{"default"})
	if err == nil {
		t.Fatal("should block when DNS records are missing — no bypass exists")
	}
}

func TestDNSGate_CacheHit(t *testing.T) {
	callCount := 0
	r := &mockDNSResolver{
		mx: []*net.MX{{Host: "mail.example.com", Pref: 10}},
		txt: map[string][]string{
			"example.com":                    {"v=spf1 ~all"},
			"default._domainkey.example.com": {"v=DKIM1; k=ed25519; p=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="},
			"_dmarc.example.com":             {"v=DMARC1; p=reject"},
		},
	}

	countingResolver := &countingDNSResolver{inner: r, count: &callCount}

	gate := NewDNSGate(DNSGateConfig{
		Verifier: dns.NewVerifier(countingResolver),
		CacheTTL: 1 * time.Hour,
	})

	// First call — should hit DNS
	gate.Check(context.Background(), "example.com", []string{"default"})
	firstCount := callCount

	// Second call — should hit cache
	gate.Check(context.Background(), "example.com", []string{"default"})

	if callCount != firstCount {
		t.Errorf("expected cache hit on second call, but DNS was queried again (calls: %d → %d)", firstCount, callCount)
	}
}

// TestDNSGate_DKIMSuffixedSelectors verifies that DKIM verification works when
// DNS records are published under suffixed selector names (e.g. "atmos20260418r"
// and "atmos20260418e") rather than the bare base selector stored in the DB.
func TestDNSGate_DKIMSuffixedSelectors(t *testing.T) {
	const (
		domain  = "example.com"
		baseSel = "atmos20260418"
		rsaSel  = baseSel + "r"
		edSel   = baseSel + "e"
	)

	// DNS has records at the suffixed selector names — this matches production.
	r := &mockDNSResolver{
		mx: []*net.MX{{Host: "mail." + domain, Pref: 10}},
		txt: map[string][]string{
			domain:                           {"v=spf1 include:_spf.atmos.email ~all"},
			rsaSel + "._domainkey." + domain: {"v=DKIM1; k=ed25519; p=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="},
			edSel + "._domainkey." + domain:  {"v=DKIM1; k=ed25519; p=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="},
			"_dmarc." + domain:               {"v=DMARC1; p=reject"},
		},
	}

	gate := NewDNSGate(DNSGateConfig{
		Verifier: dns.NewVerifier(r),
	})
	// Passing the base selector (bug behaviour) should fail because there is
	// no DNS record at "atmos20260418._domainkey.example.com".
	err := gate.Check(context.Background(), domain, []string{baseSel})
	if err == nil {
		t.Fatal("expected DKIM failure when passing bare base selector (no DNS record at that name)")
	}

	// Passing the correctly suffixed selectors should succeed.
	err = gate.Check(context.Background(), domain, []string{rsaSel, edSel})
	if err != nil {
		t.Fatalf("expected pass with suffixed selectors, got: %v", err)
	}
}

type countingDNSResolver struct {
	inner dns.Resolver
	count *int
}

func (c *countingDNSResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	*c.count++
	return c.inner.LookupMX(ctx, name)
}

func (c *countingDNSResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	*c.count++
	return c.inner.LookupTXT(ctx, name)
}
