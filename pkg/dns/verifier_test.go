// SPDX-License-Identifier: AGPL-3.0-or-later

package dns

import (
	"context"
	"net"
	"strings"
	"testing"
)

// mockResolver implements Resolver with canned responses.
type mockResolver struct {
	mx     []*net.MX
	mxErr  error
	txt    map[string][]string
	txtErr map[string]error

	// Call accounting (used by the input-validation tests to assert
	// that malformed domains/selectors never reach the resolver).
	mxCalls    int
	txtCalls   int
	txtQueries []string // every TXT query name, in call order
}

func (m *mockResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	m.mxCalls++
	if m.mxErr != nil {
		return nil, m.mxErr
	}
	if m.mx == nil {
		return nil, &net.DNSError{Err: "no MX", Name: name, IsNotFound: true}
	}
	return m.mx, nil
}

func (m *mockResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	m.txtCalls++
	m.txtQueries = append(m.txtQueries, name)
	if err := m.txtErr[name]; err != nil {
		return nil, err
	}
	if records, ok := m.txt[name]; ok {
		return records, nil
	}
	return nil, &net.DNSError{Err: "no TXT", Name: name, IsNotFound: true}
}

func goodResolver(domain string, selectors []string) *mockResolver {
	txt := map[string][]string{
		domain:             {"v=spf1 include:_spf.google.com ~all"},
		"_dmarc." + domain: {"v=DMARC1; p=reject; rua=mailto:dmarc@" + domain},
	}
	for _, sel := range selectors {
		txt[sel+"._domainkey."+domain] = []string{"v=DKIM1; k=ed25519; p=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="}
	}

	return &mockResolver{
		mx:  []*net.MX{{Host: "mail." + domain, Pref: 10}},
		txt: txt,
	}
}

func TestVerifyAllPass(t *testing.T) {
	r := goodResolver("example.com", []string{"sel1", "sel2"})
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", []string{"sel1", "sel2"})
	if !result.Pass() {
		t.Errorf("expected all pass, got: MX=%v SPF=%v DKIM=%v DMARC=%v",
			result.MX, result.SPF, result.DKIM, result.DMARC)
		for _, f := range result.Failures {
			t.Errorf("  failure: %s", f)
		}
	}
	if len(result.MXRecords) != 1 || result.MXRecords[0].Host != "mail.example.com" || result.MXRecords[0].Preference != 10 {
		t.Fatalf("MXRecords = %#v, want mail.example.com priority 10", result.MXRecords)
	}
}

// TestPass_MXNotRequired pins the chainlink #367 contract: Pass()
// must succeed with SPF + DKIM + DMARC even when MX is missing.
// Sending-only operators (the common case for the relay's members)
// legitimately publish no MX. Re-introducing MX into Pass() would
// silently block label issuance — exactly the bug a member
// hit on prod 2026-05-08.
func TestPass_MXNotRequired(t *testing.T) {
	cases := []struct {
		name   string
		result Result
		want   bool
	}{
		{"all-true", Result{MX: true, SPF: true, DKIM: true, DMARC: true}, true},
		{"no-mx", Result{MX: false, SPF: true, DKIM: true, DMARC: true}, true},
		{"no-spf", Result{MX: true, SPF: false, DKIM: true, DMARC: true}, false},
		{"no-dkim", Result{MX: true, SPF: true, DKIM: false, DMARC: true}, false},
		{"no-dmarc", Result{MX: true, SPF: true, DKIM: true, DMARC: false}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.result.Pass(); got != tc.want {
				t.Errorf("Pass() = %v, want %v for %+v", got, tc.want, tc.result)
			}
		})
	}
}

func TestVerifyNoMX(t *testing.T) {
	r := goodResolver("example.com", []string{"sel1"})
	r.mx = nil
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", []string{"sel1"})
	if result.MX {
		t.Error("MX should fail with no records")
	}
	// Post-#367: MX is intentionally NOT in Pass(). Sending-only
	// domains legitimately have no MX. The check still runs (so
	// operators can audit Result.Failures), but it doesn't gate
	// label issuance. Asserting Pass() == true here is the explicit
	// contract — re-introducing MX into Pass() would re-create the
	// silent-fail UX a member hit on prod 2026-05-08.
	if !result.Pass() {
		t.Error("Pass() must succeed with MX missing when SPF/DKIM/DMARC are present (chainlink #367)")
	}
}

func TestVerifyMXLookupFailure(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		unavailable bool
	}{
		{"timeout", &net.DNSError{Err: "timeout", IsTimeout: true}, true},
		{"server-failure", &net.DNSError{Err: "SERVFAIL", IsTemporary: true}, true},
		{"not-found", &net.DNSError{Err: "no such host", IsNotFound: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := goodResolver("example.com", []string{"sel1"})
			r.mxErr = tc.err
			result := NewVerifier(r).Verify(context.Background(), "example.com", []string{"sel1"})
			if result.MX || result.MXLookupFailed != tc.unavailable {
				t.Fatalf("MX=%v unavailable=%v, want false/%v", result.MX, result.MXLookupFailed, tc.unavailable)
			}
			if !result.Pass() {
				t.Fatal("MX lookup failure must not block sending-only DNS verification")
			}
		})
	}
}

func TestVerifyNoSPF(t *testing.T) {
	r := goodResolver("example.com", []string{"sel1"})
	delete(r.txt, "example.com")
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", []string{"sel1"})
	if result.SPF {
		t.Error("SPF should fail with no TXT record")
	}
}

func TestVerifySPFPlusAll(t *testing.T) {
	r := goodResolver("example.com", []string{"sel1"})
	r.txt["example.com"] = []string{"v=spf1 +all"}
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", []string{"sel1"})
	if result.SPF {
		t.Error("SPF should fail with +all")
	}
}

func TestVerifyMissingDKIM(t *testing.T) {
	r := goodResolver("example.com", []string{"sel1"})
	// sel2 is declared but not in DNS
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", []string{"sel1", "sel2"})
	if result.DKIM {
		t.Error("DKIM should fail when a selector is missing")
	}
}

func TestVerifyDMARCNone(t *testing.T) {
	r := goodResolver("example.com", []string{"sel1"})
	r.txt["_dmarc.example.com"] = []string{"v=DMARC1; p=none"}
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", []string{"sel1"})
	if result.DMARC {
		t.Error("DMARC should fail with p=none")
	}
}

func TestVerifyDMARCQuarantine(t *testing.T) {
	r := goodResolver("example.com", []string{"sel1"})
	r.txt["_dmarc.example.com"] = []string{"v=DMARC1; p=quarantine"}
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", []string{"sel1"})
	if !result.DMARC {
		t.Error("DMARC should pass with p=quarantine")
	}
}

func TestVerifySPFPlusAllSubstring(t *testing.T) {
	// "+all" appearing as a substring (e.g. in a domain) should NOT trigger rejection
	r := goodResolver("example.com", []string{"sel1"})
	r.txt["example.com"] = []string{"v=spf1 include:+allmail.example.com ~all"}
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", []string{"sel1"})
	if !result.SPF {
		t.Error("SPF should pass — +all is a substring, not a standalone mechanism")
	}
}

func TestVerifyDKIMEmptySelectors(t *testing.T) {
	r := goodResolver("example.com", []string{})
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", []string{})
	if result.DKIM {
		t.Error("DKIM should fail with empty selectors")
	}
}

func TestVerifyNoDMARC(t *testing.T) {
	r := goodResolver("example.com", []string{"sel1"})
	delete(r.txt, "_dmarc.example.com")
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", []string{"sel1"})
	if result.DMARC {
		t.Error("DMARC should fail with no record")
	}
}

func TestDMARC_SubdomainInheritsOrgSP(t *testing.T) {
	r := &mockResolver{
		mx: []*net.MX{{Host: "mail.example.com", Pref: 10}},
		txt: map[string][]string{
			"mail.example.com":                 {"v=spf1 include:_spf.google.com ~all"},
			"sel1._domainkey.mail.example.com": {"v=DKIM1; k=ed25519; p=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="},
			"_dmarc.example.com":               {"v=DMARC1; p=reject; sp=quarantine; rua=mailto:dmarc@example.com"},
		},
	}
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "mail.example.com", []string{"sel1"})
	if !result.DMARC {
		t.Errorf("DMARC should pass: subdomain inherits sp=quarantine from org domain; failures: %v", result.Failures)
	}
}

func TestDMARC_SubdomainInheritsOrgP_NoSP(t *testing.T) {
	r := &mockResolver{
		mx: []*net.MX{{Host: "mail.example.com", Pref: 10}},
		txt: map[string][]string{
			"mail.example.com":                 {"v=spf1 include:_spf.google.com ~all"},
			"sel1._domainkey.mail.example.com": {"v=DKIM1; k=ed25519; p=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="},
			"_dmarc.example.com":               {"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"},
		},
	}
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "mail.example.com", []string{"sel1"})
	if !result.DMARC {
		t.Errorf("DMARC should pass: subdomain falls back to org p=reject when no sp=; failures: %v", result.Failures)
	}
}

func TestDMARC_SubdomainOwnRecordTakesPrecedence(t *testing.T) {
	r := &mockResolver{
		mx: []*net.MX{{Host: "mail.example.com", Pref: 10}},
		txt: map[string][]string{
			"mail.example.com":                 {"v=spf1 include:_spf.google.com ~all"},
			"sel1._domainkey.mail.example.com": {"v=DKIM1; k=ed25519; p=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="},
			"_dmarc.mail.example.com":          {"v=DMARC1; p=quarantine"},
			"_dmarc.example.com":               {"v=DMARC1; p=none"},
		},
	}
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "mail.example.com", []string{"sel1"})
	if !result.DMARC {
		t.Errorf("DMARC should pass: subdomain's own p=quarantine takes precedence over org p=none; failures: %v", result.Failures)
	}
}

func TestDMARC_NXDomainAtBothLevels(t *testing.T) {
	r := &mockResolver{
		mx: []*net.MX{{Host: "mail.example.com", Pref: 10}},
		txt: map[string][]string{
			"mail.example.com":                 {"v=spf1 include:_spf.google.com ~all"},
			"sel1._domainkey.mail.example.com": {"v=DKIM1; k=ed25519; p=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="},
		},
	}
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "mail.example.com", []string{"sel1"})
	if result.DMARC {
		t.Error("DMARC should fail: no record at subdomain or org domain")
	}
	foundOrgMsg := false
	for _, f := range result.Failures {
		if strings.Contains(f, "example.com") {
			foundOrgMsg = true
		}
	}
	if !foundOrgMsg {
		t.Errorf("failure message should reference the org domain; got: %v", result.Failures)
	}
}

func TestDMARC_SubdomainInheritsOrgSPNone(t *testing.T) {
	r := &mockResolver{
		mx: []*net.MX{{Host: "mail.example.com", Pref: 10}},
		txt: map[string][]string{
			"mail.example.com":                 {"v=spf1 include:_spf.google.com ~all"},
			"sel1._domainkey.mail.example.com": {"v=DKIM1; k=ed25519; p=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="},
			"_dmarc.example.com":               {"v=DMARC1; p=reject; sp=none"},
		},
	}
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "mail.example.com", []string{"sel1"})
	if result.DMARC {
		t.Error("DMARC should fail: org sp=none is too permissive")
	}
}

func TestDMARC_BareOrgDomain(t *testing.T) {
	r := goodResolver("example.com", []string{"sel1"})
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", []string{"sel1"})
	if !result.DMARC {
		t.Errorf("DMARC should pass for bare org domain with p=reject; failures: %v", result.Failures)
	}
}

func TestDMARC_FailureMessageNamesCheckedDomain(t *testing.T) {
	r := &mockResolver{
		mx: []*net.MX{{Host: "mail.example.com", Pref: 10}},
		txt: map[string][]string{
			"mail.example.com":                 {"v=spf1 include:_spf.google.com ~all"},
			"sel1._domainkey.mail.example.com": {"v=DKIM1; k=ed25519; p=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="},
		},
	}
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "mail.example.com", []string{"sel1"})
	if result.DMARC {
		t.Fatal("expected DMARC to fail")
	}
	for _, f := range result.Failures {
		if strings.Contains(f, "DMARC") {
			return
		}
	}
	t.Errorf("no DMARC failure message found; got: %v", result.Failures)
}

// --- Security re-audit #1564: input validation (charset + length) ---

// TestVerify_RejectsMalformedDomainWithoutLookup asserts that a domain
// containing characters outside the DNS-name charset (or exceeding the
// 253-byte length limit) is rejected WITHOUT issuing any resolver calls
// and yields a non-passing, non-critical-passing Result.
//
// The raw malformed bytes must never reach the resolver (and therefore
// never reach the Failures slice, a log/UI sink).
func TestVerify_RejectsMalformedDomainWithoutLookup(t *testing.T) {
	cases := []struct {
		name   string
		domain string
	}{
		{"semicolon injection", "a;b.com"},
		{"space injection", "evil .com"},
		{"underscore dmarc injection", "_dmarc injection"},
		{"overlength 254", strings.Repeat("a", 254) + ".com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := goodResolver(tc.domain, []string{"default"})
			v := NewVerifier(r)

			result := v.Verify(context.Background(), tc.domain, []string{"default"})

			if result.Pass() {
				t.Errorf("Pass() must be false for malformed domain %q", tc.domain)
			}
			if result.CriticalPass() {
				t.Errorf("CriticalPass() must be false for malformed domain %q", tc.domain)
			}
			if r.mxCalls != 0 || r.txtCalls != 0 {
				t.Errorf("resolver must NOT be called for malformed domain %q; got mxCalls=%d txtCalls=%d",
					tc.domain, r.mxCalls, r.txtCalls)
			}
			for _, f := range result.Failures {
				if strings.Contains(f, tc.domain) {
					t.Errorf("failure message must not echo raw malformed domain bytes; got %q in %q",
						tc.domain, f)
				}
			}
		})
	}
}

// TestCheckDKIM_RejectsMalformedSelector asserts that a DKIM selector
// failing charset/length validation is marked failed WITHOUT issuing a
// LookupTXT for it, and the Failures entry must not contain the raw
// invalid selector bytes (log/UI injection sink).
func TestCheckDKIM_RejectsMalformedSelector(t *testing.T) {
	badSelectors := []string{
		"x y",
		"a..b",
		strings.Repeat("a", 64),
		"sel\nv=DKIM1",
	}
	r := goodResolver("example.com", badSelectors)
	// Pre-seed DNS so a LookupTXT WOULD succeed if it were issued —
	// the test asserts it is NOT issued.
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", badSelectors)

	if result.DKIM {
		t.Errorf("DKIM must fail when selectors are malformed; got DKIM=true")
	}
	for _, sel := range badSelectors {
		// No LookupTXT should have been issued for any malformed selector.
		wantQ := sel + "._domainkey.example.com"
		for _, q := range r.txtQueries {
			if q == wantQ {
				t.Errorf("LookupTXT must NOT be issued for malformed selector %q (query %q was issued)", sel, q)
			}
		}
		// Failures must not echo the raw invalid selector bytes.
		for _, f := range result.Failures {
			if strings.Contains(f, sel) {
				t.Errorf("failure entry must not contain raw invalid selector bytes %q; got %q", sel, f)
			}
		}
	}
}

// TestCheckDKIM_ValidSelectorUnchanged is a regression guard: a valid
// selector like "default" with a v=DKIM1 TXT record must still pass
// DKIM and issue exactly one LookupTXT for "default._domainkey.<domain>".
func TestCheckDKIM_ValidSelectorUnchanged(t *testing.T) {
	r := goodResolver("example.com", []string{"default"})
	v := NewVerifier(r)

	result := v.Verify(context.Background(), "example.com", []string{"default"})

	if !result.DKIM {
		t.Errorf("DKIM must pass for valid selector 'default'; failures: %v", result.Failures)
	}
	// Exactly one LookupTXT must be issued for the valid selector's
	// _domainkey name (plus one each for SPF and DMARC = 3 total).
	wantQ := "default._domainkey.example.com"
	dkimQs := 0
	for _, q := range r.txtQueries {
		if q == wantQ {
			dkimQs++
		}
	}
	if dkimQs != 1 {
		t.Errorf("expected exactly one LookupTXT for %q; got %d (queries: %v)", wantQ, dkimQs, r.txtQueries)
	}
	if r.txtCalls != 3 {
		t.Errorf("expected 3 total TXT lookups (SPF+DKIM+DMARC); got %d", r.txtCalls)
	}
}
