// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"crypto/x509"
	"fmt"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"
)

const warmupTestMsg = "From: warmup@mail.cooperative.example.com\r\n" +
	"To: ops@example.com\r\n" +
	"Subject: Re: weekend notes [LH-0042]\r\n" +
	"Date: Mon, 01 Jan 2026 00:00:00 +0000\r\n" +
	"Message-ID: <test@mail.cooperative.example.com>\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"Hello there.\r\n"

const warmupTestMsgWithReplyTo = "From: warmup@mail.cooperative.example.com\r\n" +
	"To: ops@example.com\r\n" +
	"Reply-To: operator@cooperative.example.com\r\n" +
	"Subject: Re: weekend notes [LH-0042]\r\n" +
	"Date: Mon, 01 Jan 2026 00:00:00 +0000\r\n" +
	"Message-ID: <test@mail.cooperative.example.com>\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"Hello there.\r\n"

// dkimHTag extracts the h= header-list tag from a signed message's
// DKIM-Signature. It parses the signature into tags rather than substring-
// matching "h=", which would wrongly hit the bh= (body-hash) tag.
func dkimHTag(t *testing.T, signed string) string {
	t.Helper()
	const sig = "DKIM-Signature:"
	i := strings.Index(signed, sig)
	if i < 0 {
		t.Fatalf("no DKIM-Signature header:\n%s", signed)
	}
	// Read the header value, unfolding CRLF+WSP continuations, until the first
	// CRLF that starts a new (non-folded) header.
	rest := signed[i+len(sig):]
	var val strings.Builder
	for len(rest) >= 2 {
		if rest[0] == '\r' && rest[1] == '\n' {
			if len(rest) >= 3 && (rest[2] == ' ' || rest[2] == '\t') {
				rest = rest[3:] // folded continuation — drop CRLF+WSP
				continue
			}
			break // end of header
		}
		val.WriteByte(rest[0])
		rest = rest[1:]
	}
	clean := strings.NewReplacer(" ", "", "\t", "").Replace(val.String())
	for _, tag := range strings.Split(clean, ";") {
		if strings.HasPrefix(tag, "h=") {
			return strings.ToLower(strings.TrimPrefix(tag, "h="))
		}
	}
	t.Fatalf("no h= tag in DKIM-Signature: %q", val.String())
	return ""
}

func TestWarmupSigner_ReplyToCoveredWhenPresent(t *testing.T) {
	keys, err := GenerateDKIMKeys("warm1")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewWarmupSigner(keys.RSAPriv, "mail.cooperative.example.com", "warm1")
	if err != nil {
		t.Fatal(err)
	}

	// With a Reply-To present, it MUST be under the signature (in h=), so a
	// relay/receiver can't strip or forge it. The warming From domain is
	// send-only, so this Reply-To is the reply path — it has to be authentic.
	signed, err := signer.Sign(strings.NewReader(warmupTestMsgWithReplyTo))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if h := dkimHTag(t, string(signed)); !strings.Contains(h, "reply-to") {
		t.Errorf("h= tag %q does not cover reply-to", h)
	}

	// And it verifies end-to-end (proves the signature is valid with Reply-To).
	lookupTXT := func(domain string) ([]string, error) {
		if domain == "warm1._domainkey.mail.cooperative.example.com" {
			return []string{keys.RSADNSRecord()}, nil
		}
		return nil, fmt.Errorf("no record for %s", domain)
	}
	vs, err := dkim.VerifyWithOptions(strings.NewReader(string(signed)), &dkim.VerifyOptions{LookupTXT: lookupTXT})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(vs) != 1 || vs[0].Err != nil {
		t.Fatalf("verification failed: %+v", vs)
	}
}

func TestWarmupSigner_ReplyToAbsentSignsAndVerifies(t *testing.T) {
	keys, err := GenerateDKIMKeys("warm1")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewWarmupSigner(keys.RSAPriv, "mail.cooperative.example.com", "warm1")
	if err != nil {
		t.Fatal(err)
	}
	// reply-to is in warmupSignedHeaderKeys, so it is *over-signed*: h= lists it
	// even when the message carries no Reply-To. That is deliberate — an
	// over-signed header can't be forged in later (adding a Reply-To would break
	// the signature). A message without a Reply-To must still sign AND verify.
	signed, err := signer.Sign(strings.NewReader(warmupTestMsg))
	if err != nil {
		t.Fatalf("Sign without Reply-To: %v", err)
	}
	if h := dkimHTag(t, string(signed)); !strings.Contains(h, "reply-to") {
		t.Errorf("h= tag %q should over-sign reply-to even when absent", h)
	}
	lookupTXT := func(domain string) ([]string, error) {
		if domain == "warm1._domainkey.mail.cooperative.example.com" {
			return []string{keys.RSADNSRecord()}, nil
		}
		return nil, fmt.Errorf("no record for %s", domain)
	}
	vs, err := dkim.VerifyWithOptions(strings.NewReader(string(signed)), &dkim.VerifyOptions{LookupTXT: lookupTXT})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(vs) != 1 || vs[0].Err != nil {
		t.Fatalf("verification failed for message without Reply-To: %+v", vs)
	}
}

func TestNewWarmupSigner_RequiresFields(t *testing.T) {
	keys, err := GenerateDKIMKeys("warm1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewWarmupSigner(nil, "mail.cooperative.example.com", "warm1"); err == nil {
		t.Error("expected error for nil RSA key")
	}
	if _, err := NewWarmupSigner(keys.RSAPriv, "", "warm1"); err == nil {
		t.Error("expected error for empty domain")
	}
	if _, err := NewWarmupSigner(keys.RSAPriv, "mail.cooperative.example.com", ""); err == nil {
		t.Error("expected error for empty selector")
	}
}

func TestWarmupSigner_SingleRSASignatureVerbatimSelector(t *testing.T) {
	keys, err := GenerateDKIMKeys("warm1")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewWarmupSigner(keys.RSAPriv, "mail.cooperative.example.com", "warm1")
	if err != nil {
		t.Fatal(err)
	}

	signed, err := signer.Sign(strings.NewReader(warmupTestMsg))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	signedStr := string(signed)

	// Exactly ONE DKIM-Signature header — RSA only, no stacked Ed25519.
	if got := strings.Count(signedStr, "DKIM-Signature:"); got != 1 {
		t.Errorf("DKIM-Signature count = %d, want 1 (RSA only)", got)
	}

	// Selector must appear VERBATIM (no "r"/"e" suffix). This is what makes the
	// signature resolvable at warm1._domainkey.mail.cooperative.example.com.
	if !strings.Contains(signedStr, "s=warm1;") && !strings.Contains(signedStr, "s=warm1 ") {
		t.Errorf("expected verbatim selector s=warm1 in signature, got:\n%s", signedStr)
	}
	if strings.Contains(signedStr, "s=warm1r") || strings.Contains(signedStr, "s=warm1e") {
		t.Error("selector was suffixed (warm1r/warm1e) — must be verbatim warm1")
	}
	if !strings.Contains(signedStr, "d=mail.cooperative.example.com") {
		t.Error("missing d=mail.cooperative.example.com")
	}
	if !strings.Contains(signedStr, "a=rsa-sha256") {
		t.Error("expected a=rsa-sha256 (RSA only)")
	}
	if !strings.Contains(signedStr, "Hello there.") {
		t.Error("original body missing from signed message")
	}
}

func TestWarmupSigner_VerifyRoundtrip(t *testing.T) {
	keys, err := GenerateDKIMKeys("warm1")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewWarmupSigner(keys.RSAPriv, "mail.cooperative.example.com", "warm1")
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(strings.NewReader(warmupTestMsg))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Resolver publishing the RSA record at the verbatim selector — exactly the
	// DNS the operator set up (warm1._domainkey.mail.cooperative.example.com).
	lookupTXT := func(domain string) ([]string, error) {
		if domain == "warm1._domainkey.mail.cooperative.example.com" {
			return []string{keys.RSADNSRecord()}, nil
		}
		return nil, fmt.Errorf("no record for %s", domain)
	}
	verifications, err := dkim.VerifyWithOptions(strings.NewReader(string(signed)), &dkim.VerifyOptions{
		LookupTXT: lookupTXT,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(verifications) != 1 {
		t.Fatalf("verification count = %d, want 1", len(verifications))
	}
	if verifications[0].Err != nil {
		t.Errorf("verification failed: %v", verifications[0].Err)
	}
	if verifications[0].Domain != "mail.cooperative.example.com" {
		t.Errorf("verified domain = %q, want mail.cooperative.example.com", verifications[0].Domain)
	}
}

func TestWarmupSignerFromPKCS8_RoundTrip(t *testing.T) {
	keys, err := GenerateDKIMKeys("warm1")
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(keys.RSAPriv)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := WarmupSignerFromPKCS8(pkcs8, "mail.cooperative.example.com", "warm1")
	if err != nil {
		t.Fatalf("WarmupSignerFromPKCS8: %v", err)
	}
	if _, err := signer.Sign(strings.NewReader(warmupTestMsg)); err != nil {
		t.Errorf("Sign after PKCS8 load: %v", err)
	}
}

func TestWarmupSignerFromPKCS8_BadInput(t *testing.T) {
	if _, err := WarmupSignerFromPKCS8(nil, "mail.cooperative.example.com", "warm1"); err == nil {
		t.Error("expected error for empty key bytes")
	}
	if _, err := WarmupSignerFromPKCS8([]byte("not pkcs8"), "mail.cooperative.example.com", "warm1"); err == nil {
		t.Error("expected error for corrupt key bytes")
	}
	// An Ed25519 PKCS#8 key must be rejected — the warmer is RSA-only.
	keys, err := GenerateDKIMKeys("warm1")
	if err != nil {
		t.Fatal(err)
	}
	edPKCS8, err := x509.MarshalPKCS8PrivateKey(keys.EdPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WarmupSignerFromPKCS8(edPKCS8, "mail.cooperative.example.com", "warm1"); err == nil {
		t.Error("expected error when handed an Ed25519 key (RSA-only signer)")
	}
}
