// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"
)

func TestGenerateDKIMKeys(t *testing.T) {
	selector := "atmos20260406"
	keys, err := GenerateDKIMKeys(selector)
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}

	if keys.Selector != selector {
		t.Errorf("Selector = %q, want %q", keys.Selector, selector)
	}

	// Verify RSA key
	if keys.RSAPriv == nil {
		t.Fatal("RSAPriv is nil")
	}
	if keys.RSAPriv.N.BitLen() != 2048 {
		t.Errorf("RSA key size = %d bits, want 2048", keys.RSAPriv.N.BitLen())
	}

	// Verify Ed25519 key
	if len(keys.EdPriv) != ed25519.PrivateKeySize {
		t.Errorf("Ed25519 key size = %d, want %d", len(keys.EdPriv), ed25519.PrivateKeySize)
	}
}

func TestDKIMDNSRecords(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260406")
	if err != nil {
		t.Fatal(err)
	}

	rsaRec := keys.RSADNSRecord()
	edRec := keys.EdDNSRecord()

	// RSA record
	if !strings.HasPrefix(rsaRec, "v=DKIM1; k=rsa; p=") {
		t.Errorf("RSA DNS record has wrong prefix: %q", rsaRec)
	}
	if len(rsaRec) < 50 {
		t.Errorf("RSA DNS record too short: %d chars", len(rsaRec))
	}

	// Ed25519 record
	if !strings.HasPrefix(edRec, "v=DKIM1; k=ed25519; p=") {
		t.Errorf("Ed25519 DNS record has wrong prefix: %q", edRec)
	}
	if len(edRec) < 30 {
		t.Errorf("Ed25519 DNS record too short: %d chars", len(edRec))
	}
}

func TestDKIMSelectorNames(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260406")
	if err != nil {
		t.Fatal(err)
	}

	rsaSel := keys.RSASelectorName()
	edSel := keys.EdSelectorName()

	if rsaSel != "atmos20260406r" {
		t.Errorf("RSA selector = %q, want %q", rsaSel, "atmos20260406r")
	}
	if edSel != "atmos20260406e" {
		t.Errorf("Ed25519 selector = %q, want %q", edSel, "atmos20260406e")
	}
}

func TestSplitTXTRecord_ShortValueUnchanged(t *testing.T) {
	v := "v=DKIM1; k=ed25519; p=MCowBQYDK2VwAyEA"
	got := SplitTXTRecord(v)
	if got != v {
		t.Errorf("SplitTXTRecord(short) = %q, want %q (must be unchanged)", got, v)
	}
}

func TestSplitTXTRecord_EmptyString(t *testing.T) {
	got := SplitTXTRecord("")
	if got != "" {
		t.Errorf("SplitTXTRecord(\"\") = %q, want \"\"", got)
	}
}

func TestSplitTXTRecord_Exactly255Unchanged(t *testing.T) {
	v := strings.Repeat("a", 255)
	got := SplitTXTRecord(v)
	if got != v {
		t.Errorf("SplitTXTRecord(255 bytes) = %q, want input unchanged", got)
	}
}

func TestSplitTXTRecord_Over255SplitsIntoQuotedChunks(t *testing.T) {
	v := "v=DKIM1; k=rsa; p=" + strings.Repeat("A", 300)
	got := SplitTXTRecord(v)
	if got == v {
		t.Fatal("SplitTXTRecord(long) returned input unchanged; expected split form")
	}
	if !strings.HasPrefix(got, `"`) {
		t.Fatalf("split form does not start with a quote: %q", got[:10])
	}
	if !strings.HasSuffix(got, `"`) {
		t.Fatalf("split form does not end with a quote: %q", got[len(got)-10:])
	}
	if !strings.Contains(got, `" "`) {
		t.Fatal("split form does not contain a quote-space-quote separator")
	}
}

func TestSplitTXTRecord_ChunksConcatenateToOriginal(t *testing.T) {
	original := "v=DKIM1; k=rsa; p=" + strings.Repeat("MIIBIjANBgkqhkiG9w0BAQEFAA", 20)
	got := SplitTXTRecord(original)

	var rebuilt strings.Builder
	for _, chunk := range strings.Split(got, `" "`) {
		trimmed := strings.Trim(chunk, `"`)
		rebuilt.WriteString(trimmed)
	}
	if rebuilt.String() != original {
		t.Errorf("chunks do not concatenate back to original:\n got=%q\nwant=%q", rebuilt.String(), original)
	}
}

func TestSplitTXTRecord_NoChunkExceeds255(t *testing.T) {
	v := "v=DKIM1; k=rsa; p=" + strings.Repeat("B", 600)
	got := SplitTXTRecord(v)
	for i, chunk := range strings.Split(got, `" "`) {
		inner := strings.Trim(chunk, `"`)
		if len(inner) > 255 {
			t.Errorf("chunk %d is %d bytes, max is 255", i, len(inner))
		}
	}
}

func TestSplitTXTRecord_RealRSARecord(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260507")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}
	raw := keys.RSADNSRecord()
	if len(raw) <= 255 {
		t.Fatalf("RSA record is only %d bytes; expected >255 for RSA-2048", len(raw))
	}
	got := SplitTXTRecord(raw)
	if got == raw {
		t.Fatal("SplitTXTRecord(RSA record) returned input unchanged; expected split form")
	}
	if !strings.HasPrefix(got, `"v=DKIM1`) {
		t.Errorf("split form does not start with quoted v=DKIM1: %q", got[:20])
	}
	// Verify concatenation round-trips.
	var rebuilt strings.Builder
	for _, chunk := range strings.Split(got, `" "`) {
		rebuilt.WriteString(strings.Trim(chunk, `"`))
	}
	if rebuilt.String() != raw {
		t.Error("split chunks do not concatenate back to the original RSA record")
	}
}

// TestDKIMKeysFromStored locks the round-trip contract relied on by
// the per-domain UI page (Chainlink #338): bytes that the relay
// persists in member_domains.dkim_rsa_priv / dkim_ed_priv must be
// reconstructible into a DKIMKeys whose RSADNSRecord / EdDNSRecord
// match the original keys'. Without this guarantee the per-domain
// page can't render canonical TXT values from stored material.
func TestDKIMKeysFromStored(t *testing.T) {
	orig, err := GenerateDKIMKeys("atmos20260507")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}
	rsaBytes, err := x509.MarshalPKCS8PrivateKey(orig.RSAPriv)
	if err != nil {
		t.Fatalf("MarshalPKCS8 RSA: %v", err)
	}
	edBytes, err := x509.MarshalPKCS8PrivateKey(orig.EdPriv)
	if err != nil {
		t.Fatalf("MarshalPKCS8 Ed25519: %v", err)
	}

	got, err := DKIMKeysFromStored(orig.Selector, rsaBytes, edBytes)
	if err != nil {
		t.Fatalf("DKIMKeysFromStored: %v", err)
	}
	if got.Selector != orig.Selector {
		t.Errorf("Selector = %q, want %q", got.Selector, orig.Selector)
	}
	if got.RSADNSRecord() != orig.RSADNSRecord() {
		t.Errorf("RSADNSRecord round-trip mismatch:\n got=%q\nwant=%q", got.RSADNSRecord(), orig.RSADNSRecord())
	}
	if got.EdDNSRecord() != orig.EdDNSRecord() {
		t.Errorf("EdDNSRecord round-trip mismatch:\n got=%q\nwant=%q", got.EdDNSRecord(), orig.EdDNSRecord())
	}
}

// TestDKIMKeysFromStored_BadBytes pins the error path: corrupt or
// empty stored bytes must return an error rather than panic. The
// per-domain handler treats the error as non-fatal and degrades to
// the "DKIM TXT values aren't available" branch.
func TestDKIMKeysFromStored_BadBytes(t *testing.T) {
	if _, err := DKIMKeysFromStored("sel", []byte("not pkcs8"), []byte("also not")); err == nil {
		t.Error("expected error from corrupt bytes, got nil")
	}
	if _, err := DKIMKeysFromStored("sel", nil, nil); err == nil {
		t.Error("expected error from empty bytes, got nil")
	}
}

func TestDualDKIMSign(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260406")
	if err != nil {
		t.Fatal(err)
	}

	signer := NewDKIMSigner(keys, "example.com")

	msg := "From: test@example.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nHello world\r\n"

	signed, err := signer.Sign(strings.NewReader(msg))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	signedStr := string(signed)

	// Should have two DKIM-Signature headers
	count := strings.Count(signedStr, "DKIM-Signature:")
	if count != 2 {
		t.Errorf("DKIM-Signature count = %d, want 2", count)
	}

	// Should contain both selectors
	if !strings.Contains(signedStr, "s=atmos20260406r") {
		t.Error("missing RSA selector in signed message")
	}
	if !strings.Contains(signedStr, "s=atmos20260406e") {
		t.Error("missing Ed25519 selector in signed message")
	}

	// Should contain the domain
	if !strings.Contains(signedStr, "d=example.com") {
		t.Error("missing domain in signed message")
	}

	// Original message body should be preserved
	if !strings.Contains(signedStr, "Hello world") {
		t.Error("original body missing from signed message")
	}
}

func TestDKIMSignEmptyBody(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260406")
	if err != nil {
		t.Fatal(err)
	}

	signer := NewDKIMSigner(keys, "example.com")
	msg := "From: test@example.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\n"

	signed, err := signer.Sign(strings.NewReader(msg))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(signed) == 0 {
		t.Error("signed message is empty")
	}
}

// parseDKIMSignatures returns all DKIM-Signature header values from a signed
// message, in document order. The returned slice entries are the unfolded
// tag=value portion of the header (no "DKIM-Signature:" prefix).
func parseDKIMSignatures(t *testing.T, signed []byte) []string {
	t.Helper()
	lines := strings.Split(string(signed), "\r\n")
	var sigs []string
	var cur strings.Builder
	collecting := false
	for _, line := range lines {
		// Blank line = end of headers.
		if line == "" {
			if collecting {
				sigs = append(sigs, cur.String())
			}
			return sigs
		}
		// Continuation line (folded header).
		if collecting && (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) {
			cur.WriteString(" ")
			cur.WriteString(strings.TrimLeft(line, " \t"))
			continue
		}
		// Non-continuation line — flush any prior signature.
		if collecting {
			sigs = append(sigs, cur.String())
			cur.Reset()
			collecting = false
		}
		if strings.HasPrefix(strings.ToLower(line), "dkim-signature:") {
			cur.WriteString(strings.TrimSpace(line[len("dkim-signature:"):]))
			collecting = true
		}
	}
	if collecting {
		sigs = append(sigs, cur.String())
	}
	return sigs
}

// sigTag extracts a tag value (e.g. d, s, a, h) from a DKIM-Signature header
// body. Returns "" if not found.
func sigTag(sig, tag string) string {
	for _, part := range strings.Split(sig, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, tag+"=") {
			return strings.TrimSpace(part[len(tag)+1:])
		}
	}
	return ""
}

func TestDualDomainSigner_FourSignatures(t *testing.T) {
	memberKeys, err := GenerateDKIMKeys("atmos20260417")
	if err != nil {
		t.Fatal(err)
	}
	operatorKeys, err := GenerateDKIMKeys("atmos20260417")
	if err != nil {
		t.Fatal(err)
	}

	signer := NewDualDomainSigner(memberKeys, operatorKeys, "example.com", "atmos.email")

	msg := "From: a@example.com\r\n" +
		"To: b@gmail.com\r\n" +
		"Subject: test\r\n" +
		"Feedback-ID: transactional:did:plc:abc:example.com:comail\r\n" +
		"\r\n" +
		"body\r\n"

	signed, err := signer.Sign(strings.NewReader(msg))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	sigs := parseDKIMSignatures(t, signed)
	if len(sigs) != 4 {
		t.Fatalf("DKIM signature count = %d, want 4\nSIGNED:\n%s", len(sigs), signed)
	}

	// Tally by (d, a) so we assert exactly the expected matrix.
	var rsaMember, edMember, rsaOperator, edOperator int
	for _, s := range sigs {
		d := sigTag(s, "d")
		a := sigTag(s, "a")
		switch {
		case d == "example.com" && a == "rsa-sha256":
			rsaMember++
		case d == "example.com" && a == "ed25519-sha256":
			edMember++
		case d == "atmos.email" && a == "rsa-sha256":
			rsaOperator++
		case d == "atmos.email" && a == "ed25519-sha256":
			edOperator++
		default:
			t.Errorf("unexpected signature: d=%q a=%q", d, a)
		}
	}
	if rsaMember != 1 || edMember != 1 || rsaOperator != 1 || edOperator != 1 {
		t.Errorf("signature matrix mismatch: rsa-member=%d ed-member=%d rsa-op=%d ed-op=%d (all want 1)",
			rsaMember, edMember, rsaOperator, edOperator)
	}

	// The outer signatures (top of message) are the operator signatures.
	// In the DKIM output the operator RSA is prepended last, so it's the
	// very first header.
	firstSig := sigs[0]
	if sigTag(firstSig, "d") != "atmos.email" {
		t.Errorf("first (outermost) signature d= = %q, want atmos.email", sigTag(firstSig, "d"))
	}

	// Every signature must cover feedback-id — this is the whole point of
	// the operator signature for FBL routing.
	for i, s := range sigs {
		h := strings.ToLower(sigTag(s, "h"))
		if !strings.Contains(h, "feedback-id") {
			t.Errorf("signature %d missing feedback-id in h=%q", i, h)
		}
	}

	// Selector tags must match what was passed in (with r/e suffixes).
	wantSelectors := map[string]bool{
		"atmos20260417r": false,
		"atmos20260417e": false,
	}
	for _, s := range sigs {
		if _, ok := wantSelectors[sigTag(s, "s")]; ok {
			wantSelectors[sigTag(s, "s")] = true
		}
	}
	for sel, seen := range wantSelectors {
		if !seen {
			t.Errorf("selector %q not seen in any signature", sel)
		}
	}
}

func TestDualDomainSigner_NilOperatorFallsBackToPrimary(t *testing.T) {
	// Fallback path: if operator keys aren't provisioned (dev, first-run
	// before key generation completes), the signer should still emit the
	// member-domain signature pair — never a signing error.
	memberKeys, err := GenerateDKIMKeys("atmos20260417")
	if err != nil {
		t.Fatal(err)
	}
	signer := NewDualDomainSigner(memberKeys, nil, "example.com", "atmos.email")

	msg := "From: a@example.com\r\nTo: b@gmail.com\r\nSubject: t\r\n\r\nbody\r\n"
	signed, err := signer.Sign(strings.NewReader(msg))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	sigs := parseDKIMSignatures(t, signed)
	if len(sigs) != 2 {
		t.Fatalf("signature count = %d, want 2 (member-only fallback)", len(sigs))
	}
	for _, s := range sigs {
		if d := sigTag(s, "d"); d != "example.com" {
			t.Errorf("fallback signature has d=%q, want example.com", d)
		}
	}
}

// --- Strict dual-domain intent guard (#1055 / gitea #1340 M16) ---
//
// The non-strict NewDualDomainSigner silently degrades to member-only (2 sigs)
// when operator keys are nil. That's intended for staging/dev. But the
// production submission path REQUIRES four signatures — losing the operator
// d=atmos.email pair silently breaks FBL routing (Microsoft JMRP / Yahoo CFL)
// without any error. The strict constructor fails closed: when dual-domain was
// the configured intent but operator keys are nil, Sign returns an error.

func TestNewDualDomainSignerStrict_NilOperatorKeysErrors(t *testing.T) {
	memberKeys, err := GenerateDKIMKeys("atmos20260417")
	if err != nil {
		t.Fatal(err)
	}
	// Strict intent: operator domain configured, but keys missing.
	signer := NewDualDomainSignerStrict(memberKeys, nil, "example.com", "atmos.email")
	msg := "From: a@example.com\r\nTo: b@gmail.com\r\nSubject: t\r\n\r\nbody\r\n"
	if _, err := signer.Sign(strings.NewReader(msg)); err == nil {
		t.Fatal("strict dual-domain signer with nil operator keys must return an error, not silently degrade")
	}
}

func TestNewDualDomainSignerStrict_WithOperatorKeysSignsFour(t *testing.T) {
	memberKeys, _ := GenerateDKIMKeys("atmos20260417")
	operatorKeys, _ := GenerateDKIMKeys("atmos20260417")
	signer := NewDualDomainSignerStrict(memberKeys, operatorKeys, "example.com", "atmos.email")
	msg := "From: a@example.com\r\nTo: b@gmail.com\r\nSubject: t\r\n\r\nbody\r\n"
	signed, err := signer.Sign(strings.NewReader(msg))
	if err != nil {
		t.Fatalf("strict signer with operator keys should sign cleanly: %v", err)
	}
	if sigs := parseDKIMSignatures(t, signed); len(sigs) != 4 {
		t.Fatalf("strict dual-domain signature count = %d, want 4", len(sigs))
	}
}

func TestNewDualDomainSigner_NonStrictNilOperatorStillDegrades(t *testing.T) {
	// Regression guard: the NON-strict constructor must keep the member-only
	// fallback (staging/tests rely on it) — no behavior change there.
	memberKeys, _ := GenerateDKIMKeys("atmos20260417")
	signer := NewDualDomainSigner(memberKeys, nil, "example.com", "atmos.email")
	msg := "From: a@example.com\r\nTo: b@gmail.com\r\nSubject: t\r\n\r\nbody\r\n"
	signed, err := signer.Sign(strings.NewReader(msg))
	if err != nil {
		t.Fatalf("non-strict nil-operator fallback must not error: %v", err)
	}
	if sigs := parseDKIMSignatures(t, signed); len(sigs) != 2 {
		t.Fatalf("non-strict fallback signature count = %d, want 2", len(sigs))
	}
}

func TestDualDomainSigner_OperatorCoversFeedbackIDAndListUnsub(t *testing.T) {
	memberKeys, _ := GenerateDKIMKeys("atmos20260417")
	operatorKeys, _ := GenerateDKIMKeys("atmos20260417")
	signer := NewDualDomainSigner(memberKeys, operatorKeys, "example.com", "atmos.email")

	msg := "From: a@example.com\r\nTo: b@gmail.com\r\nSubject: t\r\n\r\nbody\r\n"
	signed, err := signer.Sign(strings.NewReader(msg))
	if err != nil {
		t.Fatal(err)
	}

	sigs := parseDKIMSignatures(t, signed)
	for i, s := range sigs {
		h := strings.ToLower(sigTag(s, "h"))
		for _, required := range []string{"feedback-id", "list-unsubscribe", "list-unsubscribe-post"} {
			if !strings.Contains(h, required) {
				t.Errorf("signature %d (d=%s a=%s) missing %s in h=%q",
					i, sigTag(s, "d"), sigTag(s, "a"), required, h)
			}
		}
	}
}

// TestDKIMSignVerifyRoundtrip proves both RSA and Ed25519 signatures produced
// by our signer verify correctly against the corresponding public keys. This
// pins that our implementation is RFC 8463 compliant — if this test passes,
// any verification failure at a remote MTA (e.g. Gmail reporting Ed25519 fail
// in DMARC aggregates) is the remote verifier's problem, not ours.
func TestDKIMSignVerifyRoundtrip(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260406")
	if err != nil {
		t.Fatal(err)
	}

	signer := NewDKIMSigner(keys, "example.com")
	msg := "From: test@example.com\r\nTo: user@gmail.com\r\nSubject: Test\r\nDate: Mon, 01 Jan 2026 00:00:00 +0000\r\nMessage-ID: <test@example.com>\r\n\r\nHello world\r\n"

	signed, err := signer.Sign(strings.NewReader(msg))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Build a fake DNS resolver that returns our public keys.
	rsaSel := keys.RSASelectorName()
	edSel := keys.EdSelectorName()
	lookupTXT := func(domain string) ([]string, error) {
		switch domain {
		case rsaSel + "._domainkey.example.com":
			return []string{keys.RSADNSRecord()}, nil
		case edSel + "._domainkey.example.com":
			return []string{keys.EdDNSRecord()}, nil
		}
		return nil, fmt.Errorf("no record for %s", domain)
	}

	verifications, err := dkim.VerifyWithOptions(strings.NewReader(string(signed)), &dkim.VerifyOptions{
		LookupTXT: lookupTXT,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if len(verifications) != 2 {
		t.Fatalf("verification count = %d, want 2", len(verifications))
	}

	for _, v := range verifications {
		if v.Err != nil {
			t.Errorf("verification failed for domain=%s: %v", v.Domain, v.Err)
		}
	}
}

// TestEdDNSRecord_RawKeyFormat verifies the Ed25519 DNS record contains the
// raw 32-byte public key (not PKIX-wrapped), which is what RFC 8463 §4.2
// requires.
func TestEdDNSRecord_RawKeyFormat(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260406")
	if err != nil {
		t.Fatal(err)
	}

	rec := keys.EdDNSRecord()
	parts := strings.SplitN(rec, "p=", 2)
	if len(parts) != 2 {
		t.Fatalf("no p= in record: %q", rec)
	}

	decoded, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}

	if len(decoded) != ed25519.PublicKeySize {
		t.Errorf("public key size = %d bytes, want %d (raw Ed25519, not PKIX-wrapped)",
			len(decoded), ed25519.PublicKeySize)
	}
}

func TestMarshalUnmarshalDKIMKeys(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260406")
	if err != nil {
		t.Fatal(err)
	}

	// Marshal
	rsaBytes, err := x509.MarshalPKCS8PrivateKey(keys.RSAPriv)
	if err != nil {
		t.Fatal(err)
	}
	edBytes, err := x509.MarshalPKCS8PrivateKey(keys.EdPriv)
	if err != nil {
		t.Fatal(err)
	}

	// Unmarshal
	rsaKey, err := x509.ParsePKCS8PrivateKey(rsaBytes)
	if err != nil {
		t.Fatal(err)
	}
	edKey, err := x509.ParsePKCS8PrivateKey(edBytes)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := rsaKey.(*rsa.PrivateKey); !ok {
		t.Errorf("RSA key type = %T, want *rsa.PrivateKey", rsaKey)
	}
	if _, ok := edKey.(ed25519.PrivateKey); !ok {
		t.Errorf("Ed25519 key type = %T, want ed25519.PrivateKey", edKey)
	}
}
