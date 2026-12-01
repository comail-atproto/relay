// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

// rawFBLOriginalMessage supplies the original RFC 822 message carried in an ARF report.
func rawFBLOriginalMessage(t *testing.T) []byte {
	t.Helper()
	return []byte("From: sender@member.example\r\n" +
		"Message-ID: <fbl-original@example.test>\r\n" +
		"To: subscriber@gmail.com\r\n" +
		"Subject: hello\r\n" +
		"X-Atmos-Member-Did: did:plc:memberZZZZZZZZZZZZZZZZ\r\n" +
		"\r\n" +
		"body\r\n")
}

func TestFBLDKIMGate_IgnoresUnrelatedInvalidSignature(t *testing.T) {
	const operatorDomain = "atmos.email"
	operatorKeys, err := relay.GenerateDKIMKeys("atmosfbl20260610")
	if err != nil {
		t.Fatal(err)
	}
	signed, err := relay.NewDKIMSigner(operatorKeys, operatorDomain).Sign(strings.NewReader(string(rawFBLOriginalMessage(t))))
	if err != nil {
		t.Fatal(err)
	}
	withInvalid := append([]byte("DKIM-Signature: v=1; a=rsa-sha256; d=untrusted.example; s=bad; h=from; bh=bad; b=bad\r\n"), signed...)
	if !newOperatorFBLVerifier(operatorKeys, operatorDomain)(withInvalid) {
		t.Fatal("valid covered operator signature was rejected because an unrelated invalid signature was present")
	}
	if !bytes.Contains(withInvalid, []byte("DKIM-Signature: v=1")) {
		t.Fatal("invalid signature fixture was not prepended")
	}
}

func TestFBLDKIMGate_AcceptsOperatorKeyPathSignature(t *testing.T) {
	const operatorDomain = "atmos.email"

	operatorKeys, err := relay.GenerateDKIMKeys("atmosfbl20260610")
	if err != nil {
		t.Fatalf("generate operator keys: %v", err)
	}

	signed, err := relay.NewDKIMSigner(operatorKeys, operatorDomain).
		Sign(strings.NewReader(string(rawFBLOriginalMessage(t))))
	if err != nil {
		t.Fatalf("operator sign: %v", err)
	}

	verify := newOperatorFBLVerifier(operatorKeys, operatorDomain)

	if !verify(signed) {
		t.Error("FBL DKIM gate REJECTED a genuine operator-key-path signature — real FBL complaints would be dropped (the PR #1377 wrong-key bug)")
	}
}

func TestFBLDKIMGate_RejectsDifferentKey(t *testing.T) {
	const operatorDomain = "atmos.email"

	operatorKeys, err := relay.GenerateDKIMKeys("atmosfbl20260610")
	if err != nil {
		t.Fatalf("generate operator keys: %v", err)
	}
	otherKeys, err := relay.GenerateDKIMKeys("atmosfbl20260610")
	if err != nil {
		t.Fatalf("generate other keys: %v", err)
	}

	// Sign with another key using the same domain and selector.
	signed, err := relay.NewDKIMSigner(otherKeys, operatorDomain).
		Sign(strings.NewReader(string(rawFBLOriginalMessage(t))))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	verify := newOperatorFBLVerifier(operatorKeys, operatorDomain)
	if verify(signed) {
		t.Error("FBL DKIM gate accepted a signature from a DIFFERENT key — fail-closed broken")
	}
}

func TestFBLDKIMGate_RejectsUnsigned(t *testing.T) {
	const operatorDomain = "atmos.email"
	operatorKeys, err := relay.GenerateDKIMKeys("atmosfbl20260610")
	if err != nil {
		t.Fatalf("generate operator keys: %v", err)
	}
	verify := newOperatorFBLVerifier(operatorKeys, operatorDomain)
	if verify(rawFBLOriginalMessage(t)) {
		t.Error("FBL DKIM gate accepted an UNSIGNED message — fail-closed broken")
	}
}

func TestFBLDKIMGate_VerifiesOperatorDKIMDomainNotRelayDomain(t *testing.T) {
	const operatorDomain = "atmos.email"
	const relayDomain = "comail.at"

	operatorKeys, err := relay.GenerateDKIMKeys("atmosfbl20260610")
	if err != nil {
		t.Fatalf("generate operator keys: %v", err)
	}
	signed, err := relay.NewDKIMSigner(operatorKeys, operatorDomain).
		Sign(strings.NewReader(string(rawFBLOriginalMessage(t))))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	if !newOperatorFBLVerifier(operatorKeys, operatorDomain)(signed) {
		t.Error("gate rejected operator signature when verifying against OperatorDKIMDomain — wrong-domain bug")
	}
	if newOperatorFBLVerifier(operatorKeys, relayDomain)(signed) {
		t.Error("gate accepted operator signature when verifying against the wrong (relay) Domain — should fail")
	}
}
