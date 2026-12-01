// SPDX-License-Identifier: AGPL-3.0-or-later
package sessions

import (
	"testing"
	"time"
)

func TestMemberSessionsCanBeVerifiedWithoutSigningSecret(t *testing.T) {
	secret := []byte("synthetic-session-secret-0123456789")
	issuer, _, err := NewMemberKeyPair(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewEd25519Verifier(MemberPublicKey(secret))
	if err != nil {
		t.Fatal(err)
	}
	token, err := issuer.Issue("did:plc:alice", "", "", "browser", FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(token, "browser", FlowEnrollAuth); err != nil {
		t.Fatal(err)
	}
	legacy, err := NewIssuer(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	old, err := legacy.Issue("did:plc:alice", "", "", "browser", FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(old, "browser", FlowEnrollAuth); err == nil {
		t.Fatal("public verifier accepted an HMAC session")
	}
}

// Relay keeps old cookies readable while issuing only public-key-verifiable sessions.
func TestMemberSessionPairVerifiesExistingHMACCookies(t *testing.T) {
	secret := []byte("synthetic-session-secret-0123456789")
	issuer, verifier, err := NewMemberKeyPair(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := NewIssuer(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	token, err := legacy.Issue("did:plc:alice", "", "", "browser", FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(token, "browser", FlowEnrollAuth); err != nil {
		t.Fatalf("old cookie rejected: %v", err)
	}
	for _, tc := range []struct {
		ua   string
		flow FlowType
	}{{"other-browser", FlowEnrollAuth}, {"browser", FlowRecovery}} {
		if _, err := verifier.Verify(token, tc.ua, tc.flow); err == nil {
			t.Fatal("legacy compatibility bypassed UA or purpose")
		}
	}
	fresh, err := issuer.Issue("did:plc:alice", "", "", "browser", FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(fresh, "browser", FlowEnrollAuth); err != nil {
		t.Fatal(err)
	}
	oldVerifier, _ := NewVerifier(secret)
	if _, err := oldVerifier.Verify(fresh, "browser", FlowEnrollAuth); err == nil {
		t.Fatal("fresh session used HMAC")
	}
}
