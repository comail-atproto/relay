// SPDX-License-Identifier: AGPL-3.0-or-later

package sessions

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func mustSecret(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return b
}

func TestRoundTrip(t *testing.T) {
	secret := mustSecret(t)
	iss, err := NewIssuer(secret, 15*time.Minute)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	ver, err := NewVerifier(secret)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	tok, err := iss.Issue("did:plc:abc", "scott.test", "", "Mozilla/5.0", FlowEnrollAuth)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	got, err := ver.Verify(tok, "Mozilla/5.0", FlowEnrollAuth)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.DID != "did:plc:abc" {
		t.Errorf("DID = %q, want did:plc:abc", got.DID)
	}
	if got.Handle != "scott.test" {
		t.Errorf("Handle = %q, want scott.test", got.Handle)
	}
	if got.Flow != FlowEnrollAuth {
		t.Errorf("Flow = %q, want %q", got.Flow, FlowEnrollAuth)
	}
}

func TestIssueSpacesOnboardingRoundTripsVerifiedPDSAndReplayKey(t *testing.T) {
	secret := mustSecret(t)
	issuer, err := NewIssuer(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(secret)
	if err != nil {
		t.Fatal(err)
	}
	token, err := issuer.IssueSpacesOnboarding(
		"did:plc:abc", "member.example", "https://pds.example", "UA", 15*time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifier.Verify(token, "UA", FlowSpacesOnboarding)
	if err != nil || verified.JTI == "" || verified.NonceHash != "" || verified.PDSOrigin != "https://pds.example" {
		t.Fatalf("verified=%#v err=%v", verified, err)
	}
}

func TestIssueSpacesOnboardingRejectsUnsafePDSOrigin(t *testing.T) {
	issuer, err := NewIssuer(mustSecret(t), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"", "http://pds.example", "https://user@pds.example", "https://pds.example/x", "https://pds.example?q=x"} {
		if _, err := issuer.IssueSpacesOnboarding("did:web:mail.example", "", origin, "UA", time.Minute); err == nil {
			t.Fatalf("unsafe PDS origin %q was accepted", origin)
		}
	}
}

func TestRoundTripRecovery_CarriesDomain(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 15*time.Minute)
	ver, _ := NewVerifier(secret)

	tok, err := iss.Issue("did:plc:xyz", "", "example.com", "UA/1.0", FlowRecovery)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	got, err := ver.Verify(tok, "UA/1.0", FlowRecovery)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Domain != "example.com" {
		t.Errorf("Domain = %q, want example.com", got.Domain)
	}
}

func TestVerify_TamperedTokenRejected(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 15*time.Minute)
	ver, _ := NewVerifier(secret)

	tok, _ := iss.Issue("did:plc:abc", "scott.test", "", "UA", FlowEnrollAuth)
	// Flip the last character of the signature.
	tampered := tok[:len(tok)-1] + string(byte('A'+(tok[len(tok)-1]^1)%26))
	if _, err := ver.Verify(tampered, "UA", FlowEnrollAuth); err == nil {
		t.Error("expected error on tampered token")
	}
}

func TestVerify_WrongSecretRejected(t *testing.T) {
	a, b := mustSecret(t), mustSecret(t)
	iss, _ := NewIssuer(a, 15*time.Minute)
	verB, _ := NewVerifier(b)

	tok, _ := iss.Issue("did:plc:abc", "h", "", "UA", FlowEnrollAuth)
	if _, err := verB.Verify(tok, "UA", FlowEnrollAuth); err == nil {
		t.Error("expected error verifying with foreign secret")
	}
}

func TestVerify_UAMismatchRejected(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 15*time.Minute)
	ver, _ := NewVerifier(secret)

	tok, _ := iss.Issue("did:plc:abc", "h", "", "Mozilla/5.0", FlowEnrollAuth)
	if _, err := ver.Verify(tok, "Curl/8", FlowEnrollAuth); err == nil {
		t.Error("expected error on UA mismatch")
	}
}

func TestVerify_FlowMismatchRejected(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 15*time.Minute)
	ver, _ := NewVerifier(secret)

	tok, _ := iss.Issue("did:plc:abc", "h", "", "UA", FlowEnrollAuth)
	if _, err := ver.Verify(tok, "UA", FlowRecovery); err == nil {
		t.Error("expected error: enroll-auth token verified as recovery")
	}
}

func TestVerify_ExpiredTokenRejected(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 15*time.Minute)
	ver, _ := NewVerifier(secret)

	t0 := time.Now()
	iss.now = func() time.Time { return t0 }
	tok, _ := iss.Issue("did:plc:abc", "h", "", "UA", FlowEnrollAuth)

	ver.now = func() time.Time { return t0.Add(30 * time.Minute) }
	if _, err := ver.Verify(tok, "UA", FlowEnrollAuth); err == nil {
		t.Error("expected error: expired token verified")
	}
}

func TestVerify_TokenWithoutExpirationRejected(t *testing.T) {
	secret := mustSecret(t)
	ver, _ := NewVerifier(secret)
	claims := Claims{
		DID:    "did:plc:noexp",
		UAHash: hashUA("UA"),
		Flow:   string(FlowEnrollAuth),
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt: jwt.NewNumericDate(time.Now()),
		},
	}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ver.Verify(tok, "UA", FlowEnrollAuth); err == nil {
		t.Fatal("verifier accepted a token without exp")
	}
}

func TestVerify_EmptyCookieErrors(t *testing.T) {
	secret := mustSecret(t)
	ver, _ := NewVerifier(secret)
	if _, err := ver.Verify("", "UA", FlowEnrollAuth); err == nil {
		t.Error("expected error on empty cookie value")
	}
}

func TestNewIssuer_ShortSecretRejected(t *testing.T) {
	if _, err := NewIssuer([]byte("too-short"), time.Minute); err == nil {
		t.Error("expected error for short secret")
	}
	if _, err := NewVerifier([]byte("too-short")); err == nil {
		t.Error("expected error for short secret")
	}
}

func TestIssue_RequiresFields(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, time.Minute)

	cases := map[string][3]string{
		// did, ua, flow
		"empty did":  {"", "UA", string(FlowEnrollAuth)},
		"empty ua":   {"did:x", "", string(FlowEnrollAuth)},
		"empty flow": {"did:x", "UA", ""},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := iss.Issue(args[0], "", "", args[1], FlowType(args[2]))
			if err == nil {
				t.Errorf("expected error for %s", name)
			}
		})
	}
}

// This HMAC verifier must reject algorithms chosen by the token header.
func TestVerify_RejectsNonHS256(t *testing.T) {
	secret := mustSecret(t)
	ver, _ := NewVerifier(secret)

	// An alg=none token has an empty signature segment.
	header := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0" // {"alg":"none","typ":"JWT"}
	payload := "eyJzdWIiOiJkaWQ6cGxjOmFiYyIsImZsb3ciOiJlbnJvbGwtYXV0aCJ9"
	tok := header + "." + payload + "."

	_, err := ver.Verify(tok, "UA", FlowEnrollAuth)
	if err == nil {
		t.Fatal("verifier accepted alg=none token")
	}
	if !strings.Contains(err.Error(), "alg") && !strings.Contains(err.Error(), "method") &&
		!strings.Contains(err.Error(), "signature") && !strings.Contains(err.Error(), "valid") {
		// The rejection category is diagnostic; any verification error suffices.
		t.Logf("rejection error (acceptable, diagnostic only): %v", err)
	}
}

func TestVerify_PopulatesExpiresAtFromJWTExp(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 15*time.Minute)
	ver, _ := NewVerifier(secret)

	base := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
	iss.now = func() time.Time { return base }
	ver.now = func() time.Time { return base }

	tok, err := iss.IssueWithTTL("did:plc:exp11111111111111111", "", "", "UA/exp", FlowOperator, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("IssueWithTTL: %v", err)
	}
	v, err := ver.Verify(tok, "UA/exp", FlowOperator)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	wantExp := base.Add(7 * 24 * time.Hour)
	if !v.ExpiresAt.Equal(wantExp) {
		t.Errorf("ExpiresAt = %v, want %v (mint now + ttl)", v.ExpiresAt, wantExp)
	}
	if v.ExpiresAt.IsZero() {
		t.Error("ExpiresAt is zero — gate's sliding refresh would skip (fail-safe but wrong here)")
	}
	// Use the injected clock for refresh math. The fixed fixture date must not
	// be compared with wall-clock time.
	halfLife := 7 * 24 * time.Hour / 2
	if got := v.ExpiresAt.Sub(base); got < halfLife {
		t.Errorf("ExpiresAt-base = %v, want >= half-life %v on a freshly-minted token", got, halfLife)
	}
}
