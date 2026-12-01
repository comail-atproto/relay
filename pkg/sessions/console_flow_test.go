// SPDX-License-Identifier: AGPL-3.0-or-later

package sessions

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestSessionIssuersRejectEmptyUserAgent(t *testing.T) {
	secret := mustSecret(t)
	hmacIssuer, _ := NewIssuer(secret, time.Hour)
	memberIssuer, _, _ := NewMemberKeyPair(secret, time.Hour)
	nonce := base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	for name, issuer := range map[string]*Issuer{"HMAC": hmacIssuer, "Ed25519": memberIssuer} {
		t.Run(name, func(t *testing.T) {
			cases := map[string]func() (string, error){
				"session": func() (string, error) { return issuer.Issue("did:plc:alice", "", "", "", FlowEnrollAuth) },
				"custom TTL": func() (string, error) {
					return issuer.IssueWithTTL("did:plc:alice", "", "", "", FlowRecovery, time.Minute)
				},
				"single use": func() (string, error) {
					return issuer.IssueWithTTLAndJTI("did:plc:alice", "", "", "", FlowRecovery, time.Minute)
				},
				"nonce": func() (string, error) {
					return issuer.IssueWithTTLAndNonce("did:plc:alice", "", "", "", FlowConsoleHandoff, time.Minute, nonce)
				},
				"spaces": func() (string, error) {
					return issuer.IssueSpacesOnboarding("did:plc:alice", "", "https://pds.example.test", "", time.Minute)
				},
				"handoff": func() (string, error) {
					return issuer.IssueConsoleHandoff("did:plc:alice", "", "", "", FlowEnrollAuth, time.Now().Add(time.Hour), "https://build.example.test", nonce, time.Minute)
				},
			}
			for flow, issue := range cases {
				t.Run(flow, func(t *testing.T) {
					if token, err := issue(); err == nil || token != "" {
						t.Fatal("issued a session without a User-Agent")
					}
				})
			}
		})
	}
}

// TestRoundTripConsoleHandoff_Verifies pins that a FlowConsoleHandoff
// ticket issued with IssueWithTTLAndNonce round-trips: the verifier
// returns the original DID, the FlowConsoleHandoff tag, a non-empty
// JTI, and the nonce-hash claim. This is the happy path the build.
// comail.at /auth/handoff depends on.
func TestRoundTripConsoleHandoff_Verifies(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 15*time.Minute)
	ver, _ := NewVerifier(secret)

	did := "did:plc:console111111111111111"
	const ua = "ConsoleBrowser/1.0"
	const nonceHash = "abc123noncehash456"

	tok, err := iss.IssueWithTTLAndNonce(did, "build.example.com", "", ua, FlowConsoleHandoff, 60*time.Second, nonceHash)
	if err != nil {
		t.Fatalf("IssueWithTTLAndNonce: %v", err)
	}
	v, err := ver.Verify(tok, ua, FlowConsoleHandoff)
	if err != nil {
		t.Fatalf("Verify(FlowConsoleHandoff): %v", err)
	}
	if v.DID != did {
		t.Errorf("DID = %q, want %q", v.DID, did)
	}
	if v.Flow != FlowConsoleHandoff {
		t.Errorf("Flow = %q, want %q", v.Flow, FlowConsoleHandoff)
	}
	if v.JTI == "" {
		t.Error("JTI is empty — single-use store cannot function without it")
	}
	if v.NonceHash != nonceHash {
		t.Errorf("NonceHash = %q, want %q", v.NonceHash, nonceHash)
	}
}

// TestConsoleHandoff_CannotBeReplayedAsOtherFlow is the privilege-separation
// guarantee: a token minted for FlowConsoleHandoff must NOT verify when
// presented in any other flow slot, and tokens minted for other flows must
// NOT verify as FlowConsoleHandoff. The flow claim is signed into the JWT
// and re-checked at verify, so a leaked enroll-auth cookie can never be
// replayed at /auth/handoff and vice-versa.
func TestConsoleHandoff_CannotBeReplayedAsOtherFlow(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 15*time.Minute)
	ver, _ := NewVerifier(secret)

	const ua = "UA/cross-flow"
	did := "did:plc:console222222222222222"

	consoleTok, err := iss.IssueWithTTLAndNonce(did, "", "", ua, FlowConsoleHandoff, 60*time.Second, "noncehash")
	if err != nil {
		t.Fatalf("IssueWithTTLAndNonce: %v", err)
	}
	// Console ticket must fail every non-console flow.
	for _, flow := range []FlowType{FlowRecovery, FlowEnrollAuth, FlowSignupAttest, FlowOperator} {
		if _, err := ver.Verify(consoleTok, ua, flow); err == nil {
			t.Errorf("console ticket verified as %q — privilege escalation", flow)
		}
	}

	// And other-flow tokens must NOT pass as a console handoff.
	enrollTok, _ := iss.Issue(did, "", "", ua, FlowEnrollAuth)
	if _, err := ver.Verify(enrollTok, ua, FlowConsoleHandoff); err == nil {
		t.Error("enroll-auth token verified as console-handoff — privilege escalation")
	}
	opTok, _ := iss.Issue(did, "", "", ua, FlowOperator)
	if _, err := ver.Verify(opTok, ua, FlowConsoleHandoff); err == nil {
		t.Error("operator token verified as console-handoff — privilege escalation")
	}
}

// TestConsoleHandoff_ExpiresAtTTL pins that the FlowConsoleHandoff
// ticket's exp is enforced at verify time. A ticket minted with a
// 60-second TTL is rejected once that TTL elapses, even though the
// issuer's default ttl is long. This guards the handoff TTL contract:
// the 60s window is the real replay bound, not the cookie MaxAge.
func TestConsoleHandoff_ExpiresAtTTL(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 30*24*time.Hour) // long default, like prod
	ver, _ := NewVerifier(secret)

	base := time.Now()
	iss.now = func() time.Time { return base }

	const ua = "ConsoleUA/ttl"
	did := "did:plc:consolettl33333333333"
	tok, err := iss.IssueWithTTLAndNonce(did, "", "", ua, FlowConsoleHandoff, 60*time.Second, "nh")
	if err != nil {
		t.Fatalf("IssueWithTTLAndNonce: %v", err)
	}

	// Still valid just before the 60-second TTL.
	ver.now = func() time.Time { return base.Add(59 * time.Second) }
	if _, err := ver.Verify(tok, ua, FlowConsoleHandoff); err != nil {
		t.Fatalf("ticket should be valid at +59s: %v", err)
	}
	// Rejected past the TTL, despite the issuer's 30-day default.
	ver.now = func() time.Time { return base.Add(61 * time.Second) }
	if _, err := ver.Verify(tok, ua, FlowConsoleHandoff); err == nil {
		t.Error("ticket verified after its 60s TTL elapsed — exp not enforced")
	}
}

// TestConsoleHandoff_UniqueJTI pins that two calls to
// IssueWithTTLAndNonce produce distinct jti values. If the jti were
// ever reused, the single-use store would reject the second legitimate
// handoff as a false replay.
func TestConsoleHandoff_UniqueJTI(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 15*time.Minute)
	ver, _ := NewVerifier(secret)

	const ua = "UA/unique-jti"
	did := "did:plc:uniquejti4444444444"

	tok1, err := iss.IssueWithTTLAndNonce(did, "", "", ua, FlowConsoleHandoff, 60*time.Second, "nh")
	if err != nil {
		t.Fatalf("first Issue: %v", err)
	}
	tok2, err := iss.IssueWithTTLAndNonce(did, "", "", ua, FlowConsoleHandoff, 60*time.Second, "nh")
	if err != nil {
		t.Fatalf("second Issue: %v", err)
	}
	v1, err := ver.Verify(tok1, ua, FlowConsoleHandoff)
	if err != nil {
		t.Fatalf("Verify tok1: %v", err)
	}
	v2, err := ver.Verify(tok2, ua, FlowConsoleHandoff)
	if err != nil {
		t.Fatalf("Verify tok2: %v", err)
	}
	if v1.JTI == "" || v2.JTI == "" {
		t.Fatal("JTI is empty")
	}
	if v1.JTI == v2.JTI {
		t.Error("two tickets share the same jti — single-use store would false-reject")
	}
}

// TestConsoleHandoff_RequiresNonceHash pins that the issuer refuses to
// mint a FlowConsoleHandoff ticket without a nonce-hash. An empty
// nonce-hash would leave the login-CSRF binding unenforced, so the
// mint itself must fail loud.
func TestConsoleHandoff_RequiresNonceHash(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 15*time.Minute)
	if _, err := iss.IssueWithTTLAndNonce("did:plc:x", "", "", "UA", FlowConsoleHandoff, 60*time.Second, ""); err == nil {
		t.Error("expected error for empty nonce-hash")
	}
}

func TestConsoleHandoffCarriesTargetAndSourceSessionFlow(t *testing.T) {
	secret := mustSecret(t)
	issuer, _ := NewIssuer(secret, time.Hour)
	verifier, _ := NewVerifier(secret)
	expires := time.Now().Add(time.Hour).Truncate(time.Second)
	token, err := issuer.IssueConsoleHandoff(
		"did:plc:owner", "owner.example", "mail.example", "ConsoleUA/1",
		FlowRecovery, expires, "https://build.example.test", strings.Repeat("A", 43), 60*time.Second,
	)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifier.Verify(token, "ConsoleUA/1", FlowConsoleHandoff)
	if err != nil {
		t.Fatal(err)
	}
	if verified.TargetOrigin != "https://build.example.test" || verified.SessionFlow != FlowRecovery || !verified.SessionExpiresAt.Equal(expires) {
		t.Fatalf("handoff bindings = origin %q flow %q expiry %s", verified.TargetOrigin, verified.SessionFlow, verified.SessionExpiresAt)
	}
}
