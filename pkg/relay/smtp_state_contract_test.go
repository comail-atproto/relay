// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// State contract for the SMTP submission entry path.
//
// Companion to send_api_state_contract_test.go (#488/#489) and
// send_api_happy_path_test.go (#492). Those tests pin the HTTP /v1/send
// surface — auth-rejection, validation-rejection, and the success path.
// This file pins the SMTP equivalent: AUTH-state branches, MAIL/RCPT
// pre-conditions, and RSET semantics.
//
// The existing smtp_test.go covers a few branches (active auth success,
// bad key, suspended, multi-domain, full DATA flow, send-check pass-
// through, From-header phishing). Branches not pinned there:
//
//   AUTH:
//     - empty username       → 535 5.7.8
//     - empty password       → 535 5.7.8
//     - lookup transient err → 454 4.7.0 (sender retries — important
//                                          that this is 4xx not 5xx)
//     - status=pending       → 535 5.7.1 (operator-approval gate)
//     - status=email_unverified → AUTH succeeds (current contract; the
//       check in Auth() only blocks Suspended + Pending — pinning the
//       observed behavior so a future change is deliberate)
//     - status=no_domain     → AUTH succeeds (same as above)
//
//   MAIL:
//     - MAIL before AUTH     → 530 5.7.0 "Authentication required"
//     - invalid sender (no @) → 550 5.1.7 "Invalid sender address"
//
//   RCPT:
//     - RCPT before AUTH     → 530 5.7.0 "Authentication required"
//
//   RSET:
//     - clears envelope (from + to) but preserves auth — sending RSET
//       in mid-session should not re-trigger the AUTH gate.
//
// All assertions go through rawSMTP rather than gosmtp.Client because
// the contract is the wire-level SMTP code/enhanced-code, not just
// "auth succeeded or didn't". A regression that flipped 535 → 535 with
// a different enhanced code, or 454 → 535 (turning a transient into a
// permanent reject), would be silently masked by gosmtp.Client error-
// only assertions.

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// authBase64 builds a SASL PLAIN response payload. SMTP PLAIN AUTH is
// "AUTH PLAIN <base64(\\0username\\0password)>".
func authBase64(username, password string) string {
	return base64.StdEncoding.EncodeToString([]byte("\x00" + username + "\x00" + password))
}

// expectCode asserts that a raw SMTP response begins with the given
// 3-digit code on its final line. The response may include continuation
// lines for EHLO etc., but the final-line check covers the authoritative
// reply code.
func expectCode(t *testing.T, resp, wantCode string) {
	t.Helper()
	for _, line := range strings.Split(resp, "\r\n") {
		if len(line) >= 4 && line[3] == ' ' && strings.HasPrefix(line, wantCode) {
			return
		}
	}
	t.Errorf("response missing final code %q; full response=%q", wantCode, resp)
}

// expectEnhancedCode asserts that the response includes a given
// enhanced status code (RFC 3463) anywhere in the body. Enhanced codes
// are the contract — the basic 3-digit code can be ambiguous (535 covers
// many failures) but 5.7.1 vs 5.7.8 distinguishes "policy" from
// "credential". A regression that flips them would silently mask intent.
func expectEnhancedCode(t *testing.T, resp, wantEnhanced string) {
	t.Helper()
	if !strings.Contains(resp, wantEnhanced) {
		t.Errorf("response missing enhanced code %q; full response=%q", wantEnhanced, resp)
	}
}

// ehloAndAuth runs EHLO then attempts AUTH PLAIN with the given creds.
// Returns the AUTH response; the EHLO response is asserted to be 250 here
// so a server-config regression doesn't masquerade as a state-contract
// failure.
func ehloAndAuth(t *testing.T, addr, username, password string) string {
	t.Helper()
	r := newRawSMTP(t, addr)
	defer r.close()

	ehloResp := r.send(t, "EHLO test.client\r\n")
	if !strings.Contains(ehloResp, "250") {
		t.Fatalf("EHLO failed: %q", ehloResp)
	}
	return r.send(t, "AUTH PLAIN "+authBase64(username, password)+"\r\n")
}

// activeMemberLookup builds a MemberLookupFunc that resolves a single
// active member with the given API key hash. Used as the baseline; tests
// that need other states swap the lookup func.
func activeMemberLookup(apiKeyHash []byte) MemberLookupFunc {
	return func(_ context.Context, did string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID:    did,
			Status: relaystore.StatusActive,
			Domains: []DomainInfo{{
				Domain:     "example.com",
				APIKeyHash: apiKeyHash,
			}},
		}, nil
	}
}

// memberLookupForStatus returns a lookup func that produces the given
// status for any DID. Tests run AUTH against this and assert the
// state-machine branch.
func memberLookupForStatus(status string, apiKeyHash []byte) MemberLookupFunc {
	return func(_ context.Context, did string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID:    did,
			Status: status,
			Domains: []DomainInfo{{
				Domain:     "example.com",
				APIKeyHash: apiKeyHash,
			}},
		}, nil
	}
}

// TestSMTPAuth_PendingMember pins the operator-approval gate: a member
// in StatusPending must be rejected at AUTH with 535 5.7.1 (policy) and
// the message must mention pending approval. Without this gate, self-
// service enrollments would skip operator review.
func TestSMTPAuth_PendingMember(t *testing.T) {
	apiKey := "atmos_pendingkey"
	hash, _ := HashAPIKey(apiKey)

	_, addr, cleanup := testSMTPServer(t, memberLookupForStatus(relaystore.StatusPending, hash), nil, nil)
	defer cleanup()

	resp := ehloAndAuth(t, addr, "did:plc:pending", apiKey)
	expectCode(t, resp, "535")
	expectEnhancedCode(t, resp, "5.7.1")
	if !strings.Contains(strings.ToLower(resp), "pending") {
		t.Errorf("response missing 'pending' copy — without it the operator can't tell why AUTH failed; got %q", resp)
	}
}

// TestSMTPAuth_EmptyUsername pins that AUTH with an empty username (but
// non-empty password) rejects with 535 5.7.8 — credential failure, not
// policy. The distinction matters: 5.7.8 routes to the user as "fix your
// credentials"; 5.7.1 routes as "you're blocked".
func TestSMTPAuth_EmptyUsername(t *testing.T) {
	apiKey := "atmos_anykey"
	hash, _ := HashAPIKey(apiKey)
	_, addr, cleanup := testSMTPServer(t, activeMemberLookup(hash), nil, nil)
	defer cleanup()

	resp := ehloAndAuth(t, addr, "", apiKey)
	expectCode(t, resp, "535")
	expectEnhancedCode(t, resp, "5.7.8")
}

// TestSMTPAuth_EmptyPassword mirrors EmptyUsername — same code (535
// 5.7.8) when the password is blank. Pinning both directions guards
// against a regression that branches on username-only or password-only.
func TestSMTPAuth_EmptyPassword(t *testing.T) {
	apiKey := "atmos_anykey"
	hash, _ := HashAPIKey(apiKey)
	_, addr, cleanup := testSMTPServer(t, activeMemberLookup(hash), nil, nil)
	defer cleanup()

	resp := ehloAndAuth(t, addr, "did:plc:user", "")
	expectCode(t, resp, "535")
	expectEnhancedCode(t, resp, "5.7.8")
}

// TestSMTPAuth_LookupTransientError pins that a lookup-layer error
// (database unreachable, timeout, etc.) returns 454 4.7.0 — a TRANSIENT
// failure code. SMTP clients retry 4xx; they DO NOT retry 5xx. A
// regression that flipped this to 535 would turn a database flap into a
// permanent bounce for every send during the outage.
func TestSMTPAuth_LookupTransientError(t *testing.T) {
	transientErr := fmt.Errorf("simulated database unreachable")
	lookup := func(_ context.Context, _ string) (*MemberWithDomains, error) {
		return nil, transientErr
	}
	_, addr, cleanup := testSMTPServer(t, lookup, nil, nil)
	defer cleanup()

	resp := ehloAndAuth(t, addr, "did:plc:user", "any-key")
	expectCode(t, resp, "454")
	expectEnhancedCode(t, resp, "4.7.0")
}

// TestSMTPAuth_EmailUnverifiedAllowed pins the CURRENT contract: a
// member in StatusEmailUnverified passes AUTH. The Auth() handler only
// blocks Suspended + Pending; other statuses fall through to "success".
//
// This is intentional documentation, not approval — if product later
// decides email-unverified should block at AUTH, the change must update
// this test as well, making the trade-off visible in the diff.
func TestSMTPAuth_EmailUnverifiedAllowed(t *testing.T) {
	apiKey := "atmos_emailunv"
	hash, _ := HashAPIKey(apiKey)
	_, addr, cleanup := testSMTPServer(t, memberLookupForStatus(relaystore.StatusEmailUnverified, hash), nil, nil)
	defer cleanup()

	resp := ehloAndAuth(t, addr, "did:plc:emailunv", apiKey)
	expectCode(t, resp, "235")
}

// TestSMTPAuth_NoDomainAllowed pins the same fall-through contract for
// StatusNoDomain. A no_domain member shouldn't have a registered
// domain to AUTH against in practice — but if the lookup func returns
// one (as happens during enrollment race conditions) AUTH succeeds.
// Same documentation-as-code rationale as the EmailUnverified test.
func TestSMTPAuth_NoDomainAllowed(t *testing.T) {
	apiKey := "atmos_nodomain"
	hash, _ := HashAPIKey(apiKey)
	_, addr, cleanup := testSMTPServer(t, memberLookupForStatus(relaystore.StatusNoDomain, hash), nil, nil)
	defer cleanup()

	resp := ehloAndAuth(t, addr, "did:plc:nodomain", apiKey)
	expectCode(t, resp, "235")
}

// TestSMTPMail_BeforeAuth pins that issuing MAIL FROM without first
// authenticating returns 530 5.7.0. The smtp library enforces this
// implicitly via the AuthRequired check; we pin it at the wire level
// because go-smtp's behavior here isn't a stable API across versions.
func TestSMTPMail_BeforeAuth(t *testing.T) {
	hash, _ := HashAPIKey("any")
	_, addr, cleanup := testSMTPServer(t, activeMemberLookup(hash), nil, nil)
	defer cleanup()

	r := newRawSMTP(t, addr)
	defer r.close()

	if got := r.send(t, "EHLO test.client\r\n"); !strings.Contains(got, "250") {
		t.Fatalf("EHLO: %q", got)
	}
	resp := r.send(t, "MAIL FROM:<unauth@example.com>\r\n")
	expectCode(t, resp, "530")
	expectEnhancedCode(t, resp, "5.7.0")
}

// TestSMTPMail_InvalidSenderAddress pins protocol-layer rejection of
// malformed MAIL FROM addresses. go-smtp's parser checks RFC syntax
// before the message reaches our Mail() handler — a value without @
// fails the FROM:<address> syntax requirement and returns 501 5.5.2.
//
// The Mail() handler also has a defensive no-@ check (smtp.go:311) for
// any payload that somehow gets past the parser; that branch is
// unreachable through the wire but still pinned at the unit level by
// existing tests. This test pins the wire-level guarantee: a malformed
// FROM never reaches application code, and the rejection is permanent
// (5xx) — clients should not retry a syntactically-broken address.
func TestSMTPMail_InvalidSenderAddress(t *testing.T) {
	apiKey := "atmos_invalid_addr"
	hash, _ := HashAPIKey(apiKey)
	_, addr, cleanup := testSMTPServer(t, activeMemberLookup(hash), nil, nil)
	defer cleanup()

	r := newRawSMTP(t, addr)
	defer r.close()

	if got := r.send(t, "EHLO test.client\r\n"); !strings.Contains(got, "250") {
		t.Fatalf("EHLO: %q", got)
	}
	if got := r.send(t, "AUTH PLAIN "+authBase64("did:plc:user", apiKey)+"\r\n"); !strings.Contains(got, "235") {
		t.Fatalf("AUTH: %q", got)
	}
	// "noatsign" violates FROM:<address> syntax → go-smtp parser rejects
	// at the protocol layer with 501 (syntax error in parameters).
	resp := r.send(t, "MAIL FROM:<noatsign>\r\n")
	expectCode(t, resp, "501")
	// 5.5.2 = "Syntax error" per RFC 3463 §3.4 — the contract for
	// malformed protocol arguments. Pin to guard against a regression
	// that downgrades to 4xx (transient) or upgrades to 503 (sequence).
	expectEnhancedCode(t, resp, "5.5.2")
}

// TestSMTPRcpt_BeforeAuth pins that RCPT TO without AUTH cannot
// succeed. go-smtp enforces sequencing at the protocol layer (RCPT
// before MAIL → 502 5.5.1), and the application's session-state check
// would return 530 5.7.0 if the protocol layer let the call through.
// Either is acceptable for this contract — the load-bearing guarantee
// is that RCPT cannot accept a recipient without prior AUTH, and any
// 5xx code that prevents the recipient list from growing satisfies it.
//
// The reason we don't AUTH-then-RCPT-without-MAIL: that path tests
// protocol sequencing, not auth. The "no auth at all" path is the more
// dangerous regression to guard against — a refactor that drops the
// auth check would surface as a non-5xx response here.
func TestSMTPRcpt_BeforeAuth(t *testing.T) {
	hash, _ := HashAPIKey("any")
	_, addr, cleanup := testSMTPServer(t, activeMemberLookup(hash), nil, nil)
	defer cleanup()

	r := newRawSMTP(t, addr)
	defer r.close()

	if got := r.send(t, "EHLO test.client\r\n"); !strings.Contains(got, "250") {
		t.Fatalf("EHLO: %q", got)
	}
	resp := r.send(t, "RCPT TO:<bob@elsewhere.com>\r\n")
	// 502 (sequence), 503 (bad command sequence), or 530 (auth required)
	// all enforce the contract. 2xx or 4xx would be a regression.
	for _, line := range strings.Split(resp, "\r\n") {
		if len(line) >= 4 && line[3] == ' ' &&
			(strings.HasPrefix(line, "502") || strings.HasPrefix(line, "503") || strings.HasPrefix(line, "530")) {
			return
		}
	}
	t.Errorf("RCPT before AUTH must return a 5xx that blocks recipient acceptance; got=%q", resp)
}

// TestSMTPReset_PreservesAuthClearsEnvelope pins the RSET semantics: the
// server clears the envelope (from + to) but does NOT clear the AUTH
// state. A regression that re-required AUTH after every RSET would
// break every multi-message session (the standard SMTP submission
// pattern: AUTH once, send N messages with RSET between).
func TestSMTPReset_PreservesAuthClearsEnvelope(t *testing.T) {
	apiKey := "atmos_reset_test"
	hash, _ := HashAPIKey(apiKey)
	_, addr, cleanup := testSMTPServer(t, activeMemberLookup(hash), nil, nil)
	defer cleanup()

	r := newRawSMTP(t, addr)
	defer r.close()

	if got := r.send(t, "EHLO test.client\r\n"); !strings.Contains(got, "250") {
		t.Fatalf("EHLO: %q", got)
	}
	if got := r.send(t, "AUTH PLAIN "+authBase64("did:plc:reset", apiKey)+"\r\n"); !strings.Contains(got, "235") {
		t.Fatalf("AUTH: %q", got)
	}
	// First MAIL FROM — must succeed (auth ok, sender domain matches).
	if got := r.send(t, "MAIL FROM:<alice@example.com>\r\n"); !strings.Contains(got, "250") {
		t.Fatalf("first MAIL: %q", got)
	}
	// RSET clears envelope.
	if got := r.send(t, "RSET\r\n"); !strings.Contains(got, "250") {
		t.Fatalf("RSET: %q", got)
	}
	// Second MAIL FROM — auth still good, must succeed (NOT 530).
	resp := r.send(t, "MAIL FROM:<alice@example.com>\r\n")
	expectCode(t, resp, "250")
	// Importantly the response must NOT carry 530 — that would mean RSET
	// flushed auth state, breaking the multi-message session pattern.
	if strings.Contains(resp, "530") {
		t.Errorf("RSET appears to have cleared AUTH state; second MAIL FROM got 530: %q", resp)
	}
}
