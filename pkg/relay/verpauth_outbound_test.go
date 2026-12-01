// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Two-sided VERP authentication tests (chainlink #1370 C2 / #1087).
//
// The pre-existing verpauth_test.go signs AND verifies with the same
// in-memory signer, so it never proves the PRODUCTION outbound generator
// emits an address the production inbound verifier accepts. PR #1377 hardened
// only the inbound side: it wired VERPSigner.ParseAndVerify (which REQUIRES
// the 4-field signed format) while the outbound paths (submission + warmup)
// still emitted the legacy 2-field VERPReturnPath. In production that means
// every real bounce fails ParseAndVerify and is dropped — ~100% legitimate
// bounce loss.
//
// These tests pin the round-trip through the REAL outbound generators:
//   - the WarmupSender.verpReturnPath method that warmup sends use, and
//   - the same signer mechanism the SMTP submission path uses,
// proving a Return-Path produced by the outbound generator passes the inbound
// ParseAndVerify gate, while keeping every negative (legacy/forged/wrong-key)
// rejected so fail-closed is preserved.

import (
	"context"
	"strings"
	"testing"
)

// TestVERP_WarmupOutbound_RoundTripsThroughInbound is the crux integration
// test. The WarmupSender's outbound Return-Path generator MUST produce an
// address that the inbound server (configured with the SAME signer) accepts
// and processes as a bounce — otherwise warmup-originated bounces are dropped.
func TestVERP_WarmupOutbound_RoundTripsThroughInbound(t *testing.T) {
	key := []byte("shared-verp-hmac-key-32bytes!!!!")
	signer := NewVERPSigner(key)

	memberDID := "did:plc:realmemberAAAAAAAAAAAAAA"
	recipient := "subscriber@gmail.com"
	relayDomain := "atmos.email"

	// Build the REAL outbound generator the warmup path uses, with the shared
	// signer wired in exactly as cmd/relay/main.go threads it.
	ws := NewWarmupSender(WarmupConfig{
		VERPSigner:  signer,
		RelayDomain: relayDomain,
	})

	verpFrom := ws.verpReturnPath(memberDID, recipient)

	// It must be the authenticated 4-field format, not the legacy 2-field one.
	local := strings.SplitN(strings.TrimPrefix(verpFrom, "bounces+"), "@", 2)[0]
	if got := strings.Count(local, "+"); got != 3 {
		t.Fatalf("outbound warmup VERP is not the signed 4-field format: %q (fields-after-prefix=%d)", verpFrom, got+1)
	}

	// Now verify it survives the inbound port-25 gate.
	bounceCalled := false
	srv := &InboundServer{domain: relayDomain}
	srv.verpSigner = signer
	srv.onBounce = func(_ context.Context, did, _, _, _, _ string) {
		if did == memberDID {
			bounceCalled = true
		}
	}
	srv.memberLookup = func(_ context.Context, hash string) (string, bool) {
		if hash == MemberHashFromDID(memberDID) {
			return memberDID, true
		}
		return "", false
	}

	sess := &inboundSession{server: srv, from: "mailer-daemon@gmail.com"}
	draft := sess.processBounce(verpFrom, []byte("From: mailer-daemon@gmail.com\r\n\r\nbounce\r\n"))

	if !bounceCalled {
		t.Error("real outbound warmup Return-Path was REJECTED by the inbound verifier — bounces would be lost in production (the PR #1377 one-sided bug)")
	}
	if draft.disposition != "processed" {
		t.Errorf("disposition = %q, want %q", draft.disposition, "processed")
	}
}

// TestVERP_SubmissionOutboundFormat_RoundTrips pins the submission path's
// outbound generator. submission.go uses h.verpSigner.ReturnPath(member.DID,
// recipient, h.cfg.Domain) — the same VERPSigner.ReturnPath call — so a
// Return-Path it produces must verify against the inbound signer built from
// the same key.
func TestVERP_SubmissionOutboundFormat_RoundTrips(t *testing.T) {
	key := []byte("shared-verp-hmac-key-32bytes!!!!")
	outboundSigner := NewVERPSigner(key) // what submission.go holds
	inboundSigner := NewVERPSigner(key)  // what the inbound server holds

	memberDID := "did:plc:submitterBBBBBBBBBBBBBB"
	recipient := "target@example.org"
	relayDomain := "atmos.email"

	// Exactly the call submission.go makes when h.verpSigner != nil.
	verpFrom := outboundSigner.ReturnPath(memberDID, recipient, relayDomain)

	mHash, rHash, err := inboundSigner.ParseAndVerify(verpFrom)
	if err != nil {
		t.Fatalf("submission outbound Return-Path failed inbound ParseAndVerify: %v (addr=%q)", err, verpFrom)
	}
	if mHash != MemberHashFromDID(memberDID) {
		t.Errorf("memberHash = %q, want %q", mHash, MemberHashFromDID(memberDID))
	}
	if rHash != RecipientHashFromAddr(recipient) {
		t.Errorf("recipientHash = %q, want %q", rHash, RecipientHashFromAddr(recipient))
	}
}

// TestVERP_LegacyOutbound_RejectedByAuthenticatedInbound is the negative that
// proves WHY the outbound side had to change: the OLD generator's address is
// (correctly) rejected by the authenticated inbound verifier. This is the
// production failure the two-sided fix eliminates, and it confirms we did NOT
// weaken the inbound verifier to paper over the mismatch.
func TestVERP_LegacyOutbound_RejectedByAuthenticatedInbound(t *testing.T) {
	key := []byte("shared-verp-hmac-key-32bytes!!!!")
	signer := NewVERPSigner(key)

	memberDID := "did:plc:realmemberAAAAAAAAAAAAAA"
	legacy := VERPReturnPath(memberDID, "subscriber@gmail.com", "atmos.email")

	if _, _, err := signer.ParseAndVerify(legacy); err == nil {
		t.Error("authenticated inbound verifier ACCEPTED the legacy 2-field address — fail-closed broken")
	}
}

// TestVERP_WarmupNilSigner_FallsBackToLegacy documents the staging/legacy
// path: with no signer the warmup generator emits the unsigned format (safe
// because staging dispatches no mail and the inbound server is likewise in
// legacy mode).
func TestVERP_WarmupNilSigner_FallsBackToLegacy(t *testing.T) {
	ws := NewWarmupSender(WarmupConfig{RelayDomain: "atmos.email"}) // VERPSigner nil
	addr := ws.verpReturnPath("did:plc:x", "to@example.com")
	local := strings.SplitN(strings.TrimPrefix(addr, "bounces+"), "@", 2)[0]
	if got := strings.Count(local, "+"); got != 1 {
		t.Errorf("nil-signer warmup VERP should be legacy 2-field, got %q", addr)
	}
}
