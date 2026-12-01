// SPDX-License-Identifier: AGPL-3.0-or-later

package sessions

import (
	"testing"
	"time"
)

func TestRoundTripOperator_Verifies(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 15*time.Minute)
	ver, _ := NewVerifier(secret)

	did := "did:plc:operator11111111111111111"
	tok, err := iss.Issue(did, "op.example.com", "", "OperatorUA/1.0", FlowOperator)
	if err != nil {
		t.Fatalf("Issue(FlowOperator): %v", err)
	}
	v, err := ver.Verify(tok, "OperatorUA/1.0", FlowOperator)
	if err != nil {
		t.Fatalf("Verify(FlowOperator): %v", err)
	}
	if v.DID != did {
		t.Errorf("DID = %q, want %q", v.DID, did)
	}
	if v.Flow != FlowOperator {
		t.Errorf("Flow = %q, want %q", v.Flow, FlowOperator)
	}
}

// Operator and member flow tokens must not verify in each other's slots.
func TestOperatorTicket_CannotBeReplayedAsRecovery(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 15*time.Minute)
	ver, _ := NewVerifier(secret)

	const ua = "UA/cross-flow"
	did := "did:plc:operator22222222222222222"

	opTok, err := iss.Issue(did, "", "", ua, FlowOperator)
	if err != nil {
		t.Fatalf("Issue(FlowOperator): %v", err)
	}
	for _, flow := range []FlowType{FlowRecovery, FlowEnrollAuth, FlowSignupAttest} {
		if _, err := ver.Verify(opTok, ua, flow); err == nil {
			t.Errorf("operator token verified as %q — privilege escalation", flow)
		}
	}

	recTok, err := iss.Issue(did, "", "rec.example.com", ua, FlowRecovery)
	if err != nil {
		t.Fatalf("Issue(FlowRecovery): %v", err)
	}
	if _, err := ver.Verify(recTok, ua, FlowOperator); err == nil {
		t.Error("recovery token verified as operator — privilege escalation")
	}
}

// An explicit lifetime must bound the JWT even when the issuer default
// is longer; cookie MaxAge is only a browser hint.
func TestOperatorTicket_ExpiresAtTTL(t *testing.T) {
	secret := mustSecret(t)
	iss, _ := NewIssuer(secret, 30*24*time.Hour)
	ver, _ := NewVerifier(secret)

	base := time.Now()
	iss.now = func() time.Time { return base }

	const ua = "OperatorUA/ttl"
	did := "did:plc:operatorttl333333333333"
	tok, err := iss.IssueWithTTL(did, "", "", ua, FlowOperator, 15*time.Minute)
	if err != nil {
		t.Fatalf("IssueWithTTL(FlowOperator): %v", err)
	}

	ver.now = func() time.Time { return base.Add(14 * time.Minute) }
	if _, err := ver.Verify(tok, ua, FlowOperator); err != nil {
		t.Fatalf("ticket should be valid at +14m: %v", err)
	}
	ver.now = func() time.Time { return base.Add(16 * time.Minute) }
	if _, err := ver.Verify(tok, ua, FlowOperator); err == nil {
		t.Error("ticket verified after its ttl elapsed — exp not enforced")
	}

	if _, err := iss.IssueWithTTL(did, "", "", ua, FlowOperator, 0); err == nil {
		t.Error("IssueWithTTL accepted a zero ttl")
	}
}
