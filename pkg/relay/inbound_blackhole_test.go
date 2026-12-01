// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import "testing"

// The post-deploy smoke probe (cmd/smoke-test) sends to smoke-sink@<relay
// domain>. Before chainlink #859 this hit the catch-all 550 "User unknown"
// reject, so the queued probe bounced on every deploy. classifyRcpt must
// now accept it as rcptBlackhole (accept + drop).
func TestClassifyRcpt_SmokeSinkAccepted(t *testing.T) {
	srv := &InboundServer{domain: "atmos.email"}
	sess := newTestInboundSession(t, srv, "probe@smoke.atmos.email")

	rcpt, err := sess.classifyRcpt("smoke-sink@atmos.email")
	if err != nil {
		t.Fatalf("classify smoke-sink: unexpected error %v", err)
	}
	if rcpt.class != rcptBlackhole {
		t.Errorf("class = %d, want rcptBlackhole (%d)", rcpt.class, rcptBlackhole)
	}
	if rcpt.forwardTo != "" {
		t.Errorf("forwardTo = %q, want empty (blackhole does not forward)", rcpt.forwardTo)
	}
}

// Case-insensitive local-part: SMTP local-parts are matched lowercased
// elsewhere in classifyRcpt, so the blackhole address must behave the same.
func TestClassifyRcpt_SmokeSinkCaseInsensitive(t *testing.T) {
	srv := &InboundServer{domain: "atmos.email"}
	sess := newTestInboundSession(t, srv, "probe@smoke.atmos.email")

	rcpt, err := sess.classifyRcpt("Smoke-Sink@Atmos.Email")
	if err != nil {
		t.Fatalf("classify mixed-case smoke-sink: unexpected error %v", err)
	}
	if rcpt.class != rcptBlackhole {
		t.Errorf("class = %d, want rcptBlackhole (%d)", rcpt.class, rcptBlackhole)
	}
}

// A different unknown local-part at the relay domain must still be rejected —
// the blackhole is exactly one address, not a catch-all.
func TestClassifyRcpt_OtherUnknownStillRejected(t *testing.T) {
	srv := &InboundServer{domain: "atmos.email"}
	sess := newTestInboundSession(t, srv, "anyone@example.com")

	if _, err := sess.classifyRcpt("not-a-real-box@atmos.email"); err == nil {
		t.Fatal("expected 550 reject for unknown local-part, got nil")
	}
}
