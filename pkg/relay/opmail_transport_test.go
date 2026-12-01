// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// captureTransport is a test MailTransport that records every call so
// assertions can verify routing. Send returns canned values (id +
// optional err) so the test controls failure paths too.
type captureTransport struct {
	name      string
	calls     []SystemMailMessage
	returnID  string
	returnErr error
}

func (t *captureTransport) Send(_ context.Context, msg SystemMailMessage) (string, error) {
	t.calls = append(t.calls, msg)
	return t.returnID, t.returnErr
}

func (t *captureTransport) Name() string {
	if t.name == "" {
		return "capture"
	}
	return t.name
}

// TestOpMailer_TransportRoutes_UserFacingKinds pins the routing contract as
// narrowed by chainlink #1169: with a transport wired, the VERIFICATION kinds
// (unverified recipient) dispatch through it, while a verified-recipient kind
// (member welcome, asserted at the end) stays on direct-MX / the warmed relay
// IP. The original #701 contract routed all user-facing kinds via transport;
// only the two verification kinds do now.
func TestOpMailer_TransportRoutes_UserFacingKinds(t *testing.T) {
	mxCap := &captureOpMail{}
	tx := &captureTransport{returnID: "r_abc123"}
	m := NewOpMailer(OpMailContext{RelayDomain: "atmos.email"}, nil, mxCap.send)
	m.SetTransport(tx)

	cases := []struct {
		name string
		send func() (string, error)
	}{
		{"signup_verification", func() (string, error) {
			return m.SendSignupVerification(OpMailContext{RelayDomain: "atmos.email"},
				"user@example.test", SignupVerificationData{VerifyURL: "https://comail.at/verify?token=x"})
		}},
		{"email_verification", func() (string, error) {
			return m.SendEmailVerification(OpMailContext{RelayDomain: "atmos.email"},
				"user@example.test", EmailVerificationData{Domain: "example.test", VerifyURL: "https://comail.at/verify?token=x"})
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := len(tx.calls)
			id, err := c.send()
			if err != nil {
				t.Fatalf("send: %v", err)
			}
			if id != "r_abc123" {
				t.Errorf("returned id = %q, want r_abc123 (Resend-assigned)", id)
			}
			if len(tx.calls) != before+1 {
				t.Errorf("transport not called (was %d, now %d) — kind %q should route via transport",
					before, len(tx.calls), c.name)
			}
			if mxCap.lastData != nil {
				t.Errorf("direct-MX capture saw data despite transport being wired — routing leak for kind %q", c.name)
			}
		})
	}

	// chainlink #1169: the VERIFIED-recipient kinds (member welcome here, as a
	// representative) must NOT ride the transport even when one is wired — they
	// go direct-MX on the warmed relay IP. Confirm the routing behaviorally.
	mxCap.lastData = nil
	txBefore := len(tx.calls)
	if _, err := m.SendMemberWelcome(OpMailContext{RelayDomain: "atmos.email"},
		"member@example.test", MemberWelcomeData{Domain: "example.test"}); err != nil {
		t.Fatalf("SendMemberWelcome: %v", err)
	}
	if len(tx.calls) != txBefore {
		t.Errorf("member welcome routed via transport (%d new calls); want direct-MX (warmed relay IP)", len(tx.calls)-txBefore)
	}
	if mxCap.lastData == nil {
		t.Error("member welcome did not hit the direct-MX path; want it on the warmed relay IP")
	}
}

// TestOpMailer_TransportBypassed_OperatorInternalKinds pins the inverse:
// operator-ping and FBL complaint NEVER go through the transport, even
// when one is wired. Those flows live on d=atmos.email and the rebrand
// is explicit that they stay there.
func TestOpMailer_TransportBypassed_OperatorInternalKinds(t *testing.T) {
	mxCap := &captureOpMail{}
	tx := &captureTransport{returnID: "r_should_never_appear"}
	m := NewOpMailer(OpMailContext{RelayDomain: "atmos.email"}, nil, mxCap.send)
	m.SetTransport(tx)

	// SendOperatorPing must skip the transport entirely.
	if _, err := m.SendOperatorPing(OpMailContext{RelayDomain: "atmos.email"},
		"ops-team@example.org", OperatorPingData{
			DID: "did:plc:abcdefghijklmnopqrstuvwx", Domain: "mail.example.com",
			ContactEmail: "alice@example.com", ReviewURL: "https://relay.example.com/ui/member/x",
		}); err != nil {
		t.Fatalf("SendOperatorPing: %v", err)
	}
	if mxCap.lastData == nil {
		t.Error("direct-MX capture saw no data for operator-ping — should have been routed via direct-MX")
	}
	if len(tx.calls) != 0 {
		t.Errorf("transport saw %d calls for operator-ping; want 0 (operator-internal kinds must stay on direct-MX)", len(tx.calls))
	}

	// SendFBLComplaint must also skip the transport.
	if _, err := m.SendFBLComplaint(OpMailContext{RelayDomain: "atmos.email"},
		"ops-team@example.org", FBLComplaintData{
			MemberDID: "did:plc:xyz", SenderDomain: "example.test",
			RecipientDomain: "gmail.com", FeedbackType: "abuse", Provider: "gmail",
		}); err != nil {
		t.Fatalf("SendFBLComplaint: %v", err)
	}
	if len(tx.calls) != 0 {
		t.Errorf("transport saw %d calls for FBL complaint; want 0", len(tx.calls))
	}
}

// TestOpMailer_NilTransport_FallsBackToDirectMX pins backward
// compatibility: a freshly-constructed OpMailer (no SetTransport) must
// behave exactly as before — every kind goes via direct-MX. This is
// the default state on production until an operator sets MAIL_TRANSPORT.
func TestOpMailer_NilTransport_FallsBackToDirectMX(t *testing.T) {
	mxCap := &captureOpMail{}
	m := NewOpMailer(OpMailContext{RelayDomain: "atmos.email"}, nil, mxCap.send)
	// No SetTransport call.

	if _, err := m.SendMemberWelcome(OpMailContext{RelayDomain: "atmos.email"},
		"user@example.test", MemberWelcomeData{Domain: "example.test"}); err != nil {
		t.Fatalf("SendMemberWelcome: %v", err)
	}
	if mxCap.lastData == nil {
		t.Error("expected direct-MX dispatch on nil-transport path")
	}
}

// TestOpMailer_TransportSendError_RecordsFailureMetric pins the metrics
// bookkeeping on the new path. A transport failure must increment the
// failed counter (same contract as the direct-MX path) so operator
// dashboards keep working unchanged when the transport switches.
func TestOpMailer_TransportSendError_RecordsFailureMetric(t *testing.T) {
	mxCap := &captureOpMail{}
	tx := &captureTransport{returnErr: errors.New("simulated resend 502")}
	metrics := &fakeOpMailMetrics{}
	m := NewOpMailer(OpMailContext{RelayDomain: "atmos.email"}, nil, mxCap.send, WithOpMailMetrics(metrics))
	m.SetTransport(tx)

	_, err := m.SendSignupVerification(OpMailContext{RelayDomain: "atmos.email"},
		"user@example.test", SignupVerificationData{VerifyURL: "https://comail.at/verify?token=x"})
	if err == nil {
		t.Fatal("expected error when transport returns error")
	}
	if metrics.sent != 0 {
		t.Errorf("sent counter incremented despite transport error: %d", metrics.sent)
	}
	if metrics.failed != 1 {
		t.Errorf("failed counter = %d, want 1 (transport error must record failure)", metrics.failed)
	}
}

// TestOpMailer_TransportHeadersPreserved pins that List-Unsubscribe,
// Auto-Submitted, and X-Atmos-System-Mail land on the SystemMailMessage
// regardless of which transport carries it. Receivers and downstream
// debugging tools depend on these.
func TestOpMailer_TransportHeadersPreserved(t *testing.T) {
	mxCap := &captureOpMail{}
	tx := &captureTransport{returnID: "r_h"}
	m := NewOpMailer(OpMailContext{RelayDomain: "atmos.email"}, nil, mxCap.send)
	m.SetTransport(tx)

	// Use a verification kind: it's the kind that still rides the transport
	// after chainlink #1169 (member welcome now goes direct-MX).
	if _, err := m.SendEmailVerification(OpMailContext{RelayDomain: "atmos.email"},
		"user@example.test", EmailVerificationData{Domain: "example.test", VerifyURL: "https://comail.at/verify?token=x"}); err != nil {
		t.Fatalf("SendEmailVerification: %v", err)
	}
	if len(tx.calls) != 1 {
		t.Fatalf("transport call count = %d, want 1", len(tx.calls))
	}
	got := tx.calls[0]
	if got.Headers["List-Unsubscribe"] != "<mailto:unsubscribe@atmos.email>" {
		t.Errorf("List-Unsubscribe header lost: %q", got.Headers["List-Unsubscribe"])
	}
	if got.Headers["Auto-Submitted"] != "auto-generated" {
		t.Errorf("Auto-Submitted header lost: %q", got.Headers["Auto-Submitted"])
	}
	if got.Headers["X-Atmos-System-Mail"] != "email_verification" {
		t.Errorf("X-Atmos-System-Mail header lost: %q", got.Headers["X-Atmos-System-Mail"])
	}
}

// TestOpMailer_TransportReplyToPresent pins that the Resend transport
// path stamps Reply-To on every user-facing system mail. comail.at
// has no apex MX yet so the From-address (hello@comail.at) is
// unreachable for replies; Reply-To routes them to a monitored inbox
// instead.
func TestOpMailer_TransportReplyToPresent(t *testing.T) {
	const wantReplyTo = "ops@example.test"
	mxCap := &captureOpMail{}
	tx := &captureTransport{returnID: "r_replyto"}
	m := NewOpMailer(OpMailContext{RelayDomain: "atmos.email"}, nil, mxCap.send)
	m.SetTransport(tx)
	m.SetSystemMailReplyTo(wantReplyTo)

	if _, err := m.SendSignupVerification(OpMailContext{RelayDomain: "atmos.email"},
		"user@example.test", SignupVerificationData{VerifyURL: "https://comail.at/verify?token=x"}); err != nil {
		t.Fatalf("SendSignupVerification: %v", err)
	}
	if len(tx.calls) != 1 {
		t.Fatalf("transport call count = %d, want 1", len(tx.calls))
	}
	got := tx.calls[0].ReplyTo
	if got == "" {
		t.Error("ReplyTo missing from transport payload — Resend filters Reply-To out of the freeform Headers map; it MUST be on the dedicated ReplyTo field for replies to route correctly")
	}
	if got != wantReplyTo {
		t.Errorf("ReplyTo = %q, want %q (the value passed to SetSystemMailReplyTo)", got, wantReplyTo)
	}
	// Defensive: Reply-To MUST NOT appear in Headers either. Leaving
	// it there is a no-op on the wire (Resend filters it) but it
	// confuses code review — kill that confusion at the type level.
	if _, present := tx.calls[0].Headers["Reply-To"]; present {
		t.Error("Reply-To leaked into Headers map; should live exclusively on the dedicated ReplyTo field")
	}
}

// TestOpMailer_TransportReplyToOmittedWhenUnconfigured pins that a
// fresh OpMailer with no SetSystemMailReplyTo call doesn't accidentally
// stamp some bogus default value. Empty configuration → empty ReplyTo
// → Resend's reply_to,omitempty drops it from the JSON payload entirely.
func TestOpMailer_TransportReplyToOmittedWhenUnconfigured(t *testing.T) {
	mxCap := &captureOpMail{}
	tx := &captureTransport{returnID: "r_no_replyto"}
	m := NewOpMailer(OpMailContext{RelayDomain: "atmos.email"}, nil, mxCap.send)
	m.SetTransport(tx)
	// Intentionally NOT calling SetSystemMailReplyTo.

	if _, err := m.SendSignupVerification(OpMailContext{RelayDomain: "atmos.email"},
		"user@example.test", SignupVerificationData{VerifyURL: "https://comail.at/verify?token=x"}); err != nil {
		t.Fatalf("SendSignupVerification: %v", err)
	}
	if tx.calls[0].ReplyTo != "" {
		t.Errorf("ReplyTo = %q, want empty (no SetSystemMailReplyTo configured)", tx.calls[0].ReplyTo)
	}
}

// TestOpMailer_DirectMXReplyToOnUserFacing pins that the direct-MX
// path emits Reply-To on user-facing kinds (so if MAIL_TRANSPORT is
// unset and we fall back to direct-MX, replies still route correctly)
// AND that operator-internal kinds do NOT carry Reply-To — those
// flows already target an operator inbox.
func TestOpMailer_DirectMXReplyToOnUserFacing(t *testing.T) {
	const wantReplyTo = "ops@example.test"
	mxCap := &captureOpMail{}
	m := NewOpMailer(OpMailContext{RelayDomain: "atmos.email"}, nil, mxCap.send)
	m.SetSystemMailReplyTo(wantReplyTo)

	if _, err := m.SendMemberWelcome(OpMailContext{RelayDomain: "atmos.email"},
		"user@example.test", MemberWelcomeData{Domain: "example.test"}); err != nil {
		t.Fatalf("SendMemberWelcome: %v", err)
	}
	body := string(mxCap.lastData)
	wantHeader := "Reply-To: " + wantReplyTo + "\r\n"
	if !strings.Contains(body, wantHeader) {
		t.Errorf("direct-MX path missing Reply-To header for user-facing kind. Want substring %q in:\n%s",
			wantHeader, body)
	}

	mxCap.lastData = nil
	if _, err := m.SendOperatorPing(OpMailContext{RelayDomain: "atmos.email"},
		"ops-team@example.org", OperatorPingData{
			DID: "did:plc:abc", Domain: "test.example",
			ContactEmail: "alice@example.com",
			ReviewURL:    "https://relay.example.com/ui/member/x",
		}); err != nil {
		t.Fatalf("SendOperatorPing: %v", err)
	}
	operatorBody := string(mxCap.lastData)
	if strings.Contains(operatorBody, "Reply-To:") {
		t.Errorf("operator_ping should NOT carry Reply-To header (operator-internal flow); body:\n%s",
			operatorBody)
	}
}

// fakeOpMailMetrics is a minimal in-process OpMailMetrics implementation
// for the failure-metric test above. Only counts; no labels needed.
type fakeOpMailMetrics struct {
	sent, failed int
}

func (m *fakeOpMailMetrics) RecordOpMailSent(_ string)   { m.sent++ }
func (m *fakeOpMailMetrics) RecordOpMailFailed(_ string) { m.failed++ }
