// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"strings"
	"testing"

	"github.com/emersion/go-smtp"
)

// smugglingBody returns a DATA body containing a bare-LF end-of-data
// look-alike (the exact pattern from the 2023-2024 SMTP smuggling CVE class).
// go-smtp's dataReader correctly rejects \n.\r\n as end-of-data on our receive
// side, but if those bytes reach the body buffer they would be forwarded
// verbatim to the member's downstream MTA.
func smugglingBody() []byte {
	return []byte("From: attacker@evil.example\r\nSubject: smuggle\r\n\r\nlegit\n.\r\nMAIL FROM:<injected@evil.example>\r\n")
}

func cleanBody() []byte {
	return []byte("From: sender@example.com\r\nSubject: hello\r\n\r\nThis is a normal message.\r\n")
}

// newTestInboundSession is defined in inbound_fbl_test.go (same package) —
// signature newTestInboundSession(t, srv, fromAddr). Don't redeclare it here.

// --- forwardReply smuggling guard ---

// TestInbound_ForwardReply_SmugglingSendsNoBytes verifies that forwardReply
// refuses to call forwarder.Forward when the body contains a bare-LF
// end-of-data look-alike, and returns a 5xx SMTP error to the sender so the
// message is rejected rather than silently dropped.
func TestInbound_ForwardReply_SmugglingSendsNoBytes(t *testing.T) {
	fwd := &recordingForwarder{}
	srv := &InboundServer{
		forwarder: fwd,
	}
	sess := newTestInboundSession(t, srv, "attacker@evil.example")

	err := sess.forwardReply("hello@comail.org", "real@gmail.com", smugglingBody())
	if err == nil {
		t.Fatal("expected error for smuggling body, got nil")
	}
	smtpErr, ok := err.(*smtp.SMTPError)
	if !ok {
		t.Fatalf("expected *smtp.SMTPError, got %T: %v", err, err)
	}
	if smtpErr.Code/100 != 5 {
		t.Errorf("expected 5xx rejection code, got %d", smtpErr.Code)
	}
	if fwd.lastCall() != nil {
		t.Error("forwarder.Forward must NOT be called when smuggling guard fires")
	}
}

// TestInbound_ForwardReply_SmugglingSendsNoBytes_BareCR verifies the same
// guard fires for a body containing a bare-CR (the other half of the
// smuggling CVE class).
func TestInbound_ForwardReply_SmugglingSendsNoBytes_BareCR(t *testing.T) {
	fwd := &recordingForwarder{}
	srv := &InboundServer{
		forwarder: fwd,
	}
	sess := newTestInboundSession(t, srv, "attacker@evil.example")

	bareCRBody := []byte("From: a@b.com\r\nSubject: x\r\n\r\nHi\r.\r\nMAIL FROM:<injected@evil>\r\n")
	err := sess.forwardReply("hello@comail.org", "real@gmail.com", bareCRBody)
	if err == nil {
		t.Fatal("expected error for bare-CR smuggling body, got nil")
	}
	if fwd.lastCall() != nil {
		t.Error("forwarder.Forward must NOT be called for bare-CR body")
	}
}

// TestInbound_ForwardReply_CleanBodyForwarded verifies that a well-formed
// CRLF-only body is forwarded unchanged.
func TestInbound_ForwardReply_CleanBodyForwarded(t *testing.T) {
	fwd := &recordingForwarder{}
	srv := &InboundServer{
		forwarder: fwd,
	}
	sess := newTestInboundSession(t, srv, "sender@example.com")

	err := sess.forwardReply("hello@comail.org", "real@gmail.com", cleanBody())
	if err != nil {
		t.Fatalf("expected clean body to be forwarded, got error: %v", err)
	}
	call := fwd.lastCall()
	if call == nil {
		t.Fatal("expected forwarder.Forward to be called for clean body")
	}
	if call.to != "real@gmail.com" {
		t.Errorf("forward target: got %q want real@gmail.com", call.to)
	}
}

// --- processOperator smuggling guard ---

// TestInbound_ProcessOperator_SmugglingDroppedNotForwarded verifies that
// processOperator drops (does not forward) a body containing a smuggling
// attempt and returns a disposition of "dropped" rather than "forwarded".
func TestInbound_ProcessOperator_SmugglingDroppedNotForwarded(t *testing.T) {
	fwd := &recordingForwarder{}
	srv := &InboundServer{
		forwarder:         fwd,
		operatorForwardTo: "ops@elsewhere.example",
	}
	sess := newTestInboundSession(t, srv, "attacker@evil.example")

	draft := sess.processOperator("postmaster@atmos.email", smugglingBody())
	if draft.disposition == "forwarded" {
		t.Error("processOperator must not forward a smuggling body")
	}
	if fwd.lastCall() != nil {
		t.Error("forwarder.Forward must NOT be called for smuggling body in operator path")
	}
	if !strings.Contains(draft.payloadSummary, "smuggling") {
		t.Errorf("payloadSummary should reference smuggling guard, got %q", draft.payloadSummary)
	}
}

// TestInbound_ProcessOperator_CleanBodyForwarded verifies that a clean body
// is still forwarded when operator forwarding is enabled.
func TestInbound_ProcessOperator_CleanBodyForwarded(t *testing.T) {
	fwd := &recordingForwarder{}
	srv := &InboundServer{
		forwarder:         fwd,
		operatorForwardTo: "ops@elsewhere.example",
	}
	sess := newTestInboundSession(t, srv, "snds@outlook.com")

	draft := sess.processOperator("postmaster@atmos.email", cleanBody())
	if draft.disposition != "forwarded" {
		t.Errorf("expected disposition forwarded, got %q", draft.disposition)
	}
	if fwd.lastCall() == nil {
		t.Error("expected forwarder.Forward to be called for clean body")
	}
}

// --- continueOperatorForward smuggling guard ---

// TestInbound_ContinueOperatorForward_SmugglingDroppedNotForwarded verifies
// that the DMARC fall-through operator forward path also refuses to emit
// a smuggling body.
func TestInbound_ContinueOperatorForward_SmugglingDroppedNotForwarded(t *testing.T) {
	fwd := &recordingForwarder{}
	srv := &InboundServer{
		forwarder:         fwd,
		operatorForwardTo: "ops@elsewhere.example",
	}
	sess := newTestInboundSession(t, srv, "attacker@evil.example")

	sess.continueOperatorForward("postmaster@atmos.email", smugglingBody(), "postmaster")
	if fwd.lastCall() != nil {
		t.Error("forwarder.Forward must NOT be called for smuggling body in continueOperatorForward")
	}
}

// TestInbound_ContinueOperatorForward_CleanBodyForwarded verifies the DMARC
// fall-through operator forward path still forwards clean bodies.
func TestInbound_ContinueOperatorForward_CleanBodyForwarded(t *testing.T) {
	fwd := &recordingForwarder{}
	srv := &InboundServer{
		forwarder:         fwd,
		operatorForwardTo: "ops@elsewhere.example",
	}
	sess := newTestInboundSession(t, srv, "dmarc-reporter@example.com")

	sess.continueOperatorForward("postmaster@atmos.email", cleanBody(), "postmaster")
	if fwd.lastCall() == nil {
		t.Error("expected forwarder.Forward to be called for clean body in continueOperatorForward")
	}
}
