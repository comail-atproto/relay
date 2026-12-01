// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// makeReceivedHeaders returns a message with n Received: headers prepended.
func makeReceivedHeaders(n int) []byte {
	var buf bytes.Buffer
	for i := 0; i < n; i++ {
		buf.WriteString("Received: from mail.example.com (mail.example.com [192.0.2.1]) by relay.example.com with ESMTP\r\n")
	}
	buf.WriteString("From: sender@example.com\r\nTo: member@example.com\r\nSubject: hi\r\n\r\nBody\r\n")
	return buf.Bytes()
}

// TestForwarder_TooManyHopsRejected encodes the M1 hop-count requirement:
// a message already carrying more than 25 Received: headers must be
// refused with an error. This prevents forwarding loops that would
// otherwise grow unbounded through a misconfigured forwarding chain.
func TestForwarder_TooManyHopsRejected(t *testing.T) {
	f, cap := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})

	data := makeReceivedHeaders(26)
	err := f.Forward(context.Background(), "person@gmail.com", "member@example.com", data)
	if err == nil {
		t.Fatal("expected error for >25 Received: hops, got nil")
	}
	if !strings.Contains(err.Error(), "hop") && !strings.Contains(err.Error(), "loop") {
		t.Errorf("error should mention hop limit or loop, got: %v", err)
	}
	if cap.lastEntry != nil {
		t.Error("deliver must not be called when hop limit exceeded")
	}
}

// TestForwarder_ExactlyAtHopLimitAllowed verifies the boundary: exactly 25
// Received: headers is still within the limit and must be forwarded.
func TestForwarder_ExactlyAtHopLimitAllowed(t *testing.T) {
	f, cap := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})

	data := makeReceivedHeaders(25)
	if err := f.Forward(context.Background(), "person@gmail.com", "member@example.com", data); err != nil {
		t.Fatalf("25 Received headers should be allowed, got: %v", err)
	}
	if cap.lastEntry == nil {
		t.Error("deliver must be called when within hop limit")
	}
}

// TestForwarder_SelfLoopMarkerDropped encodes the M1 self-loop requirement:
// a message bearing THIS relay's valid (HMAC) X-Atmos-Forwarded marker for the
// recipient must be refused to break a forwarding loop back to us.
func TestForwarder_SelfLoopMarkerDropped(t *testing.T) {
	f, cap := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})

	const to = "member@example.com"
	marker := f.loopMarker(to) // the genuine value this relay stamps for `to`
	data := []byte("Received: from foo\r\nX-Atmos-Forwarded: " + marker + "\r\nFrom: sender@example.com\r\n\r\nBody\r\n")
	err := f.Forward(context.Background(), "person@gmail.com", to, data)
	if err == nil {
		t.Fatal("expected error when our valid X-Atmos-Forwarded marker detected, got nil")
	}
	if !strings.Contains(err.Error(), "loop") && !strings.Contains(err.Error(), "forwarded") {
		t.Errorf("error should mention loop or forwarded marker, got: %v", err)
	}
	if cap.lastEntry != nil {
		t.Error("deliver must not be called when self-loop marker detected")
	}
}

// TestForwarder_ForgedMarkerIgnored is the security regression for the
// forgeable-marker false-positive (chainlink #1373 review): an external sender
// can set any X-Atmos-Forwarded value, but a value that is NOT this relay's
// HMAC marker for this recipient must be IGNORED — the message forwards
// normally rather than being falsely dropped as a loop.
func TestForwarder_ForgedMarkerIgnored(t *testing.T) {
	f, cap := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})

	// Attacker-chosen values: the old static "1", arbitrary strings, and the
	// real marker for a DIFFERENT recipient (must not transfer across recipients).
	otherRecipientMarker := f.loopMarker("someone-else@example.com")
	for _, forged := range []string{"1", "yes", "true", otherRecipientMarker} {
		cap.lastEntry = nil
		data := []byte("Received: from foo\r\nX-Atmos-Forwarded: " + forged + "\r\nFrom: sender@example.com\r\n\r\nBody\r\n")
		err := f.Forward(context.Background(), "person@gmail.com", "member@example.com", data)
		if err != nil {
			t.Errorf("forged marker %q must be ignored (forward normally), got error: %v", forged, err)
		}
		if cap.lastEntry == nil {
			t.Errorf("forged marker %q: deliver must be called (message not falsely dropped)", forged)
		}
	}
}

// TestForwarder_NormalForwardGetsReceivedHeader encodes the M1 traceability
// requirement: a message that passes all checks must have a Received: header
// prepended to the data delivered to the downstream MTA.
func TestForwarder_NormalForwardGetsReceivedHeader(t *testing.T) {
	f, cap := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})

	body := []byte("From: person@gmail.com\r\nTo: member@example.com\r\n\r\nHello\r\n")
	if err := f.Forward(context.Background(), "person@gmail.com", "member@example.com", body); err != nil {
		t.Fatalf("Forward: %v", err)
	}
	if cap.lastEntry == nil {
		t.Fatal("deliver was not called")
	}
	delivered := string(cap.lastEntry.Data)
	if !strings.HasPrefix(delivered, "Received:") {
		t.Errorf("delivered data must start with a Received: header, got: %q", delivered[:min(100, len(delivered))])
	}
	if !strings.Contains(delivered, "X-Atmos-Forwarded:") {
		t.Errorf("delivered data must contain X-Atmos-Forwarded marker, got: %q", delivered[:min(200, len(delivered))])
	}
	// Original body content must still be present.
	if !strings.Contains(delivered, "Hello") {
		t.Error("original body content missing from delivered data")
	}
}

// TestForwarder_PreservesBodyByteForByte_WithReceivedPrepend updates the
// original DKIM-preservation contract to account for the Received: header
// prepend: the *original* headers and body must be preserved byte-for-byte
// after the prepended headers. DKIM covers specific named headers + body;
// Received: is never in the DKIM signed set, so prepending it is safe.
func TestForwarder_PreservesBodyByteForByte_WithReceivedPrepend(t *testing.T) {
	f, cap := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})
	original := "From: person@gmail.com\r\nTo: member@example.com\r\nDKIM-Signature: v=1; a=rsa-sha256...\r\n\r\nHello\r\n"
	body := []byte(original)

	if err := f.Forward(context.Background(), "person@gmail.com", "member@example.com", body); err != nil {
		t.Fatal(err)
	}
	if cap.lastEntry == nil {
		t.Fatal("deliver was not called")
	}
	delivered := string(cap.lastEntry.Data)
	// The original content must appear verbatim as a suffix of the delivered data.
	if !strings.Contains(delivered, original) {
		t.Error("original message content (headers + body) must be preserved byte-for-byte after prepended Received: header")
	}
}
