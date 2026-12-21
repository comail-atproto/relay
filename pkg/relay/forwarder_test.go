// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"strings"
	"testing"
)

// captureDeliver records the delivery attempt so tests can inspect the
// envelope sender after SRS rewriting. Returns whatever DeliveryResult
// is pre-configured on the capture.
type captureDeliver struct {
	lastEntry *QueueEntry
	result    DeliveryResult
}

func (c *captureDeliver) deliver(ctx context.Context, entry *QueueEntry, relayDomain string) DeliveryResult {
	c.lastEntry = entry
	return c.result
}

func newTestForwarder(t *testing.T, result DeliveryResult) (*Forwarder, *captureDeliver) {
	t.Helper()
	srs := NewSRSRewriter([]byte("test-srs-key-32-bytes-long-00000"), "atmos.email")
	cap := &captureDeliver{result: result}
	f := NewForwarder(srs, "atmos.email", nil)
	f.deliver = cap.deliver
	return f, cap
}

func TestForwarder_RewritesEnvelopeSender(t *testing.T) {
	f, cap := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})

	err := f.Forward(context.Background(), "person@gmail.com", "member@example.com", []byte("msg"))
	if err != nil {
		t.Fatalf("Forward: %v", err)
	}

	if cap.lastEntry == nil {
		t.Fatal("deliver was not called")
	}
	if cap.lastEntry.To.Email != "member@example.com" {
		t.Errorf("recipient changed: got %q want %q", cap.lastEntry.To.Email, "member@example.com")
	}
	// Envelope sender must be SRS-rewritten — original gmail.com SPF would fail
	// when forwarded from our IP, so we MUST rewrite to our own domain.
	if !strings.HasPrefix(cap.lastEntry.From, "SRS0=") {
		t.Errorf("envelope sender not SRS-rewritten: got %q", cap.lastEntry.From)
	}
	if !strings.HasSuffix(cap.lastEntry.From, "@atmos.email") {
		t.Errorf("envelope sender should use forwarder domain: got %q", cap.lastEntry.From)
	}
}

func TestForwarder_PreservesBodyByteForByte(t *testing.T) {
	f, cap := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})
	original := "From: person@gmail.com\r\nTo: member@example.com\r\nDKIM-Signature: v=1; a=rsa-sha256...\r\n\r\nHello\r\n"
	body := []byte(original)

	if err := f.Forward(context.Background(), "person@gmail.com", "member@example.com", body); err != nil {
		t.Fatal(err)
	}
	delivered := string(cap.lastEntry.Data)
	if !strings.Contains(delivered, original) {
		t.Error("original message content must be preserved byte-for-byte — modifying would break DKIM at receiver")
	}
}

func TestForwarder_NullSenderPreservedUnchanged(t *testing.T) {
	// RFC 5321: MAIL FROM:<> is used for DSNs. We shouldn't see this in the
	// reply path in practice (bounces get classified away before forwarding),
	// but if we do, we must not wrap <> in SRS — receiving MTAs expect null.
	f, cap := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})

	if err := f.Forward(context.Background(), "", "member@example.com", []byte("msg")); err != nil {
		t.Fatal(err)
	}
	if cap.lastEntry.From != "" {
		t.Errorf("null sender must be preserved, got %q", cap.lastEntry.From)
	}
}

func TestForwarder_TranslatesBouncedResultToError(t *testing.T) {
	f, _ := newTestForwarder(t, DeliveryResult{
		Status:   "bounced",
		SMTPCode: 550,
		Error:    "user unknown",
	})
	err := f.Forward(context.Background(), "person@gmail.com", "gone@example.com", []byte("msg"))
	if err == nil {
		t.Fatal("expected error for bounced forward")
	}
	if !strings.Contains(err.Error(), "550") || !strings.Contains(err.Error(), "bounced") {
		t.Errorf("error should mention upstream code + status, got: %v", err)
	}
}

func TestForwarder_TranslatesDeferredResultToError(t *testing.T) {
	f, _ := newTestForwarder(t, DeliveryResult{
		Status: "deferred",
		Error:  "MX lookup failed",
	})
	err := f.Forward(context.Background(), "person@gmail.com", "flaky@example.com", []byte("msg"))
	if err == nil {
		t.Fatal("expected error for deferred forward")
	}
	if !strings.Contains(err.Error(), "deferred") {
		t.Errorf("error should mention deferred status, got: %v", err)
	}
}

func TestForwarder_InvalidOrigFromErrors(t *testing.T) {
	// Non-empty but malformed From should be rejected before delivery —
	// SRS can't encode "not-an-address", and forwarding with a junk Return-Path
	// would fail at the receiver anyway.
	f, cap := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})
	err := f.Forward(context.Background(), "not-an-address", "member@example.com", []byte("msg"))
	if err == nil {
		t.Fatal("expected error for malformed origFrom")
	}
	if cap.lastEntry != nil {
		t.Error("deliver must not be called when SRS rewrite fails")
	}
}
