// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"sync"
	"testing"
	"time"
)

// captureLogger records every LogInbound call for assertions.
type captureLogger struct {
	mu      sync.Mutex
	entries []InboundLogEntry
}

func (c *captureLogger) LogInbound(_ context.Context, e InboundLogEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = append(c.entries, e)
}

func (c *captureLogger) get() []InboundLogEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]InboundLogEntry, len(c.entries))
	copy(out, c.entries)
	return out
}

func TestForwardedMailAuditContainsNoMessageContent(t *testing.T) {
	for _, class := range []string{"reply", "alias-forward", "downstream-smtp", "webhook-enqueue"} {
		t.Run(class, func(t *testing.T) {
			logger := &captureLogger{}
			server := &InboundServer{domain: "example.test"}
			server.SetInboundLogger(logger)
			session := newTestInboundSession(t, server, "sender@example.test")
			raw := []byte("Subject: private subject\r\nX-Private: private header\r\n\r\nprivate body")
			session.writeInboundLog("member@example.test", raw, inboundLogDraft{classification: class, memberDID: "did:plc:member", disposition: "forwarded", payloadSummary: "private summary"})
			entries := logger.get()
			if len(entries) != 1 {
				t.Fatalf("audit entries=%d, want 1", len(entries))
			}
			entry := entries[0]
			if entry.Subject != "" || entry.RawHeaders != "" || entry.PayloadSummary != "" {
				t.Fatal("forwarded mail content reached the audit logger")
			}
			if entry.SizeBytes != int64(len(raw)) || entry.Classification != class || entry.Disposition != "forwarded" || entry.EnvelopeTo != "member@example.test" || entry.EnvelopeFrom != "sender@example.test" || entry.MemberDID != "did:plc:member" {
				t.Fatal("delivery audit lost routing or outcome fields")
			}
		})
	}
}

// A well-formed report without authentication policy is logged without
// complaint attribution, even when its original names a known member.
func TestInboundLog_FBL_MissingPolicyIsUnattributed(t *testing.T) {
	logger := &captureLogger{}

	srv := &InboundServer{domain: "atmos.email"}
	srv.SetFBL(
		func(context.Context, string, string, string, string, string, time.Time) {},
		func(_ context.Context, did string) bool {
			return did == "did:plc:aaaaaaaabbbbbbbbcccccccc"
		},
	)
	srv.SetInboundLogger(logger)

	sess := newTestInboundSession(t, srv, "feedback@gmail.com")
	draft := sess.processFBL("fbl@atmos.email", []byte(gmailFBLFixture))
	sess.writeInboundLog("fbl@atmos.email", []byte(gmailFBLFixture), draft)

	entries := logger.get()
	if len(entries) != 1 {
		t.Fatalf("got %d log entries, want 1", len(entries))
	}
	e := entries[0]
	if e.Classification != "fbl-arf" {
		t.Errorf("classification = %q, want fbl-arf", e.Classification)
	}
	if e.MemberDID != "did:plc:aaaaaaaabbbbbbbbcccccccc" {
		t.Errorf("member_did = %q", e.MemberDID)
	}
	if e.Disposition != "unattributed" {
		t.Errorf("disposition = %q, want unattributed", e.Disposition)
	}
	if e.LocalPart != "fbl" {
		t.Errorf("local_part = %q, want fbl", e.LocalPart)
	}
	if e.Domain != "atmos.email" {
		t.Errorf("domain = %q, want atmos.email", e.Domain)
	}
	if e.EnvelopeFrom != "feedback@gmail.com" {
		t.Errorf("envelope_from = %q", e.EnvelopeFrom)
	}
	if e.SizeBytes == 0 {
		t.Error("size_bytes = 0, want message length")
	}
	if e.PayloadSummary == "" {
		t.Error("payload_summary empty, want Feedback-Type: ...")
	}
}

// TestInboundLog_FBL_UnattributedIsDropped confirms that when the member
// DID can't be pulled out of the report, the log row is still written
// with disposition=dropped and an empty member_did field.
func TestInboundLog_FBL_UnattributedIsDropped(t *testing.T) {
	logger := &captureLogger{}
	srv := &InboundServer{domain: "atmos.email"}
	srv.SetFBL(
		func(context.Context, string, string, string, string, string, time.Time) {},
		nil,
	)
	srv.SetInboundLogger(logger)

	sess := newTestInboundSession(t, srv, "x@yahoo.com")
	// Use a report whose original message lacks X-Atmos-Member-Did.
	draft := sess.processFBL("fbl@atmos.email", []byte(unattributedFBLFixture))
	sess.writeInboundLog("fbl@atmos.email", []byte(unattributedFBLFixture), draft)

	entries := logger.get()
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	e := entries[0]
	if e.Disposition != "dropped" {
		t.Errorf("disposition = %q, want dropped", e.Disposition)
	}
	if e.MemberDID != "" {
		t.Errorf("member_did = %q, want empty", e.MemberDID)
	}
}

// unattributedFBLFixture is a minimal ARF report whose Part 3 has no
// X-Atmos-Member-Did header, so the attribution step drops it.
const unattributedFBLFixture = `From: feedback@yahoo.com
To: fbl@atmos.email
Subject: FW: Complaint
Content-Type: multipart/report; report-type=feedback-report; boundary="bb"

--bb
Content-Type: text/plain

Human-readable summary.

--bb
Content-Type: message/feedback-report

Feedback-Type: abuse
User-Agent: YahooABI/1.0
Version: 1
Reported-Domain: example.com
Original-Rcpt-To: <redacted@yahoo.com>

--bb
Content-Type: message/rfc822

From: test@example.com
Subject: Hello

Body.
--bb--
`
