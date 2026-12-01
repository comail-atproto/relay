// SPDX-License-Identifier: AGPL-3.0-or-later

package arf

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// gmailReport is a realistic-shaped Gmail FBL report. Gmail redacts the
// recipient and omits envelope info; the real attribution comes from our
// own X-Atmos-Member-Did header preserved in Part 3.
const gmailReport = `From: feedback@gmail.com
To: fbl@atmos.email
Subject: complaint from complainer@gmail.com
Content-Type: multipart/report; report-type=feedback-report; boundary="BOUNDARY"

--BOUNDARY
Content-Type: text/plain

This is an email abuse report.

--BOUNDARY
Content-Type: message/feedback-report

Feedback-Type: abuse
User-Agent: Gmail-Feedback-Loop/1.0
Version: 1
Original-Mail-From: bounces+abc123@atmos.email
Original-Rcpt-To: redacted@gmail.com
Arrival-Date: Tue, 15 Apr 2026 10:23:45 -0700
Reported-Domain: example.com
Source-IP: 203.0.113.77

--BOUNDARY
Content-Type: message/rfc822

Message-Id: <outbound-42@atmos.email>
From: Sender <sender@example.com>
To: complainer@gmail.com
Subject: hello
X-Atmos-Member-Did: did:plc:examplemember00000000

Hello world.

--BOUNDARY--
`

func TestParse_GmailAbuseReport(t *testing.T) {
	r, err := Parse([]byte(gmailReport))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.FeedbackType != "abuse" {
		t.Errorf("feedback type: got %q want abuse", r.FeedbackType)
	}
	if r.UserAgent != "Gmail-Feedback-Loop/1.0" {
		t.Errorf("user-agent: got %q", r.UserAgent)
	}
	if r.ReportedDomain != "example.com" {
		t.Errorf("reported-domain: got %q", r.ReportedDomain)
	}
	if r.SourceIP != "203.0.113.77" {
		t.Errorf("source-ip: got %q", r.SourceIP)
	}
	if r.ArrivalDate.IsZero() {
		t.Error("arrival-date should have parsed")
	}
	if got := r.MemberDID(); got != "did:plc:examplemember00000000" {
		t.Errorf("member DID: got %q", got)
	}
	if got := r.SenderDomain(); got != "example.com" {
		t.Errorf("sender domain: got %q", got)
	}
	if r.OriginalMessageID != "<outbound-42@atmos.email>" {
		t.Errorf("original message-id: got %q", r.OriginalMessageID)
	}
}

// Yahoo FBL omits the envelope but keeps authentication results and the
// original message body.
const yahooReport = `From: fbl@yahoo.com
To: abuse@atmos.email
Content-Type: multipart/report; report-type=feedback-report; boundary="==X=="

--==X==
Content-Type: text/plain

Yahoo! Mail feedback

--==X==
Content-Type: message/feedback-report

Feedback-Type: abuse
User-Agent: YahooABI/1.0
Version: 1
Reported-Domain: atmos.email
Authentication-Results: mta.yahoo.com; dkim=pass header.d=example.com; spf=pass

--==X==
Content-Type: text/rfc822-headers

From: Sender <sender@example.com>
To: yahoouser@yahoo.com
Message-Id: <yahoo-complaint-1@atmos.email>
X-Atmos-Member-Did: did:plc:somememberaaaaaaaaaa

--==X==--
`

func TestParse_YahooWithRFC822Headers(t *testing.T) {
	r, err := Parse([]byte(yahooReport))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.FeedbackType != "abuse" {
		t.Errorf("feedback-type: %q", r.FeedbackType)
	}
	if r.AuthenticationResults == "" {
		t.Error("auth-results should be populated")
	}
	if got := r.MemberDID(); got != "did:plc:somememberaaaaaaaaaa" {
		t.Errorf("member DID: %q", got)
	}
	// From header in Part 3 wins over ReportedDomain for SenderDomain
	if got := r.SenderDomain(); got != "example.com" {
		t.Errorf("sender domain: got %q want example.com", got)
	}
}

func TestParse_RejectsNonFeedbackReport(t *testing.T) {
	// A plain bounce DSN — wrong report-type.
	bounce := `From: mailer-daemon@gmail.com
Content-Type: multipart/report; report-type=delivery-status; boundary="B"

--B
Content-Type: text/plain

delivery failed
--B--
`
	_, err := Parse([]byte(bounce))
	if !errors.Is(err, ErrNotFeedbackReport) {
		t.Errorf("want ErrNotFeedbackReport, got %v", err)
	}
}

func TestParse_RejectsPlainTextMessage(t *testing.T) {
	plain := "From: a@b\r\nSubject: hi\r\n\r\nhello"
	_, err := Parse([]byte(plain))
	if !errors.Is(err, ErrNotFeedbackReport) {
		t.Errorf("want ErrNotFeedbackReport, got %v", err)
	}
}

func TestParse_MalformedEmptyReport(t *testing.T) {
	// Valid multipart/report but no feedback-report sub-part.
	empty := `From: x@y
Content-Type: multipart/report; report-type=feedback-report; boundary="B"

--B
Content-Type: text/plain

just a summary
--B--
`
	_, err := Parse([]byte(empty))
	if !errors.Is(err, ErrMalformedReport) {
		t.Errorf("want ErrMalformedReport, got %v", err)
	}
}

func TestReport_MemberDID_MissingHeaders(t *testing.T) {
	r := &Report{}
	if got := r.MemberDID(); got != "" {
		t.Errorf("missing headers should yield empty DID, got %q", got)
	}
}

func TestReport_SenderDomain_FallsBackToReportedDomain(t *testing.T) {
	r := &Report{ReportedDomain: "member.example"}
	if got := r.SenderDomain(); got != "member.example" {
		t.Errorf("fallback to reported-domain: got %q", got)
	}
}

// buildOversizedFeedbackReport produces a multipart/report whose
// message/feedback-report sub-part contains `padBytes` of filler header data
// — used to verify the parser refuses to allocate unbounded memory when a
// malicious sender ships a multi-megabyte report.
func buildOversizedFeedbackReport(padBytes int) string {
	pad := strings.Repeat("A", padBytes)
	return fmt.Sprintf(`From: feedback@gmail.com
To: fbl@atmos.email
Content-Type: multipart/report; report-type=feedback-report; boundary="BOUNDARY"

--BOUNDARY
Content-Type: text/plain

summary

--BOUNDARY
Content-Type: message/feedback-report

Feedback-Type: abuse
User-Agent: EvilUA/1.0
Version: 1
Reported-Domain: example.com
X-Pad: %s

--BOUNDARY
Content-Type: message/rfc822

Message-Id: <x@y>
From: a@b
To: c@d

body
--BOUNDARY--
`, pad)
}

// buildOversizedOriginalMessage produces a report with a normal-sized
// feedback-report part but a giant message/rfc822 part. Verifies the
// rfc822 cap is enforced independently.
func buildOversizedOriginalMessage(padBytes int) string {
	pad := strings.Repeat("B", padBytes)
	return fmt.Sprintf(`From: feedback@gmail.com
To: fbl@atmos.email
Content-Type: multipart/report; report-type=feedback-report; boundary="BOUNDARY"

--BOUNDARY
Content-Type: text/plain

summary

--BOUNDARY
Content-Type: message/feedback-report

Feedback-Type: abuse
User-Agent: Gmail-Feedback-Loop/1.0
Version: 1
Reported-Domain: example.com

--BOUNDARY
Content-Type: message/rfc822

Message-Id: <x@y>
From: a@b
To: c@d
X-Pad: %s

body
--BOUNDARY--
`, pad)
}

func TestParseFeedbackPart_RejectsOversized(t *testing.T) {
	const tenMB = 10 * 1024 * 1024
	data := buildOversizedFeedbackReport(tenMB)
	_, err := Parse([]byte(data))
	if err == nil {
		t.Fatal("expected error parsing 10MB feedback-report, got nil")
	}
	if !strings.Contains(err.Error(), "exceeds maximum size") &&
		!strings.Contains(err.Error(), "too large") {
		t.Errorf("error should mention size limit, got %v", err)
	}
}

// TestParseOriginalMessage_RejectsOversized: a 10MB message/rfc822 part must
// not be slurped into memory whole. Unlike the feedback-report part this is
// non-fatal in Parse (rfc822 part parse errors are logged), but the helper
// returns an error so the existing log-only handling kicks in.
func TestParseOriginalMessage_RejectsOversized(t *testing.T) {
	const tenMB = 10 * 1024 * 1024
	data := buildOversizedOriginalMessage(tenMB)
	// Parse itself returns nil error because rfc822 parse failures are
	// non-fatal — but the report should be missing OriginalHeaders since
	// parseOriginalMessage rejected the oversized part.
	r, err := Parse([]byte(data))
	if err != nil {
		t.Fatalf("Parse should succeed (rfc822 errors are non-fatal): %v", err)
	}
	if r.OriginalHeaders != nil {
		t.Error("oversized rfc822 part should have been rejected; OriginalHeaders should be nil")
	}
}

// TestParseFeedbackPart_AcceptsAtLimit: a feedback-report part just under
// the 256KB cap must still parse successfully. Verifies the cap isn't so
// aggressive that legitimate reports get rejected.
func TestParseFeedbackPart_AcceptsAtLimit(t *testing.T) {
	// Build a feedback-report part where the body is just under 256KB.
	// Subtract some slack for the surrounding MIME framing + other headers.
	const justUnder = (256 * 1024) - 4096
	data := buildOversizedFeedbackReport(justUnder)
	r, err := Parse([]byte(data))
	if err != nil {
		t.Fatalf("just-under-limit feedback-report should parse: %v", err)
	}
	if r.FeedbackType != "abuse" {
		t.Errorf("feedback-type: got %q want abuse", r.FeedbackType)
	}
}

// Confirm that CRLF line endings (what SMTP actually delivers) are handled.
func TestParse_AcceptsCRLF(t *testing.T) {
	crlf := strings.ReplaceAll(gmailReport, "\n", "\r\n")
	r, err := Parse([]byte(crlf))
	if err != nil {
		t.Fatalf("CRLF parse: %v", err)
	}
	if r.FeedbackType != "abuse" {
		t.Errorf("CRLF body: feedback-type=%q", r.FeedbackType)
	}
}
