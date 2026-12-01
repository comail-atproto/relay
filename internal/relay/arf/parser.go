// SPDX-License-Identifier: AGPL-3.0-or-later

// Package arf parses Abuse Reporting Format (ARF) messages per RFC 5965.
// The multipart report contains a human-readable summary, machine-readable
// feedback fields, and optional original-message headers or bytes.
// Parse requires at least one identifying feedback field. Callers must check
// the fields needed to attribute and process a complaint.
package arf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"time"
)

// MIME part limits bound allocations while parsing untrusted feedback.
// Readers allow one extra byte to detect oversize parts before parsing.
const (
	MaxFeedbackReportSize  = 256 * 1024
	MaxOriginalMessageSize = 512 * 1024
)

// Errors surfaced by Parse. Callers distinguish "not an ARF report" from
// "malformed ARF report" so non-complaint inbound mail can fall through
// to the existing bounce/reply pipeline.
var (
	// ErrNotFeedbackReport means the message's Content-Type is not
	// multipart/report with report-type=feedback-report. Use this to decide
	// whether to invoke Parse at all.
	ErrNotFeedbackReport = errors.New("arf: not a feedback-report message")

	// ErrMalformedReport means the message claimed to be ARF but its
	// multipart structure is missing the required machine-readable part.
	ErrMalformedReport = errors.New("arf: malformed feedback report")
)

// Report is the parsed contents of an ARF message.
//
// Every field is optional — callers should check for the fields they
// depend on. The one we really care about is OriginalHeaders (parsed from
// Part 3), which contains our own X-Atmos-Member-DID stamp.
type Report struct {
	// FeedbackType is the complaint category ("abuse", "fraud", "not-spam",
	// "virus", etc.) from Part 2. Gmail/Yahoo/AOL almost always send "abuse".
	FeedbackType string

	// UserAgent identifies the reporter ("Gmail-Feedback-Loop", "YahooABI",
	// "Hotmail Feedback Loop"). Useful for provider-specific handling.
	UserAgent string

	// Version is the ARF schema version ("1" for RFC 5965). We accept any
	// value — providers don't bump this.
	Version string

	// OriginalMailFrom is the envelope MAIL FROM of the reported message
	// (i.e., our outbound VERP Return-Path). Empty if the provider strips
	// envelope info, which Gmail frequently does.
	OriginalMailFrom string

	// OriginalRcptTo is the complaining recipient address. Often redacted
	// to "redacted@provider.com" by Gmail — don't rely on this being real.
	OriginalRcptTo string

	// ArrivalDate is when the complained-about message hit the provider's
	// systems. Zero value if parseable Arrival-Date was missing.
	ArrivalDate time.Time

	// ReportedDomain is the domain the complaint concerns (our sending
	// domain or a member's sending domain).
	ReportedDomain string

	// SourceIP is the originating IP the provider recorded. Zero-value
	// string if absent.
	SourceIP string

	// AuthenticationResults is the verbatim Authentication-Results header
	// from the original message as seen by the provider. Useful for
	// distinguishing authenticated-but-spammed vs. spoofing.
	AuthenticationResults string

	// OriginalHeaders is the parsed headers of the reported message
	// (Part 3's top-level headers). Our outbound pipeline stamps
	// X-Atmos-Member-DID in here, which is how we attribute the complaint
	// back to a member.
	OriginalHeaders mail.Header

	// OriginalMessageID is a convenience pull-out of the original
	// Message-ID header, which the relay logs at send time.
	OriginalMessageID string

	// OriginalRaw is the raw bytes of the message/rfc822 or
	// text/rfc822-headers Part 3. Callers that need to verify the
	// original message's DKIM signature must operate on the raw bytes
	// (parsed net/mail.Header has whitespace stripped, which breaks DKIM
	// body-hash verification). Empty when the provider omitted Part 3.
	OriginalRaw []byte
}

// MemberDID returns the comail member DID the complaint concerns,
// reading it from the original message's X-Atmos-Member-DID header. Returns
// empty string if the header is missing or the original message wasn't
// available (some providers redact Part 3).
func (r *Report) MemberDID() string {
	if r.OriginalHeaders == nil {
		return ""
	}
	return strings.TrimSpace(r.OriginalHeaders.Get("X-Atmos-Member-Did"))
}

// SenderDomain returns the sender domain from the original message's
// From header, falling back to ReportedDomain if From is missing or
// unparseable. This is what Osprey rules key off of.
func (r *Report) SenderDomain() string {
	if r.OriginalHeaders != nil {
		if from := r.OriginalHeaders.Get("From"); from != "" {
			if addr, err := mail.ParseAddress(from); err == nil {
				if at := strings.LastIndex(addr.Address, "@"); at != -1 {
					return strings.ToLower(addr.Address[at+1:])
				}
			}
		}
	}
	return strings.ToLower(r.ReportedDomain)
}

// Parse reads an RFC 5322 message and, if it's an ARF feedback report,
// returns the parsed Report. Non-ARF messages return ErrNotFeedbackReport
// so callers can route them to bounce/reply handlers instead.
func Parse(data []byte) (*Report, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("arf: read message: %w", err)
	}

	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		return nil, ErrNotFeedbackReport
	}
	if !strings.EqualFold(mediaType, "multipart/report") {
		return nil, ErrNotFeedbackReport
	}
	if !strings.EqualFold(params["report-type"], "feedback-report") {
		return nil, ErrNotFeedbackReport
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, ErrMalformedReport
	}

	report := &Report{}

	mr := multipart.NewReader(msg.Body, boundary)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("arf: multipart: %w", err)
		}

		partType, _, perr := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if perr != nil {
			_ = part.Close()
			continue
		}

		switch strings.ToLower(partType) {
		case "message/feedback-report":
			if err := parseFeedbackPart(part, report); err != nil {
				_ = part.Close()
				return nil, err
			}
		case "message/rfc822", "text/rfc822-headers":
			// Original-message parse errors are logged but do not reject a report
			// with usable feedback fields.
			if err := parseOriginalMessage(part, report); err != nil {
				log.Printf("arf.parse: rfc822_part_parse_warning err=%v", err)
			}
		}
		_ = part.Close()
	}

	// We require at least the machine-readable part. A "feedback-report"
	// content-type with no feedback-report sub-part means we got garbage.
	if report.FeedbackType == "" && report.UserAgent == "" && report.ReportedDomain == "" {
		return nil, ErrMalformedReport
	}
	return report, nil
}

// parseFeedbackPart reads the message/feedback-report sub-part. Its body
// is a block of RFC 5322-style key:value lines with the ARF-defined names.
func parseFeedbackPart(part *multipart.Part, report *Report) error {
	// Read one byte past the cap to reject oversize parts before parsing.
	// mail.ReadMessage needs a blank line after the feedback headers; append
	// it below when the part ends without one.
	body, err := io.ReadAll(io.LimitReader(part, MaxFeedbackReportSize+1))
	if err != nil {
		return fmt.Errorf("arf: read feedback part: %w", err)
	}
	if len(body) > MaxFeedbackReportSize {
		return fmt.Errorf("arf: feedback report exceeds maximum size %d bytes", MaxFeedbackReportSize)
	}
	if !bytes.HasSuffix(body, []byte("\n\n")) {
		body = append(body, '\n', '\n')
	}
	m, err := mail.ReadMessage(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("arf: parse feedback part: %w", err)
	}
	h := m.Header
	report.FeedbackType = strings.ToLower(strings.TrimSpace(h.Get("Feedback-Type")))
	report.UserAgent = strings.TrimSpace(h.Get("User-Agent"))
	report.Version = strings.TrimSpace(h.Get("Version"))
	report.OriginalMailFrom = strings.TrimSpace(h.Get("Original-Mail-From"))
	report.OriginalRcptTo = strings.TrimSpace(h.Get("Original-Rcpt-To"))
	report.ReportedDomain = strings.ToLower(strings.TrimSpace(h.Get("Reported-Domain")))
	report.SourceIP = strings.TrimSpace(h.Get("Source-IP"))
	report.AuthenticationResults = strings.TrimSpace(h.Get("Authentication-Results"))

	// Arrival-Date per RFC 5322 date format. If it doesn't parse, leave
	// the field at zero value rather than failing the whole parse.
	if raw := strings.TrimSpace(h.Get("Arrival-Date")); raw != "" {
		if t, err := mail.ParseDate(raw); err == nil {
			report.ArrivalDate = t.UTC()
		}
	}
	return nil
}

// parseOriginalMessage reads Part 3 — either a full message/rfc822 or
// just its headers (text/rfc822-headers). Either way we only care about
// the top-level headers; the body is discarded.
func parseOriginalMessage(part *multipart.Part, report *Report) error {
	// Read one byte past the cap to reject oversize parts without parsing partial headers.
	body, err := io.ReadAll(io.LimitReader(part, MaxOriginalMessageSize+1))
	if err != nil {
		return err
	}
	if len(body) > MaxOriginalMessageSize {
		return fmt.Errorf("arf: original message exceeds maximum size %d bytes", MaxOriginalMessageSize)
	}
	// Preserve the raw bytes for DKIM verification before we normalise them
	// for mail.ReadMessage. The DKIM library must see the original whitespace;
	// mail.Header strips continuation lines which breaks body-hash checks.
	report.OriginalRaw = body
	// Some providers send text/rfc822-headers (headers only, no blank line).
	// mail.ReadMessage needs a trailing blank line to separate headers from
	// body; adding one is always safe.
	if !bytes.Contains(body, []byte("\n\n")) && !bytes.Contains(body, []byte("\r\n\r\n")) {
		body = append(body, '\n', '\n')
	}
	m, err := mail.ReadMessage(bytes.NewReader(body))
	if err != nil {
		return err
	}
	report.OriginalHeaders = m.Header
	report.OriginalMessageID = strings.TrimSpace(m.Header.Get("Message-Id"))
	return nil
}
