// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bufio"
	"bytes"
	"net/textproto"
	"strings"
)

// MessageCategory classifies an outbound message for List-Unsubscribe and
// suppression-list policy decisions.
//
// Why this exists: the original implementation applied List-Unsubscribe
// and the suppression-list to every message uniformly. That's correct for
// bulk/marketing mail (RFC 8058 + Gmail bulk-sender rules) but actively
// hostile for user-initiated transactional flows like login links and
// password-reset OTPs — a stray click on Unsubscribe locks the user out
// of their own auth flow because future deliveries are silently dropped.
type MessageCategory string

const (
	// User-initiated transactional. The recipient just typed their own
	// address into a form expecting this exact email; List-Unsubscribe
	// and the suppression list both work against their interest.
	CategoryLoginLink     MessageCategory = "login-link"
	CategoryPasswordReset MessageCategory = "password-reset"
	CategoryOTP           MessageCategory = "mfa-otp"
	CategoryVerification  MessageCategory = "verification"

	// List-mail. List-Unsubscribe is mandatory and the suppression list
	// is enforced. These are the only two categories the relay treats as
	// list mail. A sender who omits the header does NOT land here — they
	// get CategoryDefault, which is a distinct policy (see below).
	CategoryBulk      MessageCategory = "bulk"
	CategoryBroadcast MessageCategory = "broadcast"

	// CategoryDefault is the fallback applied when the X-Atmos-Category
	// header is missing or unrecognized. Empty string — untagged mail
	// does NOT get List-Unsubscribe, matching industry standard (Resend,
	// Postmark transactional stream, SES). Senders who want unsubscribe
	// machinery explicitly tag with bulk or broadcast.
	//
	// Untagged mail IS still subject to the suppression list. Declining
	// to label a message is not consent to re-mail someone who already
	// unsubscribed, so the absence of a header cannot widen who the
	// member may reach. Suppression evidence is checked for every category.
	CategoryDefault MessageCategory = ""
)

// CategoryHeader is the SMTP header senders set to choose policy.
const CategoryHeader = "X-Atmos-Category"

// IsUserInitiatedTransactional returns true for categories where the
// recipient just took an action expecting this email (login, password
// reset, OTP, address verification). Such mail SHOULD NOT carry
// List-Unsubscribe and SHOULD NOT be suppressed by prior unsub clicks —
// both behaviors break the auth/login flow the recipient just initiated.
func (c MessageCategory) IsUserInitiatedTransactional() bool {
	switch c {
	case CategoryLoginLink, CategoryPasswordReset, CategoryOTP, CategoryVerification:
		return true
	}
	return false
}

// MetricLabel is the low-cardinality label value for this category:
// the category name, or "untagged" for CategoryDefault so the absent
// header is a visible series rather than an empty label.
func (c MessageCategory) MetricLabel() string {
	if c == CategoryDefault {
		return "untagged"
	}
	return string(c)
}

// FeedbackIDValue returns the category string the relay stamps into the
// Feedback-ID header so receivers (Gmail in particular) can route
// complaints by category. User-initiated transactional categories all
// collapse to "transactional" — receivers don't need our internal
// distinction, and exposing it would leak product detail.
func (c MessageCategory) FeedbackIDValue() string {
	if c.IsUserInitiatedTransactional() {
		return "transactional"
	}
	if c == "" {
		return "transactional"
	}
	return string(c)
}

// RequiresUnsubscribe reports whether list-mail headers are required. Only
// bulk and broadcast qualify. Suppression evidence is checked separately
// for every category.
func (c MessageCategory) RequiresUnsubscribe() bool {
	switch c {
	case CategoryBulk, CategoryBroadcast:
		return true
	}
	return false
}

// ParseCategory extracts the X-Atmos-Category header (case-insensitive)
// from the raw message bytes and returns the corresponding
// MessageCategory, falling back to CategoryDefault when the header is
// missing or unrecognized.
//
// The allowlist is strict on purpose: anything outside the recognized
// set collapses to CategoryDefault instead of being honored, so a typo
// or a hostile sender cannot invent a novel category name and have the
// relay act on it. CategoryDefault sits on the restrictive side of the
// suppression decision: an unrecognized value cannot claim the
// unsubscribe-only exception reserved for recognized transactional categories.
func ParseCategory(data []byte) MessageCategory {
	r := textproto.NewReader(bufio.NewReader(bytes.NewReader(data)))
	hdr, err := r.ReadMIMEHeader()
	if err != nil {
		return CategoryDefault
	}
	v := strings.ToLower(strings.TrimSpace(hdr.Get(CategoryHeader)))
	switch MessageCategory(v) {
	case CategoryLoginLink, CategoryPasswordReset, CategoryOTP, CategoryVerification,
		CategoryBulk, CategoryBroadcast:
		return MessageCategory(v)
	default:
		return CategoryDefault
	}
}

// StripCategoryHeader removes every X-Atmos-Category header from the raw
// message bytes. Called after policy is decided but before DKIM signing
// so the internal classification doesn't leak to receivers and so a
// downstream system can't observe the routing decision.
//
// The implementation walks header lines one at a time so folded
// continuation lines (RFC 5322 §2.2.3) of the matching header are also
// dropped together with the leading line.
func StripCategoryHeader(data []byte) []byte {
	return stripHeaderBytes(data, CategoryHeader)
}

// stripHeaderBytes removes every occurrence of the named header from the
// raw message, preserving the body verbatim. Header matching is
// case-insensitive per RFC 5322. Folded continuation lines (those
// starting with whitespace) belonging to the matched header are also
// removed.
func stripHeaderBytes(data []byte, name string) []byte {
	// Find header/body boundary (CRLF CRLF or LF LF).
	bodyStart := bytes.Index(data, []byte("\r\n\r\n"))
	sep := []byte("\r\n\r\n")
	if bodyStart < 0 {
		bodyStart = bytes.Index(data, []byte("\n\n"))
		sep = []byte("\n\n")
	}
	if bodyStart < 0 {
		// Headers only, no body terminator. Treat the whole thing as
		// headers; bodyStart == len(data).
		bodyStart = len(data)
		sep = nil
	}

	headers := data[:bodyStart]
	var body []byte
	if sep != nil {
		body = data[bodyStart:] // includes the leading separator
	}

	// Split on \r\n or \n.
	lineSep := []byte("\r\n")
	if !bytes.Contains(headers, lineSep) {
		lineSep = []byte("\n")
	}
	lines := bytes.Split(headers, lineSep)

	prefix := strings.ToLower(name) + ":"
	var out [][]byte
	skipping := false
	for _, line := range lines {
		// Continuation: line starts with WSP and we're skipping current
		// header → keep skipping.
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			if skipping {
				continue
			}
			out = append(out, line)
			continue
		}
		// New header line: decide whether to skip it.
		skipping = strings.HasPrefix(strings.ToLower(string(line)), prefix)
		if skipping {
			continue
		}
		out = append(out, line)
	}

	rebuilt := bytes.Join(out, lineSep)
	if sep != nil {
		return append(rebuilt, body...)
	}
	return rebuilt
}
