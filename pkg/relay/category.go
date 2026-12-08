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
// A list unsubscribe should stop newsletters while still allowing a
// password reset or sign-in link the recipient just requested.
type MessageCategory string

const (
	// The recipient requested this message as part of an account action.
	CategoryLoginLink     MessageCategory = "login-link"
	CategoryPasswordReset MessageCategory = "password-reset"
	CategoryOTP           MessageCategory = "mfa-otp"
	CategoryVerification  MessageCategory = "verification"

	// List mail uses one-click unsubscribe headers and the full suppression list.
	CategoryBulk      MessageCategory = "bulk"
	CategoryBroadcast MessageCategory = "broadcast"

	// CategoryDefault is the fallback for a missing or unknown category.
	// Untagged mail gets no List-Unsubscribe header. All suppression reasons,
	// including a prior unsubscribe, still apply.
	CategoryDefault MessageCategory = ""
)

// CategoryHeader is the SMTP header senders set to choose policy.
const CategoryHeader = "X-Atmos-Category"

// IsUserInitiatedTransactional reports whether the category covers a message
// the recipient just requested. These categories omit List-Unsubscribe and
// bypass entries caused only by an unsubscribe. All other suppression reasons
// still apply.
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

// FeedbackIDValue returns the category in the Feedback-ID header. Providers
// that report feedback can group it by this value. The relay uses
// "transactional" for all user-initiated categories and for untagged mail.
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
// The fallback keeps unrecognized values from bypassing unsubscribe entries.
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
