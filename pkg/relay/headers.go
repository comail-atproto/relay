// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import "bytes"

var (
	listUnsubscribeHeader     = []byte("List-Unsubscribe")
	listUnsubscribePostHeader = []byte("List-Unsubscribe-Post")
)

// HasUnsubscribeHeaders reports whether the raw message already contains
// a List-Unsubscribe or List-Unsubscribe-Post header (case-insensitive
// per RFC 5322). It scans only the header section — the body is never
// examined.
//
// Used by the submission pipeline (AcceptWithOutcomes) to decide whether
// to inject Comail's per-recipient RFC 8058 headers. If EITHER header is
// already present, the sender owns the pair and Comail injects NEITHER,
// avoiding duplicates and mismatched token/URL combinations.
//
// The scan is a one-pass line-by-line walk (not textproto.ReadMIMEHeader)
// so that a malformed MIME header does not cause a valid header name to
// be silently treated as absent. Lines are split on LF and a trailing CR
// is trimmed, so mixed CRLF/LF line endings are handled naturally. The
// scan stops at the first empty logical line (the header/body boundary),
// which also recognizes mixed blank-line separators such as CRLF+LF.
// Folded continuation lines (RFC 5322 §2.2.3) are recognized but do not
// themselves start a new header.
func HasUnsubscribeHeaders(data []byte) bool {
	// Walk LF-delimited lines and trim an optional trailing CR. Unlike
	// splitting the whole message, this stops reading and allocating at
	// the header/body boundary even when the body is large.
	for len(data) > 0 {
		line := data
		if end := bytes.IndexByte(data, '\n'); end >= 0 {
			line = data[:end]
			data = data[end+1:]
		} else {
			data = nil
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})

		// First empty logical line = header/body boundary. Stop
		// scanning so body content is never examined. This naturally
		// handles CRLFCRLF (the CR was trimmed, leaving an empty
		// line), LFLF, and mixed CRLF+LF separators.
		if len(line) == 0 {
			break
		}

		// Skip folded continuation lines — they belong to the
		// preceding header, not a new one.
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		colon := bytes.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		name := line[:colon]
		if bytes.EqualFold(name, listUnsubscribeHeader) ||
			bytes.EqualFold(name, listUnsubscribePostHeader) {
			return true
		}
	}
	return false
}
