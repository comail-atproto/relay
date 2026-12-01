// SPDX-License-Identifier: AGPL-3.0-or-later

// Package relay — CRLF-safe primitives for SMTP protocol surfaces.
//
// These helpers address two classes of issue:
//
//  1. Header injection: anywhere we assemble an outbound header value from
//     a string that could plausibly be attacker-influenced (even indirectly),
//     we must reject embedded CR/LF. A CRLF in a header value breaks out
//     of the header and injects arbitrary new headers — or, worse, a new
//     message via a second blank line. safeHeader does the check.
//
//  2. SMTP smuggling (CVE class popularized 2023-2024 against Postfix,
//     Exim, Sendmail): receivers and senders disagreeing on the
//     end-of-data marker let an authenticated client inject a second
//     message downstream. go-smtp's dataReader (v0.20.1+) correctly
//     only accepts <CR><LF>.<CR><LF> as end-of-data on the receive side.
//     But we then forward the DATA body verbatim to downstream MTAs via
//     net/smtp. If a body contains bare <LF>.<CR><LF> or <CR><LF>.<LF>,
//     a downstream MTA that's more permissive (older Exim, misconfigured
//     relays) could interpret that as end-of-data and smuggle the
//     remaining body as a new SMTP command sequence.
//
//     Following Postfix's 2023 mitigation, we reject (not normalize) the
//     suspicious sequences: normalization would silently rewrite a
//     legitimate DKIM-signed body and break the signature. Rejection is
//     the conservative stance — RFC 5321 §2.3.7 requires CRLF as the
//     canonical line separator for SMTP content.
package relay

import (
	"bytes"
	"fmt"
	"strings"
)

// safeHeader returns "Name: value\r\n" iff value contains no CR or LF.
// If value contains CR or LF, an error is returned — callers MUST propagate
// the error rather than falling back to an unsafe construction.
//
// Use this anywhere server-side code produces a header line from any string
// that crossed a trust boundary (member input, external MTA input, resolved
// domain metadata, etc.). fmt.Sprintf into a header is forbidden.
func safeHeader(name, value string) (string, error) {
	if strings.ContainsAny(name, "\r\n:") {
		return "", fmt.Errorf("invalid header name %q: contains CR/LF/colon", name)
	}
	if strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("invalid header value for %q: contains CR/LF", name)
	}
	return name + ": " + value + "\r\n", nil
}

// smugglingErr is returned when a DATA body contains line-terminator
// sequences that violate RFC 5321 §2.3.7 in ways that have historically
// enabled smuggling attacks. The message ID is intentionally opaque so
// operators can grep logs for the specific class without leaking the
// exact attacker-chosen sequence.
type smugglingErr struct {
	reason string
}

func (e *smugglingErr) Error() string {
	return "smtp smuggling guard: " + e.reason
}

// validateNoSmuggling scans a DATA body for end-of-data look-alike sequences
// that use bare LF or bare CR instead of the required CRLF. RFC 5321 §2.3.7
// mandates CRLF as the line separator; anything else is a protocol error
// that we refuse to forward.
//
// Specifically rejected (each can be interpreted as end-of-data by a
// permissive downstream parser):
//
//   - "\n.\n"       (bare-LF dot bare-LF)
//   - "\n.\r\n"     (bare-LF dot CRLF)
//   - "\r\n.\n"     (CRLF dot bare-LF)
//
// Accepted:
//
//   - "\r\n.\r\n"   (canonical end-of-data — but go-smtp consumes this
//     before we see the body, so a body containing this
//     would already be truncated by the reader)
//
// Also rejects lone \r bytes inside the body (not followed by \n),
// because mailers that interpret bare CR as line separator (rare but
// exists in legacy Apple/Classic MacOS ports) could misframe.
//
// The scan is linear O(n), single pass, with no allocations.
func validateNoSmuggling(data []byte) error {
	// Fast path — if no bare LF or bare CR exist, nothing to check.
	// Most legitimate messages use strict CRLF throughout.
	if !bytes.ContainsAny(data, "\n\r") {
		return nil
	}

	// Walk bytes. Track whether the previous byte was CR or LF, and
	// whether we're at the start of a line (after a full CRLF).
	// We flag three cases:
	//   1. bare LF (LF not preceded by CR)            — line separator ambiguity
	//   2. bare CR (CR not followed by LF)            — line separator ambiguity
	//   3. "<EOL>.<EOL>" where either EOL is non-CRLF — smuggling candidate
	//
	// Case 3 subsumes into cases 1/2, so detecting bare CR or LF
	// anywhere in the body is sufficient. We do that first.
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch c {
		case '\n':
			// Must be preceded by CR.
			if i == 0 || data[i-1] != '\r' {
				return &smugglingErr{reason: "bare LF in body (RFC 5321 §2.3.7 requires CRLF)"}
			}
		case '\r':
			// Must be followed by LF.
			if i+1 >= len(data) || data[i+1] != '\n' {
				return &smugglingErr{reason: "bare CR in body (RFC 5321 §2.3.7 requires CRLF)"}
			}
		}
	}
	return nil
}

// containsCRLF reports whether s contains CR or LF. Cheaper + clearer at
// callsites than inlining strings.ContainsAny.
func containsCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}
