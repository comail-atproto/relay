// Package authresults parses DKIM, SPF and DMARC results from RFC 8601
// Authentication-Results headers.
package authresults

import (
	"strings"
)

// Result holds the parsed methods from a single Authentication-Results
// header. Empty string means the method was not present in the header.
// Known result values per RFC 8601: pass, fail, none, neutral,
// softfail, temperror, permerror.
type Result struct {
	DKIM  string
	SPF   string
	DMARC string
	// AuthServID is the server identifier (first token before the
	// first semicolon). Useful for debugging mismatched headers.
	AuthServID string
}

// Parse extracts DKIM, SPF and DMARC results, tolerating line folding,
// parenthesized comments and case variation. Missing methods remain empty.
// For each method, the last non-empty result in the supplied order wins.
// Callers must select trusted headers; parsing does not authenticate them.
func Parse(headers ...string) Result {
	var out Result
	for _, h := range headers {
		stripped := stripComments(unfold(h))
		parts := strings.Split(stripped, ";")
		for i, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if i == 0 {
				// First segment is conventionally the authserv-id
				// (optionally with version like "mx.google.com 1").
				// Some receivers (notably stripped/forwarded Outlook
				// headers) omit it and start directly with a
				// method=result pair, so detect that and fall through.
				if _, _, ok := splitMethodResult(p); !ok {
					out.AuthServID = strings.Fields(p)[0]
					continue
				}
			}
			method, result, ok := splitMethodResult(p)
			if !ok {
				continue
			}
			switch strings.ToLower(method) {
			case "dkim":
				out.DKIM = result
			case "spf":
				out.SPF = result
			case "dmarc":
				out.DMARC = result
			}
		}
	}
	return out
}

// unfold collapses RFC 822 line folding: CRLF followed by whitespace
// becomes a single space.
func unfold(s string) string {
	s = strings.ReplaceAll(s, "\r\n ", " ")
	s = strings.ReplaceAll(s, "\r\n\t", " ")
	s = strings.ReplaceAll(s, "\n ", " ")
	s = strings.ReplaceAll(s, "\n\t", " ")
	return s
}

// stripComments removes RFC 5322 parenthesized comments. Nested
// parens are handled by counting depth.
func stripComments(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	depth := 0
	for _, r := range s {
		switch r {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// splitMethodResult parses a single "method=result [extra]" segment.
// Returns the method name, result value, and ok=false if the segment
// isn't a valid method-result pair.
func splitMethodResult(seg string) (method, result string, ok bool) {
	// Take the first whitespace-delimited token as method=result.
	fields := strings.Fields(seg)
	if len(fields) == 0 {
		return "", "", false
	}
	mr := fields[0]
	eq := strings.Index(mr, "=")
	if eq <= 0 || eq >= len(mr)-1 {
		return "", "", false
	}
	return mr[:eq], strings.ToLower(mr[eq+1:]), true
}

// Passes reports whether all three methods (dkim, spf, dmarc) returned
// "pass". This is the strictest gate; callers that want a looser
// threshold (e.g. dkim=pass alone) should check individual fields.
func (r Result) Passes() bool {
	return r.DKIM == "pass" && r.SPF == "pass" && r.DMARC == "pass"
}

// DKIMPass reports whether the DKIM result is "pass".
func (r Result) DKIMPass() bool {
	return r.DKIM == "pass"
}
