// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// ContentFingerprint hashes a normalized view of (subject, body) so the
// relay can emit a cross-sender correlation key in relay_attempt events.
// Downstream (Osprey, admin queries, future SML rules) uses it to detect
// the same message going out through multiple sender DIDs — the signature
// of a coordinated spam campaign.
//
// The normalization is intentionally boring for v1: strip Re:/Fwd:/Fw:
// prefixes, lowercase, collapse whitespace. Real traffic will tell us
// where we need to get fancier (MIME part walking, URL canonicalization,
// language-aware stemming). Until then, two identical-looking messages
// should fingerprint the same and two different messages should fingerprint
// differently — that's the whole contract.
//
// Output is a hex-encoded sha256 (64 lowercase chars). It is deterministic:
// the same (subject, body) must always produce the same fingerprint, so
// schema/DB comparisons work across time.

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode"
)

// ContentFingerprint returns a hex sha256 over a normalized (subject, body)
// pair. See the package doc above for the normalization contract.
func ContentFingerprint(subject, body string) string {
	sum := sha256.Sum256([]byte(normalizeSubject(subject) + "\x00" + normalizeBody(body)))
	return hex.EncodeToString(sum[:])
}

// normalizeSubject collapses mailer-added prefixes and whitespace so
// "Re: Fwd: Hello" and "Hello" fingerprint identically.
//
// Contract:
//   - strip repeated leading Re:/Fwd:/Fw: (any case) and their surrounding spaces
//   - collapse internal whitespace to single spaces
//   - trim and lowercase
//
// NUL separator between subject and body prevents collision between
// e.g. subject="ab" body="c" and subject="a" body="bc".
func normalizeSubject(s string) string {
	s = stripReplyPrefixes(s)
	s = collapseWhitespace(s)
	return strings.ToLower(strings.TrimSpace(s))
}

// normalizeBody is looser than subject normalization because bodies are
// noisier. We trim, lowercase, and collapse runs of blank lines to a
// single blank line — enough to absorb minor formatting differences
// without losing enough fidelity that legitimately different messages
// collide.
func normalizeBody(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return collapseBlankLines(s)
}

// stripReplyPrefixes removes any leading run of Re:/Fwd:/Fw: tokens (case
// insensitive), including the whitespace around them. Mailers vary: some
// emit "Re: Re: X", some "RE:RE: X", some "Fw: Re: X". All collapse to "X".
//
// We only strip the conventional three tokens to avoid eating meaningful
// words ("Reply:", "Forward", "Rex:" ...). This is deliberately narrow —
// widening it once we see real mailer behavior is cheap; narrowing it
// after the fact would change existing fingerprints.
func stripReplyPrefixes(s string) string {
	prefixes := []string{"re:", "fwd:", "fw:"}
	for {
		trimmed := strings.TrimLeftFunc(s, unicode.IsSpace)
		lower := strings.ToLower(trimmed)
		stripped := false
		for _, p := range prefixes {
			if strings.HasPrefix(lower, p) {
				trimmed = trimmed[len(p):]
				s = trimmed
				stripped = true
				break
			}
		}
		if !stripped {
			return s
		}
	}
}

// collapseWhitespace turns any run of unicode whitespace into a single
// ASCII space. strings.Fields would do this but allocates a slice; for
// short subject lines a byte-level loop is cheaper and clearer about
// what "whitespace" means.
func collapseWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		b.WriteRune(r)
		inSpace = false
	}
	return b.String()
}

// collapseBlankLines replaces any run of >=2 consecutive newline-only
// (or whitespace-only) lines with a single blank line. Preserves
// intra-paragraph line breaks so "line1\nline2" and "line1 line2" do
// NOT collide — the body still has to look the same after gentle
// reformatting.
func collapseBlankLines(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	prevBlank := false
	for _, ln := range lines {
		blank := strings.TrimSpace(ln) == ""
		if blank {
			if prevBlank {
				continue
			}
			out = append(out, "")
			prevBlank = true
			continue
		}
		out = append(out, ln)
		prevBlank = false
	}
	return strings.Join(out, "\n")
}
