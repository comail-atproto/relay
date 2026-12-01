// SPDX-License-Identifier: AGPL-3.0-or-later

// Package loghash provides log-safe hashing for opaque identifiers.
//
// Use this whenever a log line would otherwise carry a DID, OAuth state
// token, recovery ticket ID, or any other opaque identifier whose raw
// value either looks like a credential or links a single user to a
// stream of events. Hashing collapses the value to a deterministic
// 16-hex prefix of SHA-256 — enough entropy for operators to correlate
// events across lines, but a one-way function so the log itself is
// useless for impersonation, replay, or fingerprinting.
//
// Originally lived in internal/admin/ui/hashlog.go; promoted to its
// own package so the labeler (and any other non-UI consumer) can
// redact DIDs in logs without importing UI code.
package loghash

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// prefixLen is the number of hex chars emitted by ForLog.
//
// 16 hex chars = 64 bits of SHA-256 digest. Plenty of correlation
// uniqueness across days of logs at our scale, while staying short
// enough that humans can scan a column of them.
const prefixLen = 16

// ForLog returns a short, deterministic hex prefix of sha256(s) suitable
// for log output. Empty input returns the sentinel "<empty>" so blank
// values are legible rather than invisible.
//
// ForLog is UNSALTED — only safe for inputs whose value space is large
// enough that brute-force reversal is infeasible (DIDs, OAuth state
// tokens, etc.). For email addresses, where the value space is bounded
// to our member set, use Recipient or Member instead — those use an
// instance-local HMAC salt.
func ForLog(s string) string {
	if s == "" {
		return "<empty>"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:prefixLen]
}

// Address-redaction helpers.
//
// ForLog above is too weak for email addresses: at ~50 members, an
// attacker who can read journald can rainbow-table the 16-hex prefix
// against the member set in microseconds. Recipient and Member use
// HMAC-SHA-256 keyed by an instance-local salt loaded at boot, so a
// log-only leak no longer reveals which member or recipient is being
// referenced — the attacker would need the salt as well.
//
// Threat model: log files exfiltrated to a third party (Loki, Datadog,
// disk image leak, journalctl dump). The salt lives only on the host's
// own disk under StateDir, so a separate compromise of the running
// process is required to deanonymise.
var (
	saltMu sync.RWMutex
	salt   []byte
)

// SetSalt installs the instance-local HMAC key used by Recipient and
// Member. cmd/relay calls this during startup with the 32-byte value
// from StateDir/loghash.salt (auto-generated on first boot). Tests may
// pass any non-empty value. Calling with a zero-length slice clears the
// salt and reverts both helpers to ForLog-equivalent unsalted hashing.
func SetSalt(s []byte) {
	saltMu.Lock()
	defer saltMu.Unlock()
	salt = append([]byte(nil), s...)
}

// hmacPrefix returns hex of HMAC-SHA-256(salt, msg) truncated to n hex
// chars. If no salt is set, falls back to unsalted SHA-256 — the
// fallback is for tests and dev mode; production cmd/relay must call
// SetSalt before any log line is emitted.
func hmacPrefix(msg string, n int) string {
	saltMu.RLock()
	k := salt
	saltMu.RUnlock()
	if len(k) == 0 {
		sum := sha256.Sum256([]byte(msg))
		return hex.EncodeToString(sum[:])[:n]
	}
	h := hmac.New(sha256.New, k)
	h.Write([]byte(msg))
	return hex.EncodeToString(h.Sum(nil))[:n]
}

// Recipient returns a log-safe form of an outbound recipient address
// (the destination of a member's send). The local-part is replaced with
// an 8-hex HMAC prefix; the domain is preserved verbatim and
// lowercased so operators can debug delivery to a specific receiver
// class (Gmail, Yahoo, a corporate domain) without the recipient
// identity. Format: "h<8 hex>@<domain>".
//
//	"Member@Gmail.com" -> "h1a2b3c4d@gmail.com"
//
// Empty input returns "<empty>"; an input without "@" is treated as
// Member (no domain to preserve, fully redacted).
func Recipient(addr string) string {
	if addr == "" {
		return "<empty>"
	}
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return Member(addr)
	}
	local := addr[:at]
	domain := strings.ToLower(addr[at+1:])
	return "h" + hmacPrefix(local, 8) + "@" + domain
}

// Member returns a log-safe form of an address that needs to remain
// unlinkable across log lines — including its domain. Use this for
// member contact emails, member-bounce recipients, and any
// member-configured forwarding destination, where revealing the domain
// alone is enough to identify the member at our scale. Format: "m<16 hex>".
//
//	"member@gmail.com" -> "m1a2b3c4d5e6f7890"
//
// Empty input returns "<empty>".
func Member(addr string) string {
	if addr == "" {
		return "<empty>"
	}
	return "m" + hmacPrefix(strings.ToLower(addr), prefixLen)
}

// RedactURL returns scheme://host (port kept) with path, query and userinfo
// stripped, so a webhook endpoint can be logged for support without leaking
// its secret path/query. Invalid URLs return "invalid-url".
//
// Member-configured webhook URLs (Slack/Discord/ntfy incoming webhooks,
// rotation endpoints) embed authorization material in the path or query
// string; logging the raw URL would land that secret in journald. The host
// alone is enough for operators to see which receiver class is wired
// (hooks.slack.com, discord.com, ntfy.example.com) without exposing the
// credential. Empty input returns "invalid-url" so a blank value is
// distinguishable from a real host in the log line.
func RedactURL(raw string) string {
	if raw == "" {
		return "invalid-url"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Scheme == "" {
		return "invalid-url"
	}
	return u.Scheme + "://" + u.Host
}

// emailTokenRe matches email-address-shaped substrings (local@domain.tld)
// embedded in free text — the shape a remote MX echoes back in a 5xx/4xx
// rejection line (e.g. "550 5.1.1 <alice@example.com> user unknown"). The
// local-part class is intentionally permissive (+ . _ % - are all legal);
// the domain requires at least one dot so bare hostnames are not touched.
var emailTokenRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

// ScrubAddresses redacts every email-address-shaped token inside a free-text
// string by replacing each match with its Recipient form (h<8 hex>@<domain>).
// It is the ingest-time scrubber for stored remote delivery error strings
// (DeliveryResult.Error, FeedbackEvent.Details): a remote MX's rejection text
// often echoes the full recipient address, and without scrubbing that address
// re-surfaces in every workflow that reads delivery.result — the bounces view,
// the review queue, and member outreach drafts.
//
// Non-address text (SMTP status codes, human-readable diagnostic prose, the
// domain of the address) is preserved so operators can still triage the
// rejection. Each address token is hashed independently via Recipient, so two
// occurrences of the same address collapse to the same redacted form (useful
// for correlation) while distinct addresses stay distinct.
//
// Empty input returns "".
func ScrubAddresses(s string) string {
	if s == "" {
		return ""
	}
	return emailTokenRe.ReplaceAllStringFunc(s, Recipient)
}
