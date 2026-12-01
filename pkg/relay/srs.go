// SPDX-License-Identifier: AGPL-3.0-or-later

// Package relay — Sender Rewriting Scheme (SRS) for inbound mail forwarding.
//
// When the relay forwards mail (e.g. a reply from Gmail back to a member's
// real mailbox), the envelope sender (Return-Path) must be rewritten. The
// original sender's domain (gmail.com) does not authorize the relay's IP
// in its SPF record, so forwarding with the original Return-Path unchanged
// causes SPF-fail at the receiving MTA, often triggering spam classification.
//
// SRS (RFC draft — Rollin 2004) rewrites the envelope sender to:
//
//	SRS0=HASH=TS=orig_domain=orig_local@forwarder_domain
//
// Where:
//   - HASH = truncated HMAC(secret, TS|orig_domain|orig_local) — tamper-proof
//   - TS   = base32-encoded days-since-2020 — for expiry
//   - orig_{domain,local} = original sender (percent-escaped if they contain '=' or '@')
//
// Bounces that come back to SRS0=...@atmos.email are Reverse()d to recover
// the original sender address and delivered as DSN.
//
// This implementation supports SRS0 only (single-hop forwarding). SRS1
// (chained forwarders) is not needed — the relay is always the first and
// only SRS forwarder for a given message.
package relay

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// srsMaxAge is the longest an SRS0 address remains valid. 30 days matches
// typical MTA retry windows plus headroom — long enough that a legitimate
// bounce can always return, short enough that leaked addresses stop working.
const srsMaxAge = 30 * 24 * time.Hour

// srsEpoch is the reference date for SRS timestamps. Using a recent epoch
// keeps the TS field short. 2020-01-01 is arbitrary but stable.
var srsEpoch = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// SRSRewriter rewrites envelope-sender addresses for forwarding and
// reverses SRS-formatted bounces.
type SRSRewriter struct {
	key             []byte
	forwarderDomain string // domain used in the rewritten address (e.g. "atmos.email")

	// now is injectable so tests can simulate time passage.
	now func() time.Time
}

// NewSRSRewriter constructs a rewriter bound to a specific HMAC key and
// forwarder domain. The key must be at least 16 bytes; callers should
// persist it across relay restarts so bounces to in-flight messages remain
// valid.
func NewSRSRewriter(key []byte, forwarderDomain string) *SRSRewriter {
	return &SRSRewriter{
		key:             key,
		forwarderDomain: strings.ToLower(forwarderDomain),
		now:             time.Now,
	}
}

// Rewrite converts an address like "user@gmail.com" into
// "SRS0=HASH=TS=gmail.com=user@atmos.email".
//
// The original address's local-part may legitimately contain characters
// that clash with SRS's '=' separator; we percent-escape '=' and '@' in
// both fields to keep the format unambiguous on Reverse.
func (r *SRSRewriter) Rewrite(origAddr string) (string, error) {
	localPart, domain, ok := splitAddress(origAddr)
	if !ok {
		return "", fmt.Errorf("srs: invalid address %q", origAddr)
	}
	ts := encodeTimestamp(r.now())
	encLocal := srsEscape(localPart)
	encDomain := srsEscape(strings.ToLower(domain))
	payload := ts + "=" + encDomain + "=" + encLocal
	hash := r.hashField(payload)
	return "SRS0=" + hash + "=" + payload + "@" + r.forwarderDomain, nil
}

// Reverse decodes an SRS0 address back to the original sender. Returns an
// error if the address is not SRS0 under this forwarder domain, the HMAC
// is invalid, or the timestamp has aged past srsMaxAge.
func (r *SRSRewriter) Reverse(srsAddr string) (string, error) {
	localPart, domain, ok := splitAddress(srsAddr)
	if !ok {
		return "", errors.New("srs: not a valid address")
	}
	if !strings.EqualFold(domain, r.forwarderDomain) {
		return "", errors.New("srs: wrong forwarder domain")
	}
	if !strings.HasPrefix(localPart, "SRS0=") {
		return "", errors.New("srs: missing SRS0 prefix")
	}

	// Expect exactly 4 '=' in the local-part: SRS0=<hash>=<ts>=<domain>=<local>
	// so SplitN into 5 parts.
	parts := strings.SplitN(localPart, "=", 5)
	if len(parts) != 5 {
		return "", errors.New("srs: malformed SRS0 address")
	}
	_, hash, ts, encDomain, encLocal := parts[0], parts[1], parts[2], parts[3], parts[4]

	// Re-compute hash from the payload and compare in constant time.
	payload := ts + "=" + encDomain + "=" + encLocal
	expected := r.hashField(payload)
	if !hmac.Equal([]byte(expected), []byte(hash)) {
		return "", errors.New("srs: hash mismatch")
	}

	// Verify the timestamp hasn't aged out.
	issuedAt, err := decodeTimestamp(ts)
	if err != nil {
		return "", fmt.Errorf("srs: decode timestamp: %w", err)
	}
	if r.now().Sub(issuedAt) > srsMaxAge {
		return "", errors.New("srs: address expired")
	}

	origLocal, err := srsUnescape(encLocal)
	if err != nil {
		return "", fmt.Errorf("srs: unescape local: %w", err)
	}
	origDomain, err := srsUnescape(encDomain)
	if err != nil {
		return "", fmt.Errorf("srs: unescape domain: %w", err)
	}
	return origLocal + "@" + origDomain, nil
}

// IsSRS reports whether addr looks like an SRS0 address for this forwarder
// domain. It is a cheap syntactic check — it does NOT validate the HMAC;
// callers must still call Reverse to authenticate.
func (r *SRSRewriter) IsSRS(addr string) bool {
	localPart, domain, ok := splitAddress(addr)
	if !ok {
		return false
	}
	if !strings.EqualFold(domain, r.forwarderDomain) {
		return false
	}
	return strings.HasPrefix(localPart, "SRS0=") &&
		strings.Count(localPart, "=") >= 4
}

// hashField returns the first 8 characters (40 bits) of the base32-encoded
// HMAC-SHA256 of the payload. 40 bits is the RFC-suggested truncation —
// enough collision resistance for a 30-day-lifetime token, and short
// enough to keep the rewritten address under SMTP's 254-char local limit.
func (r *SRSRewriter) hashField(payload string) string {
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte(payload))
	sum := m.Sum(nil)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum)[:8]
}

// encodeTimestamp returns the days-since-srsEpoch in base32 (no padding).
// Day granularity is correct for SRS: the threat model only needs to
// detect addresses older than srsMaxAge.
func encodeTimestamp(t time.Time) string {
	days := uint64(t.Sub(srsEpoch) / (24 * time.Hour))
	// Pack into 2 bytes — 65535 days = ~179 years, plenty.
	buf := []byte{byte(days >> 8), byte(days & 0xff)}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)
}

func decodeTimestamp(s string) (time.Time, error) {
	buf, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		return time.Time{}, err
	}
	if len(buf) < 2 {
		return time.Time{}, errors.New("srs: timestamp too short")
	}
	days := uint64(buf[0])<<8 | uint64(buf[1])
	return srsEpoch.Add(time.Duration(days) * 24 * time.Hour), nil
}

// srsEscape percent-encodes '=' and '@' (and '%' itself) in a local-part
// or domain so the rewritten address's field separators stay unambiguous.
// All other characters pass through unchanged — this is not URL encoding.
func srsEscape(s string) string {
	// Use net/url's QueryEscape for a known-safe encoding, then restore
	// characters it over-escaped that are SMTP-legal. Simpler: manual escape.
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '%', '=', '@':
			fmt.Fprintf(&b, "%%%02X", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func srsUnescape(s string) (string, error) {
	// url.QueryUnescape also accepts '+'→' ' which we don't want; use
	// PathUnescape which only handles %XX.
	return url.PathUnescape(s)
}

// splitAddress returns (local, domain, ok) for a bare SMTP address.
// Does NOT handle angle brackets or display names — callers must pass the
// raw envelope address.
func splitAddress(addr string) (string, string, bool) {
	i := strings.LastIndexByte(addr, '@')
	if i <= 0 || i == len(addr)-1 {
		return "", "", false
	}
	return addr[:i], addr[i+1:], true
}
