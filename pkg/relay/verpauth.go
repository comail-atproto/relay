// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// VERPSigner produces and verifies HMAC-authenticated VERP bounce addresses.
//
// Background: the plain VERP format (chainlink #1370 C2) embeds the member
// hash as hex(sha256(DID)[:8]) — no secret, no expiry. Because DIDs are
// public atproto identifiers, any attacker can compute any member's hash and
// send a forged bounce to bounces+<memberHash>+<anything>@atmos.email, which
// the relay then attributes to the victim and feeds into bounce-rate
// enforcement (auto-suspend at the configured threshold).
//
// Fix: append an HMAC tag + timestamp to the address, exactly as SRS does.
// Format:
//
//	bounces+<memberHash>+<recipientHash>+<ts>+<tag>@<domain>
//
// Where:
//   - memberHash    = hex(sha256(DID)[:8])        — unchanged from old format
//   - recipientHash = hex(sha256(recipient)[:8])  — unchanged from old format
//   - ts            = base32(days-since-epoch, 2B) — same epoch/encoding as SRS
//   - tag           = base32(HMAC-SHA256(key, ts+memberHash+recipientHash))[:8]
//
// Verification rejects addresses where the HMAC doesn't match or the timestamp
// has aged past verpMaxAge. Unverified bounces are logged but must NOT feed
// Sentinel or the BounceProcessor.
//
// The signer is nil-safe at construction: callers that have not yet loaded a
// VERP key get a nil *VERPSigner. InboundServer treats a nil signer as
// "legacy mode" — address format without a tag is accepted but tagged via the
// VERP verification path so new deployments can phase in authentication.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"time"
)

// verpMaxAge is the maximum age of an authenticated VERP address. Matches
// srsMaxAge (30 days) so the authentication window is consistent with the
// forwarding-bounce window.
const verpMaxAge = 30 * 24 * time.Hour

// verpEpoch is the reference date for VERP timestamps. Reuses the SRS epoch
// (2020-01-01) so operators have one epoch to reason about.
var verpEpoch = srsEpoch

// VERPSigner creates and verifies HMAC-authenticated VERP bounce addresses.
type VERPSigner struct {
	key []byte

	now func() time.Time
}

// NewVERPSigner returns a signer bound to key. key must not be empty; callers
// should persist the same key across restarts (use LoadOrCreateUnsubKey or a
// similar pattern — the srs.key file is reusable since the token space is
// disjoint).
func NewVERPSigner(key []byte) *VERPSigner {
	return &VERPSigner{key: key, now: time.Now}
}

// ReturnPath generates a HMAC-authenticated VERP Return-Path for the given
// member DID and recipient address. The relay domain is embedded in the
// @domain portion of the address.
//
// Format: bounces+<memberHash>+<recipientHash>+<ts>+<tag>@<relayDomain>
func (v *VERPSigner) ReturnPath(memberDID, recipient, relayDomain string) string {
	memberHash := MemberHashFromDID(memberDID)
	recipientHash := RecipientHashFromAddr(recipient)
	ts := verpEncodeTimestamp(v.now())
	tag := v.verpTag(ts, memberHash, recipientHash)
	return fmt.Sprintf("bounces+%s+%s+%s+%s@%s",
		memberHash, recipientHash, ts, tag, relayDomain)
}

// ParseAndVerify parses a VERP address and verifies its HMAC tag.
// Returns (memberHash, recipientHash, error). A non-nil error means the
// address either has an invalid format, a bad HMAC, or an expired timestamp.
// The caller must NOT feed unverified bounces into Sentinel or the bounce
// processor.
func (v *VERPSigner) ParseAndVerify(addr string) (memberHash, recipientHash string, err error) {
	memberHash, recipientHash, _, err = v.parseAndVerifyIssued(addr)
	return memberHash, recipientHash, err
}

// parseAndVerifyIssued is ParseAndVerify that also returns the address's
// normalized timestamp field. Together with the two hashes it is the exact
// tuple the HMAC tag covers, which the inbound replay guard uses as the
// identity of a signed bounce.
func (v *VERPSigner) parseAndVerifyIssued(addr string) (memberHash, recipientHash, issuedDay string, err error) {
	addr = strings.TrimPrefix(addr, "<")
	addr = strings.TrimSuffix(addr, ">")

	parts := strings.SplitN(addr, "@", 2)
	if len(parts) != 2 {
		return "", "", "", errors.New("verp: not a valid address")
	}
	local := parts[0]

	if !strings.HasPrefix(local, "bounces+") {
		return "", "", "", errors.New("verp: missing bounces+ prefix")
	}
	local = strings.TrimPrefix(local, "bounces+")

	fields := strings.Split(local, "+")
	if len(fields) != 4 {
		return "", "", "", fmt.Errorf("verp: expected 4 fields after bounces+, got %d", len(fields))
	}
	mHash, rHash, ts, tag := fields[0], fields[1], strings.ToUpper(fields[2]), strings.ToUpper(fields[3])

	if mHash == "" || rHash == "" || ts == "" || tag == "" {
		return "", "", "", errors.New("verp: empty field in address")
	}

	expected := v.verpTag(ts, mHash, rHash)
	if !hmac.Equal([]byte(expected), []byte(tag)) {
		return "", "", "", errors.New("verp: hmac mismatch")
	}

	issuedAt, err := verpDecodeTimestamp(ts)
	if err != nil {
		return "", "", "", fmt.Errorf("verp: decode timestamp: %w", err)
	}
	if v.now().Sub(issuedAt) > verpMaxAge {
		return "", "", "", errors.New("verp: address expired")
	}

	return mHash, rHash, ts, nil
}

// verpTag returns the HMAC tag for the given timestamp and hashes.
func (v *VERPSigner) verpTag(ts, memberHash, recipientHash string) string {
	m := hmac.New(sha256.New, v.key)
	m.Write([]byte(ts + "+" + memberHash + "+" + recipientHash))
	sum := m.Sum(nil)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum)[:8]
}

func verpEncodeTimestamp(t time.Time) string {
	days := uint64(t.Sub(verpEpoch) / (24 * time.Hour))
	buf := []byte{byte(days >> 8), byte(days & 0xff)}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)
}

func verpDecodeTimestamp(s string) (time.Time, error) {
	buf, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		return time.Time{}, err
	}
	if len(buf) < 2 {
		return time.Time{}, errors.New("verp: timestamp too short")
	}
	days := uint64(buf[0])<<8 | uint64(buf[1])
	return verpEpoch.Add(time.Duration(days) * 24 * time.Hour), nil
}
