// SPDX-License-Identifier: AGPL-3.0-or-later

// Package relay — inbound reply forwarding delivery path.
//
// When the inbound SMTP server classifies a message as a reply (not a
// bounce DSN), it hands it to Forwarder.Forward, which SRS-rewrites the
// envelope sender and delivers the message to the member's forward_to
// mailbox via direct MX lookup + STARTTLS.
//
// Forwarding prepends a Received: trace header and an X-Atmos-Forwarded
// marker for loop detection. The original headers and body are preserved
// byte-for-byte after the prepended headers. DKIM verification at the
// receiving side is unaffected because RFC 5321 Received: headers and the
// X-Atmos-Forwarded: header are never included in DKIM signed header sets.
package relay

import (
	"bytes"
	"context"
	"crypto/hmac"
	"fmt"
	"strings"
	"time"
)

// forwardMaxHops is the maximum number of Received: headers allowed in
// an inbound message before forwarding is refused. RFC 5321 §6.3 suggests
// a limit of ~100 hops, but we set a tighter bound (25) because legitimate
// mail rarely traverses more than a handful of MTA hops, and a tighter
// limit reduces the damage window of any forwarding loop.
const forwardMaxHops = 25

// atmosForwardedHeader is the header name stamped on every forwarded
// message and checked on inbound messages to detect self-loops. A
// message that already carries this header was previously forwarded by
// this relay and should not be forwarded again.
const atmosForwardedHeader = "X-Atmos-Forwarded"

// forwardMarkerPayload is the fixed prefix of the loop-marker HMAC input. The
// marker value is hashField(payload‖recipient) under the SRS secret, so only
// this relay can produce it and it is bound to the recipient. An attacker
// cannot compute a value that validates for a given recipient, so a forged
// X-Atmos-Forwarded header is ignored instead of forcing a false-positive
// loop rejection of the sender's own mail (chainlink #1373 review).
const forwardMarkerPayload = "atmos-forward-loop-marker-v1"

// loopMarker returns this relay's unforgeable, recipient-bound loop marker
// value, or "" if no SRS key is available (loop-marker detection disabled;
// the hop-count guard still applies).
func (f *Forwarder) loopMarker(to string) string {
	if f.srs == nil {
		return ""
	}
	return f.srs.hashField(forwardMarkerPayload + "\x00" + to)
}

// deliverFunc is the signature of the delivery step. It is a field on
// Forwarder so tests can substitute a fake without standing up a real MX.
type deliverFunc func(ctx context.Context, entry *QueueEntry, relayDomain string) DeliveryResult

// Forwarder delivers reply mail to a member's real mailbox.
type Forwarder struct {
	srs         *SRSRewriter
	relayDomain string
	deliver     deliverFunc
}

// NewForwarder constructs a Forwarder bound to a SRS rewriter (for envelope
// sender rewriting) and the relay's own domain (used for EHLO).
func NewForwarder(srs *SRSRewriter, relayDomain string) *Forwarder {
	return &Forwarder{srs: srs, relayDomain: relayDomain, deliver: deliverMessage}
}

// Forward rewrites the envelope sender via SRS and delivers `data` to `to`.
// Returns nil on 2xx SMTP response; any other outcome (5xx hard, 4xx soft,
// connection failure, DNS failure) yields an error whose text includes the
// upstream code so the inbound session can translate it to a matching
// SMTP response for the originating MTA.
//
// `origFrom` is the envelope sender from the inbound MAIL FROM command —
// i.e. the Gmail (or other) MTA's Return-Path. It MUST NOT be passed
// through unmodified: SPF at the receiving MTA would check our IP against
// the original sender's SPF (which we're not in) and fail. SRS rewrites
// the envelope sender to an address under the relay's own domain, so SPF
// aligns with the relay's SPF record. DMARC still passes via DKIM
// alignment inherited from the original signer.
//
// Loop detection: Forward inspects the message headers for:
//  1. X-Atmos-Forwarded: — if present, the message was already forwarded by
//     this relay; forwarding again would form a self-loop.
//  2. Received: count > forwardMaxHops — if the message already has more
//     than forwardMaxHops Received: headers, it has traversed an
//     abnormally long MTA chain; forwarding it further is refused to
//     break any loop.
//
// On success, Forward prepends a Received: trace header and stamps an
// X-Atmos-Forwarded: header on the delivered message so downstream relay
// hops (including this one, if the message circles back) can detect the
// loop.
func (f *Forwarder) Forward(ctx context.Context, origFrom, to string, data []byte) error {
	marker, err := f.checkLoops(to, data)
	if err != nil {
		return err
	}

	// Special case: if origFrom is empty (null sender for DSNs) pass it
	// through unchanged per RFC 5321. But we only forward non-bounce mail,
	// so this shouldn't happen in practice.
	rewritten := origFrom
	if origFrom != "" {
		// SRS loop-break: if the envelope sender is already an SRS-rewritten
		// address for our forwarder domain, re-wrapping it would create an
		// ever-growing chain (SRS0=..=SRS0%3D...). This is the classic
		// "forwarding loop" bug — each hop re-encodes the prior SRS address
		// into the local-part, and a pair of cooperating/misconfigured
		// forwarders could bounce the message back and forth until the
		// envelope exceeds the RFC 5321 §4.5.3.1.1 320-char limit.
		//
		// The classifier in inbound.go routes SRS0=...@{our-domain} as
		// rcptSRSBounce (not rcptReply), so this path SHOULDN'T be reached
		// for our own SRS addresses. But defense-in-depth: if somehow an
		// already-rewritten address arrives here (misrouted, bug in the
		// classifier, chained relay), we pass it through unchanged rather
		// than re-wrap. The downstream MTA will either bounce (sender not
		// reachable) or deliver — either way, the loop is broken.
		if f.srs.IsSRS(origFrom) {
			// Deliberately keep origFrom as-is; do not re-rewrite.
			// Caller and log will show the unmodified SRS address.
			rewritten = origFrom
		} else {
			rewritten, err = f.srs.Rewrite(origFrom)
			if err != nil {
				return fmt.Errorf("srs rewrite: %w", err)
			}
		}
	}

	return f.send(ctx, marker, rewritten, to, data)
}

// ForwardWithEnvelopeSender delivers `data` to `to` exactly like Forward,
// except the envelope sender is used VERBATIM — no SRS rewrite. The alias
// forward path (chainlink #1100 part 4/5) uses this to set a signed alias
// VERP token as the Return-Path so bounces of the forward attribute back
// to the alias id. The caller is responsible for supplying an address
// under a domain whose SPF covers this relay (AliasReturnPath does: it is
// always at the relay's own domain).
//
// All of Forward's guards still apply: the unforgeable loop marker, the
// hop-count cap, and the CR/LF envelope checks.
func (f *Forwarder) ForwardWithEnvelopeSender(ctx context.Context, envelopeSender, to string, data []byte) error {
	marker, err := f.checkLoops(to, data)
	if err != nil {
		return err
	}
	return f.send(ctx, marker, envelopeSender, to, data)
}

// checkLoops runs the loop guards shared by Forward and
// ForwardWithEnvelopeSender, and returns the recipient-bound marker value
// ("" when no SRS key is configured) so the sender can stamp it without
// recomputing.
//
// M1: self-loop detection via the UNFORGEABLE X-Atmos-Forwarded marker.
// The marker value is an HMAC keyed by the relay's SRS secret and bound
// to the recipient, so only this relay can produce it. We refuse to
// re-forward ONLY when the header carries our valid marker for this
// recipient — i.e. a message we previously forwarded that has circled
// back. A header value an external sender invents cannot match, so it is
// ignored rather than forcing a false-positive drop of the sender's own
// mail (chainlink #1373 review). hmac.Equal is constant-time.
func (f *Forwarder) checkLoops(to string, data []byte) (string, error) {
	marker := f.loopMarker(to)
	if marker != "" {
		if v, ok := getHeaderValue(data, atmosForwardedHeader); ok &&
			hmac.Equal([]byte(strings.TrimSpace(v)), []byte(marker)) {
			return "", fmt.Errorf("forward loop detected: valid %s marker present, refusing to re-forward", atmosForwardedHeader)
		}
	}

	// M1: hop-count limit via Received: header count.
	hops := countReceivedHeaders(data)
	if hops > forwardMaxHops {
		return "", fmt.Errorf("forward loop rejected: %d Received: hops exceed limit of %d", hops, forwardMaxHops)
	}
	return marker, nil
}

// send applies the shared CRLF envelope guards, prepends the trace
// headers, and performs delivery with envSender as MAIL FROM.
func (f *Forwarder) send(ctx context.Context, marker, envSender, to string, data []byte) error {
	// CRLF safety: even though addresses should be validated upstream, a
	// malformed address that smuggled CR/LF past parsing must not be
	// passed to a downstream MTA's MAIL FROM verbatim. net/smtp does not
	// itself reject CR/LF in envelope addresses, so we enforce it here.
	if containsCRLF(envSender) {
		return fmt.Errorf("envelope sender contains CR/LF, refusing to forward")
	}
	if containsCRLF(to) {
		return fmt.Errorf("envelope recipient contains CR/LF, refusing to forward")
	}

	// M1: prepend trace headers.
	// Received: is RFC 5321 hygiene (§4.4) — every MTA that handles a
	// message MUST prepend one. X-Atmos-Forwarded: is our loop-break marker.
	// Both are prepended (not appended) so they appear at the top of the
	// header block, which is the conventional position for relay-added headers.
	// Neither header is typically included in DKIM signed header sets, so
	// prepending them does not invalidate any existing DKIM signature.
	forwardedAt := time.Now().UTC().Format(time.RFC1123Z)
	receivedLine := fmt.Sprintf("Received: by %s (atmosphere-mail forwarder) for <%s>; %s\r\n", f.relayDomain, to, forwardedAt)
	// Stamp the unforgeable, recipient-bound marker (falls back to a constant
	// only if no SRS key is configured, in which case loop-marker detection
	// is effectively disabled and the hop-count guard alone applies).
	markerValue := marker
	if markerValue == "" {
		markerValue = "1"
	}
	markerLine := atmosForwardedHeader + ": " + markerValue + "\r\n"
	var buf bytes.Buffer
	buf.WriteString(receivedLine)
	buf.WriteString(markerLine)
	buf.Write(data)
	outData := buf.Bytes()

	entry := &QueueEntry{From: envSender, To: NewRecipientFromEmail(to), Data: outData}
	result := f.deliver(ctx, entry, f.relayDomain)
	switch result.Status {
	case "sent":
		return nil
	case "bounced":
		// 5xx from upstream — permanent. Caller should translate to 5xx.
		return fmt.Errorf("forward bounced: code=%d error=%s", result.SMTPCode, result.Error)
	default:
		// "deferred" or other — transient. Caller should translate to 4xx.
		return fmt.Errorf("forward deferred: %s", result.Error)
	}
}

// countReceivedHeaders counts the number of Received: header lines in the
// message headers block (before the first blank line). The scan is performed
// on raw bytes to avoid allocating a full string copy of the body.
//
// The count is conservative: only lines that start with "Received:" (case-
// insensitive) at byte position 0 are counted. Folded continuations of a
// Received: header (lines starting with whitespace) are not counted — they
// are part of the same hop, not additional hops.
func countReceivedHeaders(data []byte) int {
	// Find the end of the header block (\r\n\r\n or \n\n).
	headerEnd := len(data)
	if i := bytes.Index(data, []byte("\r\n\r\n")); i >= 0 {
		headerEnd = i
	} else if i := bytes.Index(data, []byte("\n\n")); i >= 0 {
		headerEnd = i
	}
	headers := data[:headerEnd]

	const prefix = "received:"
	count := 0
	for len(headers) > 0 {
		var line []byte
		if i := bytes.IndexByte(headers, '\n'); i >= 0 {
			line = headers[:i]
			headers = headers[i+1:]
		} else {
			line = headers
			headers = nil
		}
		// Strip trailing CR from CRLF lines.
		line = bytes.TrimRight(line, "\r")
		// Case-insensitive prefix match for "received:".
		if len(line) >= len(prefix) && bytes.EqualFold(line[:len(prefix)], []byte(prefix)) {
			count++
		}
	}
	return count
}

// getHeaderValue returns the value of the first header with the given name
// (case-insensitive), and whether it was found. Only scans the header block
// (up to the first blank line). The returned value is the bytes after the
// first colon, with surrounding whitespace left intact for the caller to trim.
// Folded continuation lines are not joined — the loop marker is a single short
// token, never folded.
func getHeaderValue(data []byte, name string) (string, bool) {
	headerEnd := len(data)
	if i := bytes.Index(data, []byte("\r\n\r\n")); i >= 0 {
		headerEnd = i
	} else if i := bytes.Index(data, []byte("\n\n")); i >= 0 {
		headerEnd = i
	}
	headers := data[:headerEnd]

	prefix := name + ":"
	for len(headers) > 0 {
		var line []byte
		if i := bytes.IndexByte(headers, '\n'); i >= 0 {
			line = headers[:i]
			headers = headers[i+1:]
		} else {
			line = headers
			headers = nil
		}
		line = bytes.TrimRight(line, "\r")
		if len(line) >= len(prefix) && bytes.EqualFold(line[:len(prefix)], []byte(prefix)) {
			return string(line[len(prefix):]), true
		}
	}
	return "", false
}
