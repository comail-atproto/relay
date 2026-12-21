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
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// forwardMaxHops is the maximum number of Received: headers allowed in
// an inbound message before forwarding is refused. RFC 5321 §6.3 suggests
// a limit of ~100 hops, but we set a tighter bound (25) because legitimate
// mail rarely traverses more than a handful of MTA hops, and a tighter
// limit reduces the damage window of any forwarding loop.
const forwardMaxHops = 25

// atmosForwardedHeader carries the marker that identifies a message
// already forwarded by this relay for the same recipient.
const atmosForwardedHeader = "X-Atmos-Forwarded"

// forwardMarkerPayload separates the forwarding marker from other uses of
// the SRS signing key. The signature also binds the recipient.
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
	lookupMX    func(context.Context, string) ([]*net.MX, error)
	holdGate    ForwardProviderHoldGate
}

// ForwardProviderHoldGate can check a hold for alias fan-out without spending
// a probe allowance.
type ForwardProviderHoldGate interface {
	ProviderHoldGate
	CheckProviderDeliveryHoldWithoutProbe(ctx context.Context, provider string) (bool, error)
}

// NewForwarder constructs a Forwarder bound to a SRS rewriter (for envelope
// sender rewriting), the relay's own domain (used for EHLO), and the shared
// provider hold gate checked before opening an SMTP connection.
func NewForwarder(srs *SRSRewriter, relayDomain string, holdGate ForwardProviderHoldGate) *Forwarder {
	return newForwarder(srs, relayDomain, holdGate, lookupDeliveryMX, dialPublicMX)
}

func newForwarder(
	srs *SRSRewriter,
	relayDomain string,
	holdGate ForwardProviderHoldGate,
	lookupMX func(context.Context, string) ([]*net.MX, error),
	dialMX func(context.Context, string) (net.Conn, error),
) *Forwarder {
	return &Forwarder{
		srs: srs, relayDomain: relayDomain, lookupMX: lookupMX, holdGate: holdGate,
		deliver: func(ctx context.Context, entry *QueueEntry, domain string) DeliveryResult {
			return deliverMessageWithProviderHolds(ctx, entry, domain, lookupMX, dialMX, holdGate)
		},
	}
}

// checkAliasHolds finds a held target before any copies are sent. Each send
// still checks the hold again before opening an SMTP connection.
func (f *Forwarder) checkAliasHolds(ctx context.Context, targets []string) (string, error) {
	if f.holdGate == nil {
		return "", nil
	}
	checked := make(map[string]bool)
	for _, target := range targets {
		_, domain, ok := splitAddress(target)
		if !ok {
			continue
		}
		records, err := f.lookupMX(ctx, domain)
		if err != nil {
			continue // Leave lookup failures to the normal forwarding path.
		}
		if len(records) == 0 {
			records = []*net.MX{{Host: domain}}
		}
		for _, mx := range records {
			provider := providerForMXHost(mx.Host)
			if provider == "" || checked[provider] {
				continue
			}
			held, err := f.holdGate.CheckProviderDeliveryHoldWithoutProbe(ctx, provider)
			if err != nil {
				return target, errors.New("provider delivery hold state unavailable")
			}
			if held {
				return target, errors.New("provider delivery hold active")
			}
			checked[provider] = true
		}
	}
	return "", nil
}

// Forward delivers `data` to `to`. It uses SRS for a nonempty `origFrom`
// that has not already been rewritten. The new envelope sender lets the
// receiver check SPF against the relay's domain. DMARC can still pass when
// the original DKIM signature verifies and aligns with the From header.
//
// Forward checks the hop count and the relay's signed loop marker before
// sending. It adds a Received header and, when configured, a new marker.
// Delivery errors let the inbound session report failure to the sender.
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

// ForwardWithEnvelopeSender uses the supplied SMTP envelope sender.
// Alias forwarding uses it to attribute bounces to the alias. The caller
// supplies an address whose domain authorizes this relay in SPF. The same
// loop, hop-count and envelope checks apply.
func (f *Forwarder) ForwardWithEnvelopeSender(ctx context.Context, envelopeSender, to string, data []byte) error {
	marker, err := f.checkLoops(to, data)
	if err != nil {
		return err
	}
	return f.send(ctx, marker, envelopeSender, to, data)
}

// checkLoops checks the hop count and returns the marker for this recipient.
// It treats a message as already forwarded only when its existing marker
// matches. Without an SRS key, it still checks the hop count.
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
