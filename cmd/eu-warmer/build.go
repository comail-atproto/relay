// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// buildMessage assembles a complete, unsigned RFC 5322 message from the rendered
// content + config. The header set is intentionally the plain shape of a
// personal email — From/To/(optional Reply-To)/Subject/Date/Message-ID/
// MIME-Version/Content-Type — matching exactly the headers WarmupSigner covers,
// so every header is signed. The optional Reply-To (cfg.ReplyTo) points replies
// at a monitored receivable mailbox because the From domain is send-only
// (SPF -all, no MX) and would bounce a bare reply. No List-* headers, no
// marketing headers, no X-* tracking: a warm-up message should look like one
// human writing to another.
//
// recipient is the rotation-selected address for this send (cfg.Recipients[idx]);
// it is passed in explicitly rather than read off cfg so the build path stays
// agnostic to single-vs-rotation sourcing. All header values are config- or
// template-derived (no external input), but we still reject CR/LF defensively
// so a mis-set env var can never inject headers beneath the DKIM signature.
func buildMessage(cfg Config, m message, now time.Time, recipient string) ([]byte, error) {
	fromHeader := cfg.From
	if senderName != "" {
		fromHeader = fmt.Sprintf("%s <%s>", senderName, cfg.From)
	}

	msgID, err := messageID(cfg.DKIMDomain)
	if err != nil {
		return nil, fmt.Errorf("generate message-id: %w", err)
	}

	headers := [][2]string{
		{"From", fromHeader},
		{"To", recipient},
	}
	// The From domain is deliberately send-only (SPF -all, no MX), so a bare
	// reply bounces. When a Reply-To is configured, point replies at a monitored
	// receivable mailbox. It sits under the DKIM signature (see
	// warmupSignedHeaderKeys) so it can't be forged. Optional: unset ⇒ omitted.
	if cfg.ReplyTo != "" {
		headers = append(headers, [2]string{"Reply-To", cfg.ReplyTo})
	}
	headers = append(headers,
		[2]string{"Subject", m.Subject},
		[2]string{"Date", now.UTC().Format(time.RFC1123Z)},
		[2]string{"Message-ID", msgID},
		[2]string{"MIME-Version", "1.0"},
		[2]string{"Content-Type", "text/plain; charset=utf-8"},
	)

	var b strings.Builder
	for _, h := range headers {
		if strings.ContainsAny(h[0], "\r\n:") {
			return nil, fmt.Errorf("invalid header name %q", h[0])
		}
		if strings.ContainsAny(h[1], "\r\n") {
			return nil, fmt.Errorf("invalid header value for %q (contains CR/LF)", h[0])
		}
		b.WriteString(h[0])
		b.WriteString(": ")
		b.WriteString(h[1])
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	// Normalize body line endings to CRLF for SMTP/DKIM correctness.
	body := strings.ReplaceAll(m.Body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\n", "\r\n")
	b.WriteString(body)

	return []byte(b.String()), nil
}

// messageID returns a unique, RFC-5322-shaped Message-ID anchored to the
// sending domain (or "localhost" if empty), combining a nanosecond timestamp
// with 12 random bytes so concurrent sends do not collide.
func messageID(domain string) (string, error) {
	if domain == "" {
		domain = "localhost"
	}
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("<%d.%s@%s>", time.Now().UnixNano(), hex.EncodeToString(buf[:]), domain), nil
}
