// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"net/textproto"
	"strings"
	"time"
)

func deserializeDKIMKeys(rsaBytes, edBytes []byte) (*rsa.PrivateKey, ed25519.PrivateKey, error) {
	rsaRaw, err := x509.ParsePKCS8PrivateKey(rsaBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse RSA key: %w", err)
	}
	rsaKey, ok := rsaRaw.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("expected RSA key, got %T", rsaRaw)
	}

	edRaw, err := x509.ParsePKCS8PrivateKey(edBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse Ed25519 key: %w", err)
	}
	edKey, ok := edRaw.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("expected Ed25519 key, got %T", edRaw)
	}

	return rsaKey, edKey, nil
}

// extractMessageID handles folded MIME headers and generates a fallback ID
// when headers cannot be parsed or the ID is missing.
func extractMessageID(data string) string {
	r := textproto.NewReader(bufio.NewReader(strings.NewReader(data)))
	header, err := r.ReadMIMEHeader()
	if err != nil {
		return fmt.Sprintf("<%d@relay>", time.Now().UnixNano())
	}
	if mid := header.Get("Message-Id"); mid != "" {
		return mid
	}
	return fmt.Sprintf("<%d@relay>", time.Now().UnixNano())
}

// extractSubjectAndBody returns the subject and raw body for fingerprinting;
// it does not walk multipart MIME. Header parse failure returns empty strings
// so fingerprinting cannot reject the send.
func extractSubjectAndBody(data []byte) (string, string) {
	br := bufio.NewReader(strings.NewReader(string(data)))
	r := textproto.NewReader(br)
	header, err := r.ReadMIMEHeader()
	if err != nil {
		return "", ""
	}
	subject := header.Get("Subject")
	var body strings.Builder
	for {
		line, err := br.ReadString('\n')
		body.WriteString(line)
		if err != nil {
			break
		}
	}
	return subject, body.String()
}

// normalizeProviderUA bounds the complaints_total provider label.
func normalizeProviderUA(ua string) string {
	ua = strings.ToLower(ua)
	switch {
	case strings.Contains(ua, "google") || strings.Contains(ua, "gmail"):
		return "gmail"
	case strings.Contains(ua, "microsoft") || strings.Contains(ua, "outlook"):
		return "microsoft"
	case strings.Contains(ua, "yahoo"):
		return "yahoo"
	default:
		return "other"
	}
}

func recipientDomain(addr string) string {
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return addr[i+1:]
	}
	return addr
}

// safeHeaderLine rejects CR/LF and colons in names, and CR/LF in values.
// Callers must propagate errors to prevent injected headers or bodies
// from being included in the relay's DKIM signature.
func safeHeaderLine(name, value string) (string, error) {
	if strings.ContainsAny(name, "\r\n:") {
		return "", fmt.Errorf("invalid header name %q: contains CR/LF/colon", name)
	}
	if strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("invalid header value for %q: contains CR/LF", name)
	}
	return name + ": " + value + "\r\n", nil
}

// prependListUnsubHeaders validates both values before changing the message.
// Call it before DKIM signing so the signature covers the unsubscribe headers.
func prependListUnsubHeaders(data []byte, listUnsub, listUnsubPost string) ([]byte, error) {
	luLine, err := safeHeaderLine("List-Unsubscribe", listUnsub)
	if err != nil {
		return nil, err
	}
	lupLine, err := safeHeaderLine("List-Unsubscribe-Post", listUnsubPost)
	if err != nil {
		return nil, err
	}
	prefix := luLine + lupLine
	out := make([]byte, 0, len(prefix)+len(data))
	out = append(out, prefix...)
	out = append(out, data...)
	return out, nil
}

// prependHeader validates the name and value before changing the message.
// Call it before DKIM signing so the signature covers the new header.
func prependHeader(data []byte, name, value string) ([]byte, error) {
	line, err := safeHeaderLine(name, value)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(line)+len(data))
	out = append(out, line...)
	out = append(out, data...)
	return out, nil
}
