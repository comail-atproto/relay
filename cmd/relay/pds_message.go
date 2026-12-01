// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"errors"
	"net/mail"
)

// smtpMessage preserves the PDS copy and strips only blind-recipient headers.
func pdsSMTPMessage(raw []byte) ([]byte, error) {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("invalid outbound message")
	}
	end := bytes.Index(raw, []byte("\r\n\r\n"))
	if end < 0 {
		return nil, errors.New("invalid outbound header separators")
	}
	headers := raw[:end]
	for i, b := range headers {
		if b == '\n' && (i == 0 || headers[i-1] != '\r') || b == '\r' && (i+1 == len(headers) || headers[i+1] != '\n') {
			return nil, errors.New("invalid outbound header separators")
		}
	}
	var out bytes.Buffer
	skip := false
	haveHeader := false
	for _, line := range bytes.Split(headers, []byte("\r\n")) {
		if len(line) == 0 {
			return nil, errors.New("invalid outbound header")
		}
		if line[0] == ' ' || line[0] == '\t' {
			if !haveHeader {
				return nil, errors.New("invalid outbound header")
			}
		} else {
			colon := bytes.IndexByte(line, ':')
			if colon < 1 {
				return nil, errors.New("invalid outbound header")
			}
			name := line[:colon]
			for _, b := range name {
				if b < 33 || b > 126 || b == ':' {
					return nil, errors.New("invalid outbound header name")
				}
			}
			haveHeader = true
			skip = bytes.EqualFold(name, []byte("bcc")) || bytes.EqualFold(name, []byte("resent-bcc"))
			if skip && (len(message.Header["Dkim-Signature"]) != 0 || len(message.Header["Domainkey-Signature"]) != 0 || len(message.Header["Arc-Message-Signature"]) != 0) {
				return nil, errors.New("cannot remove signed blind-recipient headers")
			}
		}
		if !skip {
			out.Write(line)
			out.WriteString("\r\n")
		}
	}
	out.WriteString("\r\n")
	out.Write(raw[end+4:])
	return out.Bytes(), nil
}
