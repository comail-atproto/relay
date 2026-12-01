// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"
)

// Prepended headers are covered by DKIM. Reject CR/LF rather than signing
// attacker-supplied headers or a second message body.

func TestPrependHeader_Valid(t *testing.T) {
	out, err := prependHeader([]byte("To: a@b.com\r\n\r\nbody"), "X-Atmos-Member-Did", "did:plc:abc123")
	if err != nil {
		t.Fatalf("valid header rejected: %v", err)
	}
	if !strings.HasPrefix(string(out), "X-Atmos-Member-Did: did:plc:abc123\r\n") {
		t.Errorf("header not prepended correctly: %q", string(out))
	}
}

func TestPrependHeader_RejectsCRLFInValue(t *testing.T) {
	cases := map[string]string{
		"LF":         "did:plc:abc\ninjected: evil",
		"CR":         "did:plc:abc\rinjected: evil",
		"CRLF":       "did:plc:abc\r\ninjected: evil",
		"trailing":   "did:plc:abc\r\n",
		"body-split": "did:plc:abc\r\n\r\nSMUGGLED BODY",
	}
	for name, val := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := prependHeader([]byte("To: a@b.com\r\n\r\nbody"), "X-Atmos-Member-Did", val)
			if err == nil {
				t.Fatalf("CR/LF in value (%s) must be rejected", name)
			}
		})
	}
}

func TestPrependHeader_RejectsCRLFInName(t *testing.T) {
	_, err := prependHeader([]byte("body"), "X-Evil\r\nInjected", "value")
	if err == nil {
		t.Fatal("CR/LF in header name must be rejected")
	}
}

func TestPrependListUnsubHeaders_Valid(t *testing.T) {
	out, err := prependListUnsubHeaders([]byte("body"), "<https://x/u>", "List-Unsubscribe=One-Click")
	if err != nil {
		t.Fatalf("valid List-Unsubscribe headers rejected: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "List-Unsubscribe: <https://x/u>\r\n") ||
		!strings.Contains(s, "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n") {
		t.Errorf("List-Unsubscribe headers not prepended correctly: %q", s)
	}
}

func TestPrependListUnsubHeaders_RejectsCRLF(t *testing.T) {
	if _, err := prependListUnsubHeaders([]byte("body"), "<https://x/u>\r\nInjected: evil", "List-Unsubscribe=One-Click"); err == nil {
		t.Fatal("CR/LF in List-Unsubscribe value must be rejected")
	}
	if _, err := prependListUnsubHeaders([]byte("body"), "<https://x/u>", "x\r\nInjected: evil"); err == nil {
		t.Fatal("CR/LF in List-Unsubscribe-Post value must be rejected")
	}
}
