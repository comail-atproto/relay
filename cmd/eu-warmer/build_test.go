// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"
	"time"
)

func testConfig() Config {
	return Config{
		Enabled:      true,
		DKIMDomain:   "cooperative.example.com",
		DKIMSelector: "warm1",
		From:         "warmup@cooperative.example.com",
		ReplyTo:      "operator@cooperative.example.com",
		EHLO:         "mail.cooperative.example.com",
		Recipient:    "recipient-one@example.net",
	}
}

func TestBuildMessage_WellFormed(t *testing.T) {
	cfg := testConfig()
	m := renderMessage(42, time.Now())
	now := time.Date(2026, 6, 22, 9, 0, 0, 0, time.UTC)
	raw, err := buildMessage(cfg, m, now, cfg.Recipient)
	if err != nil {
		t.Fatalf("buildMessage: %v", err)
	}
	s := string(raw)

	for _, h := range []string{"From: ", "To: ", "Reply-To: ", "Subject: ", "Date: ", "Message-ID: ", "MIME-Version: 1.0", "Content-Type: text/plain"} {
		if !strings.Contains(s, h) {
			t.Errorf("missing header %q", h)
		}
	}
	// From carries the persona + the configured address.
	if !strings.Contains(s, "Wren Holloway <warmup@cooperative.example.com>") {
		t.Errorf("From header missing persona/address: %q", firstLine(s))
	}
	// Reply-To points replies at the monitored, receivable mailbox (the From
	// domain is send-only). It sits above the header/body separator so it is
	// covered by the DKIM signature (warmupSignedHeaderKeys includes reply-to).
	if !strings.Contains(s, "Reply-To: operator@cooperative.example.com\r\n") {
		t.Errorf("Reply-To header missing/incorrect: %q", s)
	}
	if hdr, _, _ := strings.Cut(s, "\r\n\r\n"); !strings.Contains(hdr, "Reply-To: operator@cooperative.example.com") {
		t.Error("Reply-To must be in the header block (under the DKIM signature), not the body")
	}
	if !strings.Contains(s, "recipient-one@example.net") {
		t.Error("recipient missing")
	}
	// Headers + body separated by a blank CRLF line.
	if !strings.Contains(s, "\r\n\r\n") {
		t.Error("no header/body separator")
	}
	// No List-Unsubscribe / marketing headers — plain personal mail.
	if strings.Contains(strings.ToLower(s), "list-unsubscribe") {
		t.Error("warming mail must not carry List-Unsubscribe headers")
	}
}

func TestBuildMessage_RejectsHeaderInjection(t *testing.T) {
	cfg := testConfig()
	injected := "victim@example.com\r\nBcc: evil@example.com"
	m := renderMessage(1, time.Now())
	if _, err := buildMessage(cfg, m, time.Now(), injected); err == nil {
		t.Fatal("expected error on CRLF in recipient (header injection guard)")
	}
}

func TestBuildMessage_ReplyToOptional(t *testing.T) {
	cfg := testConfig()
	cfg.ReplyTo = "" // unset ⇒ header omitted entirely
	m := renderMessage(7, time.Now())
	raw, err := buildMessage(cfg, m, time.Now(), cfg.Recipient)
	if err != nil {
		t.Fatalf("buildMessage: %v", err)
	}
	if strings.Contains(strings.ToLower(string(raw)), "reply-to:") {
		t.Errorf("empty ReplyTo must omit the Reply-To header, got: %q", string(raw))
	}
}

func TestBuildMessage_RejectsReplyToInjection(t *testing.T) {
	cfg := testConfig()
	cfg.ReplyTo = "ok@comail.at\r\nBcc: evil@example.com"
	m := renderMessage(1, time.Now())
	if _, err := buildMessage(cfg, m, time.Now(), cfg.Recipient); err == nil {
		t.Fatal("expected error on CRLF in Reply-To (header injection guard)")
	}
}

func TestMessageID_UniqueAndAnchored(t *testing.T) {
	a, err := messageID("cooperative.example.com")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := messageID("cooperative.example.com")
	if a == b {
		t.Error("message IDs should be unique")
	}
	if !strings.HasSuffix(a, "@cooperative.example.com>") {
		t.Errorf("message ID not anchored to domain: %q", a)
	}
}

func firstLine(s string) string {
	if i := strings.Index(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}
