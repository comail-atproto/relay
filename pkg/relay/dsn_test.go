// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"testing"
)

func TestParseDSNHardBounce(t *testing.T) {
	// Realistic DSN message for a hard bounce (user unknown)
	dsn := "Content-Type: multipart/report; report-type=delivery-status; boundary=\"boundary42\"\r\n" +
		"From: mailer-daemon@mx.example.com\r\n" +
		"To: bounces+abc+def@atmos.email\r\n" +
		"Subject: Undelivered Mail Returned to Sender\r\n" +
		"\r\n" +
		"--boundary42\r\n" +
		"Content-Type: text/plain\r\n" +
		"\r\n" +
		"This message was created automatically by mail system.\r\n" +
		"A message you sent could not be delivered to one or more recipients.\r\n" +
		"\r\n" +
		"--boundary42\r\n" +
		"Content-Type: message/delivery-status\r\n" +
		"\r\n" +
		"Reporting-MTA: dns; mx.example.com\r\n" +
		"\r\n" +
		"Final-Recipient: rfc822; user@example.com\r\n" +
		"Action: failed\r\n" +
		"Status: 5.1.1\r\n" +
		"Diagnostic-Code: smtp; 550 5.1.1 User unknown\r\n" +
		"Remote-MTA: dns; mail.example.com\r\n" +
		"\r\n" +
		"--boundary42--\r\n"

	report := ParseDSN([]byte(dsn))
	if report == nil {
		t.Fatal("ParseDSN returned nil for valid DSN")
	}

	if report.Status != "5.1.1" {
		t.Errorf("Status = %q, want 5.1.1", report.Status)
	}
	if report.Action != "failed" {
		t.Errorf("Action = %q, want failed", report.Action)
	}
	if report.BounceType != "hard" {
		t.Errorf("BounceType = %q, want hard", report.BounceType)
	}
	if report.OriginalRecipient != "user@example.com" {
		t.Errorf("OriginalRecipient = %q, want user@example.com", report.OriginalRecipient)
	}
	if report.DiagCode != "smtp; 550 5.1.1 User unknown" {
		t.Errorf("DiagCode = %q", report.DiagCode)
	}
	if report.RemoteMTA != "dns; mail.example.com" {
		t.Errorf("RemoteMTA = %q", report.RemoteMTA)
	}
	if report.HumanReadable == "" {
		t.Error("HumanReadable should not be empty")
	}
}

func TestParseDSNSoftBounce(t *testing.T) {
	dsn := "Content-Type: multipart/report; report-type=delivery-status; boundary=\"soft-bound\"\r\n" +
		"From: mailer-daemon@mx.example.com\r\n" +
		"\r\n" +
		"--soft-bound\r\n" +
		"Content-Type: text/plain\r\n" +
		"\r\n" +
		"Temporary failure.\r\n" +
		"\r\n" +
		"--soft-bound\r\n" +
		"Content-Type: message/delivery-status\r\n" +
		"\r\n" +
		"Reporting-MTA: dns; mx.example.com\r\n" +
		"\r\n" +
		"Final-Recipient: rfc822; user@example.com\r\n" +
		"Action: delayed\r\n" +
		"Status: 4.4.1\r\n" +
		"Diagnostic-Code: smtp; 421 Try again later\r\n" +
		"\r\n" +
		"--soft-bound--\r\n"

	report := ParseDSN([]byte(dsn))
	if report == nil {
		t.Fatal("ParseDSN returned nil for valid soft bounce DSN")
	}

	if report.Status != "4.4.1" {
		t.Errorf("Status = %q, want 4.4.1", report.Status)
	}
	if report.BounceType != "soft" {
		t.Errorf("BounceType = %q, want soft", report.BounceType)
	}
	if report.Action != "delayed" {
		t.Errorf("Action = %q, want delayed", report.Action)
	}
}

func TestParseDSNNotADSN(t *testing.T) {
	// Regular email, not a DSN
	msg := "Content-Type: text/plain\r\n" +
		"From: user@example.com\r\n" +
		"Subject: Hello\r\n" +
		"\r\n" +
		"Just a regular email.\r\n"

	report := ParseDSN([]byte(msg))
	if report != nil {
		t.Errorf("expected nil for non-DSN message, got %+v", report)
	}
}

func TestParseDSNEmptyInput(t *testing.T) {
	report := ParseDSN([]byte{})
	if report != nil {
		t.Errorf("expected nil for empty input, got %+v", report)
	}
}

func TestParseDSNMultipartNoDeliveryStatus(t *testing.T) {
	// multipart/report but not delivery-status report-type
	msg := "Content-Type: multipart/report; report-type=disposition-notification; boundary=\"dn\"\r\n" +
		"\r\n" +
		"--dn\r\n" +
		"Content-Type: text/plain\r\n" +
		"\r\n" +
		"Read receipt.\r\n" +
		"\r\n" +
		"--dn--\r\n"

	report := ParseDSN([]byte(msg))
	if report != nil {
		t.Errorf("expected nil for non-delivery-status report, got %+v", report)
	}
}

func TestParseDSNOriginalRecipientPreferred(t *testing.T) {
	dsn := "Content-Type: multipart/report; report-type=delivery-status; boundary=\"or\"\r\n" +
		"\r\n" +
		"--or\r\n" +
		"Content-Type: text/plain\r\n" +
		"\r\n" +
		"Bounce.\r\n" +
		"\r\n" +
		"--or\r\n" +
		"Content-Type: message/delivery-status\r\n" +
		"\r\n" +
		"Reporting-MTA: dns; mx.example.com\r\n" +
		"\r\n" +
		"Original-Recipient: rfc822; original@example.com\r\n" +
		"Final-Recipient: rfc822; forwarded@example.com\r\n" +
		"Action: failed\r\n" +
		"Status: 5.1.1\r\n" +
		"\r\n" +
		"--or--\r\n"

	report := ParseDSN([]byte(dsn))
	if report == nil {
		t.Fatal("ParseDSN returned nil")
	}

	// Original-Recipient should take precedence
	if report.OriginalRecipient != "original@example.com" {
		t.Errorf("OriginalRecipient = %q, want original@example.com", report.OriginalRecipient)
	}
}

func TestClassifyBounce(t *testing.T) {
	tests := []struct {
		status   string
		diagCode string
		want     string
	}{
		{"5.1.1", "", "hard"},
		{"5.0.0", "", "hard"},
		{"5.7.1", "", "hard"},
		{"4.4.1", "", "soft"},
		{"4.0.0", "", "soft"},
		{"", "smtp; 550 User unknown", "hard"},
		{"", "smtp; 421 Service unavailable", "soft"},
		{"", "", "unknown"},
		{"2.0.0", "", "unknown"}, // success code — shouldn't happen in bounces
	}

	for _, tt := range tests {
		got := classifyBounce(tt.status, tt.diagCode)
		if got != tt.want {
			t.Errorf("classifyBounce(%q, %q) = %q, want %q", tt.status, tt.diagCode, got, tt.want)
		}
	}
}

func TestExtractRecipientAddr(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"rfc822; user@example.com", "user@example.com"},
		{"rfc822;user@example.com", "user@example.com"},
		{"user@example.com", "user@example.com"},
		{"RFC822; User@Example.COM", "User@Example.COM"},
	}

	for _, tt := range tests {
		got := extractRecipientAddr(tt.input)
		if got != tt.want {
			t.Errorf("extractRecipientAddr(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestParseField(t *testing.T) {
	tests := []struct {
		input     string
		wantKey   string
		wantValue string
	}{
		{"Status: 5.1.1", "Status", "5.1.1"},
		{"Action: failed", "Action", "failed"},
		{"Diagnostic-Code: smtp; 550 User unknown", "Diagnostic-Code", "smtp; 550 User unknown"},
		{"no-colon-here", "no-colon-here", ""},
	}

	for _, tt := range tests {
		key, value := parseField(tt.input)
		if key != tt.wantKey || value != tt.wantValue {
			t.Errorf("parseField(%q) = (%q, %q), want (%q, %q)", tt.input, key, value, tt.wantKey, tt.wantValue)
		}
	}
}
