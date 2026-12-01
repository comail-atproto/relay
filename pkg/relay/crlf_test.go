// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"strings"
	"testing"
)

// TestHeaders_CRLFInConstructedHeadersRejected pins the safeHeader helper:
// any value containing CR or LF must be rejected. This is belt-and-suspenders
// — our codebase currently constructs outbound headers only via go-msgauth
// (which does its own validation), but any future code path that uses
// safeHeader must stay safe even if upstream validation is bypassed.
func TestHeaders_CRLFInConstructedHeadersRejected(t *testing.T) {
	tests := []struct {
		name    string
		hname   string
		hvalue  string
		wantErr bool
	}{
		{"clean", "X-Atmos-Member", "did:plc:abc123", false},
		{"crlf_in_value", "X-Atmos-Member", "did:plc:abc\r\nBcc: attacker@evil.com", true},
		{"bare_lf_in_value", "X-Atmos-Member", "did:plc:abc\nBcc: attacker@evil.com", true},
		{"bare_cr_in_value", "X-Atmos-Member", "did:plc:abc\rBcc: attacker@evil.com", true},
		{"crlf_in_name", "X-Atmos\r\nBcc", "value", true},
		{"colon_in_name", "X-Atmos: fake", "value", true},
		{"empty_value_ok", "X-Atmos-Flag", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			line, err := safeHeader(tc.hname, tc.hvalue)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("safeHeader(%q, %q) = %q, want error", tc.hname, tc.hvalue, line)
				}
				return
			}
			if err != nil {
				t.Fatalf("safeHeader(%q, %q) unexpected error: %v", tc.hname, tc.hvalue, err)
			}
			if !strings.HasSuffix(line, "\r\n") {
				t.Errorf("header line must end with CRLF, got %q", line)
			}
			if strings.Count(line, "\r\n") != 1 {
				t.Errorf("header line must contain exactly one CRLF, got %q", line)
			}
		})
	}
}

// TestDataBody_EndOfDataSmugglingAttempt pins that the smuggling guard
// rejects bodies containing end-of-data look-alikes with non-canonical
// line endings. These are the exact patterns that caused SMTP smuggling
// CVEs across Postfix/Exim/Sendmail in 2023-2024.
func TestDataBody_EndOfDataSmugglingAttempt(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		wantRej  bool
		wantSubs string
	}{
		{
			name:    "canonical_crlf_body",
			body:    "From: a@b.com\r\nTo: c@d.com\r\nSubject: ok\r\n\r\nHello\r\n",
			wantRej: false,
		},
		{
			name:     "bare_lf_dot_crlf",
			body:     "From: a@b.com\r\nSubject: x\r\n\r\nHi\n.\r\nMAIL FROM:<attacker@evil>\r\n",
			wantRej:  true,
			wantSubs: "bare",
		},
		{
			name:     "crlf_dot_bare_lf",
			body:     "From: a@b.com\r\n\r\nBody\r\n.\nMAIL FROM:<attacker@evil>\r\n",
			wantRej:  true,
			wantSubs: "bare",
		},
		{
			name:     "bare_lf_anywhere",
			body:     "From: a@b.com\r\nSubject: x\r\n\r\nLine with\nbare LF\r\n",
			wantRej:  true,
			wantSubs: "bare LF",
		},
		{
			name:     "bare_cr_anywhere",
			body:     "From: a@b.com\r\nSubject: x\r\n\r\nLine with\rbare CR\r\n",
			wantRej:  true,
			wantSubs: "bare CR",
		},
		{
			name:    "empty_body_ok",
			body:    "",
			wantRej: false,
		},
		{
			name:    "legitimate_body_with_dot_at_line_start_but_crlf",
			body:    "From: a@b.com\r\n\r\nStart.\r\n..dotted\r\nend\r\n",
			wantRej: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateNoSmuggling([]byte(tc.body))
			if tc.wantRej {
				if err == nil {
					t.Fatalf("expected rejection for %q, got nil", tc.name)
				}
				if tc.wantSubs != "" && !strings.Contains(err.Error(), tc.wantSubs) {
					t.Errorf("error %q should contain %q", err.Error(), tc.wantSubs)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected rejection for %q: %v", tc.name, err)
			}
		})
	}
}

// TestDataBody_BareLFInHeadersRejectedOrNormalized pins that bare LF in the
// header section is treated the same as bare LF anywhere else — it's a
// protocol violation and the smuggling guard rejects it. We do NOT normalize
// because normalization would invalidate any existing DKIM signatures on
// forwarded mail.
func TestDataBody_BareLFInHeadersRejectedOrNormalized(t *testing.T) {
	// Headers with bare LF between them (no CR) should be rejected.
	bodyBareLFHeaders := "From: a@b.com\nTo: c@d.com\r\n\r\nOK body\r\n"
	err := validateNoSmuggling([]byte(bodyBareLFHeaders))
	if err == nil {
		t.Fatal("expected rejection for bare LF in headers, got nil")
	}
	if !strings.Contains(err.Error(), "bare LF") {
		t.Errorf("error should mention bare LF, got %q", err.Error())
	}
}
