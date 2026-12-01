// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"strings"
	"testing"
)

func TestFormatImport_EmptyInput(t *testing.T) {
	if got := FormatImport(nil); got != "" {
		t.Errorf("FormatImport(nil) = %q, want \"\"", got)
	}
	if got := FormatImport([]DNSRecord{}); got != "" {
		t.Errorf("FormatImport(empty) = %q, want \"\"", got)
	}
}

func TestFormatImport_SkipsIncompleteRows(t *testing.T) {
	in := []DNSRecord{
		{Name: "", RecordType: "TXT", Value: "x", TTL: 60},
		{Name: "@", RecordType: "", Value: "x", TTL: 60},
		{Name: "@", RecordType: "TXT", Value: "x", TTL: 60},
	}
	out := FormatImport(in)
	if strings.Count(out, "\n") != 0 {
		t.Errorf("expected exactly one line after skipping incomplete rows, got:\n%s", out)
	}
	if !strings.Contains(out, "TXT\t@\t60\tx") {
		t.Errorf("output missing the only valid row; got:\n%s", out)
	}
}

func TestFormatImport_DefaultTTL(t *testing.T) {
	in := []DNSRecord{{Name: "@", RecordType: "TXT", Value: "v=spf1 -all", TTL: 0}}
	out := FormatImport(in)
	if !strings.Contains(out, "\t3600\t") {
		t.Errorf("zero TTL should default to 3600; got: %s", out)
	}
}

// Marque stores enclosing quotes literally, so import values stay unquoted.
func TestFormatImport_NeverQuotesValues(t *testing.T) {
	in := []DNSRecord{
		{Name: "@", RecordType: "TXT", Value: "v=spf1 ip4:1.2.3.4 -all", TTL: 3600},
		{Name: "_dmarc", RecordType: "TXT", Value: "v=DMARC1; p=reject", TTL: 3600},
		{Name: "_dkim", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAA=", TTL: 3600},
		{Name: "host", RecordType: "A", Value: "1.2.3.4", TTL: 3600},
	}
	out := FormatImport(in)
	if strings.Contains(out, `"`) {
		t.Errorf("output must not contain double-quote characters; Marque stores them literally in the TXT value and propagation fails. Got:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Count(line, "\t") != 3 {
			t.Errorf("line should have exactly 3 tabs (TYPE\\tNAME\\tTTL\\tVALUE); got %q", line)
		}
	}
}

func TestFormatImport_FullAtmosphereBundle(t *testing.T) {
	in := []DNSRecord{
		{Name: "@", RecordType: "TXT", Value: "v=spf1 ip4:5.6.7.8 -all", TTL: 3600},
		{Name: "_dmarc", RecordType: "TXT", Value: "v=DMARC1; p=reject; rua=mailto:postmaster@atmos.email", TTL: 3600},
		{Name: "atmos2026r._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAA", TTL: 3600},
		{Name: "atmos2026e._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=ed25519; p=BBB", TTL: 3600},
	}
	out := FormatImport(in)
	lines := strings.Split(out, "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 lines, got %d:\n%s", len(lines), out)
	}
	for i, want := range []string{"@", "_dmarc", "atmos2026r._domainkey", "atmos2026e._domainkey"} {
		if !strings.Contains(lines[i], "\t"+want+"\t") {
			t.Errorf("line %d should contain name %q; got: %s", i, want, lines[i])
		}
	}
}

func TestRelativeName(t *testing.T) {
	cases := []struct {
		name   string
		fqdn   string
		domain string
		want   string
	}{
		{"apex match returns @", "example.com", "example.com", "@"},
		{"case-insensitive apex", "Example.COM", "example.com", "@"},
		{"strips matching suffix", "_dmarc.example.com", "example.com", "_dmarc"},
		{"case-insensitive suffix", "_DMARC.Example.com", "example.com", "_DMARC"},
		{"strips deep suffix", "atmos2026._domainkey.example.com", "example.com", "atmos2026._domainkey"},
		{"unrelated fqdn passes through", "mail.other.com", "example.com", "mail.other.com"},
		{"already-relative passes through", "_dmarc", "example.com", "_dmarc"},
		{"empty fqdn returns empty", "", "example.com", ""},
		{"empty domain returns fqdn", "_dmarc.example.com", "", "_dmarc.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RelativeName(tc.fqdn, tc.domain); got != tc.want {
				t.Errorf("RelativeName(%q, %q) = %q, want %q", tc.fqdn, tc.domain, got, tc.want)
			}
		})
	}
}
