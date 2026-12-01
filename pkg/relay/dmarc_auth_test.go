// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"strings"
	"testing"
)

func TestDMARCReporterAuthentication(t *testing.T) {
	keys, err := GenerateDKIMKeys("report")
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(_ context.Context, name string) ([]string, error) {
		if strings.HasPrefix(name, keys.RSASelectorName()+".") {
			return []string{keys.RSADNSRecord()}, nil
		}
		return []string{keys.EdDNSRecord()}, nil
	}
	sign := func(domain string, data []byte) []byte {
		t.Helper()
		b, e := NewDKIMSigner(keys, domain).Sign(strings.NewReader(string(data)))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	valid := sign("google.com", dmarcReportInlineCRLF)
	for _, tc := range []struct {
		name string
		data []byte
		want bool
	}{
		{"trusted signature", valid, true},
		{"unsigned", dmarcReportInlineCRLF, false},
		{"forged authentication header", append([]byte("Authentication-Results: trusted.example; dkim=pass header.d=google.com\r\n"), dmarcReportInlineCRLF...), false},
		{"unsigned MIME encoding", append([]byte("Content-Transfer-Encoding: 7bit\r\n"), valid...), false},
		{"attacker signature", sign("attacker.example", dmarcReportInlineCRLF), false},
		{"lookalike signer", sign("google.com.attacker.example", dmarcReportInlineCRLF), false},
		{"altered body", []byte(strings.Replace(string(valid), "<count>3</count>", "<count>9999</count>", 1)), false},
		{"unrelated from", sign("google.com", []byte(strings.Replace(string(dmarcReportInlineCRLF), "From: noreply-dmarc-support@google.com", "From: attacker@evil.example", 1))), false},
		{"duplicate from", append([]byte("From: attacker@evil.example\r\n"), valid...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := DMARCReportVerifier{TrustedDomains: []string{"google.com"}, LookupTXT: lookup}
			domain, err := v.Verify(context.Background(), tc.data)
			if (err == nil) != tc.want {
				t.Fatalf("reporter=%q err=%v", domain, err)
			}
			if tc.want && domain != "google.com" {
				t.Fatalf("reporter=%q", domain)
			}
		})
	}
}

func TestDefaultDMARCTrustExcludesPublicMailboxDomains(t *testing.T) {
	keys, err := GenerateDKIMKeys("report")
	if err != nil {
		t.Fatal(err)
	}
	verifier := DMARCReportVerifier{TrustedDomains: DefaultDMARCReporterDomains(), LookupTXT: func(_ context.Context, name string) ([]string, error) {
		if strings.HasPrefix(name, keys.RSASelectorName()+".") {
			return []string{keys.RSADNSRecord()}, nil
		}
		return []string{keys.EdDNSRecord()}, nil
	}}
	for _, domain := range []string{"gmail.com", "yahoo.com", "outlook.com"} {
		data := strings.Replace(string(dmarcReportInlineCRLF), "From: noreply-dmarc-support@google.com", "From: anyone@"+domain, 1)
		signed, err := NewDKIMSigner(keys, domain).Sign(strings.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if reporter, err := verifier.Verify(context.Background(), signed); err == nil {
			t.Fatalf("public mailbox user can forge a report as %s", reporter)
		}
	}
}
