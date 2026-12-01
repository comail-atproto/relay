// SPDX-License-Identifier: AGPL-3.0-or-later

package dns

import (
	"context"
	"testing"
)

func TestVerifyRejectsInvalidAuthenticationRecords(t *testing.T) {
	cases := []struct {
		name, q string
		records []string
		field   string
	}{
		{"invalid DMARC policy", "_dmarc.example.com", []string{"v=DMARC1; p=banana"}, "dmarc"},
		{"duplicate DMARC records", "_dmarc.example.com", []string{"v=DMARC1; p=reject", "v=DMARC1; p=quarantine"}, "dmarc"},
		{"duplicate SPF records", "example.com", []string{"v=spf1 ip4:192.0.2.1 -all", "v=spf1 ip4:192.0.2.2 -all"}, "spf"},
		{"bare all authorizes everyone", "example.com", []string{"v=spf1 all"}, "spf"},
		{"uppercase ALL authorizes everyone", "example.com", []string{"v=spf1 +ALL"}, "spf"},
		{"invalid SPF version prefix", "example.com", []string{"v=spf10 garbage"}, "spf"},
		{"revoked DKIM key", "sel1._domainkey.example.com", []string{"v=DKIM1; k=rsa; p="}, "dkim"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := goodResolver("example.com", []string{"sel1"})
			r.txt[tc.q] = tc.records
			got := NewVerifier(r).Verify(context.Background(), "example.com", []string{"sel1"})
			accepted := map[string]bool{"dmarc": got.DMARC, "spf": got.SPF, "dkim": got.DKIM}[tc.field]
			if accepted {
				t.Fatalf("invalid configuration accepted: %q; result=%+v", tc.records, got)
			}
		})
	}
}

func TestVerifyInheritsDMARCPolicy(t *testing.T) {
	cases := []struct {
		name, domain, parent string
		child                []string
	}{
		{"no relevant TXT record", "mail.example.com", "example.com", []string{"unrelated TXT"}},
		{"empty TXT answer", "mail.example.com", "example.com", []string{}},
		{"multi label public suffix", "mail.example.co.uk", "example.co.uk", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := goodResolver(tc.domain, []string{"sel1"})
			delete(r.txt, "_dmarc."+tc.domain)
			if tc.child != nil {
				r.txt["_dmarc."+tc.domain] = tc.child
			}
			r.txt["_dmarc."+tc.parent] = []string{"v=DMARC1; p=reject"}
			got := NewVerifier(r).Verify(context.Background(), tc.domain, []string{"sel1"})
			if !got.DMARC {
				t.Fatalf("valid inherited policy rejected: %+v; queries=%v", got, r.txtQueries)
			}
		})
	}
}

func TestDMARCDiscoveryBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, domain string
		policies     map[string][]string
		want         bool
		max          int
	}{
		{"highest ancestor policy", "a.mail.example.com", map[string][]string{"_dmarc.mail.example.com": {"v=DMARC1; p=reject"}, "_dmarc.example.com": {"v=DMARC1; p=none"}}, false, 4},
		{"explicit organizational boundary", "a.mail.example.com", map[string][]string{"_dmarc.mail.example.com": {"v=DMARC1; p=reject; psd=n"}, "_dmarc.example.com": {"v=DMARC1; p=none"}}, true, 2},
		{"PSD must not override org", "a.example.co.uk", map[string][]string{"_dmarc.example.co.uk": {"v=DMARC1; p=none"}, "_dmarc.co.uk": {"v=DMARC1; p=reject; psd=y"}}, false, 3},
		{"bounded deep tree", "a.b.c.d.e.f.g.h.example.com", map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject"}}, true, 8},
		{"test quarantine is monitoring", "example.com", map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=quarantine; t=y"}}, false, 1},
		{"case-insensitive policy tokens", "example.com", map[string][]string{"_dmarc.example.com": {"V=DMARC1; P=REJECT; T=Y"}}, true, 1},
		{"test reject is quarantine", "example.com", map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; t=y"}}, true, 1},
		{"duplicate tag", "example.com", map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=none; p=reject"}}, false, 2},
		{"version must be first", "example.com", map[string][]string{"_dmarc.example.com": {"p=reject; v=DMARC1"}}, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := goodResolver(tc.domain, []string{"sel1"})
			delete(r.txt, "_dmarc."+tc.domain)
			for n, v := range tc.policies {
				r.txt[n] = v
			}
			result := NewVerifier(r).Verify(context.Background(), tc.domain, []string{"sel1"})
			if result.DMARC != tc.want {
				t.Fatalf("%+v", result)
			}
			if len(r.txtQueries)-2 > tc.max {
				t.Fatalf("too many lookups: %v", r.txtQueries)
			}
		})
	}
}

func TestDMARCTransientErrorDoesNotInherit(t *testing.T) {
	r := goodResolver("mail.example.com", []string{"sel1"})
	r.txtErr = map[string]error{"_dmarc.mail.example.com": context.DeadlineExceeded}
	r.txt["_dmarc.example.com"] = []string{"v=DMARC1; p=reject"}
	got := NewVerifier(r).Verify(context.Background(), "mail.example.com", []string{"sel1"})
	if got.DMARC {
		t.Fatal("transient failure inherited parent policy")
	}
	for _, q := range r.txtQueries {
		if q == "_dmarc.example.com" {
			t.Fatal("walked past transient failure")
		}
	}
}
