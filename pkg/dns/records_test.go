// SPDX-License-Identifier: AGPL-3.0-or-later

package dns

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

func TestParseDKIMRecord(t *testing.T) {
	p := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))
	for _, record := range []string{"v=DKIM1; k=ed25519; p=" + p, "k=ed25519;p=" + p + ";", "v = DKIM1 ; h=sha256; s=email; k = ed25519 ; p = " + p[:20] + " \t" + p[20:]} {
		if _, err := ParseDKIMRecord(record); err != nil {
			t.Errorf("valid record: %v", err)
		}
	}
	for _, record := range []string{"v=DKIM1; p=", "v=DKIM1; k=ed25519; p=YWJj", "v=DKIM1; p=invalid", "v=DKIM1; k=ed25519; p=" + p + "; p=" + p, "v=DKIM1; h=sha1; k=ed25519; p=" + p, "v=DKIM1; s=other; k=ed25519; p=" + p} {
		if _, err := ParseDKIMRecord(record); err == nil {
			t.Errorf("accepted invalid key %q", record)
		}
	}
}

func TestSPFRecordValidation(t *testing.T) {
	for _, record := range []string{"v=spf1 include:_spf.google.com ~all", "V=SPF1 +IP4:192.0.2.1/32 -ALL", "v=spf1 a mx/24//64 ip6:2001:db8::/32 -all", "v=spf1 exists:%{ir}.%{v}._spf.example.com redirect=_spf.example.com", "v=spf1 future-modifier=ignored -all"} {
		if _, err := ParseSPFRecord(record); err != nil {
			t.Errorf("%q: %v", record, err)
		}
	}
	for _, record := range []string{"v=spf10 garbage", "v=spf1 all", "v=spf1 +ALL", "v=spf1 ip4:garbage -all", "v=spf1 ip4:192.0.2.1/33 -all", "v=spf1 include:", "v=spf1 wat -all", "v=spf1 redirect=a.test redirect=b.test", "v=spf1\t-all"} {
		if _, err := ParseSPFRecord(record); err == nil {
			t.Errorf("accepted invalid or unsafe SPF %q", record)
		}
	}
}

func TestDKIMRecordsMatchUsesOneDecodedKey(t *testing.T) {
	public := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	p := base64.StdEncoding.EncodeToString(public)
	otherSeed := make([]byte, 32)
	otherSeed[0] = 1
	other := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(otherSeed).Public().(ed25519.PublicKey))
	expected := "v=DKIM1; k=ed25519; p=" + p
	for _, tc := range []struct {
		name    string
		records []string
		want    bool
	}{
		{"equivalent formatting", []string{"v=DKIM1;k=ed25519;p=" + p + ";"}, true},
		{"optional version and reordered tags", []string{"p=" + p + "; k=ed25519"}, true},
		{"two RRs are not chunks", []string{expected[:20], expected[20:]}, false},
		{"duplicate RRs", []string{expected, expected}, false},
		{"missing", nil, false},
		{"revoked", []string{"v=DKIM1; k=ed25519; p="}, false},
		{"other valid key", []string{"v=DKIM1; k=ed25519; p=" + other}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := DKIMRecordsMatch(tc.records, expected); got != tc.want {
				t.Fatalf("match=%v want=%v", got, tc.want)
			}
		})
	}
}
