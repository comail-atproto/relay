// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"strings"
	"testing"
)

func TestPublishingPreservesApexTXTAndOtherSenders(t *testing.T) {
	existing := []DNSRecord{
		{Name: "@", RecordType: "TXT", Value: "google-site-verification=owned-token"},
		{Name: "@", RecordType: "TXT", Value: "v=spf1 include:_spf.google.com -all"},
	}
	additions := AtmosphereRecords(AtmosphereRecordSpec{RelayIP: "192.0.2.1"})
	got, err := MergeRecords(existing, additions)
	if err != nil {
		t.Fatal(err)
	}
	var token, otherSender bool
	var spfCount int
	for _, r := range got {
		if r.Value == existing[0].Value {
			token = true
		}
		if strings.HasPrefix(r.Value, "v=spf1 ") {
			spfCount++
			otherSender = otherSender || strings.Contains(r.Value, "include:_spf.google.com")
		}
	}
	if !token || !otherSender || spfCount != 1 {
		t.Fatalf("merge lost domain proof or existing sender: token=%v otherSender=%v SPF records=%d result=%+v", token, otherSender, spfCount, got)
	}
}

func TestMergeRejectsAmbiguousSPF(t *testing.T) {
	for _, values := range [][]string{{"v=spf1 -all", "v=spf1 ~all"}, {"v=spf1 ip4:bad -all"}, {"v=spf1 all"}} {
		var existing []DNSRecord
		for _, v := range values {
			existing = append(existing, DNSRecord{Name: "@", RecordType: "TXT", Value: v})
		}
		if _, err := MergeRecords(existing, AtmosphereRecords(AtmosphereRecordSpec{RelayIP: "192.0.2.1"})); err == nil {
			t.Errorf("unsafe SPF merge: %v", values)
		}
	}
}

func TestSPFMergeIsIdempotentAndPreservesPolicy(t *testing.T) {
	for _, policy := range []string{"v=spf1 include:_spf.google.com ~all", "v=spf1 redirect=_spf.google.com", "v=spf1 -ip4:192.0.2.1 include:_spf.google.com -all"} {
		existing := []DNSRecord{{Name: "@", RecordType: "TXT", Value: policy}}
		additions := AtmosphereRecords(AtmosphereRecordSpec{RelayIP: "192.0.2.1"})
		got, err := MergeRecords(existing, additions)
		if err != nil {
			t.Fatal(err)
		}
		if got[0].Value != "v=spf1 ip4:192.0.2.1 "+strings.TrimPrefix(policy, "v=spf1 ") {
			t.Errorf("changed sender policy: %+v", got)
		}
		again, err := MergeRecords(got, additions)
		if err != nil || len(again) != 1 || again[0] != got[0] {
			t.Fatalf("not idempotent: %+v %v", again, err)
		}
	}
}

func TestPublishPreservesExistingDMARCPolicy(t *testing.T) {
	old := DNSRecord{Name: "_dmarc", RecordType: "TXT", Value: "v=DMARC1; p=none; rua=mailto:reports@example.com", TTL: 3600}
	got, err := MergeRecords([]DNSRecord{old}, AtmosphereRecords(AtmosphereRecordSpec{DMARCReportingMailbox: "postmaster@relay.test"}))
	if err != nil || len(got) != 1 || got[0] != old {
		t.Fatalf("changed operator's policy: %+v %v", got, err)
	}
}
