// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestListDNSRecords_RecordPresent(t *testing.T) {
	pds := newFakePDS(t)
	pds.setRecord("at.marque.dns", "domain.example.com", scanFixtureDNSRecord, "bafy-dns-orig")
	c := NewClient(http.DefaultClient, "", 2*time.Second)

	set, cid, found, err := c.ListDNSRecords(context.Background(),
		"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", pds.server.URL, "domain.example.com")
	if err != nil {
		t.Fatalf("ListDNSRecords: %v", err)
	}
	if !found {
		t.Fatalf("found = false, want true")
	}
	if cid != "bafy-dns-orig" {
		t.Errorf("cid = %q, want bafy-dns-orig", cid)
	}
	if set == nil || len(set.Records) != 1 {
		t.Fatalf("unexpected record set %+v", set)
	}
	r := set.Records[0]
	if r.Name != "@" || r.RecordType != "CNAME" || r.Value != "app-proxy.example.com" || r.TTL != 600 {
		t.Errorf("record[0] = %+v, want @/CNAME/app-proxy.example.com/600", r)
	}
}

func TestListDNSRecords_Absent(t *testing.T) {
	pds := newFakePDS(t)
	c := NewClient(http.DefaultClient, "", 2*time.Second)

	set, _, found, err := c.ListDNSRecords(context.Background(),
		"did:plc:somebogusdidvalue1234567890", pds.server.URL, "no-marque-here.test")
	if err != nil {
		t.Fatalf("ListDNSRecords on absent: %v", err)
	}
	if found {
		t.Errorf("found = true, want false")
	}
	if set != nil {
		t.Errorf("set = %+v, want nil", set)
	}
}

func TestMergeRecords_NewKeysAppended(t *testing.T) {
	existing := []DNSRecord{
		{Name: "@", RecordType: "CNAME", Value: "app-proxy.example.com", TTL: 600},
	}
	additions := []DNSRecord{
		{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "rsa", TTL: 600},
	}
	got, err := MergeRecords(existing, additions)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 records, got %d (%+v)", len(got), got)
	}
	if got[0].Value != "app-proxy.example.com" {
		t.Errorf("existing record displaced: got[0] = %+v", got[0])
	}
	if got[1].Name != "atmos1r._domainkey" {
		t.Errorf("addition appended at wrong slot: got[1] = %+v", got[1])
	}
}

func TestMergeRecords_AdditionsWinOnConflict(t *testing.T) {
	existing := []DNSRecord{
		{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "OLD", TTL: 600},
		{Name: "@", RecordType: "TXT", Value: "v=spf1 ip4:1.1.1.1 -all", TTL: 600},
	}
	additions := []DNSRecord{
		{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "NEW", TTL: 300},
	}
	got, err := MergeRecords(existing, additions)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 records, got %d (%+v)", len(got), got)
	}
	if got[0].Value != "NEW" || got[0].TTL != 300 {
		t.Errorf("addition did not win on conflict: got[0] = %+v", got[0])
	}
	if got[1].Value != "v=spf1 ip4:1.1.1.1 -all" {
		t.Errorf("unrelated existing record perturbed: got[1] = %+v", got[1])
	}
}

func TestMergeRecords_CaseInsensitiveDedupe(t *testing.T) {
	existing := []DNSRecord{
		{Name: "Atmos1R._DomainKey", RecordType: "txt", Value: "old"},
	}
	additions := []DNSRecord{
		{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "new"},
	}
	got, err := MergeRecords(existing, additions)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("case-insensitive dedupe failed: want 1 record, got %d (%+v)", len(got), got)
	}
	if got[0].Value != "new" {
		t.Errorf("addition did not win: %+v", got[0])
	}
}

func TestMergeRecords_NilExisting(t *testing.T) {
	additions := []DNSRecord{
		{Name: "@", RecordType: "TXT", Value: "v=spf1 -all"},
	}
	got, err := MergeRecords(nil, additions)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Errorf("nil existing should produce just the additions; got %+v", got)
	}
}

func TestDNSRecord_UnmarshalTTL(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		wantTTL int
		wantErr bool
	}{
		{
			name:    "integer ttl",
			json:    `{"name":"@","recordType":"TXT","value":"v","ttl":300}`,
			wantTTL: 300,
		},
		{
			name:    "string ttl",
			json:    `{"name":"@","recordType":"TXT","value":"v","ttl":"300"}`,
			wantTTL: 300,
		},
		{
			name:    "zero ttl",
			json:    `{"name":"@","recordType":"TXT","value":"v","ttl":0}`,
			wantTTL: 0,
		},
		{
			name:    "absent ttl",
			json:    `{"name":"@","recordType":"TXT","value":"v"}`,
			wantTTL: 0,
		},
		{
			name:    "null ttl",
			json:    `{"name":"@","recordType":"TXT","value":"v","ttl":null}`,
			wantTTL: 0,
		},
		{
			name:    "non-numeric string ttl falls back to zero",
			json:    `{"name":"@","recordType":"TXT","value":"v","ttl":"abc"}`,
			wantTTL: 0,
		},
		{
			name:    "auto ttl falls back to zero",
			json:    `{"name":"@","recordType":"TXT","value":"v","ttl":"auto"}`,
			wantTTL: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r DNSRecord
			err := json.Unmarshal([]byte(tt.json), &r)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (TTL=%d)", r.TTL)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if r.TTL != tt.wantTTL {
				t.Errorf("TTL = %d, want %d", r.TTL, tt.wantTTL)
			}
		})
	}
}

func TestDNSRecordSet_UnmarshalStringTTL(t *testing.T) {
	raw := `{
		"$type": "at.marque.dns",
		"domain": "domain.example.com",
		"records": [
			{"name": "@", "recordType": "CNAME", "value": "app-proxy.example.com", "ttl": "600"},
			{"name": "_dmarc", "recordType": "TXT", "value": "v=DMARC1; p=reject", "ttl": 300}
		]
	}`
	var set DNSRecordSet
	if err := json.Unmarshal([]byte(raw), &set); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if len(set.Records) != 2 {
		t.Fatalf("want 2 records, got %d", len(set.Records))
	}
	if set.Records[0].TTL != 600 {
		t.Errorf("records[0].TTL = %d, want 600", set.Records[0].TTL)
	}
	if set.Records[1].TTL != 300 {
		t.Errorf("records[1].TTL = %d, want 300", set.Records[1].TTL)
	}
}

// Provider field names are part of the DNS-record wire contract.
func TestDNSRecord_JSONShape(t *testing.T) {
	r := DNSRecord{Name: "@", RecordType: "CNAME", Value: "x.fly.dev", TTL: 600}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got := string(b)
	want := `{"name":"@","recordType":"CNAME","value":"x.fly.dev","ttl":600}`
	if got != want {
		t.Errorf("DNSRecord JSON shape drift:\n got: %s\nwant: %s", got, want)
	}
}

func TestDNSRecordSet_JSONShape(t *testing.T) {
	s := DNSRecordSet{
		Type:    "at.marque.dns",
		Domain:  "domain.example.com",
		Records: []DNSRecord{{Name: "@", RecordType: "CNAME", Value: "x", TTL: 600}},
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got := string(b)
	want := `{"$type":"at.marque.dns","domain":"domain.example.com","records":[{"name":"@","recordType":"CNAME","value":"x","ttl":600}]}`
	if got != want {
		t.Errorf("DNSRecordSet JSON shape drift:\n got: %s\nwant: %s", got, want)
	}
}
