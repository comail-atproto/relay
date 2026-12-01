// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

// at.marque.dns domain-field check (the same rule as
// DetectMarqueDomain). The rkey is chosen by whoever writes the repo,
// so a record fetched at at.marque.dns/<B> whose inner domain field names A
// is not B's record set.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestListDNSRecords_DomainField(t *testing.T) {
	for _, tc := range []struct {
		name        string
		recordField string // JSON for the "domain" member; empty omits it
		wantFound   bool
	}{
		{name: "exact match", recordField: `"domain.example.com"`, wantFound: true},
		{name: "case and space differ", recordField: `"  DOMAIN.Example.COM "`, wantFound: true},
		{name: "names another domain", recordField: `"victim.example"`},
		{name: "empty", recordField: `""`},
		{name: "whitespace only", recordField: `"   "`},
		{name: "missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"$type":"at.marque.dns",`
			if tc.recordField != "" {
				raw += `"domain":` + tc.recordField + `,`
			}
			raw += `"records":[{"name":"@","recordType":"CNAME","value":"x","ttl":600}]}`
			pds := newFakePDS(t)
			pds.setRecord("at.marque.dns", "domain.example.com", raw, "bafy-dns")
			c := NewClient(http.DefaultClient, "", 2*time.Second)

			set, cid, found, err := c.ListDNSRecords(context.Background(),
				"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", pds.server.URL, "domain.example.com")
			if tc.wantFound {
				if err != nil || !found || set == nil || cid != "bafy-dns" {
					t.Fatalf("got (set=%v, cid=%q, found=%v, err=%v), want the record", set, cid, found, err)
				}
				return
			}
			// A mismatch is neither "present" nor "absent": it must be a
			// distinguishable read error so the merge path never treats it
			// as "safe to create fresh".
			if !errors.Is(err, ErrDNSRecordDomainMismatch) {
				t.Fatalf("err = %v, want ErrDNSRecordDomainMismatch", err)
			}
			if found || set != nil || cid != "" {
				t.Fatalf("mismatch returned (set=%v, cid=%q, found=%v), want (nil, \"\", false)", set, cid, found)
			}
		})
	}
}

// TestMergeAndWriteDNS_AbortsOnDomainMismatch pins that a mismatched record
// is not overwritten: the merge path must not map it to "absent, create
// fresh", which would replace the record stored at that rkey.
func TestMergeAndWriteDNS_AbortsOnDomainMismatch(t *testing.T) {
	pds := newFakePDS(t)
	existing := DNSRecordSet{
		Type:   "at.marque.dns",
		Domain: "victim.example",
		Records: []DNSRecord{
			{Name: "@", RecordType: "MX", Value: "10 mx.victim.example", TTL: 600},
		},
	}
	body, err := json.Marshal(existing)
	if err != nil {
		t.Fatal(err)
	}
	pds.setRecord("at.marque.dns", "domain.example.com", string(body), "bafy-existing")

	stub := &stubPutRecorder{}
	w := &MergeWriter{
		Client:      NewClient(http.DefaultClient, "", 2*time.Second),
		PutRecorder: &swapStub{stubPutRecorder: stub},
	}
	err = w.MergeAndWriteDNS(context.Background(),
		"did:plc:user1234567890", pds.server.URL, "domain.example.com",
		[]DNSRecord{{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAAA"}})
	if !errors.Is(err, ErrDNSRecordDomainMismatch) {
		t.Fatalf("err = %v, want ErrDNSRecordDomainMismatch", err)
	}
	if len(stub.calls) != 0 {
		t.Fatalf("write happened despite a domain mismatch: %+v", stub.calls)
	}
}
