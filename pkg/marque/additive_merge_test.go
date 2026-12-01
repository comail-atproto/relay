// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

// Read failures must stop DNS publication and preserve existing records.
// Stored Comail presence requires both DKIM entries at the requested selector.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMergeAndWriteDNS_AbortsWhenReadReturnsHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/xrpc/com.atproto.repo.getRecord" {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		t.Errorf("putRecord was called despite read failure — this is the #685 regression")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	stub := &stubPutRecorder{}
	w := &MergeWriter{
		Client:      NewClient(http.DefaultClient, "", 2*time.Second),
		PutRecorder: stub,
	}

	err := w.MergeAndWriteDNS(context.Background(),
		"did:plc:user1234567890", srv.URL, "scan.example",
		[]DNSRecord{{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAAA"}})
	if err == nil {
		t.Fatalf("MergeAndWriteDNS returned nil on PDS 503; want a read error")
	}
	if len(stub.calls) != 0 {
		t.Fatalf("write happened despite read failure: %+v (the #685 silent-overwrite regression)", stub.calls)
	}
}

func TestMergeAndWriteDNS_AbortsWhenReadDecodeFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/xrpc/com.atproto.repo.getRecord" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`not-json-at-all`))
			return
		}
		t.Errorf("putRecord was called despite malformed read response — #685 regression")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	stub := &stubPutRecorder{}
	w := &MergeWriter{
		Client:      NewClient(http.DefaultClient, "", 2*time.Second),
		PutRecorder: stub,
	}

	err := w.MergeAndWriteDNS(context.Background(),
		"did:plc:user1234567890", srv.URL, "scan.example",
		[]DNSRecord{{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAAA"}})
	if err == nil {
		t.Fatalf("MergeAndWriteDNS returned nil on malformed envelope; want a read error")
	}
	if len(stub.calls) != 0 {
		t.Fatalf("write happened despite malformed read: %+v", stub.calls)
	}
}

func TestMergeAndWriteDNS_AbortsWhenRecordValueIsMalformed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/xrpc/com.atproto.repo.getRecord" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"uri":   "at://did:plc:x/at.marque.dns/scan.example",
				"cid":   "bafy-x",
				"value": json.RawMessage(`"not-an-object"`),
			})
			return
		}
		t.Errorf("putRecord was called despite malformed record payload — #685 regression")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	stub := &stubPutRecorder{}
	w := &MergeWriter{
		Client:      NewClient(http.DefaultClient, "", 2*time.Second),
		PutRecorder: stub,
	}

	err := w.MergeAndWriteDNS(context.Background(),
		"did:plc:user1234567890", srv.URL, "scan.example",
		[]DNSRecord{{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAAA"}})
	if err == nil {
		t.Fatalf("MergeAndWriteDNS returned nil on malformed record payload; want a parse error")
	}
	if len(stub.calls) != 0 {
		t.Fatalf("write happened despite malformed record payload: %+v", stub.calls)
	}
}

func TestMergeAndWriteDNS_PreservesForeignRecordsOnHappyPath(t *testing.T) {
	pds := newFakePDS(t)
	existing := DNSRecordSet{
		Type:      "at.marque.dns",
		Domain:    "scan.example",
		CreatedAt: "2026-04-01T00:00:00Z",
		Records: []DNSRecord{
			{Name: "@", RecordType: "CNAME", Value: "app-proxy.example.com", TTL: 600},
			{Name: "www", RecordType: "CNAME", Value: "scan.example.s3.amazonaws.com", TTL: 600},
			{Name: "@", RecordType: "MX", Value: "10 mx.fastmail.com", TTL: 3600},
			{Name: "_acme-challenge", RecordType: "TXT", Value: "lets-encrypt-validation-token", TTL: 60},
		},
	}
	body, _ := json.Marshal(existing)
	pds.setRecord("at.marque.dns", "scan.example", string(body), "bafy-existing")

	stub := &stubPutRecorder{}
	swap := &swapStub{stubPutRecorder: stub}
	w := &MergeWriter{
		Client:      NewClient(http.DefaultClient, "", 2*time.Second),
		PutRecorder: swap,
	}

	additions := []DNSRecord{
		{Name: "@", RecordType: "TXT", Value: "v=spf1 ip4:192.0.2.1 -all", TTL: 600},
		{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAAA", TTL: 600},
		{Name: "atmos1e._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=ed25519; p=BBBB", TTL: 600},
		{Name: "_dmarc", RecordType: "TXT", Value: "v=DMARC1; p=reject;", TTL: 600},
	}
	if err := w.MergeAndWriteDNS(context.Background(),
		"did:plc:user1234567890", pds.server.URL, "scan.example", additions); err != nil {
		t.Fatalf("MergeAndWriteDNS happy-path: %v", err)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("want 1 putRecord call, got %d", len(stub.calls))
	}
	got := stub.calls[0].Record.Records
	if len(got) != len(existing.Records)+len(additions) {
		t.Fatalf("record count drift: got %d, want %d (=%d existing + %d additions). full set:\n%+v",
			len(got), len(existing.Records)+len(additions), len(existing.Records), len(additions), got)
	}
	for _, foreign := range existing.Records {
		found := false
		for _, r := range got {
			if r.Name == foreign.Name && r.RecordType == foreign.RecordType && r.Value == foreign.Value {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("foreign record dropped on merge: %+v\nfull written set: %+v", foreign, got)
		}
	}
}

func TestListDNSRecords_HTTPErrorReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := NewClient(http.DefaultClient, "", 2*time.Second)
	set, cid, found, err := c.ListDNSRecords(context.Background(),
		"did:plc:user1234567890", srv.URL, "scan.example")
	if err == nil {
		t.Fatalf("ListDNSRecords on PDS 500 returned nil error; want a read error")
	}
	if found {
		t.Errorf("found = true on read failure")
	}
	if set != nil || cid != "" {
		t.Errorf("set/cid non-zero on read failure: %+v / %q", set, cid)
	}
}

func TestListDNSRecords_AbsenceStillSilent(t *testing.T) {
	pds := newFakePDS(t)
	c := NewClient(http.DefaultClient, "", 2*time.Second)
	set, cid, found, err := c.ListDNSRecords(context.Background(),
		"did:plc:user1234567890", pds.server.URL, "scan.example")
	if err != nil {
		t.Fatalf("ListDNSRecords on absent record returned err = %v; want nil", err)
	}
	if found {
		t.Errorf("found = true on absent record")
	}
	if set != nil || cid != "" {
		t.Errorf("set/cid non-zero on absent record: %+v / %q", set, cid)
	}
}

func TestHasComailDKIM_BothSelectorsPresent(t *testing.T) {
	set := &DNSRecordSet{
		Records: []DNSRecord{
			{Name: "atmos20260516r._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAAA"},
			{Name: "atmos20260516e._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=ed25519; p=BBBB"},
		},
	}
	if !HasComailDKIM(set, "atmos20260516") {
		t.Errorf("HasComailDKIM = false, want true when both selector records are present")
	}
}

func TestHasComailDKIM_MixedWithForeignRecords(t *testing.T) {
	set := &DNSRecordSet{
		Records: []DNSRecord{
			{Name: "@", RecordType: "CNAME", Value: "website.example.com"},
			{Name: "_acme-challenge", RecordType: "TXT", Value: "le-validation"},
			{Name: "@", RecordType: "MX", Value: "10 mx.fastmail.com"},
			{Name: "atmos20260516r._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAAA"},
			{Name: "atmos20260516e._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=ed25519; p=BBBB"},
		},
	}
	if !HasComailDKIM(set, "atmos20260516") {
		t.Errorf("HasComailDKIM = false, want true when comail records exist alongside foreign records")
	}
}

func TestHasComailDKIM_OnlyRSAPresent(t *testing.T) {
	set := &DNSRecordSet{
		Records: []DNSRecord{
			{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAAA"},
		},
	}
	if HasComailDKIM(set, "atmos1") {
		t.Errorf("HasComailDKIM = true with only RSA half present; want false")
	}
}

func TestHasComailDKIM_OnlyEdPresent(t *testing.T) {
	set := &DNSRecordSet{
		Records: []DNSRecord{
			{Name: "atmos1e._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=ed25519; p=BBBB"},
		},
	}
	if HasComailDKIM(set, "atmos1") {
		t.Errorf("HasComailDKIM = true with only Ed25519 half present; want false")
	}
}

func TestHasComailDKIM_DifferentSelector(t *testing.T) {
	set := &DNSRecordSet{
		Records: []DNSRecord{
			{Name: "old-selectorr._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAAA"},
			{Name: "old-selectore._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=ed25519; p=BBBB"},
		},
	}
	if HasComailDKIM(set, "atmos20260516") {
		t.Errorf("HasComailDKIM = true for a different selector; want false")
	}
}

func TestHasComailDKIM_OnlyForeignRecords(t *testing.T) {
	set := &DNSRecordSet{
		Records: []DNSRecord{
			{Name: "@", RecordType: "CNAME", Value: "website.example.com"},
			{Name: "www", RecordType: "CNAME", Value: "website.example.com"},
		},
	}
	if HasComailDKIM(set, "atmos20260516") {
		t.Errorf("HasComailDKIM = true on foreign-only record set; want false (this was the the member-reported #686 regression)")
	}
}

func TestHasComailDKIM_CaseInsensitive(t *testing.T) {
	set := &DNSRecordSet{
		Records: []DNSRecord{
			{Name: "AtmosR._DomainKey", RecordType: "txt", Value: "V=DKIM1; k=rsa; p=AAAA"},
			{Name: "atmoSE._DOMAINKEY", RecordType: "TXT", Value: "v=DKIM1; k=ed25519; p=BBBB"},
		},
	}
	if !HasComailDKIM(set, "atmos") {
		t.Errorf("HasComailDKIM = false on case-mixed records; want true (DNS labels are case-insensitive)")
	}
}

func TestHasComailDKIM_NilSet(t *testing.T) {
	if HasComailDKIM(nil, "atmos1") {
		t.Errorf("HasComailDKIM(nil, ...) = true; want false")
	}
}

func TestHasComailDKIM_EmptySelector(t *testing.T) {
	set := &DNSRecordSet{
		Records: []DNSRecord{
			{Name: "r._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=X"},
		},
	}
	if HasComailDKIM(set, "") {
		t.Errorf("HasComailDKIM(set, \"\") = true; want false (empty selector cannot match)")
	}
}

func TestHasComailDKIM_WrongValueShape(t *testing.T) {
	set := &DNSRecordSet{
		Records: []DNSRecord{
			{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "some unrelated TXT content"},
			{Name: "atmos1e._domainkey", RecordType: "TXT", Value: "another unrelated TXT"},
		},
	}
	if HasComailDKIM(set, "atmos1") {
		t.Errorf("HasComailDKIM = true on records that aren't actually v=DKIM1; want false")
	}
}
