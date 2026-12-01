// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"
)

type stubPutRecorder struct {
	calls       []stubCall
	err         error
	withSwapErr error // set to simulate InvalidSwap on PutRecordWithSwap
}

type stubCall struct {
	Collection string
	Rkey       string
	Record     DNSRecordSet
	SwapCID    string
}

func (s *stubPutRecorder) PutRecord(_ context.Context, collection, rkey string, record any) error {
	if s.err != nil {
		return s.err
	}
	s.calls = append(s.calls, stubCall{Collection: collection, Rkey: rkey, Record: asRecordSet(record)})
	return nil
}

// swapStub adds conditional writes; the embedded stub alone has no
// swap support.
type swapStub struct{ *stubPutRecorder }

func (s *swapStub) PutRecordWithSwap(_ context.Context, collection, rkey string, record any, swapCID string) error {
	if s.withSwapErr != nil {
		return s.withSwapErr
	}
	s.calls = append(s.calls, stubCall{Collection: collection, Rkey: rkey, Record: asRecordSet(record), SwapCID: swapCID})
	return nil
}

func asRecordSet(v any) DNSRecordSet {
	b, _ := json.Marshal(v)
	var out DNSRecordSet
	_ = json.Unmarshal(b, &out)
	return out
}

func TestMergeAndWriteDNS_CreatesFresh_WhenNoExisting(t *testing.T) {
	pds := newFakePDS(t)
	stub := &stubPutRecorder{}
	w := &MergeWriter{
		Client:      NewClient(http.DefaultClient, "", 2*time.Second),
		PutRecorder: stub,
		Now:         func() time.Time { return time.Date(2026, 5, 13, 1, 2, 3, 0, time.UTC) },
	}

	additions := []DNSRecord{
		{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "rsa-key"},
	}
	if err := w.MergeAndWriteDNS(context.Background(),
		"did:plc:user1234567890", pds.server.URL, "newdomain.test", additions); err != nil {
		t.Fatalf("MergeAndWriteDNS: %v", err)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("want 1 putRecord call, got %d", len(stub.calls))
	}
	call := stub.calls[0]
	if call.Collection != "at.marque.dns" || call.Rkey != "newdomain.test" {
		t.Errorf("call (collection, rkey) = (%q, %q), want (at.marque.dns, newdomain.test)", call.Collection, call.Rkey)
	}
	if len(call.Record.Records) != 1 || call.Record.Records[0].Value != "rsa-key" {
		t.Errorf("written record set incorrect: %+v", call.Record)
	}
	if call.Record.CreatedAt != "2026-05-13T01:02:03Z" {
		t.Errorf("CreatedAt = %q, want injected now", call.Record.CreatedAt)
	}
	if call.Record.Type != "at.marque.dns" {
		t.Errorf("Type = %q, want at.marque.dns", call.Record.Type)
	}
}

func TestMergeAndWriteDNS_MergesWithExisting_AdditionsWin(t *testing.T) {
	pds := newFakePDS(t)
	existing := DNSRecordSet{
		Type:      "at.marque.dns",
		Domain:    "domain.example.com",
		CreatedAt: "2026-04-01T00:00:00Z",
		Records: []DNSRecord{
			{Name: "@", RecordType: "CNAME", Value: "app-proxy.example.com", TTL: 600},
			{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "OLD-rsa", TTL: 600},
		},
	}
	body, _ := json.Marshal(existing)
	pds.setRecord("at.marque.dns", "domain.example.com", string(body), "bafy-existing")

	stub := &stubPutRecorder{}
	swap := &swapStub{stubPutRecorder: stub}
	w := &MergeWriter{
		Client:      NewClient(http.DefaultClient, "", 2*time.Second),
		PutRecorder: swap,
	}

	additions := []DNSRecord{
		{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "NEW-rsa", TTL: 600},
	}
	if err := w.MergeAndWriteDNS(context.Background(),
		"did:plc:user1234567890", pds.server.URL, "domain.example.com", additions); err != nil {
		t.Fatalf("MergeAndWriteDNS: %v", err)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("want 1 putRecord call, got %d", len(stub.calls))
	}
	call := stub.calls[0]
	if call.SwapCID != "bafy-existing" {
		t.Errorf("SwapCID = %q, want bafy-existing", call.SwapCID)
	}
	if len(call.Record.Records) != 2 {
		t.Fatalf("want 2 records after merge, got %d (%+v)", len(call.Record.Records), call.Record.Records)
	}
	if call.Record.Records[0].Name != "@" || call.Record.Records[0].Value != "app-proxy.example.com" {
		t.Errorf("existing CNAME not preserved: %+v", call.Record.Records[0])
	}
	if call.Record.Records[1].Value != "NEW-rsa" {
		t.Errorf("addition did not win on conflict: %+v", call.Record.Records[1])
	}
	if call.Record.CreatedAt != "2026-04-01T00:00:00Z" {
		t.Errorf("CreatedAt rewritten on merge: got %q, want preserved 2026-04-01T00:00:00Z", call.Record.CreatedAt)
	}
}

func TestMergeAndWriteDNS_ReturnsSwapMismatchOnInvalidSwap(t *testing.T) {
	pds := newFakePDS(t)
	existing := DNSRecordSet{Type: "at.marque.dns", Domain: "domain.example.com"}
	body, _ := json.Marshal(existing)
	pds.setRecord("at.marque.dns", "domain.example.com", string(body), "bafy-existing")

	stub := &stubPutRecorder{withSwapErr: errors.New("xrpc: 400 InvalidSwap: record changed")}
	swap := &swapStub{stubPutRecorder: stub}
	w := &MergeWriter{
		Client:      NewClient(http.DefaultClient, "", 2*time.Second),
		PutRecorder: swap,
	}

	err := w.MergeAndWriteDNS(context.Background(),
		"did:plc:user1234567890", pds.server.URL, "domain.example.com",
		[]DNSRecord{{Name: "x", RecordType: "TXT", Value: "y"}})
	if !errors.Is(err, ErrSwapMismatch) {
		t.Fatalf("err = %v, want ErrSwapMismatch", err)
	}
}

func TestMergeAndWriteDNS_FallsBackToUnguardedPut_WhenNoSwapSupport(t *testing.T) {
	pds := newFakePDS(t)
	existing := DNSRecordSet{Type: "at.marque.dns", Domain: "domain.example.com"}
	body, _ := json.Marshal(existing)
	pds.setRecord("at.marque.dns", "domain.example.com", string(body), "bafy-existing")

	stub := &stubPutRecorder{}
	w := &MergeWriter{
		Client:      NewClient(http.DefaultClient, "", 2*time.Second),
		PutRecorder: stub,
	}

	err := w.MergeAndWriteDNS(context.Background(),
		"did:plc:user1234567890", pds.server.URL, "domain.example.com",
		[]DNSRecord{{Name: "x", RecordType: "TXT", Value: "y"}})
	if err != nil {
		t.Fatalf("MergeAndWriteDNS: %v", err)
	}
	if len(stub.calls) != 1 || stub.calls[0].SwapCID != "" {
		t.Errorf("expected one unguarded putRecord call; got %+v", stub.calls)
	}
}

func TestMergeAndWriteDNS_RejectsBlankArgs(t *testing.T) {
	w := &MergeWriter{
		Client:      NewClient(http.DefaultClient, "", 2*time.Second),
		PutRecorder: &stubPutRecorder{},
	}
	cases := []struct {
		name string
		did  string
		pds  string
		dom  string
	}{
		{"empty did", "", "https://pds.test", "domain.example.com"},
		{"empty pds", "did:plc:x", "", "domain.example.com"},
		{"empty domain", "did:plc:x", "https://pds.test", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := w.MergeAndWriteDNS(context.Background(), c.did, c.pds, c.dom,
				[]DNSRecord{{Name: "x", RecordType: "TXT", Value: "y"}})
			if err == nil {
				t.Errorf("MergeAndWriteDNS with %s should return error", c.name)
			}
		})
	}
}

func TestMergeAndWriteDNS_RejectsEmptyAdditions(t *testing.T) {
	w := &MergeWriter{
		Client:      NewClient(http.DefaultClient, "", 2*time.Second),
		PutRecorder: &stubPutRecorder{},
	}
	err := w.MergeAndWriteDNS(context.Background(), "did:plc:x", "https://pds.test", "domain.example.com", nil)
	if err == nil {
		t.Errorf("MergeAndWriteDNS with no additions should return error (caller must intend something)")
	}
}

func TestHTTPPutRecorder_PutsRecord(t *testing.T) {
	pds := newFakePDS(t)
	p := &HTTPPutRecorder{
		HTTP:    http.DefaultClient,
		PDSHost: pds.server.URL,
		Repo:    "did:plc:user1234567890",
	}
	record := DNSRecordSet{Type: "at.marque.dns", Domain: "x.test", Records: []DNSRecord{{Name: "@", RecordType: "TXT", Value: "v"}}}
	if err := p.PutRecord(context.Background(), "at.marque.dns", "x.test", record); err != nil {
		t.Fatalf("PutRecord: %v", err)
	}
	if pds.records["at.marque.dns"]["x.test"] == "" {
		t.Errorf("record not written to fake PDS")
	}
}

func TestHTTPPutRecorder_SwapMismatch(t *testing.T) {
	pds := newFakePDS(t)
	pds.setRecord("at.marque.dns", "x.test", `{"$type":"at.marque.dns","domain":"x.test","records":[]}`, "bafy-orig")
	p := &HTTPPutRecorder{
		HTTP:    http.DefaultClient,
		PDSHost: pds.server.URL,
		Repo:    "did:plc:user1234567890",
	}
	record := DNSRecordSet{Type: "at.marque.dns", Domain: "x.test"}
	err := p.PutRecordWithSwap(context.Background(), "at.marque.dns", "x.test", record, "WRONG-cid")
	if err == nil || !isInvalidSwapError(err) {
		t.Fatalf("PutRecordWithSwap on stale cid err = %v, want InvalidSwap", err)
	}
}

func TestMergeAndWriteDNS_UnsafeSPFNeverWrites(t *testing.T) {
	pds := newFakePDS(t)
	existing := DNSRecordSet{Type: "at.marque.dns", Domain: "sender.test", Records: []DNSRecord{
		{Name: "@", RecordType: "TXT", Value: "site-verification=keep-me"},
		{Name: "@", RecordType: "TXT", Value: "v=spf1 -all"},
		{Name: "@", RecordType: "TXT", Value: "v=spf1 ~all"},
	}}
	body, err := json.Marshal(existing)
	if err != nil {
		t.Fatal(err)
	}
	pds.setRecord("at.marque.dns", "sender.test", string(body), "bafy-existing")
	stub := &stubPutRecorder{}
	w := &MergeWriter{Client: NewClient(http.DefaultClient, "", 2*time.Second), PutRecorder: &swapStub{stub}}
	err = w.MergeAndWriteDNS(context.Background(), "did:plc:user1234567890", pds.server.URL, "sender.test", AtmosphereRecords(AtmosphereRecordSpec{RelayIP: "192.0.2.1"}))
	if err == nil || len(stub.calls) != 0 {
		t.Fatalf("unsafe policy wrote %d times: %v", len(stub.calls), err)
	}
}
