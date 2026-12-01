// SPDX-License-Identifier: AGPL-3.0-or-later

package dns

import (
	"reflect"
	"testing"
)

func TestSenderRecords_AllFieldsPopulated(t *testing.T) {
	got := SenderRecords(SenderRecordSpec{
		DID:                   "did:plc:user1234567890",
		RelayIP:               "203.0.113.77",
		DMARCReportingMailbox: "postmaster@atmos.email",
		DKIMSelector:          "atmos1",
		DKIMRSARecord:         "v=DKIM1; k=rsa; p=AAAA",
		DKIMEdRecord:          "v=DKIM1; k=ed25519; p=BBBB",
		HandleMatchesDomain:   false,
	})
	want := []Record{
		{Name: "@", RecordType: "TXT", Value: "v=spf1 ip4:203.0.113.77 -all", TTL: 600},
		{Name: "_dmarc", RecordType: "TXT", Value: "v=DMARC1; p=reject; adkim=r; aspf=r; rua=mailto:postmaster@atmos.email", TTL: 600},
		{Name: "atmos1r._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAAA", TTL: 600},
		{Name: "atmos1e._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=ed25519; p=BBBB", TTL: 600},
		{Name: "_atproto", RecordType: "TXT", Value: "did=did:plc:user1234567890", TTL: 600},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SenderRecords mismatch:\n got: %+v\nwant: %+v", got, want)
	}
}

func TestSenderRecords_MultiRecipientRUA(t *testing.T) {
	got := SenderRecords(SenderRecordSpec{
		DID:                   "did:plc:user1234567890",
		RelayIP:               "203.0.113.77",
		DMARCReportingMailbox: "owner@example.com,postmaster@atmos.email",
		DKIMSelector:          "atmos1",
		DKIMRSARecord:         "v=DKIM1; k=rsa; p=AAAA",
		DKIMEdRecord:          "v=DKIM1; k=ed25519; p=BBBB",
		HandleMatchesDomain:   true, // skip control rows to keep the assertion focused
	})
	var dmarc string
	for _, r := range got {
		if r.Name == "_dmarc" {
			dmarc = r.Value
		}
	}
	want := "v=DMARC1; p=reject; adkim=r; aspf=r; rua=mailto:owner@example.com,mailto:postmaster@atmos.email"
	if dmarc != want {
		t.Errorf("_dmarc value = %q, want %q", dmarc, want)
	}
}

func TestSenderRecords_SkipsAtprotoWhenHandleMatchesDomain(t *testing.T) {
	got := SenderRecords(SenderRecordSpec{
		DID:                   "did:plc:user1234567890",
		RelayIP:               "1.2.3.4",
		DMARCReportingMailbox: "postmaster@atmos.email",
		DKIMSelector:          "s",
		DKIMRSARecord:         "rsa",
		DKIMEdRecord:          "ed",
		HandleMatchesDomain:   true,
	})
	for _, r := range got {
		if r.Name == "_atproto" || r.Name == "_atmos-control" {
			t.Errorf("SenderRecords wrote a control record despite HandleMatchesDomain=true: %+v", r)
		}
	}
}

func TestSenderRecords_DoesNotAutoPublishAtmosControl(t *testing.T) {
	got := SenderRecords(SenderRecordSpec{
		DID:                 "did:plc:member",
		HandleMatchesDomain: false,
	})
	var sawAtproto bool
	for _, r := range got {
		if r.Name == "_atmos-control" {
			t.Errorf("SenderRecords auto-published _atmos-control; it must be manual-only: %+v", r)
		}
		if r.Name == "_atproto" {
			sawAtproto = true
		}
	}
	if !sawAtproto {
		t.Error("expected the _atproto control record for a normal handle!=domain enrollment")
	}
}

func TestSenderRecords_OmitsRowsForEmptyInputs(t *testing.T) {
	got := SenderRecords(SenderRecordSpec{
		DID:          "did:plc:x",
		DKIMSelector: "atmos1",
	})
	want := []Record{
		{Name: "_atproto", RecordType: "TXT", Value: "did=did:plc:x", TTL: 600},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("expected only the _atproto row when other inputs empty;\n got: %+v\nwant: %+v", got, want)
	}
}
