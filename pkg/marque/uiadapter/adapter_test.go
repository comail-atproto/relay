// SPDX-License-Identifier: AGPL-3.0-or-later

package uiadapter

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/dns"
	"github.com/comail-atproto/comail-relay/pkg/marque"
)

func TestDomainListerKeepsNamesAndLookupErrors(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		wantNames []string
		wantError bool
	}{
		{"names", http.StatusOK, `{"records":[{"value":{"$type":"at.marque.domain","domain":"example.test","status":"active"}}]}`, []string{"example.test"}, false},
		{"temporary outage", http.StatusServiceUnavailable, "unavailable", []string{}, false},
		{"malformed response", http.StatusOK, "invalid json", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/xrpc/com.atproto.repo.listRecords" || r.URL.Query().Get("repo") != "did:plc:providerowner" || r.URL.Query().Get("collection") != "at.marque.domain" {
					t.Errorf("unexpected lookup: %s", r.URL)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(pds.Close)
			adapter := MarqueDetectorAdapter{C: marque.NewClient(pds.Client(), "", time.Second)}
			names, err := adapter.ListUserDomains(context.Background(), "did:plc:providerowner", pds.URL)
			if (err != nil) != tc.wantError || !reflect.DeepEqual(names, tc.wantNames) {
				t.Fatalf("names=%v err=%v; want names=%v error=%v", names, err, tc.wantNames, tc.wantError)
			}
		})
	}
}

// TestDetectDNSPublishedRequiresRecordDomain pins the at.marque.dns domain
// check on the console probe: a record fetched under the queried rkey whose
// domain field names another domain is not this domain's DNS, so it reads as
// not published (a soft false, not an error), even when it carries the DKIM
// pair.
func TestDetectDNSPublishedRequiresRecordDomain(t *testing.T) {
	dkim := []dns.Record{
		{Name: "selr._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=rsa; p=AAAA"},
		{Name: "sele._domainkey", RecordType: "TXT", Value: "v=DKIM1; k=ed25519; p=BBBB"},
	}
	for _, tc := range []struct {
		name, recordDomain string
		want               bool
	}{
		{"matching domain", "Example.Test", true},
		{"another domain", "other.test", false},
		{"missing domain", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"cid": "bafy-current", "value": marque.DNSRecordSet{
					Type: "at.marque.dns", Domain: tc.recordDomain, Records: dkim,
				}})
			}))
			t.Cleanup(pds.Close)
			adapter := MarqueDetectorAdapter{C: marque.NewClient(pds.Client(), "", time.Second)}
			got, err := adapter.DetectDNSPublished(context.Background(), "did:plc:providerowner", pds.URL, "example.test", "sel")
			if err != nil || got != tc.want {
				t.Fatalf("DetectDNSPublished = (%v, %v), want (%v, nil)", got, err, tc.want)
			}
		})
	}
}
