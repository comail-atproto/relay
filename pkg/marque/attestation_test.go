// SPDX-License-Identifier: AGPL-3.0-or-later
package marque

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestVerifyAttestation(t *testing.T) {
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	const domain = "second.example"
	const selector = "atmos20261108"
	const uri = "at://" + did + "/email.atmos.attestation/" + domain
	const cid = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
	for _, tc := range []struct {
		name, field string
		value       any
		status      int
		wantFound   bool
		wantError   bool
	}{
		{name: "matching record", wantFound: true},
		{name: "wrong domain", field: "domain", value: "other.example", wantError: true},
		{name: "wrong type", field: "$type", value: "at.marque.domain", wantError: true},
		{name: "membership disabled", field: "relayMember", value: false, wantError: true},
		{name: "old selectors", field: "dkimSelectors", value: []string{"oldr", "olde"}, wantError: true},
		{name: "one selector", field: "dkimSelectors", value: []string{selector + "r"}, wantError: true},
		{name: "invalid timestamp", field: "createdAt", value: "invalid", wantError: true},
		{name: "wrong repository", field: "uri", value: "at://did:plc:foreign/email.atmos.attestation/" + domain, wantError: true},
		{name: "invalid CID", field: "cid", value: "invalid", wantError: true},
		{name: "missing record", status: http.StatusNotFound},
		{name: "PDS unavailable", status: http.StatusBadGateway, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pds := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/xrpc/com.atproto.repo.getRecord" || r.URL.Query().Get("repo") != did || r.URL.Query().Get("rkey") != domain || r.URL.Query().Get("collection") != "email.atmos.attestation" {
					t.Errorf("unexpected PDS request: %s", r.URL)
					http.NotFound(w, r)
					return
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
					return
				}
				record := map[string]any{
					"$type": "email.atmos.attestation", "domain": domain, "relayMember": true,
					"dkimSelectors": []string{selector + "r", selector + "e"}, "createdAt": "2026-11-08T23:12:55Z",
				}
				envelope := map[string]any{"uri": uri, "cid": cid, "value": record}
				if tc.field == "uri" || tc.field == "cid" {
					envelope[tc.field] = tc.value
				} else if tc.field != "" {
					record[tc.field] = tc.value
				}
				_ = json.NewEncoder(w).Encode(envelope)
			}))
			defer pds.Close()
			plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, scanFixturePLCJSON, pds.URL)
			}))
			defer plc.Close()
			client := NewClient(pds.Client(), plc.URL, time.Second)
			publishedAt, err := client.VerifyAttestation(t.Context(), did, domain, selector)
			if (err != nil) != tc.wantError {
				t.Fatalf("error = %v, wantError = %v", err, tc.wantError)
			}
			if !publishedAt.IsZero() != tc.wantFound {
				t.Fatalf("publishedAt = %v, wantFound = %v", publishedAt, tc.wantFound)
			}
			if tc.wantFound && publishedAt.Format(time.RFC3339) != "2026-11-08T23:12:55Z" {
				t.Fatalf("lost publication time: %v", publishedAt)
			}
		})
	}
}
